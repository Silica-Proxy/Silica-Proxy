/*
 * Copyright 2026 SilicaProxy Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.silicaproxy.service.webhook;

import com.silicaproxy.dao.audit.PartitionMaintenanceDao;
import com.silicaproxy.dao.sync.SyncStatusDao;
import com.silicaproxy.dao.webhook.WebhookAnalysisDao;
import com.silicaproxy.model.dto.BlockingAdvisory;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.SeverityThreshold;
import com.silicaproxy.service.decision.LocalDecisionEvaluator;
import com.silicaproxy.service.decision.SeverityPolicy;
import com.silicaproxy.service.vulnerability.VulnerabilitySyncScheduler;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;

import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class RetroactiveAnalysisServiceTest extends WebhookIntegrationTestSupport {

    private static final String NIGHTLY = VulnerabilitySyncScheduler.SYNC_LOCK_NAME;

    @Autowired
    private RetroactiveAnalysisService service;

    @Autowired
    private LocalDecisionEvaluator evaluator;

    @Autowired
    private SeverityPolicy severityPolicy;

    @Autowired
    private PartitionMaintenanceDao partitions;

    @Autowired
    private AlreadyDownloadedReporter reporter;

    @Autowired
    private WebhookAnalysisDao analysisDao;

    @Autowired
    private TransactionTemplate transaction;

    @BeforeEach
    void idle() {
        jdbcClient.sql("UPDATE sync_status SET status = 'SUCCESS', lock_name = NULL, last_end_time = NULL").update();
        releaseSchedulerLock(jdbcClient, NIGHTLY);
        releaseSchedulerLock(jdbcClient, VulnerabilitySyncScheduler.INCREMENTAL_SYNC_LOCK_NAME);
    }

    @AfterEach
    void release() {
        idle();
    }

    private void syncEnded() {
        jdbcClient.sql("UPDATE sync_status SET status = 'SUCCESS', lock_name = :lock, last_end_time = clock_timestamp()"
                + " WHERE job_id = 'ghsa'").param("lock", NIGHTLY).update();
    }

    private void ingestionRunning() {
        jdbcClient.sql("UPDATE sync_status SET status = 'RUNNING', lock_name = :lock WHERE job_id = 'openssf'")
                .param("lock", NIGHTLY).update();
        holdSchedulerLock(jdbcClient, NIGHTLY);
    }

    // First analysis on empty tables : what comes next is new.
    private void baseline() {
        service.analyseIfDue();
        assertThat(events("all")).isEmpty();
    }

    @Test
    void aNewAdvisoryOnADownloadedPackageIsReportedOnce() {
        baseline();
        Instant first = Instant.now().minus(Duration.ofHours(2)).truncatedTo(ChronoUnit.MILLIS);
        audited("left", "ALLOW", "https://r/left.pom?t=1", first);
        audited("left", "ALLOW", "https://r/left.jar?t=1", first.plusSeconds(1));
        audited("left", "ALLOW", "https://r/left.pom?t=2", first.plusSeconds(2));
        audited("left", "BLOCK", "https://r/blocked", Instant.now());
        advisory("GHSA-1", "left", 9.9);
        syncEnded();

        service.analyseIfDue();
        syncEnded();
        service.analyseIfDue();

        assertThat(events("all")).hasSize(1);
        assertThat(events("quiet")).hasSize(1);
        JsonNode event = events("all").getFirst();
        assertThat(event.path("eventType").asString()).isEqualTo("DANGER_ALREADY_DOWNLOADED");
        JsonNode pkg = event.path("packages").path(0);
        assertThat(pkg.path("source").asString()).isEqualTo("PUBLIC_VULN");
        assertThat(pkg.path("urls").valueStream().map(JsonNode::asString)).containsExactly("https://r/left.pom", "https://r/left.jar");
        assertThat(pkg.path("downloads").path("requestCount").asInt()).isEqualTo(3);
        assertThat(Instant.parse(pkg.path("downloads").path("firstAllowedAt").asString())).isEqualTo(first);
        assertThat(pkg.path("findings").path(0).path("id").asString()).isEqualTo("GHSA-1");
        assertThat(pkg.path("findings").path(0).path("cvss").asDouble()).isEqualTo(9.9);
    }

    @Test
    void nothingRunsAgainUntilTheNextSynchronization() {
        baseline();
        allowed("later");
        advisory("GHSA-2", "later", 9.9);

        service.analyseIfDue();

        assertThat(events("all")).isEmpty();
    }

    @Test
    void theFirstAnalysisSendsMalwareButOnlyRecordsCves() {
        allowed("evil");
        allowed("flawed");
        advisory("MAL-1", "evil", null);
        advisory("GHSA-3", "flawed", 9.9);

        service.analyseIfDue();

        assertThat(packageNames("all")).containsExactly("evil");
        assertThat(jdbcClient.sql("SELECT package_name FROM webhook_reported_advisories ORDER BY 1").query(String.class).list())
                .containsExactly("evil", "flawed");
    }

    @Test
    void anApiAddedLaterCatchesUpOnMalwareOnly() {
        baseline();
        allowed("evil");
        allowed("flawed");
        advisory("MAL-1", "evil", null);
        advisory("GHSA-3", "flawed", 9.9);
        syncEnded();
        service.analyseIfDue();
        jdbcClient.sql("DELETE FROM webhook_deliveries").update();
        jdbcClient.sql("DELETE FROM webhook_endpoint_state WHERE endpoint = 'quiet'").update();

        service.analyseIfDue();

        assertThat(packageNames("quiet")).containsExactly("evil");
        assertThat(events("all")).isEmpty();
    }

    @Test
    void cvesWaitForTheEndOfTheIngestion() {
        baseline();
        allowed("evil");
        allowed("flawed");
        advisory("MAL-1", "evil", null);
        advisory("GHSA-3", "flawed", 9.9);
        syncEnded();
        ingestionRunning();

        service.analyseIfDue();
        assertThat(packageNames("all")).containsExactly("evil");

        jdbcClient.sql("UPDATE sync_status SET status = 'SUCCESS' WHERE job_id = 'openssf'").update();
        service.analyseIfDue();
        assertThat(packageNames("all")).containsExactly("evil", "flawed");
    }

    @Test
    void aliasesAreNotReportedAgainUnlessTheyBecomeMalware() {
        baseline();
        allowed("aliased");
        advisory("GHSA-4", "aliased", "[\"1.0.0\"]", "[]", 9.9, "[\"CVE-4\"]");
        syncEnded();
        service.analyseIfDue();
        advisory("PYSEC-4", "aliased", "[\"1.0.0\"]", "[]", 9.9, "[\"CVE-4\"]");
        syncEnded();
        service.analyseIfDue();
        assertThat(events("all")).hasSize(1);

        advisory("MAL-4", "aliased", "[\"1.0.0\"]", "[]", null, "[\"CVE-4\"]");
        syncEnded();
        service.analyseIfDue();

        assertThat(events("all")).hasSize(2);
        assertThat(events("all").getLast().path("packages").path(0).path("source").asString()).isEqualTo("PUBLIC_VULN_MALWARE");
        assertThat(events("all").getLast().path("packages").path(0).path("findings").size()).isEqualTo(3);
    }

    @Test
    void ignoresAllowedByRuleUnderThresholdOutOfRangeAndObserved() {
        baseline();
        for (String name : List.of("ruled", "minor", "fixed", "observed")) {
            if (!"observed".equals(name)) {
                allowed(name);
            }
        }
        audited("observed", "WOULD_BLOCK", "https://r/o", Instant.now());
        policy("ruled", "ALLOW");
        advisory("GHSA-5", "ruled", 9.9);
        advisory("GHSA-6", "minor", 3.0);
        advisory("GHSA-7", "fixed", "[]", "[{\"type\":\"SEMVER\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"1.0.0\"}]}]", 9.9, "[]");
        advisory("GHSA-8", "observed", 9.9);
        syncEnded();

        service.analyseIfDue();

        assertThat(events("all")).isEmpty();
    }

    @Test
    void aMalwareAnomalyKeepsItsUnreliableType() {
        baseline();
        allowed("embedded");
        jdbcClient.sql("""
                INSERT INTO vulnerability_ingestion_anomalies (vulnerability_id, source, package_name, ecosystem, suspicious_version)
                VALUES ('MAL-9', 'OSV', 'other', 'pypi', 'embedded@1.0.0')
                """).update();
        syncEnded();

        service.analyseIfDue();

        JsonNode pkg = events("all").getFirst().path("packages").path(0);
        assertThat(pkg.path("source").asString()).isEqualTo("PUBLIC_VULN_MALWARE");
        assertThat(pkg.path("findings").path(0).path("type").asString()).isEqualTo("ADVISORY_ANOMALY");
    }

    @Test
    void onlyTheDownloadsOfTheWindowCount() {
        baseline();
        Instant tooOld = Instant.now().minus(Duration.ofDays(91));
        Instant oldest = Instant.now().minus(Duration.ofDays(89)).truncatedTo(ChronoUnit.MILLIS);
        for (Instant at : List.of(tooOld, oldest)) {
            partitions.ensureMonthlyPartitionExists("proxy_audit_logs", YearMonth.from(at.atZone(ZoneOffset.UTC)));
        }
        audited("before", "ALLOW", "https://r/before.tgz", tooOld);
        audited("both", "ALLOW", "https://r/old-url.tgz", tooOld);
        audited("both", "ALLOW", "https://r/both.tgz", oldest);
        advisory("MAL-w1", "before", null);
        advisory("MAL-w2", "both", null);
        syncEnded();

        service.analyseIfDue();

        assertThat(packageNames("all")).containsExactly("both");
        JsonNode pkg = events("all").getFirst().path("packages").path(0);
        assertThat(pkg.path("urls").valueStream().map(JsonNode::asString)).containsExactly("https://r/both.tgz");
        assertThat(pkg.path("downloads").path("requestCount").asInt()).isEqualTo(1);
        assertThat(Instant.parse(pkg.path("downloads").path("firstAllowedAt").asString())).isEqualTo(oldest);
    }

    @Test
    void mavenRangesAndPypiVersionListsAreChecked() {
        baseline();
        String log4j = "org.apache.logging.log4j:log4j-core";
        allowedVersion("maven", log4j, "2.14.1");
        allowedVersion("maven", log4j, "2.15.0");
        allowedVersion("pypi", "requests", "2.0rc1");
        allowedVersion("pypi", "requests", "2.0");
        ecosystemAdvisory("GHSA-mvn", "maven", log4j, "[]",
                "[{\"type\":\"ECOSYSTEM\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"2.15.0\"}]}]");
        // PyPI advisories list their versions : bounded ranges are not evaluated for this ecosystem.
        ecosystemAdvisory("PYSEC-1", "pypi", "requests", "[\"2.0rc1\"]", "[]");
        syncEnded();

        service.analyseIfDue();

        assertThat(events("all").stream().flatMap(e -> e.path("packages").valueStream())
                .map(p -> p.path("ecosystem").asString() + " " + p.path("name").asString() + " " + p.path("version").asString()))
                .containsExactlyInAnyOrder("maven " + log4j + " 2.14.1", "pypi requests 2.0rc1");
    }

    private void allowedVersion(String ecosystem, String name, String version) {
        jdbcClient.sql("""
                INSERT INTO proxy_audit_logs (package_name, package_version, ecosystem, decision_source, verdict,
                                              execution_time_ms, full_url)
                VALUES (:name, :version, :ecosystem, 'DEFAULT', 'ALLOW', 1, 'https://r/file')
                """).param("name", name).param("version", version).param("ecosystem", ecosystem).update();
    }

    private void ecosystemAdvisory(String id, String ecosystem, String name, String versions, String ranges) {
        jdbcClient.sql("""
                INSERT INTO public_vulnerabilities (id, source, package_name, ecosystem, summary, affected_versions,
                                                    affected_ranges, cvss_score)
                VALUES (:id, 'OSV', :name, :ecosystem, 's', :versions::jsonb, :ranges::jsonb, 9.9)
                """).param("id", id).param("name", name).param("ecosystem", ecosystem)
                .param("versions", versions).param("ranges", ranges).update();
    }

    @Test
    void anAnalysisOvertakenByAnIngestionIsDroppedThenDoneAgain() {
        baseline();
        allowed("evil");
        advisory("MAL-1", "evil", null);
        syncEnded();
        SyncStatusDao startsMeanwhile = mock(SyncStatusDao.class);
        // Idle when the analysis starts, running when it ends.
        when(startsMeanwhile.countRunningUnderLock(NIGHTLY)).thenReturn(0L, 1L);

        new RetroactiveAnalysisService(reporter, analysisDao, startsMeanwhile, evaluator, severityPolicy, transaction,
                new SimpleMeterRegistry()).analyseIfDue();
        assertThat(events("all")).isEmpty();
        assertThat(jdbcClient.sql("SELECT count(*) FROM webhook_reported_advisories").query(Long.class).single()).isZero();

        service.analyseIfDue();
        assertThat(packageNames("all")).containsExactly("evil");
    }

    // The analysis must find a version dangerous exactly when a download would be blocked.
    @Test
    void agreesWithTheLiveDecision() {
        String range = "[{\"type\":\"SEMVER\",\"events\":[{\"introduced\":\"0.9.0\"},{\"fixed\":\"%s\"}]}]";
        advisory("GHSA-a", "listed", 9.9);
        advisory("GHSA-b", "in-range", "[]", range.formatted("1.1.0"), 9.9, "[]");
        advisory("GHSA-c", "out-of-range", "[]", range.formatted("1.0.0"), 9.9, "[]");
        advisory("GHSA-d", "at-limit", 9.0);
        advisory("GHSA-e", "under-limit", 8.9);
        advisory("GHSA-f", "unscored", null);
        advisory("GHSA-g", "inherited", null);
        jdbcClient.sql("UPDATE public_vulnerabilities SET inherited_cvss_score = 2.0 WHERE id = 'GHSA-g'").update();
        advisory("MAL-h", "malware", 0.0);
        advisory("GHSA-i", "malware", 9.9);
        SeverityThreshold threshold = severityPolicy.thresholdFor("npm");

        for (String name : List.of("listed", "in-range", "out-of-range", "at-limit", "under-limit", "unscored", "inherited",
                "malware", "absent")) {
            Optional<DecisionResult> live = evaluator.evaluate(name, "1.0.0", "npm", threshold);
            List<BlockingAdvisory> all = evaluator.findBlockingAdvisories(name, "1.0.0", "npm", threshold);
            assertThat(!all.isEmpty()).as(name).isEqualTo(live.isPresent());
        }
        assertThat(evaluator.findBlockingAdvisories("listed", "1.0.0", "npm", threshold)).hasSize(1);
        assertThat(evaluator.findBlockingAdvisories("out-of-range", "1.0.0", "npm", threshold)).isEmpty();
        assertThat(evaluator.findBlockingAdvisories("malware", "1.0.0", "npm", threshold)).extracting(BlockingAdvisory::id)
                .containsExactly("MAL-h", "GHSA-i");
    }
}
