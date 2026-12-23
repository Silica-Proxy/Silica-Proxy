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

import com.silicaproxy.model.dto.BlockingAdvisory;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.SeverityThreshold;
import com.silicaproxy.service.decision.LocalDecisionEvaluator;
import com.silicaproxy.service.decision.SeverityPolicy;
import com.silicaproxy.service.vulnerability.VulnerabilitySyncScheduler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.JsonNode;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class RetroactiveAnalysisServiceTest extends WebhookIntegrationTestSupport {

    private static final String NIGHTLY = VulnerabilitySyncScheduler.SYNC_LOCK_NAME;

    @Autowired
    private RetroactiveAnalysisService service;

    @Autowired
    private LocalDecisionEvaluator evaluator;

    @Autowired
    private SeverityPolicy severityPolicy;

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
        Instant first = Instant.now().minus(Duration.ofHours(2)).truncatedTo(java.time.temporal.ChronoUnit.MILLIS);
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
    void ignoresAllowedByRuleUnderThresholdOutOfRangeAndOutOfWindow() {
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
