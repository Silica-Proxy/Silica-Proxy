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

import com.silicaproxy.config.Metrics;
import com.silicaproxy.dao.sync.SyncStatusDao;
import com.silicaproxy.dao.webhook.WebhookAnalysisDao;
import com.silicaproxy.dao.webhook.WebhookAnalysisDao.Analysis;
import com.silicaproxy.dao.webhook.WebhookAnalysisDao.ReportedAdvisory;
import com.silicaproxy.model.dto.BlockingAdvisory;
import com.silicaproxy.model.dto.PackageVersion;
import com.silicaproxy.model.dto.SeverityThreshold;
import com.silicaproxy.model.dto.WebhookEvent.EventPackage;
import com.silicaproxy.service.decision.LocalDecisionEvaluator;
import com.silicaproxy.service.decision.SeverityPolicy;
import com.silicaproxy.service.vulnerability.VulnerabilitySyncScheduler;
import io.micrometer.core.instrument.MeterRegistry;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Checks the versions already allowed against the current advisories, after each vulnerability synchronization,
 * and reports the dangerous ones ({@code DANGER_ALREADY_DOWNLOADED}). Malware is analysed even while an ingestion
 * runs ; CVEs wait for its end, since an advisory without its inherited score yet would wrongly block.
 */
@Service
@NullMarked
public class RetroactiveAnalysisService {

    private static final Logger LOG = LoggerFactory.getLogger(RetroactiveAnalysisService.class);

    private final AlreadyDownloadedReporter reporter;
    private final WebhookAnalysisDao analysisDao;
    private final SyncStatusDao syncStatusDao;
    private final LocalDecisionEvaluator evaluator;
    private final SeverityPolicy severityPolicy;
    private final TransactionTemplate transaction;
    private final MeterRegistry meterRegistry;

    public RetroactiveAnalysisService(AlreadyDownloadedReporter reporter, WebhookAnalysisDao analysisDao,
            SyncStatusDao syncStatusDao, LocalDecisionEvaluator evaluator, SeverityPolicy severityPolicy,
            TransactionTemplate transaction, MeterRegistry meterRegistry) {
        this.reporter = reporter;
        this.analysisDao = analysisDao;
        this.syncStatusDao = syncStatusDao;
        this.evaluator = evaluator;
        this.severityPolicy = severityPolicy;
        this.transaction = transaction;
        this.meterRegistry = meterRegistry;
    }

    /** A dangerous version : its blocking advisories, and those among them never reported before. */
    private record DangerousVersion(PackageVersion pkg, List<BlockingAdvisory> all, List<BlockingAdvisory> fresh,
                                    @Nullable EventPackage event) {

        boolean hasMalware() {
            return all.stream().anyMatch(BlockingAdvisory::malware);
        }

        boolean hasFreshMalware() {
            return fresh.stream().anyMatch(BlockingAdvisory::malware);
        }

        boolean hasFreshCve() {
            return fresh.stream().anyMatch(advisory -> !advisory.malware());
        }
    }

    /** Runs the analysis that is due, if any : a synchronization ended, or an API was added. */
    public void analyseIfDue() {
        Set<String> subscribed = reporter.subscribers();
        if (subscribed.isEmpty()) {
            return;
        }
        Instant syncEnd = analysisDao.lastSyncEnd();
        Analysis analysis = isIngesting() ? Analysis.MALWARE : Analysis.FULL;
        boolean covered = analysisDao.analysedSyncEnd(analysis).filter(syncEnd::equals).isPresent();
        if (covered && analysisDao.endpointsAnalysed(analysis).containsAll(subscribed)) {
            return;
        }
        Instant start = Instant.now();
        analyse(analysis, subscribed, syncEnd);
        meterRegistry.timer(Metrics.WEBHOOK_ANALYSIS_METRIC, Metrics.TAG_TYPE, analysis.name())
                .record(Duration.between(start, Instant.now()));
    }

    private boolean isIngesting() {
        return syncStatusDao.countRunningUnderLock(VulnerabilitySyncScheduler.SYNC_LOCK_NAME) > 0
                || syncStatusDao.countRunningUnderLock(VulnerabilitySyncScheduler.INCREMENTAL_SYNC_LOCK_NAME) > 0;
    }

    private void analyse(Analysis analysis, Set<String> subscribed, Instant syncEnd) {
        Set<String> malwareReady = analysisDao.endpointsAnalysed(Analysis.MALWARE);
        Set<String> cveReady = analysisDao.endpointsAnalysed(Analysis.FULL);
        boolean catchUp = !malwareReady.containsAll(subscribed);
        Instant since = reporter.windowStart();

        List<DangerousVersion> found = new ArrayList<>();
        for (String ecosystem : reporter.ecosystems(since)) {
            SeverityThreshold threshold = severityPolicy.thresholdFor(ecosystem);
            for (PackageVersion pkg : evaluator.findAllowedVersionsToCheck(ecosystem, since, threshold,
                    analysis == Analysis.MALWARE)) {
                evaluate(pkg, threshold, analysis, catchUp, since, found);
            }
        }
        // An ingestion that started meanwhile may have shown advisories without their score : run again later.
        if (analysis == Analysis.FULL && (isIngesting() || !analysisDao.lastSyncEnd().equals(syncEnd))) {
            LOG.info("Analysis of the allowed downloads dropped : a vulnerability synchronization started meanwhile.");
            return;
        }
        transaction.executeWithoutResult(status -> {
            subscribed.forEach(name -> report(name, found, malwareReady.contains(name), cveReady.contains(name)));
            found.stream().filter(version -> !version.fresh().isEmpty())
                    .forEach(version -> analysisDao.saveReported(version.pkg(), version.all()));
            analysisDao.saveFirstPass(analysis, subscribed);
            analysisDao.saveAnalysed(Analysis.MALWARE, syncEnd);
            if (analysis == Analysis.FULL) {
                analysisDao.saveAnalysed(Analysis.FULL, syncEnd);
            }
        });
        if (subscribed.stream().noneMatch(cveReady::contains)) {
            warnExistingCves(found);
        }
    }

    private void evaluate(PackageVersion pkg, SeverityThreshold threshold, Analysis analysis, boolean catchUp, Instant since,
            List<DangerousVersion> found) {
        List<BlockingAdvisory> all = evaluator.findBlockingAdvisories(
                        pkg.packageName(), pkg.packageVersion(), pkg.ecosystem(), threshold).stream()
                .filter(advisory -> analysis == Analysis.FULL || advisory.malware())
                .toList();
        if (all.isEmpty()) {
            return;
        }
        List<ReportedAdvisory> reported = analysisDao.findReported(pkg);
        List<BlockingAdvisory> fresh = all.stream().filter(advisory -> isFresh(advisory, reported)).toList();
        boolean malware = all.getFirst().malware();
        if (fresh.isEmpty() && !(catchUp && malware)
                || evaluator.isAllowedByPolicy(pkg.packageName(), pkg.packageVersion(), pkg.ecosystem(), threshold)) {
            return;
        }
        EventPackage event = reporter.describe(pkg, since, all.getFirst().decisionSource(), null,
                all.stream().map(BlockingAdvisory::toFinding).toList()).orElse(null);
        found.add(new DangerousVersion(pkg, all, fresh, event));
    }

    // An advisory sharing an id with a reported one is the same flaw, unless a CVE turns out to be malware.
    static boolean isFresh(BlockingAdvisory advisory, List<ReportedAdvisory> reported) {
        Set<String> ids = new HashSet<>(advisory.relatedIds());
        ids.add(advisory.id());
        return reported.stream()
                .filter(known -> known.malware() || !advisory.malware())
                .noneMatch(known -> ids.contains(known.id()) || known.relatedIds().stream().anyMatch(ids::contains));
    }

    // An API analysed for the first time gets the malware of the whole window, even reported to others, but not
    // the CVEs that were already there.
    private void report(String name, List<DangerousVersion> found, boolean malwareReady, boolean cveReady) {
        List<EventPackage> packages = new ArrayList<>();
        for (DangerousVersion version : found) {
            boolean malware = malwareReady ? version.hasFreshMalware() : version.hasMalware();
            if (version.event() != null && (malware || cveReady && version.hasFreshCve())) {
                packages.add(version.event());
            }
        }
        if (!packages.isEmpty()) {
            LOG.warn("{} dangerous package version(s) already downloaded, reported to webhook '{}'", packages.size(), name);
            reporter.report(name, packages);
        }
    }

    private void warnExistingCves(List<DangerousVersion> found) {
        long existing = found.stream().filter(version -> version.hasFreshCve() && !version.hasMalware()).count();
        if (existing > 0) {
            meterRegistry.counter(Metrics.WEBHOOK_BASELINE_METRIC).increment(existing);
            LOG.warn("First analysis : {} package version(s) already downloaded have a CVE over the threshold. They are recorded "
                    + "(webhook_reported_advisories) but not sent.", existing);
        }
    }
}
