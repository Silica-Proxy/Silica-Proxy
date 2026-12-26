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
import io.micrometer.core.instrument.Counter;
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
import java.util.Map;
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

    // Versions compared with the advisories in one query.
    private static final int BATCH_SIZE = 500;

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

    /** A blocking advisory, and when it was first reported for the version (null : never). */
    private record TrackedAdvisory(BlockingAdvisory advisory, @Nullable Instant reportedAt) {

        boolean isFresh() {
            return reportedAt == null;
        }

        // Reported while the API was switched off counts as new for it.
        boolean isNewSince(Instant lastAnalysis) {
            return reportedAt == null || reportedAt.isAfter(lastAnalysis);
        }
    }

    /** A dangerous version, with every blocking advisory. */
    private record DangerousVersion(PackageVersion pkg, List<TrackedAdvisory> all, @Nullable EventPackage event) {

        boolean hasMalware() {
            return all.stream().anyMatch(tracked -> tracked.advisory().malware());
        }

        boolean hasFresh() {
            return all.stream().anyMatch(TrackedAdvisory::isFresh);
        }

        boolean hasFreshCve() {
            return all.stream().anyMatch(tracked -> tracked.isFresh() && !tracked.advisory().malware());
        }
    }

    /** Last analysis of each API before this one. */
    private record LastAnalyses(Map<String, Instant> malware, Map<String, Instant> cve) {

        // An API analysed for the first time gets the malware of the whole window, even reported to others, but
        // not the CVEs that were already there.
        boolean mustReport(String endpoint, List<TrackedAdvisory> advisories) {
            Instant lastMalware = malware.get(endpoint);
            Instant lastCve = cve.get(endpoint);
            return advisories.stream().anyMatch(tracked -> tracked.advisory().malware()
                    ? lastMalware == null || tracked.isNewSince(lastMalware)
                    : lastCve != null && tracked.isNewSince(lastCve));
        }
    }

    /** Runs the analysis that is due, if any : a synchronization ended, or an API was added or switched on again. */
    public void analyseIfDue() {
        Set<String> subscribed = reporter.subscribers();
        if (subscribed.isEmpty()) {
            return;
        }
        Instant syncEnd = analysisDao.lastSyncEnd();
        Analysis analysis = isIngesting() ? Analysis.MALWARE : Analysis.FULL;
        boolean covered = analysisDao.analysedSyncEnd(analysis).filter(syncEnd::equals).isPresent();
        if (covered && !anyLeftBehind(subscribed, analysisDao.lastAnalysisByEndpoint(analysis))) {
            return;
        }
        Instant start = Instant.now();
        boolean completed;
        try {
            completed = analyse(analysis, subscribed, syncEnd);
        } catch (RuntimeException e) {
            countRun(analysis, Metrics.OUTCOME_FAILURE);
            throw e;
        }
        countRun(analysis, completed ? Metrics.OUTCOME_SUCCESS : Metrics.OUTCOME_DROPPED);
        if (completed) {
            meterRegistry.timer(Metrics.WEBHOOK_ANALYSIS_METRIC, Metrics.TAG_TYPE, analysis.name())
                    .record(Duration.between(start, Instant.now()));
        }
    }

    // The APIs of an analysis all carry its time : an older one means that the API missed at least one.
    private static boolean anyLeftBehind(Set<String> subscribed, Map<String, Instant> lastAnalysis) {
        Instant latest = lastAnalysis.values().stream().max(Instant::compareTo).orElse(Instant.EPOCH);
        return subscribed.stream().anyMatch(name -> !latest.equals(lastAnalysis.get(name)));
    }

    private void countRun(Analysis analysis, String outcome) {
        Counter.builder(Metrics.WEBHOOK_ANALYSIS_RUNS_METRIC)
                .description("Checks of the packages already downloaded, by outcome (DROPPED : a synchronization started meanwhile)")
                .tag(Metrics.TAG_TYPE, analysis.name())
                .tag(Metrics.TAG_OUTCOME, outcome)
                .register(meterRegistry)
                .increment();
    }

    private boolean isIngesting() {
        return syncStatusDao.countRunningUnderLock(VulnerabilitySyncScheduler.SYNC_LOCK_NAME) > 0
                || syncStatusDao.countRunningUnderLock(VulnerabilitySyncScheduler.INCREMENTAL_SYNC_LOCK_NAME) > 0;
    }

    /** False when the analysis was dropped, to be done again. */
    private boolean analyse(Analysis analysis, Set<String> subscribed, Instant syncEnd) {
        LastAnalyses last = new LastAnalyses(analysisDao.lastAnalysisByEndpoint(Analysis.MALWARE),
                analysisDao.lastAnalysisByEndpoint(Analysis.FULL));
        Instant since = reporter.windowStart();

        List<DangerousVersion> found = new ArrayList<>();
        for (String ecosystem : reporter.ecosystems(since)) {
            SeverityThreshold threshold = severityPolicy.thresholdFor(ecosystem);
            List<PackageVersion> toCheck = evaluator.findAllowedVersionsToCheck(ecosystem, since, threshold,
                    analysis == Analysis.MALWARE);
            for (int from = 0; from < toCheck.size(); from += BATCH_SIZE) {
                List<PackageVersion> batch = toCheck.subList(from, Math.min(from + BATCH_SIZE, toCheck.size()));
                Map<PackageVersion, List<BlockingAdvisory>> blocking =
                        evaluator.findBlockingAdvisories(ecosystem, batch, threshold);
                for (PackageVersion pkg : batch) {
                    List<TrackedAdvisory> advisories = track(pkg, blocking.getOrDefault(pkg, List.of()), analysis);
                    if (isUseful(advisories, subscribed, last)
                            && !evaluator.isAllowedByPolicy(pkg.packageName(), pkg.packageVersion(), ecosystem, threshold)) {
                        found.add(new DangerousVersion(pkg, advisories, describe(pkg, since, advisories)));
                    }
                }
            }
        }
        // An ingestion that started meanwhile may have shown advisories without their score : run again later.
        if (analysis == Analysis.FULL && (isIngesting() || !analysisDao.lastSyncEnd().equals(syncEnd))) {
            LOG.info("Analysis of the allowed downloads dropped : a vulnerability synchronization started meanwhile.");
            return false;
        }
        transaction.executeWithoutResult(status -> {
            subscribed.forEach(name -> report(name, found, last));
            found.stream().filter(DangerousVersion::hasFresh).forEach(version -> analysisDao.saveReported(version.pkg(),
                    version.all().stream().map(TrackedAdvisory::advisory).toList()));
            analysisDao.saveParticipation(analysis, subscribed);
            analysisDao.saveAnalysed(Analysis.MALWARE, syncEnd);
            if (analysis == Analysis.FULL) {
                analysisDao.saveAnalysed(Analysis.FULL, syncEnd);
            }
        });
        if (analysis == Analysis.FULL && subscribed.stream().noneMatch(last.cve()::containsKey)) {
            warnExistingCves(found);
        }
        return true;
    }

    private static boolean isUseful(List<TrackedAdvisory> advisories, Set<String> subscribed, LastAnalyses last) {
        return advisories.stream().anyMatch(TrackedAdvisory::isFresh)
                || subscribed.stream().anyMatch(name -> last.mustReport(name, advisories));
    }

    // Malware first, like the advisories it comes from.
    private List<TrackedAdvisory> track(PackageVersion pkg, List<BlockingAdvisory> blocking, Analysis analysis) {
        List<BlockingAdvisory> all = blocking.stream()
                .filter(advisory -> analysis == Analysis.FULL || advisory.malware())
                .toList();
        if (all.isEmpty()) {
            return List.of();
        }
        List<ReportedAdvisory> reported = analysisDao.findReported(pkg);
        return all.stream().map(advisory -> new TrackedAdvisory(advisory, firstReport(advisory, reported))).toList();
    }

    private @Nullable EventPackage describe(PackageVersion pkg, Instant since, List<TrackedAdvisory> advisories) {
        return reporter.describe(pkg, since, advisories.getFirst().advisory().decisionSource(), null,
                advisories.stream().map(tracked -> tracked.advisory().toFinding()).toList()).orElse(null);
    }

    // An advisory sharing an id with a reported one is the same flaw, unless a CVE turns out to be malware.
    private static @Nullable Instant firstReport(BlockingAdvisory advisory, List<ReportedAdvisory> reported) {
        Set<String> ids = new HashSet<>(advisory.relatedIds());
        ids.add(advisory.id());
        return reported.stream()
                .filter(known -> known.malware() || !advisory.malware())
                .filter(known -> ids.contains(known.id()) || known.relatedIds().stream().anyMatch(ids::contains))
                .map(ReportedAdvisory::reportedAt)
                .min(Instant::compareTo)
                .orElse(null);
    }

    private void report(String name, List<DangerousVersion> found, LastAnalyses last) {
        List<EventPackage> packages = new ArrayList<>();
        for (DangerousVersion version : found) {
            if (version.event() != null && last.mustReport(name, version.all())) {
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
