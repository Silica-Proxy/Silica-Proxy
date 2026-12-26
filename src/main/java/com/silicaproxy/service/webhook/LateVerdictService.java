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
import com.silicaproxy.dao.webhook.WebhookAnalysisDao;
import com.silicaproxy.dao.webhook.WebhookAnalysisDao.UncheckedVerdict;
import com.silicaproxy.model.dto.DecisionFinding;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.FindingType;
import com.silicaproxy.model.dto.PackageVersion;
import com.silicaproxy.model.dto.WebhookEvent.EventPackage;
import com.silicaproxy.properties.SilicaProxyProperties;
import com.silicaproxy.properties.SilicaProxyProperties.ExternalValidationServiceProperties;
import com.silicaproxy.service.decision.LocalDecisionEvaluator;
import com.silicaproxy.service.decision.SeverityPolicy;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.jspecify.annotations.NullMarked;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Reports the packages downloaded before a blocking external service ruled against them
 * ({@code DANGER_ALREADY_DOWNLOADED}) : let through during an async scan or after a sync timeout (fail-open), or
 * downloaded before the service was added. A version blocked from its first request was never downloaded.
 * Reads the verdicts afterwards rather than in the callback : the audit log is written asynchronously and may not
 * hold the download yet.
 */
@Service
@NullMarked
public class LateVerdictService {

    static final String COMMENT = "Package downloaded before this external service gave its verdict.";

    private final AlreadyDownloadedReporter reporter;
    private final SilicaProxyProperties properties;
    private final WebhookAnalysisDao analysisDao;
    private final LocalDecisionEvaluator evaluator;
    private final SeverityPolicy severityPolicy;
    private final TransactionTemplate transaction;
    private final Counter reported;

    public LateVerdictService(AlreadyDownloadedReporter reporter, SilicaProxyProperties properties,
            WebhookAnalysisDao analysisDao, LocalDecisionEvaluator evaluator, SeverityPolicy severityPolicy,
            TransactionTemplate transaction, MeterRegistry meterRegistry) {
        this.reporter = reporter;
        this.properties = properties;
        this.analysisDao = analysisDao;
        this.evaluator = evaluator;
        this.severityPolicy = severityPolicy;
        this.transaction = transaction;
        this.reported = Counter.builder(Metrics.WEBHOOK_LATE_VERDICTS_METRIC)
                .description("Versions already downloaded when an external service blocked them")
                .register(meterRegistry);
    }

    public void reportLateVerdicts() {
        Set<String> subscribed = reporter.subscribers();
        if (subscribed.isEmpty()) {
            return;
        }
        for (UncheckedVerdict verdict : analysisDao.findUncheckedVerdicts(reporter.windowStart())) {
            Optional<EventPackage> late = lateVerdict(verdict);
            transaction.executeWithoutResult(status -> {
                // Marked first : an instance whose lock expired must not report it a second time.
                if (analysisDao.markVerdictChecked(verdict.id())) {
                    late.ifPresent(event -> subscribed.forEach(name -> reporter.report(name, List.of(event))));
                    late.ifPresent(event -> reported.increment());
                }
            });
        }
    }

    private Optional<EventPackage> lateVerdict(UncheckedVerdict verdict) {
        ExternalValidationServiceProperties service = properties.externalValidation().services().get(verdict.serviceName());
        PackageVersion pkg = verdict.pkg();
        if (service == null || !service.enabled() || !service.blocking()
                || evaluator.isAllowedByPolicy(pkg.packageName(), pkg.packageVersion(), pkg.ecosystem(),
                        severityPolicy.thresholdFor(pkg.ecosystem()))) {
            return Optional.empty();
        }
        return reporter.describe(pkg, reporter.windowStart(), DecisionSource.EXTERNAL_VALIDATION, COMMENT,
                List.of(DecisionFinding.of(FindingType.EXTERNAL_VALIDATION, verdict.serviceName(), verdict.reason())));
    }
}
