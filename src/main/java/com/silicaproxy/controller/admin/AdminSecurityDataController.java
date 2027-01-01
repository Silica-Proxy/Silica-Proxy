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


package com.silicaproxy.controller.admin;

import com.silicaproxy.config.ApiKeyScope;
import com.silicaproxy.config.RequiresApiKey;
import com.silicaproxy.dao.admin.AdminExternalValidationDao;
import com.silicaproxy.dao.admin.AdminExternalValidationDao.BlockedVerdict;
import com.silicaproxy.dao.admin.AdminExternalValidationDao.CacheEntry;
import com.silicaproxy.dao.admin.AdminExternalValidationDao.CallCount;
import com.silicaproxy.dao.admin.AdminExternalValidationDao.ServiceCount;
import com.silicaproxy.dao.admin.AdminExternalValidationDao.StatusCount;
import com.silicaproxy.dao.admin.AdminExternalValidationDao.ValidationEvent;
import com.silicaproxy.dao.admin.AdminVulnerabilityDao;
import com.silicaproxy.dao.admin.AdminVulnerabilityDao.AnomalyRow;
import com.silicaproxy.dao.admin.AdminVulnerabilityDao.FailedAdvisory;
import com.silicaproxy.dao.admin.AdminVulnerabilityDao.InventoryRow;
import com.silicaproxy.dao.admin.AdminVulnerabilityDao.SeverityMapping;
import com.silicaproxy.dao.admin.AdminVulnerabilityDao.VulnDetail;
import com.silicaproxy.dao.admin.AdminVulnerabilityDao.VulnRow;
import org.jspecify.annotations.Nullable;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;

/**
 * Local vulnerability database and external validation state, read-only.
 */
@RestController
@RequestMapping("/api/admin")
public class AdminSecurityDataController {

    private final AdminVulnerabilityDao vulnerabilityDao;
    private final AdminExternalValidationDao externalValidationDao;

    public AdminSecurityDataController(AdminVulnerabilityDao vulnerabilityDao, AdminExternalValidationDao externalValidationDao) {
        this.vulnerabilityDao = vulnerabilityDao;
        this.externalValidationDao = externalValidationDao;
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/vulnerabilities/inventory")
    public List<InventoryRow> inventory() {
        return vulnerabilityDao.inventory();
    }

    /**
     * Search by advisory id, alias (related id) or exact package name.
     */
    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/vulnerabilities/search")
    public List<VulnRow> search(@RequestParam String q,
                                @RequestParam(required = false) @Nullable String ecosystem,
                                @RequestParam(required = false) @Nullable Integer limit) {
        if (q.isBlank()) {
            throw new IllegalArgumentException("'q' is required");
        }
        return vulnerabilityDao.search(q, AdminParams.ecosystem(ecosystem), AdminParams.limit(limit, 100));
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/vulnerabilities/malware")
    public List<VulnRow> recentMalware(@RequestParam(required = false) @Nullable String ecosystem,
                                       @RequestParam(required = false) @Nullable Integer limit) {
        return vulnerabilityDao.recentMalware(AdminParams.ecosystem(ecosystem), AdminParams.limit(limit, 20));
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/vulnerabilities/anomalies")
    public List<AnomalyRow> anomalies(@RequestParam(required = false) @Nullable String ecosystem,
                                      @RequestParam(required = false) @Nullable Integer limit) {
        return vulnerabilityDao.anomalies(AdminParams.ecosystem(ecosystem), AdminParams.limit(limit, 50));
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/vulnerabilities/failed-advisories")
    public List<FailedAdvisory> failedAdvisories(@RequestParam(required = false) @Nullable Integer limit) {
        return vulnerabilityDao.failedAdvisories(AdminParams.limit(limit, 100));
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/vulnerabilities/severity-mappings")
    public List<SeverityMapping> severityMappings() {
        return vulnerabilityDao.severityMappings();
    }

    /**
     * Every record of one advisory (one per affected package). Empty when unknown.
     */
    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/vulnerabilities/advisories/{id}")
    public List<VulnDetail> advisory(@PathVariable String id) {
        return vulnerabilityDao.detail(id);
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/external-validation/status-counts")
    public List<StatusCount> statusCounts() {
        return externalValidationDao.statusCounts();
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/external-validation/blocked-counts")
    public List<ServiceCount> blockedCounts() {
        return externalValidationDao.blockedVerdictCounts();
    }

    /**
     * Exchanges with the external services over the window, the same whatever the instance that answers.
     */
    public record CallSummary(Instant from, Instant to, List<CallCount> rows) {
        public CallSummary {
            rows = List.copyOf(rows);
        }
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/external-validation/summary")
    public CallSummary callSummary(@RequestParam(required = false) @Nullable String from,
                                   @RequestParam(required = false) @Nullable String to) {
        AdminParams.Window window = AdminParams.window(from, to);
        return new CallSummary(window.from(), window.to(), externalValidationDao.callCounts(window.from(), window.to()));
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/external-validation/pending")
    public List<CacheEntry> pending(@RequestParam(required = false) @Nullable Integer limit) {
        return externalValidationDao.pending(AdminParams.limit(limit, 200));
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/external-validation/entries")
    public List<CacheEntry> entries(@RequestParam String ecosystem,
                                    @RequestParam String packageName,
                                    @RequestParam(required = false) @Nullable String version) {
        return externalValidationDao.entriesFor(AdminParams.requiredEcosystem(ecosystem), packageName,
                AdminParams.blankToNull(version));
    }

    /**
     * Permanent BLOCKED verdicts; with {@code exactPackage} only those of that package.
     */
    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/external-validation/verdicts")
    public List<BlockedVerdict> verdicts(@RequestParam(required = false) @Nullable String ecosystem,
                                         @RequestParam(name = "package", required = false) @Nullable String packageFilter,
                                         @RequestParam(required = false) @Nullable String exactPackage,
                                         @RequestParam(required = false) @Nullable Integer limit) {
        if (exactPackage != null && !exactPackage.isBlank()) {
            return externalValidationDao.blockedVerdictsFor(AdminParams.requiredEcosystem(ecosystem), exactPackage);
        }
        return externalValidationDao.blockedVerdicts(AdminParams.ecosystem(ecosystem), AdminParams.blankToNull(packageFilter),
                AdminParams.limit(limit, 200));
    }

    /**
     * History of the external validations of one package version (trigger, failed trigger, verdict in the
     * acknowledgment, callback, sync result, expiry), oldest first. Kept 90 days.
     */
    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping("/external-validation/events")
    public List<ValidationEvent> events(@RequestParam String ecosystem,
                                        @RequestParam String packageName,
                                        @RequestParam String version,
                                        @RequestParam(required = false) @Nullable Integer limit) {
        return externalValidationDao.events(AdminParams.requiredEcosystem(ecosystem), packageName, version,
                AdminParams.limit(limit, 200));
    }

    /**
     * Rejected callbacks (unknown token, invalid key, already resolved, unsupported verdict), newest first.
     */
    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping("/external-validation/rejected-callbacks")
    public List<ValidationEvent> rejectedCallbacks(@RequestParam(required = false) @Nullable Integer limit) {
        return externalValidationDao.rejectedCallbacks(AdminParams.limit(limit, 100));
    }
}
