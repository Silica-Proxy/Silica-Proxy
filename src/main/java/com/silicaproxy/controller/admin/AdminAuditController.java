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
import com.silicaproxy.dao.admin.AdminAuditDao;
import com.silicaproxy.dao.admin.AdminAuditDao.AuditFilter;
import com.silicaproxy.dao.admin.AdminAuditDao.AuditRow;
import com.silicaproxy.dao.admin.AdminAuditDao.Bucket;
import com.silicaproxy.dao.admin.AdminAuditDao.Count;
import com.silicaproxy.dao.admin.AdminAuditDao.Cursor;
import com.silicaproxy.dao.admin.AdminAuditDao.DistinctDecision;
import com.silicaproxy.dao.admin.AdminAuditDao.Totals;
import com.silicaproxy.dao.admin.AdminAuditDao.VersionSeen;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;

/**
 * Audit log of the decisions ({@code proxy_audit_logs}) : filtered, keyset-paginated listing,
 * aggregates for a dashboard, per-package history.
 */
@RestController
@RequestMapping("/api/admin/audit")
public class AdminAuditController {

    private static final int DEFAULT_PAGE = 50;
    private static final int MAX_TOP = 100;
    private static final List<String> VERDICTS = List.of("ALLOW", "BLOCK", "RETRY", "WOULD_BLOCK", "WOULD_RETRY");

    private final AdminAuditDao dao;

    public AdminAuditController(AdminAuditDao dao) {
        this.dao = dao;
    }

    /**
     * A page of decisions, newest first. {@code nextCursor} is null on the last page.
     */
    public record DecisionPage(List<AuditRow> rows, @Nullable String nextCursor) {
        public DecisionPage {
            rows = List.copyOf(rows);
        }
    }

    /**
     * Decisions matching the filters, newest first. {@code before} pages backwards (value of the previous
     * page's {@code nextCursor}); {@code after} returns only the decisions newer than a cursor (live tail).
     * {@code verdict} is ALLOW, BLOCK (definitive blocks), RETRY (429 answers), or WOULD_BLOCK / WOULD_RETRY
     * (same, let through by the observation mode); {@code package} is a case-insensitive "contains", or an
     * exact name when prefixed with {@code =}.
     */
    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping("/decisions")
    @SuppressWarnings("checkstyle:ParameterNumber")
    public DecisionPage decisions(@RequestParam(required = false) @Nullable String from,
                                  @RequestParam(required = false) @Nullable String to,
                                  @RequestParam(required = false) @Nullable String verdict,
                                  @RequestParam(required = false) @Nullable String source,
                                  @RequestParam(required = false) @Nullable String ecosystem,
                                  @RequestParam(name = "package", required = false) @Nullable String packageName,
                                  @RequestParam(required = false) @Nullable String version,
                                  @RequestParam(required = false) @Nullable String client,
                                  @RequestParam(required = false) @Nullable String before,
                                  @RequestParam(required = false) @Nullable String after,
                                  @RequestParam(required = false) @Nullable Integer limit) {
        AdminParams.Window window = AdminParams.window(from, to);
        String normalizedVerdict = AdminParams.blankToNull(verdict);
        if (normalizedVerdict != null && !VERDICTS.contains(normalizedVerdict)) {
            throw new IllegalArgumentException("'verdict' must be one of " + String.join(", ", VERDICTS));
        }
        AuditFilter filter = new AuditFilter(window.from(), window.to(), normalizedVerdict, AdminParams.blankToNull(source),
                AdminParams.ecosystem(ecosystem), AdminParams.blankToNull(packageName), AdminParams.blankToNull(version),
                AdminParams.blankToNull(client));
        int size = AdminParams.limit(limit, DEFAULT_PAGE);
        if (after != null && !after.isBlank()) {
            return new DecisionPage(dao.newerThan(filter, cursor("after", after), size), null);
        }
        List<AuditRow> rows = dao.search(filter, before == null || before.isBlank() ? null : cursor("before", before), size + 1);
        boolean more = rows.size() > size;
        List<AuditRow> page = more ? rows.subList(0, size) : rows;
        return new DecisionPage(page, more ? Cursor.of(page.getLast()).format() : null);
    }

    /**
     * One decision. {@code timestamp} (ISO-8601) is part of the key of the partitioned table.
     */
    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping("/decisions/{id}")
    public AuditRow decision(@PathVariable long id, @RequestParam String timestamp) {
        return dao.find(id, AdminParams.instant("timestamp", timestamp))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Decision not found"));
    }

    /**
     * Aggregates over a window : totals, time series, blocks by decision step, top blocked packages and clients,
     * and what the observation mode let through (would-block by step, top packages).
     */
    public record Summary(Instant from, Instant to, Totals totals, List<Bucket> series, List<Count> blocksBySource,
                          List<Count> topPackages, List<Count> topClients,
                          List<Count> wouldBlocksBySource, List<Count> topWouldBlockPackages) {
        public Summary {
            series = List.copyOf(series);
            blocksBySource = List.copyOf(blocksBySource);
            topPackages = List.copyOf(topPackages);
            topClients = List.copyOf(topClients);
            wouldBlocksBySource = List.copyOf(wouldBlocksBySource);
            topWouldBlockPackages = List.copyOf(topWouldBlockPackages);
        }
    }

    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping("/summary")
    public Summary summary(@RequestParam(required = false) @Nullable String from,
                           @RequestParam(required = false) @Nullable String to,
                           @RequestParam(required = false) @Nullable String ecosystem,
                           @RequestParam(defaultValue = "hour") String bucket,
                           @RequestParam(defaultValue = "10") int top) {
        AdminParams.Window window = AdminParams.window(from, to);
        String eco = AdminParams.ecosystem(ecosystem);
        if (!List.of("minute", "hour", "day").contains(bucket)) {
            throw new IllegalArgumentException("'bucket' must be minute, hour or day");
        }
        if (top < 1 || top > MAX_TOP) {
            throw new IllegalArgumentException("'top' must be between 1 and " + MAX_TOP);
        }
        return new Summary(window.from(), window.to(),
                dao.totals(window.from(), window.to(), eco),
                dao.timeSeries(window.from(), window.to(), eco, bucket),
                dao.blocksBySource(window.from(), window.to(), eco),
                dao.topBlockedPackages(window.from(), window.to(), eco, top),
                dao.topBlockedClients(window.from(), window.to(), eco, top),
                dao.wouldBlocksBySource(window.from(), window.to(), eco),
                dao.topWouldBlockPackages(window.from(), window.to(), eco, top));
    }

    /**
     * Versions of a package requested through the proxy since {@code from}, with their latest decision.
     */
    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/versions")
    public List<VersionSeen> versions(@RequestParam String ecosystem,
                                      @RequestParam String packageName,
                                      @RequestParam(required = false) @Nullable String from,
                                      @RequestParam(required = false) @Nullable Integer limit) {
        AdminParams.Window window = AdminParams.window(from, null);
        return dao.versionsSeen(AdminParams.requiredEcosystem(ecosystem), packageName, window.from(),
                AdminParams.limit(limit, 100));
    }

    /**
     * Distinct package versions of an ecosystem whose name matches one of the {@code pattern}s (GitOps
     * notation : {@code *} is the wildcard),
     * most requested first : the candidates a policy simulation is replayed on.
     */
    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping("/distinct")
    public List<DistinctDecision> distinct(@RequestParam(required = false) @Nullable String from,
                                           @RequestParam(required = false) @Nullable String to,
                                           @RequestParam String ecosystem,
                                           @RequestParam(name = "pattern") List<String> patterns,
                                           @RequestParam(required = false) @Nullable Integer limit) {
        AdminParams.Window window = AdminParams.window(from, to);
        if (patterns.isEmpty() || patterns.size() > 50 || patterns.stream().anyMatch(String::isBlank)) {
            throw new IllegalArgumentException("Between 1 and 50 non-blank 'pattern' values are required");
        }
        List<String> likePatterns = patterns.stream().map(AdminAuditController::toLikePattern).distinct().toList();
        return dao.distinctDecisions(window.from(), window.to(), AdminParams.requiredEcosystem(ecosystem), likePatterns,
                AdminParams.limit(limit, 500));
    }

    private static Cursor cursor(String name, String value) {
        Cursor cursor = Cursor.parse(value);
        if (cursor == null) {
            throw new IllegalArgumentException("Malformed '" + name + "' cursor");
        }
        return cursor;
    }

    /**
     * GitOps package pattern to SQL LIKE. {@code _} stays a LIKE wildcard : this is a prefilter that may
     * over-select, the policy simulation decides.
     */
    static String toLikePattern(String packagePattern) {
        return packagePattern.strip().replace("\\", "\\\\").replace("%", "\\%").replace('*', '%');
    }
}
