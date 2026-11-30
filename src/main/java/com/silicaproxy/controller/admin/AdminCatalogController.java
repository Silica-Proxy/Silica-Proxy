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
import com.silicaproxy.dao.admin.AdminCacheDao;
import com.silicaproxy.dao.admin.AdminCacheDao.ApiCacheBreakdown;
import com.silicaproxy.dao.admin.AdminCacheDao.ApiCacheEntry;
import com.silicaproxy.dao.admin.AdminCacheDao.CacheStat;
import com.silicaproxy.dao.admin.AdminPackageDao;
import com.silicaproxy.dao.admin.AdminPackageDao.Deprecation;
import com.silicaproxy.dao.admin.AdminPackageDao.PublishedVersion;
import com.silicaproxy.dao.admin.AdminPolicyDao;
import com.silicaproxy.dao.admin.AdminPolicyDao.PolicyRow;
import com.silicaproxy.dao.admin.AdminSyncDao;
import com.silicaproxy.dao.admin.AdminSyncDao.JobRow;
import com.silicaproxy.dao.admin.AdminSyncDao.LockRow;
import com.silicaproxy.dao.admin.AdminSyncDao.RunRow;
import org.jspecify.annotations.Nullable;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Company policies, caches, synchronization jobs and package metadata, read-only.
 */
@RestController
@RequestMapping("/api/admin")
public class AdminCatalogController {

    private final AdminPolicyDao policyDao;
    private final AdminCacheDao cacheDao;
    private final AdminSyncDao syncDao;
    private final AdminPackageDao packageDao;

    public AdminCatalogController(AdminPolicyDao policyDao, AdminCacheDao cacheDao, AdminSyncDao syncDao,
                                  AdminPackageDao packageDao) {
        this.policyDao = policyDao;
        this.cacheDao = cacheDao;
        this.syncDao = syncDao;
        this.packageDao = packageDao;
    }

    /**
     * Company policies as synchronized from GitOps; version patterns use the GitOps {@code *} notation.
     */
    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/policies")
    public List<PolicyRow> policies(@RequestParam(required = false) @Nullable String ecosystem,
                                    @RequestParam(name = "package", required = false) @Nullable String packageName,
                                    @RequestParam(required = false) @Nullable String action) {
        return policyDao.list(AdminParams.ecosystem(ecosystem), AdminParams.blankToNull(packageName), AdminParams.blankToNull(action));
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/caches")
    public List<CacheStat> caches() {
        return cacheDao.stats();
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/caches/api-cache/breakdown")
    public List<ApiCacheBreakdown> apiCacheBreakdown() {
        return cacheDao.apiCacheBreakdown();
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/caches/api-cache/entries")
    public List<ApiCacheEntry> apiCacheEntries(@RequestParam(name = "package") String packageName,
                                               @RequestParam(required = false) @Nullable String ecosystem,
                                               @RequestParam(required = false) @Nullable Integer limit) {
        if (packageName.isBlank()) {
            throw new IllegalArgumentException("'package' is required");
        }
        return cacheDao.apiCacheEntries(AdminParams.ecosystem(ecosystem), packageName, AdminParams.limit(limit, 200));
    }

    /**
     * Current state of every synchronization job; {@code lockHeld} tells whether its ShedLock lock is held.
     */
    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/sync/jobs")
    public List<JobRow> jobs() {
        return syncDao.jobs();
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/sync/runs")
    public List<RunRow> runs(@RequestParam(required = false) @Nullable String job,
                             @RequestParam(required = false) @Nullable Integer limit) {
        return syncDao.runs(AdminParams.blankToNull(job), AdminParams.limit(limit, 100));
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/sync/locks")
    public List<LockRow> locks() {
        return syncDao.locks();
    }

    /**
     * Registry metadata kept for a package : publication dates (quarantine) and npm deprecations.
     */
    public record PackageMetadata(List<PublishedVersion> published, List<Deprecation> deprecations) {
        public PackageMetadata {
            published = List.copyOf(published);
            deprecations = List.copyOf(deprecations);
        }
    }

    @RequiresApiKey(ApiKeyScope.READ)
    @GetMapping("/packages/metadata")
    public PackageMetadata packageMetadata(@RequestParam String ecosystem, @RequestParam String packageName) {
        String eco = AdminParams.requiredEcosystem(ecosystem);
        return new PackageMetadata(packageDao.publishedVersions(eco, packageName, 200),
                "npm".equals(eco) ? packageDao.npmDeprecations(packageName) : List.of());
    }
}
