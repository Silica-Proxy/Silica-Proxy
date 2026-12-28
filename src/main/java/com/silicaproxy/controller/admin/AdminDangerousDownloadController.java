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
import com.silicaproxy.dao.admin.AdminDangerousDownloadDao;
import com.silicaproxy.dao.admin.AdminDangerousDownloadDao.DangerousDownload;
import com.silicaproxy.dao.admin.AdminDangerousDownloadDao.LastAnalyses;
import com.silicaproxy.model.dto.WebhookEventType;
import com.silicaproxy.properties.EnforcementProperties;
import com.silicaproxy.properties.WebhookProperties;
import com.silicaproxy.service.webhook.WebhookEndpoints;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/** Package versions already downloaded, then found dangerous by the analysis that feeds the webhooks. */
@RestController
@RequestMapping("/api/admin/downloads")
@NullMarked
public class AdminDangerousDownloadController {

    private static final int DEFAULT_LIMIT = 100;

    private final AdminDangerousDownloadDao dao;
    private final WebhookEndpoints endpoints;
    private final WebhookProperties webhooks;
    private final EnforcementProperties enforcement;

    public AdminDangerousDownloadController(AdminDangerousDownloadDao dao, WebhookEndpoints endpoints, WebhookProperties webhooks,
            EnforcementProperties enforcement) {
        this.dao = dao;
        this.endpoints = endpoints;
        this.webhooks = webhooks;
        this.enforcement = enforcement;
    }

    /** Why the analysis does not run. */
    public enum InactiveReason { OBSERVATION_MODE, NO_SUBSCRIBED_API }

    /** While it is not {@code active}, nothing new is found : an empty list does not mean that all is well. */
    public record Analysis(boolean active, @Nullable InactiveReason inactiveReason, int lookbackDays,
                           @Nullable Instant lastMalwareAnalysisAt, @Nullable Instant lastFullAnalysisAt) {
    }

    /** {@code truncated} : more versions match than {@code limit}. */
    public record DangerousDownloads(Analysis analysis, Instant from, Instant to, List<DangerousDownload> rows, boolean truncated) {
        public DangerousDownloads {
            rows = List.copyOf(rows);
        }
    }

    /** The window applies to the downloads ; without {@code from}, it is the one of the analysis, up to 92 days. */
    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping("/dangerous")
    public DangerousDownloads dangerous(@RequestParam(required = false) @Nullable String from,
                                        @RequestParam(required = false) @Nullable String to,
                                        @RequestParam(required = false) @Nullable String ecosystem,
                                        @RequestParam(defaultValue = "false") boolean malwareOnly,
                                        @RequestParam(required = false) @Nullable Integer limit) {
        AdminParams.Window window = AdminParams.window(from, to);
        if (AdminParams.blankToNull(from) == null) {
            Duration lookback = Duration.ofDays(webhooks.lookbackDays());
            window = new AdminParams.Window(window.to().minus(
                    lookback.compareTo(AdminParams.MAX_WINDOW) > 0 ? AdminParams.MAX_WINDOW : lookback), window.to());
        }
        int size = AdminParams.limit(limit, DEFAULT_LIMIT);
        List<DangerousDownload> rows = dao.search(window.from(), window.to(), AdminParams.ecosystem(ecosystem), malwareOnly, size + 1);
        boolean truncated = rows.size() > size;
        return new DangerousDownloads(analysis(), window.from(), window.to(), truncated ? rows.subList(0, size) : rows, truncated);
    }

    private Analysis analysis() {
        InactiveReason reason = null;
        if (enforcement.observing()) {
            reason = InactiveReason.OBSERVATION_MODE;
        } else if (endpoints.subscribedTo(WebhookEventType.DANGER_ALREADY_DOWNLOADED).isEmpty()) {
            reason = InactiveReason.NO_SUBSCRIBED_API;
        }
        LastAnalyses last = dao.lastAnalyses();
        return new Analysis(reason == null, reason, webhooks.lookbackDays(), last.malware(), last.full());
    }
}
