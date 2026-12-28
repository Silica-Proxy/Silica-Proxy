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

package com.silicaproxy.controller;

import com.silicaproxy.config.ApiKeyScope;
import com.silicaproxy.config.RequiresApiKey;
import com.silicaproxy.dao.webhook.WebhookDeliveryDao;
import com.silicaproxy.properties.AdminApiProperties;
import com.silicaproxy.properties.EnforcementProperties;
import com.silicaproxy.service.webhook.WebhookEndpoints;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * {@code POST /api/webhooks/deliveries/retry?endpoint=&id=} : sends again the events given up ({@code FAILED}) for an
 * API, all of them or only {@code id}. Idempotent : an event already pending or sent is left alone.
 * Bounded like the admin API (silicaproxy.admin-api) : 503 past the query timeout, 429 past the requests in progress.
 */
@RestController
@RequestMapping("/api/webhooks/deliveries")
@NullMarked
public class WebhookRetryController {

    private static final Logger LOG = LoggerFactory.getLogger(WebhookRetryController.class);

    private final WebhookEndpoints endpoints;
    private final EnforcementProperties enforcement;
    private final WebhookDeliveryDao deliveryDao;
    private final AdminApiProperties limits;

    public WebhookRetryController(WebhookEndpoints endpoints, EnforcementProperties enforcement, WebhookDeliveryDao deliveryDao,
            AdminApiProperties limits) {
        this.endpoints = endpoints;
        this.enforcement = enforcement;
        this.deliveryDao = deliveryDao;
        this.limits = limits;
    }

    /** Number of events put back in the queue, 0 when none was {@code FAILED}. */
    public record RetryResult(String endpoint, int requeued) {
    }

    @RequiresApiKey(ApiKeyScope.ACTION)
    @PostMapping("/retry")
    public ResponseEntity<Object> retry(@RequestParam String endpoint, @RequestParam(required = false) @Nullable Long id) {
        if (endpoint.isBlank()) {
            throw new IllegalArgumentException("'endpoint' is required");
        }
        // Such events would wait, never sent, until the purge.
        if (!endpoints.active().containsKey(endpoint)) {
            String detail = enforcement.observing()
                    ? "Observation mode is on: no webhook event is sent"
                    : "Webhook '" + endpoint + "' is not active (unknown or switched off): its events would never be sent";
            return ResponseEntity.of(ProblemDetail.forStatusAndDetail(HttpStatus.CONFLICT, detail)).build();
        }
        int requeued = deliveryDao.retryFailed(endpoint, id, limits.queryTimeoutSeconds());
        LOG.info("Webhook '{}' : {} event(s) given up put back in the queue", endpoint, requeued);
        return ResponseEntity.ok(new RetryResult(endpoint, requeued));
    }
}
