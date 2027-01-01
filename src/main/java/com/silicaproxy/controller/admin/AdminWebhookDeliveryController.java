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
import com.silicaproxy.dao.admin.AdminAuditDao.Cursor;
import com.silicaproxy.dao.admin.AdminWebhookDeliveryDao;
import com.silicaproxy.dao.admin.AdminWebhookDeliveryDao.DeliveryCounts;
import com.silicaproxy.dao.admin.AdminWebhookDeliveryDao.DeliveryDetail;
import com.silicaproxy.dao.admin.AdminWebhookDeliveryDao.DeliveryFilter;
import com.silicaproxy.dao.admin.AdminWebhookDeliveryDao.DeliveryRow;
import com.silicaproxy.model.dto.WebhookEventType;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;

/** Journal of the webhook events, kept 30 days. The payloads hold the requested URLs : AUDIT key. */
@RestController
@RequestMapping("/api/admin/webhooks")
@NullMarked
public class AdminWebhookDeliveryController {

    private static final int DEFAULT_PAGE = 50;
    private static final List<String> STATUSES = List.of("PENDING", "SENT", "FAILED");
    private static final List<String> EVENT_TYPES = Arrays.stream(WebhookEventType.values()).map(Enum::name).toList();

    private final AdminWebhookDeliveryDao dao;

    public AdminWebhookDeliveryController(AdminWebhookDeliveryDao dao) {
        this.dao = dao;
    }

    /** A page of events, newest first. {@code nextCursor} is null on the last page. */
    public record DeliveryPage(List<DeliveryRow> rows, @Nullable String nextCursor) {
        public DeliveryPage {
            rows = List.copyOf(rows);
        }
    }

    /** Events created in the window, newest first ; {@code before} takes the previous page's {@code nextCursor}. */
    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping("/deliveries")
    public DeliveryPage deliveries(@RequestParam(required = false) @Nullable String from,
                                   @RequestParam(required = false) @Nullable String to,
                                   @RequestParam(required = false) @Nullable String endpoint,
                                   @RequestParam(required = false) @Nullable String status,
                                   @RequestParam(required = false) @Nullable String eventType,
                                   @RequestParam(required = false) @Nullable String before,
                                   @RequestParam(required = false) @Nullable Integer limit) {
        AdminParams.Window window = AdminParams.window(from, to);
        DeliveryFilter filter = new DeliveryFilter(window.from(), window.to(), AdminParams.blankToNull(endpoint),
                oneOf("status", status, STATUSES), oneOf("eventType", eventType, EVENT_TYPES));
        Cursor cursor = Cursor.parse(before);
        if (cursor == null && AdminParams.blankToNull(before) != null) {
            throw new IllegalArgumentException("Malformed 'before' cursor");
        }
        int size = AdminParams.limit(limit, DEFAULT_PAGE);
        List<DeliveryRow> rows = dao.search(filter, cursor, size + 1);
        if (rows.size() <= size) {
            return new DeliveryPage(rows, null);
        }
        DeliveryRow last = rows.get(size - 1);
        return new DeliveryPage(rows.subList(0, size), new Cursor(last.createdAt(), last.id()).format());
    }

    /** Counts by API over the window, the same whatever the instance that answers. */
    public record DeliverySummary(Instant from, Instant to, List<DeliveryCounts> rows) {
        public DeliverySummary {
            rows = List.copyOf(rows);
        }
    }

    /** Events received and given up by each API, among those created in the window. */
    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping("/summary")
    public DeliverySummary summary(@RequestParam(required = false) @Nullable String from,
                                   @RequestParam(required = false) @Nullable String to) {
        AdminParams.Window window = AdminParams.window(from, to);
        return new DeliverySummary(window.from(), window.to(), dao.countByEndpoint(window.from(), window.to()));
    }

    /** One event with its payload, too heavy (up to 1 MB) for the list. */
    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping("/deliveries/{id}")
    public DeliveryDetail delivery(@PathVariable long id) {
        return dao.find(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Webhook delivery not found"));
    }

    private static @Nullable String oneOf(String name, @Nullable String value, List<String> allowed) {
        String wanted = AdminParams.blankToNull(value);
        if (wanted != null && !allowed.contains(wanted)) {
            throw new IllegalArgumentException("'" + name + "' must be one of " + String.join(", ", allowed));
        }
        return wanted;
    }
}
