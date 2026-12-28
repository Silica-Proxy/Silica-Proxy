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

package com.silicaproxy.properties;

import jakarta.validation.constraints.Positive;
import org.jspecify.annotations.NullMarked;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * Limits of the read-only admin API (/api/admin/**) and of the webhook retry (/api/webhooks/**). It shares the database and the connection pool
 * with the proxy decisions : its queries are bounded in time and in number so they never starve them.
 */
@ConfigurationProperties(prefix = "silicaproxy.admin-api")
@Validated
@NullMarked
public record AdminApiProperties(
    // A query running longer is cancelled by PostgreSQL; the API answers 503.
    @DefaultValue("30") @Positive int queryTimeoutSeconds,
    // Admin requests served at the same time (each holds at most one pool connection at a time).
    @DefaultValue("4") @Positive int maxConcurrentRequests,
    // How long a request waits for a free slot before being answered 429.
    @DefaultValue("2000") @Positive int acquireTimeoutMillis
) {
    @ConstructorBinding
    public AdminApiProperties {
        // canonical constructor, the one bound by Spring
    }
}
