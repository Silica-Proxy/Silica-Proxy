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


package com.silicaproxy.dao.admin;

import java.util.List;

/**
 * Decision sources the proxy answers with a 429 (retry later) rather than a definitive verdict.
 */
public final class DecisionSources {

    public static final List<String> RETRY_LATER = List.of(
            "EXTERNAL_VALIDATION_PENDING", "EXTERNAL_VALIDATION_UNAVAILABLE", "UPSTREAM_THROTTLED");

    /**
     * SQL condition (no parameter) that is true for a 429 decision.
     */
    public static final String SQL_RETRY_LATER =
            "decision_source IN ('EXTERNAL_VALIDATION_PENDING', 'EXTERNAL_VALIDATION_UNAVAILABLE', 'UPSTREAM_THROTTLED')";

    private DecisionSources() {
    }
}
