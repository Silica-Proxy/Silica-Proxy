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

    private static final String SQL_RETRY_SOURCE =
            "decision_source IN ('EXTERNAL_VALIDATION_PENDING', 'EXTERNAL_VALIDATION_UNAVAILABLE', 'UPSTREAM_THROTTLED')";

    /**
     * SQL conditions (no parameter). A decision that was only observed (verdict WOULD_BLOCK, observation
     * mode) was not answered 429 nor 403 : it never counts as RETRY_LATER or BLOCKED.
     */
    public static final String SQL_RETRY_LATER = "(verdict = 'BLOCK' AND " + SQL_RETRY_SOURCE + ")";
    public static final String SQL_BLOCKED = "(verdict = 'BLOCK' AND NOT " + SQL_RETRY_SOURCE + ")";
    public static final String SQL_WOULD_RETRY = "(verdict = 'WOULD_BLOCK' AND " + SQL_RETRY_SOURCE + ")";
    public static final String SQL_WOULD_BLOCK = "(verdict = 'WOULD_BLOCK' AND NOT " + SQL_RETRY_SOURCE + ")";

    private DecisionSources() {
    }

    /** Whether a decision was answered 429. */
    static boolean retryLater(String verdict, String decisionSource) {
        return "BLOCK".equals(verdict) && RETRY_LATER.contains(decisionSource);
    }
}
