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

package com.silicaproxy.model.dto;

/**
 * Outcome of a security decision, whatever its source (a company policy included).
 */
public enum Verdict {
    ALLOW,
    BLOCK,
    /** Blocking decision that was not applied (observation mode) : the download went through. */
    WOULD_BLOCK;

    public boolean isBlocking() {
        return this == BLOCK;
    }
}
