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


package com.silicaproxy.config;

// Sensitivity level of an endpoint protected by @RequiresApiKey, each backed by its own
// shared API key so a READ key leak cannot be used to trigger ACTION side effects.
// AUDIT guards who-did-what data (client IPs, user agents, full URLs, callback origins) and the
// effective configuration : neither the READ key (monitoring) nor the ACTION key (automation) reads it.
public enum ApiKeyScope {
    READ,
    ACTION,
    AUDIT
}
