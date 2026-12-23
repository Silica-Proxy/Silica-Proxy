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

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

/** Row of {@code DecisionDao.findAdvisoryCandidates} : blocks when {@code matched}, or when its ranges match. */
@NullMarked
public record AdvisoryCandidate(String id, String source, @Nullable String summary, @Nullable Double cvss,
                                boolean malware, boolean anomaly, String relatedIdsJson,
                                boolean matched, String rangesJson) {
}
