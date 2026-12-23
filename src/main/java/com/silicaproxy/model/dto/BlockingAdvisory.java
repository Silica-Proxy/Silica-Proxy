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

import java.util.List;

/**
 * A local advisory that blocks a package version under the severity threshold.
 *
 * @param malware always blocked, whatever its score
 * @param anomaly found in {@code vulnerability_ingestion_anomalies}, not in {@code public_vulnerabilities}
 */
@NullMarked
public record BlockingAdvisory(String id, String source, @Nullable String summary, @Nullable Double cvss,
                               boolean malware, boolean anomaly, List<String> relatedIds) {

    public BlockingAdvisory {
        relatedIds = List.copyOf(relatedIds);
    }

    /** The source the live decision gives to this advisory. */
    public DecisionSource decisionSource() {
        if (malware) {
            return DecisionSource.PUBLIC_VULN_MALWARE;
        }
        return anomaly ? DecisionSource.PUBLIC_VULN_ANOMALY : DecisionSource.PUBLIC_VULN;
    }

    public DecisionFinding toFinding() {
        FindingType type = anomaly ? FindingType.ADVISORY_ANOMALY
                : malware ? FindingType.MALWARE : FindingType.VULNERABILITY;
        return new DecisionFinding(type, source, id, summary, cvss, null);
    }
}
