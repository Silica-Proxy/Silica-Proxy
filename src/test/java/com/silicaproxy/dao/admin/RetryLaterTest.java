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

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class RetryLaterTest {

    @ParameterizedTest
    @CsvSource({
            "BLOCK, EXTERNAL_VALIDATION_PENDING, true",
            "BLOCK, REGISTRY_QUARANTINE, false",
            // Let through by the observation mode : no 429 was answered.
            "WOULD_BLOCK, EXTERNAL_VALIDATION_PENDING, false"
    })
    void onlyAnAppliedTemporaryBlockIsARetryLater(String verdict, String source, boolean expected) {
        Instant now = Instant.now();

        assertThat(new AdminAuditDao.AuditRow(1, now, "p", "1", "npm", source, verdict, null, 1, "u",
                null, null, null, null, null, null, null).retryLater()).isEqualTo(expected);
        assertThat(new AdminAuditDao.VersionSeen("1", 1, now, verdict, source, null).retryLater()).isEqualTo(expected);
    }
}
