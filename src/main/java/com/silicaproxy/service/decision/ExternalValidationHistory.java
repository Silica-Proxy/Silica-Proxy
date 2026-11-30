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

package com.silicaproxy.service.decision;

import com.silicaproxy.dao.policy.ExternalValidationEventDao;
import com.silicaproxy.dao.policy.ExternalValidationEventDao.Details;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.concurrent.Executor;

/**
 * Records the external validation history asynchronously, like the audit log : the moment is taken on
 * the caller's thread, the insert runs on its own executor (validationHistoryExecutor), so a request
 * never waits for it and history writes can never crowd out audit log entries. Under overload the
 * oldest pending writes are dropped and counted (silicaproxy_external_validation_history_writes_total).
 */
@Service
@NullMarked
public class ExternalValidationHistory {

    private final ExternalValidationEventDao eventDao;
    private final Executor executor;

    public ExternalValidationHistory(ExternalValidationEventDao eventDao, @Qualifier("validationHistoryExecutor") Executor executor) {
        this.eventDao = eventDao;
        this.executor = executor;
    }

    @SuppressWarnings("checkstyle:ParameterNumber")
    public void record(String serviceName, @Nullable String packageName, @Nullable String ecosystem,
                       @Nullable String packageVersion, String mode, String event, @Nullable String verdict,
                       @Nullable String reason, Details details) {
        Instant occurredAt = Instant.now();
        executor.execute(() -> eventDao.record(occurredAt, serviceName, packageName, ecosystem, packageVersion, mode, event,
                verdict, reason, details));
    }

    public void record(String serviceName, String packageName, String ecosystem, String packageVersion, String mode,
                       String event, @Nullable String verdict, @Nullable String reason) {
        record(serviceName, packageName, ecosystem, packageVersion, mode, event, verdict, reason, Details.NONE);
    }
}
