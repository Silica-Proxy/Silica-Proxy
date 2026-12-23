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

package com.silicaproxy.service.webhook;

import com.silicaproxy.dao.webhook.WebhookDeliveryDao;
import net.javacrumbs.shedlock.spring.annotation.SchedulerLock;
import org.jspecify.annotations.NullMarked;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Schedules the webhook tasks. Without any configured API, they do nothing. */
@Component
@NullMarked
public class WebhookScheduler {

    private static final Logger LOG = LoggerFactory.getLogger(WebhookScheduler.class);

    private final WebhookSender sender;
    private final RetroactiveAnalysisService retroactiveAnalysis;
    private final LateVerdictService lateVerdicts;
    private final WebhookDeliveryDao deliveryDao;

    public WebhookScheduler(WebhookSender sender, RetroactiveAnalysisService retroactiveAnalysis,
            LateVerdictService lateVerdicts, WebhookDeliveryDao deliveryDao) {
        this.sender = sender;
        this.retroactiveAnalysis = retroactiveAnalysis;
        this.lateVerdicts = lateVerdicts;
        this.deliveryDao = deliveryDao;
    }

    // No ShedLock : every instance sends, each event being reserved by one of them.
    @Scheduled(fixedDelay = 5_000)
    public void send() {
        sender.sendPending();
    }

    @Scheduled(fixedDelay = 60_000, initialDelay = 60_000)
    @SchedulerLock(name = "webhook_retroactive_analysis", lockAtMostFor = "1h", lockAtLeastFor = "5s")
    public void analyseAllowedDownloads() {
        retroactiveAnalysis.analyseIfDue();
    }

    @Scheduled(fixedDelay = 60_000, initialDelay = 60_000)
    @SchedulerLock(name = "webhook_late_verdicts", lockAtMostFor = "10m", lockAtLeastFor = "5s")
    public void reportLateVerdicts() {
        lateVerdicts.reportLateVerdicts();
    }

    @Scheduled(cron = "0 30 3 * * *")
    @SchedulerLock(name = "webhook_cleanup", lockAtMostFor = "10m", lockAtLeastFor = "5s")
    public void cleanup() {
        int deleted = deliveryDao.deleteOlderThanRetention();
        if (deleted > 0) {
            LOG.info("Webhook cleanup: {} rows deleted", deleted);
        }
    }
}
