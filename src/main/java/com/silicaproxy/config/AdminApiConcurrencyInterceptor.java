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

import com.silicaproxy.properties.AdminApiProperties;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * Caps the admin API requests served at the same time (silicaproxy.admin-api.max-concurrent-requests) :
 * they share the connection pool with the proxy decisions. Registered for /api/admin/** and
 * /api/webhooks/** after the API key check, so an unauthenticated request never takes a slot. Over the cap, after a short wait : 429.
 */
@Component
@NullMarked
public class AdminApiConcurrencyInterceptor implements HandlerInterceptor {

    private static final String ACQUIRED = AdminApiConcurrencyInterceptor.class.getName() + ".acquired";
    private static final int RETRY_AFTER_SECONDS = 2;

    private final Semaphore slots;
    private final long acquireTimeoutMillis;

    public AdminApiConcurrencyInterceptor(AdminApiProperties properties) {
        this.slots = new Semaphore(properties.maxConcurrentRequests(), true);
        this.acquireTimeoutMillis = properties.acquireTimeoutMillis();
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws IOException {
        boolean acquired;
        try {
            acquired = slots.tryAcquire(acquireTimeoutMillis, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            acquired = false;
        }
        if (!acquired) {
            response.setStatus(429);
            response.setHeader(HttpHeaders.RETRY_AFTER, Integer.toString(RETRY_AFTER_SECONDS));
            response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
            response.getOutputStream().write(("{\"title\":\"Too Many Requests\",\"status\":429,"
                    + "\"detail\":\"Too many admin API requests in progress, retry later\"}").getBytes(StandardCharsets.UTF_8));
            return false;
        }
        request.setAttribute(ACQUIRED, Boolean.TRUE);
        return true;
    }

    @Override
    public void afterCompletion(HttpServletRequest request, HttpServletResponse response, Object handler,
                                @Nullable Exception ex) {
        if (request.getAttribute(ACQUIRED) != null) {
            request.removeAttribute(ACQUIRED);
            slots.release();
        }
    }
}
