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

package com.silicaproxy.dao.client;

import com.silicaproxy.config.SsrfValidator;
import com.silicaproxy.properties.WebhookProperties.Endpoint;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Component;

import java.net.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Calls the APIs of {@code silicaproxy.webhooks.endpoints}. Redirects are not followed. */
@Component
@NullMarked
public class WebhookClient {

    /** Longest duration of a call, response body included. */
    public static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final HttpClient httpClient;

    public WebhookClient(@Qualifier("webhookHttpClient") HttpClient httpClient) {
        this.httpClient = httpClient;
    }

    public enum Outcome { SENT, RETRY, REJECTED }

    /** {@code error} is null when the event was received. */
    public record Result(Outcome outcome, @Nullable String error) {

        static Result ofStatus(int status) {
            if (status >= 200 && status < 300) {
                return new Result(Outcome.SENT, null);
            }
            boolean retry = status == 408 || status == 429 || status >= 500;
            return new Result(retry ? Outcome.RETRY : Outcome.REJECTED, "HTTP " + status);
        }
    }

    private void validateHost(String url) {
        if (isProxied(URI.create(url))) {
            SsrfValidator.validatePublicHostBehindProxy(url);
        } else {
            SsrfValidator.validatePublicHost(url);
        }
    }

    // False too for a host of corporate-proxy.non-proxy-hosts.
    private boolean isProxied(URI uri) {
        return httpClient.proxy().stream()
                .flatMap(selector -> selector.select(uri).stream())
                .anyMatch(proxy -> proxy.type() != Proxy.Type.DIRECT);
    }

    public Result post(Endpoint endpoint, String json) {
        try {
            if (!endpoint.allowInternalNetwork()) {
                validateHost(endpoint.url());
            }
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(endpoint.url()))
                    .version(HttpClient.Version.HTTP_1_1)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json));
            String apiKey = endpoint.apiKey();
            if (apiKey != null && !apiKey.isBlank()) {
                request.header("Authorization", "Bearer " + apiKey);
            }
            CompletableFuture<HttpResponse<Void>> call =
                    httpClient.sendAsync(request.build(), HttpResponse.BodyHandlers.discarding());
            try {
                // Bounds the body too, unlike HttpRequest.timeout() which stops at the headers.
                return Result.ofStatus(call.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS).statusCode());
            } finally {
                call.cancel(true);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result(Outcome.RETRY, "Interrupted");
        } catch (TimeoutException e) {
            return new Result(Outcome.RETRY, "No response within " + TIMEOUT.toSeconds() + " s");
        } catch (ExecutionException e) {
            return new Result(Outcome.RETRY, String.valueOf(e.getCause()));
        } catch (SecurityException e) {
            // SSRF check : a DNS failure is temporary, and a wrong setting may be fixed meanwhile.
            return new Result(Outcome.RETRY, e.toString());
        } catch (RuntimeException e) {
            // Without its message : the one of an invalid header holds the API key.
            return new Result(Outcome.RETRY, "Invalid request (" + e.getClass().getSimpleName() + "), check url and api-key");
        }
    }
}
