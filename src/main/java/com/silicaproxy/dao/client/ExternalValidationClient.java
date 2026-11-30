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

import com.silicaproxy.config.SsrfInterceptor;
import com.silicaproxy.properties.SilicaProxyProperties;
import com.silicaproxy.service.interception.HttpsUpgradePolicy;
import io.micrometer.core.annotation.Timed;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
@NullMarked
public class ExternalValidationClient {

    // Longest response body kept in the validation history.
    static final int MAX_EXCERPT = 1024;

    private static final Logger LOG = LoggerFactory.getLogger(ExternalValidationClient.class);

    private final HttpClient httpClient;
    private final SsrfInterceptor ssrfInterceptor;
    private final HttpsUpgradePolicy httpsUpgradePolicy;
    private final ObjectMapper objectMapper;
    // ASYNC triggers only wait for the acknowledgment : global external-validation-read-timeout-seconds
    private final RestClient asyncRestClient;
    // SYNC calls wait for the verdict : one client per distinct services.<name>.timeout-seconds,
    // all sharing the same HttpClient (and so the same connection pool / corporate proxy)
    private final Map<Integer, RestClient> syncRestClients = new ConcurrentHashMap<>();

    public ExternalValidationClient(
            @Qualifier("externalValidationHttpClient") HttpClient httpClient,
            SsrfInterceptor ssrfInterceptor,
            HttpsUpgradePolicy httpsUpgradePolicy,
            SilicaProxyProperties properties,
            ObjectMapper objectMapper) {
        this.httpClient = httpClient;
        this.objectMapper = objectMapper;
        this.ssrfInterceptor = ssrfInterceptor;
        this.httpsUpgradePolicy = httpsUpgradePolicy;
        this.asyncRestClient = buildRestClient(properties.httpClient().externalValidationReadTimeoutSeconds());
    }

    // The service downloads the artifact itself : it gets the URL the relay fetches, upgraded to https
    // like the relay (a client such as Nexus asks in plain HTTP, the upstream answers 403 to it).
    private void putArtifactUrl(Map<String, Object> body, String fullUrl) {
        if (!fullUrl.isBlank()) {
            body.put("url", httpsUpgradePolicy.upgrade(fullUrl));
        }
    }

    // Sync call: POST and wait for {verdict, reason} response body, at most timeoutSeconds.
    // result is null on error; diagnostics describe the call either way (kept in the validation history).
    @Timed(value = "silicaproxy.dao.extvalidation.client.callsync",
            description = "Duration of a synchronous call to an external validation service",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public SyncCallResult callSync(
            String url, @Nullable String apiKey, int timeoutSeconds,
            String packageName, String version, String ecosystem, String fullUrl) {
        Map<String, Object> body = new HashMap<>();
        body.put("packageName", packageName);
        body.put("version", version);
        body.put("ecosystem", ecosystem);
        putArtifactUrl(body, fullUrl);
        String sentUrl = (String) body.get("url");

        long start = System.nanoTime();
        try {
            RestClient restClient = syncRestClients.computeIfAbsent(timeoutSeconds, this::buildRestClient);
            ResponseEntity<String> response = buildRequest(restClient, url, apiKey, body)
                    .retrieve()
                    .toEntity(String.class);
            long elapsedMs = elapsedMs(start);
            String responseBody = response.getBody();
            if (LOG.isDebugEnabled()) {
                LOG.debug("External validation sync call to {} completed in {}ms", url, elapsedMs);
                LOG.debug("External validation sync call response from {}: {}", url, responseBody);
            }
            int status = response.getStatusCode().value();
            ExternalValidationResult result = parseVerdict(responseBody);
            // The body is kept when it did not carry a usable verdict : that is what needs a diagnosis.
            boolean usable = result != null && ("ALLOWED".equalsIgnoreCase(result.verdict())
                    || "BLOCKED".equalsIgnoreCase(result.verdict()));
            return new SyncCallResult(result, new CallDiagnostics(sentUrl, status, elapsedMs,
                    usable ? null : excerpt(responseBody)));
        } catch (HttpStatusCodeException e) {
            LOG.warn("HTTP failure {} from external validation service at {}: {}",
                    e.getStatusCode().value(), url, e.getMessage());
            return new SyncCallResult(null, new CallDiagnostics(sentUrl, e.getStatusCode().value(), elapsedMs(start),
                    excerpt(e.getResponseBodyAsString())));
        } catch (Exception e) {
            LOG.warn("External validation sync call failed for {}/{} ({}): {}",
                    ecosystem, packageName, version, e.getMessage());
            if (LOG.isDebugEnabled()) {
                LOG.debug("External validation sync call error details", e);
            }
            return new SyncCallResult(null, new CallDiagnostics(sentUrl, null, elapsedMs(start), describe(e)));
        }
    }

    // Async call: POST with callbackUrl. Not acknowledged (non-2xx, error, timeout) : sent=false.
    // Acknowledged : the service calls back later with the verdict -- unless it already knows the
    // package and puts the verdict in the response body ({"verdict":"ALLOWED|BLOCKED","reason":...}),
    // returned as immediateVerdict. A body without a usable verdict (empty, not JSON, PENDING) is a
    // plain acknowledgment.
    @Timed(value = "silicaproxy.dao.extvalidation.client.callasync",
            description = "Duration of triggering an asynchronous external validation",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public AsyncTriggerResult callAsync(
            String url, @Nullable String apiKey,
            String packageName, String version, String ecosystem, String callbackUrl,
            String fullUrl) {
        Map<String, Object> body = new HashMap<>();
        body.put("packageName", packageName);
        body.put("version", version);
        body.put("ecosystem", ecosystem);
        body.put("callbackUrl", callbackUrl);
        putArtifactUrl(body, fullUrl);
        String sentUrl = (String) body.get("url");

        long start = System.nanoTime();
        ResponseEntity<String> response;
        try {
            response = buildRequest(asyncRestClient, url, apiKey, body)
                    .retrieve()
                    .toEntity(String.class);
        } catch (HttpStatusCodeException e) {
            LOG.warn("HTTP failure {} from external validation async service at {}: {}",
                    e.getStatusCode().value(), url, e.getMessage());
            return AsyncTriggerResult.notSent(new CallDiagnostics(sentUrl, e.getStatusCode().value(), elapsedMs(start),
                    excerpt(e.getResponseBodyAsString())));
        } catch (Exception e) {
            LOG.warn("External validation async call failed for {}/{} ({}): {}",
                    ecosystem, packageName, version, e.getMessage());
            if (LOG.isDebugEnabled()) {
                LOG.debug("External validation async call error details", e);
            }
            return AsyncTriggerResult.notSent(new CallDiagnostics(sentUrl, null, elapsedMs(start), describe(e)));
        }
        return new AsyncTriggerResult(true, immediateVerdict(url, response.getBody()),
                new CallDiagnostics(sentUrl, response.getStatusCode().value(), elapsedMs(start), null));
    }

    private @Nullable ExternalValidationResult parseVerdict(@Nullable String responseBody) {
        if (responseBody == null || responseBody.isBlank()) {
            return null;
        }
        try {
            JsonNode json = objectMapper.readTree(responseBody);
            JsonNode verdict = json.get("verdict");
            JsonNode reason = json.get("reason");
            return new ExternalValidationResult(
                    verdict == null || verdict.isNull() ? null : verdict.asString(),
                    reason == null || reason.isNull() ? null : reason.asString());
        } catch (Exception e) {
            LOG.debug("External validation sync response is not JSON: {}", e.getMessage());
            return null;
        }
    }

    private static long elapsedMs(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000;
    }

    static @Nullable String excerpt(@Nullable String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        String trimmed = body.strip();
        return trimmed.length() <= MAX_EXCERPT ? trimmed : trimmed.substring(0, MAX_EXCERPT) + "…";
    }

    private static String describe(Exception e) {
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        String message = root.getMessage();
        return excerpt(root.getClass().getSimpleName() + (message == null ? "" : ": " + message));
    }

    private @Nullable ExternalValidationResult immediateVerdict(String url, @Nullable String responseBody) {
        if (responseBody == null || responseBody.isBlank()) {
            return null;
        }
        try {
            JsonNode json = objectMapper.readTree(responseBody);
            JsonNode verdict = json.get("verdict");
            if (verdict == null || !verdict.isString()) {
                return null;
            }
            String value = verdict.asString();
            if (!"ALLOWED".equalsIgnoreCase(value) && !"BLOCKED".equalsIgnoreCase(value)) {
                return null;
            }
            JsonNode reason = json.get("reason");
            return new ExternalValidationResult(value,
                    reason != null && reason.isString() ? reason.asString() : null);
        } catch (Exception e) {
            LOG.debug("External validation async service at {} acknowledged with a body that is not a "
                    + "verdict: {}", url, e.getMessage());
            return null;
        }
    }

    private RestClient buildRestClient(int readTimeoutSeconds) {
        JdkClientHttpRequestFactory requestFactory = new JdkClientHttpRequestFactory(httpClient);
        requestFactory.setReadTimeout(Duration.ofSeconds(readTimeoutSeconds));
        return RestClient.builder()
                .requestFactory(requestFactory)
                .requestInterceptor(ssrfInterceptor)
                .build();
    }

    private static RestClient.RequestBodySpec buildRequest(
            RestClient restClient, String url, @Nullable String apiKey, Object body) {
        RestClient.RequestBodySpec spec = restClient.post()
                .uri(url)
                .body(body);
        if (apiKey != null && !apiKey.isBlank()) {
            spec = spec.header(HttpHeaders.AUTHORIZATION, "Bearer " + apiKey);
        }
        return spec;
    }

    public record ExternalValidationResult(
            @Nullable String verdict,
            @Nullable String reason) {}

    // What a call looked like, for the validation history : the artifact URL sent, the HTTP status
    // (null when no response came), the duration, and the start of the response body (or the error)
    // when the call failed or did not carry a usable verdict.
    public record CallDiagnostics(@Nullable String requestUrl, @Nullable Integer httpStatus, long durationMs,
                                  @Nullable String responseExcerpt) {
    }

    // result : the parsed {verdict, reason}, null when the call failed.
    public record SyncCallResult(@Nullable ExternalValidationResult result, CallDiagnostics diagnostics) {
    }

    // sent : the service acknowledged the trigger (2xx). immediateVerdict : ALLOWED/BLOCKED verdict
    // already in that acknowledgment, null when it is to come by callback.
    public record AsyncTriggerResult(boolean sent, @Nullable ExternalValidationResult immediateVerdict,
                                     CallDiagnostics diagnostics) {
        static AsyncTriggerResult notSent(CallDiagnostics diagnostics) {
            return new AsyncTriggerResult(false, null, diagnostics);
        }
    }
}
