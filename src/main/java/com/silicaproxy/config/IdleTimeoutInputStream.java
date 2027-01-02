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

import org.jspecify.annotations.NullMarked;

import java.io.IOException;
import java.io.InputStream;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Closes the source when a single read stays blocked for the whole timeout. Neither the total
 * duration nor the time the caller takes between two reads (slow client) is limited.
 */
@NullMarked
final class IdleTimeoutInputStream extends InputStream {

    private static final ScheduledThreadPoolExecutor WATCHDOG = watchdog();

    private final InputStream source;
    private final Duration timeout;
    private volatile boolean timedOut;

    IdleTimeoutInputStream(InputStream source, Duration timeout) {
        this.source = source;
        this.timeout = timeout;
    }

    private static ScheduledThreadPoolExecutor watchdog() {
        ScheduledThreadPoolExecutor executor = new ScheduledThreadPoolExecutor(1,
                Thread.ofPlatform().daemon().name("body-idle-timeout").factory());
        // One task per read, nearly always cancelled : they must not pile up until their deadline.
        executor.setRemoveOnCancelPolicy(true);
        return executor;
    }

    @Override
    public int read() throws IOException {
        byte[] single = new byte[1];
        return read(single, 0, 1) == -1 ? -1 : single[0] & 0xFF;
    }

    @Override
    public int read(byte[] buffer, int offset, int length) throws IOException {
        Future<?> expiry = WATCHDOG.schedule(this::expire, timeout.toNanos(), TimeUnit.NANOSECONDS);
        int read;
        try {
            read = source.read(buffer, offset, length);
        } catch (IOException e) {
            if (timedOut) {
                HttpTimeoutException timeoutException = timeoutException();
                timeoutException.initCause(e);
                throw timeoutException;
            }
            throw e;
        } finally {
            expiry.cancel(false);
        }
        // The end of a source closed by the timeout is not the end of the body.
        if (read == -1 && timedOut) {
            throw timeoutException();
        }
        return read;
    }

    private HttpTimeoutException timeoutException() {
        return new HttpTimeoutException("No data received from upstream for " + timeout.toSeconds() + " s");
    }

    private void expire() {
        timedOut = true;
        // Outside the shared thread : a close that blocks must not delay the other timeouts.
        Thread.startVirtualThread(() -> {
            try {
                source.close();
            } catch (IOException e) {
                // Already closed
            }
        });
    }

    @Override
    public int available() throws IOException {
        return source.available();
    }

    @Override
    public void close() throws IOException {
        source.close();
    }
}
