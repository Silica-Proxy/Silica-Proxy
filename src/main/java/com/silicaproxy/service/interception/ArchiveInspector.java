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


package com.silicaproxy.service.interception;

import com.silicaproxy.properties.SkillsProperties;
import com.silicaproxy.properties.SkillsProperties.AgentFilesAction;
import com.silicaproxy.properties.SkillsProperties.ArchiveInspectionProperties;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.jspecify.annotations.NullMarked;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.SequenceInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Tells whether a GitHub archive (zip, tar.gz) holds an agent skill, from the names of its files :
 * nothing is extracted, and no content is judged. The archive is written to a temporary file first,
 * because a skill may be its last entry, too late to block once the beginning has been relayed.
 */
@Component
@NullMarked
public class ArchiveInspector {

    private static final Logger LOG = LoggerFactory.getLogger(ArchiveInspector.class);
    private static final int BUFFER_SIZE = 16 * 1024;
    private static final int MAX_ENTRIES = 200_000;
    private static final int MAX_REPORTED_FILES = 5;
    private static final Duration SLOT_TIMEOUT = Duration.ofSeconds(10);

    private final ArchiveInspectionProperties limits;
    private final AgentFilesAction agentFilesAction;
    private final Semaphore slots;
    private final Duration slotTimeout;

    @Autowired
    public ArchiveInspector(SkillsProperties properties) {
        this(properties, SLOT_TIMEOUT);
    }

    ArchiveInspector(SkillsProperties properties, Duration slotTimeout) {
        this.slotTimeout = slotTimeout;
        this.limits = properties.archiveInspection();
        this.agentFilesAction = properties.agentFilesAction();
        this.slots = new Semaphore(limits.maxConcurrent());
    }

    /** What to do with the archive. */
    public enum Action {
        /** No agent file : relay. */
        RELAY,
        /** Agent instructions or configuration only : relay, but record it. */
        REPORT,
        /** Skill, or archive that could not be inspected : a decision is needed. */
        EVALUATE
    }

    /** @param detail files found, or why the archive could not be inspected ; empty for RELAY */
    public record Finding(Action action, String detail) {}

    /** An archive held on disk until {@link #close()}. */
    public static final class InspectedArchive implements Closeable {

        private final Finding finding;
        private final Path file;
        private final InputStream remainder;
        private final Semaphore slots;

        private InspectedArchive(Finding finding, Path file, InputStream remainder, Semaphore slots) {
            this.finding = finding;
            this.file = file;
            this.remainder = remainder;
            this.slots = slots;
        }

        public Finding finding() {
            return finding;
        }

        /** The whole archive : the part on disk, then what was left unread upstream if it is too large. */
        public InputStream content() throws IOException {
            return new SequenceInputStream(Files.newInputStream(file), remainder);
        }

        @Override
        public void close() {
            slots.release();
            delete(file);
        }
    }

    /**
     * @return empty when too many archives are already being inspected
     * @throws IOException when the upstream body cannot be read or written to disk
     */
    public Optional<InspectedArchive> inspect(InputStream body) throws IOException {
        if (!acquireSlot()) {
            return Optional.empty();
        }
        Path file = null;
        boolean done = false;
        try {
            file = Files.createTempFile("silicaproxy-archive-", ".tmp");
            boolean complete = spool(body, file);
            Finding finding = complete
                    ? examine(file)
                    : new Finding(Action.EVALUATE, "archive larger than " + limits.maxBytes() + " bytes, not inspected");
            InspectedArchive archive = new InspectedArchive(finding, file, body, slots);
            done = true;
            return Optional.of(archive);
        } finally {
            if (!done) {
                slots.release();
                if (file != null) {
                    delete(file);
                }
            }
        }
    }

    private boolean acquireSlot() {
        try {
            return slots.tryAcquire(slotTimeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    // Returns false once more than maxBytes were written : the rest stays unread in body.
    private boolean spool(InputStream body, Path file) throws IOException {
        byte[] buffer = new byte[BUFFER_SIZE];
        long written = 0;
        try (OutputStream out = Files.newOutputStream(file)) {
            int read;
            while ((read = body.read(buffer)) != -1) {
                out.write(buffer, 0, read);
                written += read;
                if (written > limits.maxBytes()) {
                    return false;
                }
            }
        }
        return true;
    }

    // The format is read from the content, not from the URL. Anything unreadable needs a decision.
    private Finding examine(Path file) {
        Names names = new Names();
        try {
            if (startsWith(file, 'P', 'K')) {
                listZip(file, names);
            } else if (startsWith(file, 0x1f, 0x8b)) {
                listTarGz(file, names);
            } else {
                return new Finding(Action.EVALUATE, "unknown archive format, not inspected");
            }
        } catch (IOException | IllegalArgumentException e) {
            LOG.warn("Archive could not be inspected : {}", e.getMessage());
            return new Finding(Action.EVALUATE, "unreadable archive, not inspected");
        }
        return names.finding(agentFilesAction);
    }

    private static boolean startsWith(Path file, int first, int second) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            return in.read() == first && in.read() == second;
        }
    }

    private static void listZip(Path file, Names names) throws IOException {
        try (ZipFile zip = new ZipFile(file.toFile())) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                names.add(entry.getName(), entry.isDirectory());
            }
        }
    }

    private void listTarGz(Path file, Names names) throws IOException {
        try (InputStream in = new BufferedInputStream(Files.newInputStream(file));
                TarArchiveInputStream tar = new TarArchiveInputStream(
                        new BoundedStream(new GZIPInputStream(in, BUFFER_SIZE), limits.maxDecodedBytes()))) {
            TarArchiveEntry entry;
            while ((entry = tar.getNextEntry()) != null) {
                names.add(entry.getName(), entry.isDirectory());
            }
        }
    }

    private static void delete(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            LOG.warn("Temporary archive {} could not be deleted : {}", file, e.getMessage());
        }
    }

    /** Agent files met while listing an archive. */
    private static final class Names {

        private int entries;
        private final List<String> skills = new ArrayList<>();
        private final List<String> instructions = new ArrayList<>();

        void add(String name, boolean directory) throws IOException {
            if (++entries > MAX_ENTRIES) {
                throw new IOException("more than " + MAX_ENTRIES + " entries");
            }
            if (directory) {
                return;
            }
            // A backslash is a separator for some Windows extractors.
            List<String> segments = Arrays.stream(name.replace('\\', '/').split("/")).filter(s -> !s.isEmpty()).toList();
            switch (AgentFiles.classify(segments)) {
                case SKILL -> remember(skills, segments);
                case INSTRUCTIONS -> remember(instructions, segments);
                case NONE -> { }
            }
        }

        // GitHub puts every file under a {repo}-{ref} directory, left out of the report.
        private static void remember(List<String> files, List<String> segments) {
            if (files.size() < MAX_REPORTED_FILES) {
                files.add(String.join("/", segments.size() > 1 ? segments.subList(1, segments.size()) : segments));
            }
        }

        Finding finding(AgentFilesAction agentFilesAction) {
            // An archive without any entry is not something GitHub serves : what it is remains unknown.
            if (entries == 0) {
                return new Finding(Action.EVALUATE, "empty archive, not inspected");
            }
            if (!skills.isEmpty()) {
                return new Finding(Action.EVALUATE, String.join(", ", skills));
            }
            if (instructions.isEmpty()) {
                return new Finding(Action.RELAY, "");
            }
            return new Finding(agentFilesAction == AgentFilesAction.BLOCK ? Action.EVALUATE : Action.REPORT,
                    String.join(", ", instructions));
        }
    }

    /** Fails once more than {@code max} bytes were read : a small gzip can inflate a thousandfold. */
    static final class BoundedStream extends FilterInputStream {

        private final long max;
        private long count;

        BoundedStream(InputStream in, long max) {
            super(in);
            this.max = max;
        }

        @Override
        public int read() throws IOException {
            int value = super.read();
            if (value != -1) {
                count(1);
            }
            return value;
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            int read = super.read(buffer, offset, length);
            count(Math.max(read, 0));
            return read;
        }

        @Override
        public long skip(long n) throws IOException {
            long skipped = super.skip(n);
            count(skipped);
            return skipped;
        }

        private void count(long bytes) throws IOException {
            count += bytes;
            if (count > max) {
                throw new IOException("archive larger than " + max + " bytes once decompressed");
            }
        }
    }
}
