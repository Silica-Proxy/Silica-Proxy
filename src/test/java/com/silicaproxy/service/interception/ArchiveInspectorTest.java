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
import com.silicaproxy.service.interception.ArchiveInspector.Action;
import com.silicaproxy.service.interception.ArchiveInspector.Finding;
import com.silicaproxy.service.interception.ArchiveInspector.InspectedArchive;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static com.silicaproxy.service.interception.TestArchives.tarGz;
import static com.silicaproxy.service.interception.TestArchives.zip;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ArchiveInspectorTest {

    private static final long MIB = 1024 * 1024;

    private static ArchiveInspector inspector(AgentFilesAction action, long maxBytes, long maxDecodedBytes) {
        return new ArchiveInspector(new SkillsProperties(true, action,
                new ArchiveInspectionProperties(true, maxBytes, maxDecodedBytes, 1)));
    }

    // Also checks that the content handed over is the archive, byte for byte.
    private static Finding inspect(ArchiveInspector inspector, byte[] archive) throws IOException {
        try (InspectedArchive inspected = inspector.inspect(new ByteArrayInputStream(archive)).orElseThrow();
                InputStream content = inspected.content()) {
            assertThat(content.readAllBytes()).isEqualTo(archive);
            return inspected.finding();
        }
    }

    private static Finding inspect(byte[] archive) throws IOException {
        return inspect(inspector(AgentFilesAction.REPORT, MIB, MIB), archive);
    }

    @Test
    void shouldFindASkillInBothFormats() throws IOException {
        String[] files = {"tools-main/README.md", "tools-main/pdf/Skill.md", "tools-main/CLAUDE.md"};
        Finding expected = new Finding(Action.EVALUATE, "pdf/Skill.md");
        assertThat(inspect(zip(files))).isEqualTo(expected);
        assertThat(inspect(tarGz(files))).isEqualTo(expected);
    }

    @Test
    void shouldFindASkillBehindALongPath() throws IOException {
        assertThat(inspect(tarGz("tools-main/" + "d".repeat(150) + "/SKILL.md")).action()).isEqualTo(Action.EVALUATE);
    }

    @Test
    void shouldReportInstructionFilesUnlessBlocked() throws IOException {
        byte[] archive = zip("tools-main/src/a.c", "tools-main/CLAUDE.md", "tools-main/.claude/settings.json");
        assertThat(inspect(archive)).isEqualTo(new Finding(Action.REPORT, "CLAUDE.md, .claude/settings.json"));
        assertThat(inspect(inspector(AgentFilesAction.BLOCK, MIB, MIB), archive).action()).isEqualTo(Action.EVALUATE);
    }

    @Test
    void shouldRelayAnArchiveWithoutAgentFile() throws IOException {
        assertThat(inspect(zip("skills-main/README.md", "skills-main/docs/skill.markdown")).action()).isEqualTo(Action.RELAY);
        assertThat(inspect(tarGz("tools-main/src/main.c")).action()).isEqualTo(Action.RELAY);
    }

    @Test
    void shouldRequireADecisionWhenTheArchiveCannotBeRead() throws IOException {
        byte[] tar = tarGz("tools-main/README.md");
        byte[] zip = zip("tools-main/README.md");
        assertThat(inspect(Arrays.copyOf(tar, tar.length / 2)).action()).isEqualTo(Action.EVALUATE);
        assertThat(inspect(Arrays.copyOf(zip, zip.length / 2)).action()).isEqualTo(Action.EVALUATE);
        assertThat(inspect("<html>".getBytes()).action()).isEqualTo(Action.EVALUATE);
        assertThat(inspect(new byte[0]).action()).isEqualTo(Action.EVALUATE);
    }

    @Test
    void shouldRequireADecisionOnATooLargeArchiveAndKeepItWhole() throws IOException {
        byte[] large = new byte[100_000];
        large[0] = 'P';
        assertThat(inspect(inspector(AgentFilesAction.REPORT, 1024, MIB), large).action()).isEqualTo(Action.EVALUATE);
    }

    @Test
    void shouldStopOnADecompressionBomb() throws IOException {
        byte[] bomb = tarGz(new byte[(int) (4 * MIB)], "tools-main/zeros.bin", "tools-main/other.bin");
        assertThat(bomb.length).isLessThan(100_000);
        assertThat(inspect(bomb).action()).isEqualTo(Action.EVALUATE);
    }

    @Test
    void shouldReleaseTheFileAndTheSlotEvenAfterAFailure() throws IOException {
        Set<Path> before = temporaryFiles();
        ArchiveInspector inspector = inspector(AgentFilesAction.REPORT, MIB, MIB);
        InputStream broken = new SequenceInputStream(new ByteArrayInputStream(new byte[10]), new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("connection reset");
            }
        });
        assertThatThrownBy(() -> inspector.inspect(broken)).isInstanceOf(IOException.class);
        // The only slot is free again
        assertThat(inspect(inspector, zip("tools-main/README.md")).action()).isEqualTo(Action.RELAY);
        assertThat(temporaryFiles()).isEqualTo(before);
    }

    private static Set<Path> temporaryFiles() throws IOException {
        try (Stream<Path> files = Files.list(Path.of(System.getProperty("java.io.tmpdir")))) {
            return files.filter(f -> f.getFileName().toString().startsWith("silicaproxy-archive-"))
                    .collect(Collectors.toSet());
        }
    }

    @Test
    void shouldGiveUpWhenEverySlotIsTaken() throws IOException {
        ArchiveInspector inspector = new ArchiveInspector(new SkillsProperties(true, AgentFilesAction.REPORT,
                new ArchiveInspectionProperties(true, MIB, MIB, 1)), Duration.ofMillis(50));
        byte[] archive = zip("tools-main/README.md");
        try (InspectedArchive held = inspector.inspect(new ByteArrayInputStream(archive)).orElseThrow()) {
            assertThat(held.finding().action()).isEqualTo(Action.RELAY);
            assertThat(inspector.inspect(new ByteArrayInputStream(archive))).isEmpty();

            Thread.currentThread().interrupt();
            assertThat(inspector.inspect(new ByteArrayInputStream(archive))).isEmpty();
            assertThat(Thread.interrupted()).isTrue();
        }
        assertThat(inspect(inspector, archive).action()).isEqualTo(Action.RELAY);
    }

    @Test
    void shouldIgnoreDirectoriesAndLimitTheReport() throws IOException {
        assertThat(inspect(zip("tools-main/SKILL.md/")).action()).isEqualTo(Action.RELAY);
        assertThat(inspect(zip("SKILL.md"))).isEqualTo(new Finding(Action.EVALUATE, "SKILL.md"));
        assertThat(inspect(zip("tools-main\\pdf\\SKILL.md")).action()).isEqualTo(Action.EVALUATE);
        String[] skills = IntStream.range(0, 9).mapToObj(i -> "tools-main/" + i + "/SKILL.md").toArray(String[]::new);
        assertThat(inspect(zip(skills)).detail().split(", ")).hasSize(5);
    }

    @Test
    void shouldRequireADecisionOnAnEmptyArchiveOrTooManyEntries() throws IOException {
        assertThat(inspect(tarGz())).isEqualTo(new Finding(Action.EVALUATE, "empty archive, not inspected"));
        String[] files = IntStream.rangeClosed(0, 200_000).mapToObj(i -> "t/" + i).toArray(String[]::new);
        assertThat(inspect(inspector(AgentFilesAction.REPORT, 100 * MIB, MIB), zip(files)).action()).isEqualTo(Action.EVALUATE);
    }

    @Test
    void shouldCountEveryWayOfReadingABoundedStream() throws IOException {
        try (InputStream in = new ArchiveInspector.BoundedStream(new ByteArrayInputStream(new byte[6]), 6)) {
            assertThat(in.read()).isZero();
            assertThat(in.skip(2)).isEqualTo(2);
            assertThat(in.read(new byte[10], 0, 10)).isEqualTo(3);
            assertThat(in.read()).isEqualTo(-1);
        }
        try (InputStream in = new ArchiveInspector.BoundedStream(new ByteArrayInputStream(new byte[6]), 2)) {
            assertThat(in.skip(2)).isEqualTo(2);
            assertThatThrownBy(in::read).isInstanceOf(IOException.class).hasMessageContaining("larger than 2 bytes");
        }
    }

    @Test
    void shouldRejectAFileThatOnlyStartsLikeAnArchive() throws IOException {
        assertThat(inspect(new byte[] {'P', 'X'}).action()).isEqualTo(Action.EVALUATE);
        assertThat(inspect(new byte[] {0x1f, 0}).action()).isEqualTo(Action.EVALUATE);
    }
}
