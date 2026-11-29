package org.example.plugin.source;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class FileSourcePluginTest {

    private final FileSourcePlugin plugin = new FileSourcePlugin();

    @Test
    void schemeIsFile() {
        assertEquals("file", plugin.getScheme());
    }

    @Test
    void fetchReadsTextBinaryEmptyAndPlainPaths(@TempDir Path tempDir) throws IOException {
        Path textFile = tempDir.resolve("script.sh");
        Files.writeString(textFile, "#!/bin/sh\necho ok\n", StandardCharsets.UTF_8);

        Path binaryFile = tempDir.resolve("data.bin");
        byte[] binaryData = new byte[]{0x00, 0x10, 0x7F, (byte) 0xFF, 0x42};
        Files.write(binaryFile, binaryData);

        Path emptyFile = tempDir.resolve("empty.txt");
        Files.write(emptyFile, new byte[0]);

        assertEquals("#!/bin/sh\necho ok\n",
                new String(plugin.fetch(toFileUri(textFile)), StandardCharsets.UTF_8));
        assertEquals("#!/bin/sh\necho ok\n",
                new String(plugin.fetch(textFile.toString()), StandardCharsets.UTF_8));
        assertArrayEquals(binaryData, plugin.fetch(toFileUri(binaryFile)));
        assertArrayEquals(new byte[0], plugin.fetch(toFileUri(emptyFile)));

        // Directory and missing file should fail with IOException
        assertThrows(IOException.class, () -> plugin.fetch(toFileUri(tempDir)));
        assertThrows(IOException.class, () -> plugin.fetch(toFileUri(tempDir.resolve("missing.txt"))));
    }

    @Test
    void isAvailableChecksExistence(@TempDir Path tempDir) throws IOException {
        Path existing = tempDir.resolve("present.txt");
        Files.writeString(existing, "ok", StandardCharsets.UTF_8);

        assertTrue(plugin.isAvailable(toFileUri(existing)));
        assertTrue(plugin.isAvailable(toFileUri(tempDir)));
        assertFalse(plugin.isAvailable(toFileUri(tempDir.resolve("absent.txt"))));
    }

    @Test
    void discoverRespectsDepthAndExtensions(@TempDir Path tempDir) throws IOException {
        Path rootJs = Files.writeString(tempDir.resolve("app.js"), "console.log(1);");
        Path rootUpperJs = Files.writeString(tempDir.resolve("UPPER.JS"), "console.log(2);");
        Path rootNoExt = Files.writeString(tempDir.resolve("Makefile"), "all:");
        Files.writeString(tempDir.resolve("ignore.txt"), "ignored");

        Path level1Dir = Files.createDirectory(tempDir.resolve("sub"));
        Path level1Js = Files.writeString(level1Dir.resolve("mod.js"), "export {};");

        Path level2Dir = Files.createDirectory(level1Dir.resolve("deep"));
        Path level2Js = Files.writeString(level2Dir.resolve("leaf.js"), "export default 1;");

        String dirUri = toFileUri(tempDir);

        // Single regular file returns that file
        assertEquals(List.of(toFileUri(rootJs)),
                plugin.discover(toFileUri(rootJs), 0, List.of(), List.of(".js")));

        // depth 0: direct children of the directory matching extensions (case-insensitive + extensionless "")
        List<String> depth0 = plugin.discover(dirUri, 0, List.of("ignored.example.com"), List.of(".js", ""));
        assertEquals(
                Set.of(toFileUri(rootJs), toFileUri(rootUpperJs), toFileUri(rootNoExt)),
                Set.copyOf(depth0)
        );

        // depth 1: includes sub/mod.js but not sub/deep/leaf.js
        List<String> depth1 = plugin.discover(dirUri, 1, List.of(), List.of(".js"));
        assertEquals(
                Set.of(toFileUri(rootJs), toFileUri(rootUpperJs), toFileUri(level1Js)),
                Set.copyOf(depth1)
        );

        // depth 2: includes sub/deep/leaf.js
        List<String> depth2 = plugin.discover(dirUri, 2, List.of(), List.of(".js"));
        assertEquals(
                Set.of(toFileUri(rootJs), toFileUri(rootUpperJs), toFileUri(level1Js), toFileUri(level2Js)),
                Set.copyOf(depth2)
        );

        // Empty extensions list returns all files at that depth
        List<String> allAtDepth0 = plugin.discover(dirUri, 0, List.of(), List.of());
        assertEquals(4, allAtDepth0.size());
    }

    @Test
    void discoverReturnsEmptyForMissingPath(@TempDir Path tempDir) throws IOException {
        List<String> found = plugin.discover(toFileUri(tempDir.resolve("does-not-exist")), 1, List.of(), List.of());
        assertTrue(found.isEmpty());
    }

    private static String toFileUri(Path path) {
        return "file://" + path.toAbsolutePath().normalize().toString().replace("\\", "/");
    }
}
