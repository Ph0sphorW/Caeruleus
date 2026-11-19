package org.icarus.caeruleus;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CaeruleusConfigTest {

    @TempDir
    Path tempDir;

    @Test
    void writesDefaultsWhenMissing() throws Exception {
        CaeruleusConfig config = CaeruleusConfig.load(tempDir);
        assertTrue(Files.exists(tempDir.resolve(CaeruleusConfig.FILE_NAME)));
        assertTrue(config.update());
        assertTrue(config.strictMode());
        assertEquals(java.util.List.of("probe", "scan"), config.filters());
        assertTrue(config.whitelistedAsns().isEmpty());
    }

    @Test
    void roundTripPreservesValues() throws Exception {
        Path file = tempDir.resolve(CaeruleusConfig.FILE_NAME);
        Files.writeString(file, """
                update: false
                strict-mode:
                  enabled: false
                  filters:
                    - "hack"
                    - "bot"
                whitelisted-asns:
                  - 13335
                  - 15169
                """);

        CaeruleusConfig config = CaeruleusConfig.load(tempDir);
        assertFalse(config.update());
        assertFalse(config.strictMode());
        assertEquals(java.util.List.of("hack", "bot"), config.filters());
        assertEquals(java.util.List.of(13335, 15169), config.whitelistedAsns());
    }

    @Test
    void missingKeysFallBackToDefaults() throws Exception {
        Files.writeString(tempDir.resolve(CaeruleusConfig.FILE_NAME), "update: false\n");

        CaeruleusConfig config = CaeruleusConfig.load(tempDir);
        assertFalse(config.update());
        assertTrue(config.strictMode());
        assertEquals(java.util.List.of("probe", "scan"), config.filters());
        assertTrue(config.whitelistedAsns().isEmpty());
        // 旧配置文件缺 suspicious-threshold 时不能退化成 0（0 会把全网当可疑）
        assertEquals(3, config.suspiciousThreshold());
    }
}
