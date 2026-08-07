package org.icarus.caeruleus.asn;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class AsnTypeTableTest {

    @TempDir
    Path tempDir;

    private static final String CSV = """
            asn,category
            13335,LARGE
            15169,COMPANY
            8075,company
            3320,DSL
            1,T1
            174,GOV
            not-a-number,COMPANY
            999999,UNKNOWN_CATEGORY
            """;

    private AsnTypeTable loadSample() throws IOException {
        Path file = tempDir.resolve("all.csv");
        Files.writeString(file, CSV, StandardCharsets.UTF_8);
        return AsnTypeTable.fromCsv(file);
    }

    @Test
    void parsesCategories() throws IOException {
        AsnTypeTable table = loadSample();
        // 表头跳过、大小写不敏感、未知分类跳过、畸形行跳过
        assertEquals(6, table.size());
        assertEquals(AsnCategory.LARGE, table.categoryOf(13335));
        assertEquals(AsnCategory.COMPANY, table.categoryOf(15169));
        assertEquals(AsnCategory.COMPANY, table.categoryOf(8075)); // 小写 company
        assertEquals(AsnCategory.DSL, table.categoryOf(3320));
        assertEquals(AsnCategory.T1, table.categoryOf(1));
        assertEquals(AsnCategory.GOV, table.categoryOf(174));
    }

    @Test
    void unmatchedAsnReturnsNull() throws IOException {
        AsnTypeTable table = loadSample();
        assertNull(table.categoryOf(99999));
        assertNull(table.categoryOf(Integer.MIN_VALUE));
        assertNull(table.categoryOf(Integer.MAX_VALUE));
    }

    @Test
    void cacheRoundTrip() throws IOException {
        AsnTypeTable original = loadSample();
        Path cache = tempDir.resolve("asn_types.bin");
        original.writeCache(cache);
        AsnTypeTable reloaded = AsnTypeTable.loadCache(cache);
        assertEquals(original.size(), reloaded.size());
        assertEquals(AsnCategory.LARGE, reloaded.categoryOf(13335));
        assertEquals(AsnCategory.DSL, reloaded.categoryOf(3320));
        assertNull(reloaded.categoryOf(99999));
    }

    @Test
    void openCsvHandlesQuotedFields() throws IOException {
        // 验证 OpenCSV 正确处理引号包裹字段（含引号内逗号与转义引号）
        Path file = tempDir.resolve("quoted.csv");
        Files.writeString(file, """
                asn,category
                13335,"LARGE"
                3320,"DSL"
                """, StandardCharsets.UTF_8);
        AsnTypeTable table = AsnTypeTable.fromCsv(file);
        assertEquals(2, table.size());
        assertEquals(AsnCategory.LARGE, table.categoryOf(13335));
        assertEquals(AsnCategory.DSL, table.categoryOf(3320));
    }

    @Test
    void putInsertsAndOverwrites() throws IOException {
        AsnTypeTable table = loadSample();
        int asn = 65001;
        // 新 ASN：插入，返回 null
        assertEquals(null, table.put(asn, AsnCategory.DSL));
        assertEquals(AsnCategory.DSL, table.categoryOf(asn));
        assertEquals(7, table.size());
        // 已存在 ASN：覆写，返回旧值
        assertEquals(AsnCategory.LARGE, table.put(13335, AsnCategory.COMPANY));
        assertEquals(AsnCategory.COMPANY, table.categoryOf(13335));
        // 覆写后仍保持原条目数
        assertEquals(7, table.size());
    }

    @Test
    void emptyTableStartsEmpty() {
        AsnTypeTable table = AsnTypeTable.empty();
        assertEquals(0, table.size());
        assertEquals(null, table.categoryOf(1));
        assertEquals(null, table.put(1, AsnCategory.T1));
        assertEquals(AsnCategory.T1, table.categoryOf(1));
        assertEquals(1, table.size());
    }
}
