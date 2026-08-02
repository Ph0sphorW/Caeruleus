package org.icarus.caeruleus.asn;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class PrefixTableTest {

    @TempDir
    Path tempDir;

    private static final String JSONL = """
            {"CIDR":"1.2.3.0/24","ASN":13335,"Hits":100}
            {"CIDR":"1.2.0.0/16","ASN":9999,"Hits":50}
            {"CIDR":"10.0.0.0/8","ASN":64512,"Hits":1}
            {"CIDR":"2001:db8::/32","ASN":64513,"Hits":10}
            {"CIDR":"2001:db8:1::/48","ASN":64514,"Hits":8}
            {"cidr":"5.6.7.0/24","asn":3333,"hits":77}
            {"cidr":"broken-line-without-cidr","asn":1,"hits":1}
            """;

    private PrefixTable loadSample() throws IOException {
        Path file = tempDir.resolve("table.jsonl");
        Files.writeString(file, JSONL, StandardCharsets.UTF_8);
        return PrefixTable.fromJsonl(file);
    }

    private static InetAddress ip(String addr) {
        try {
            return InetAddress.getByName(addr);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void longestPrefixMatchWins() throws IOException {
        PrefixTable table = loadSample();
        // /24 子前缀覆盖 /16 父前缀
        AsnInfo hit = table.lookup(ip("1.2.3.5"));
        assertEquals(13335, hit.asn());
        assertEquals(100, hit.hits());
        // /16 范围内但 /24 之外 → 命中父前缀
        assertEquals(9999, table.lookup(ip("1.2.200.5")).asn());
    }

    @Test
    void v6LongestPrefixMatchWins() throws IOException {
        PrefixTable table = loadSample();
        assertEquals(64514, table.lookup(ip("2001:db8:1::1")).asn());
        assertEquals(64513, table.lookup(ip("2001:db8:2::1")).asn());
    }

    @Test
    void unmatchedAndBrokenLines() throws IOException {
        PrefixTable table = loadSample();
        assertNull(table.lookup(ip("8.8.8.8")));
        assertNull(table.lookup(ip("2001:4860::1")));
    }

    @Test
    void caseInsensitiveFieldFallback() throws IOException {
        PrefixTable table = loadSample();
        // 该行使用小写字段名，应被大小写容错逻辑正确解析
        AsnInfo hit = table.lookup(ip("5.6.7.8"));
        assertEquals(3333, hit.asn());
        assertEquals(77, hit.hits());
    }

    @Test
    void cacheRoundTrip() throws IOException {
        PrefixTable original = loadSample();
        Path cache = tempDir.resolve("table.bin");
        original.writeCache(cache);
        PrefixTable reloaded = PrefixTable.loadCache(cache);
        assertEquals(original.size(), reloaded.size());
        assertEquals(original.generatedAt(), reloaded.generatedAt());
        assertEquals(13335, reloaded.lookup(ip("1.2.3.5")).asn());
        assertEquals(64514, reloaded.lookup(ip("2001:db8:1::1")).asn());
        assertNull(reloaded.lookup(ip("8.8.8.8")));
    }
}
