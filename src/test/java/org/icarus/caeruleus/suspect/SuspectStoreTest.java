package org.icarus.caeruleus.suspect;

import org.icarus.caeruleus.suspect.SuspectStore.Entry;
import org.icarus.caeruleus.suspect.SuspectStore.Type;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SuspectStoreTest {

    private static final org.slf4j.Logger LOGGER = LoggerFactory.getLogger(SuspectStoreTest.class);

    /**
     * 等待一小会儿，保证 currentTimeMillis 能拉开，lastSeen 的先后顺序才可信
     */
    private static final long TIME_STEP_MS = 20;

    @TempDir
    Path tempDir;

    private SuspectStore store;

    @AfterEach
    void tearDown() {
        if (store != null) {
            store.close();
        }
    }

    private SuspectStore open() {
        store = new SuspectStore(LOGGER, tempDir);
        return store;
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError("interrupted while waiting", e);
        }
    }

    private static Entry onlyEntry(SuspectStore store) {
        List<Entry> page = store.page(1, 10);
        assertEquals(1, page.size());
        return page.get(0);
    }

    private static Entry entryOfKind(SuspectStore store, Type type) {
        return store.page(1, 100).stream()
                .filter(entry -> entry.type() == type)
                .findFirst()
                .orElseThrow(() -> new AssertionError("no " + type + " entry in page"));
    }

    @Test
    void recordThenLookupAndPage() {
        SuspectStore s = open();
        s.recordIp("203.0.113.7", "Steve", "asn:13335(T1) hits:999");

        assertTrue(s.isIpBlacklisted("203.0.113.7"));
        assertFalse(s.isIpBlacklisted("203.0.113.8"));
        assertFalse(s.isNameBlacklisted("Steve"));
        assertEquals(1, s.size());

        Entry entry = onlyEntry(s);
        assertEquals(Type.IP, entry.type());
        assertEquals("203.0.113.7", entry.key());
        assertEquals(1, entry.hits());
        assertEquals("asn:13335(T1) hits:999", entry.reason());
        assertEquals("Steve", entry.username());
        assertEquals(entry.firstSeen(), entry.lastSeen());
    }

    @Test
    void touchIncrementsHitsAndRefreshesLastSeen() {
        SuspectStore s = open();
        s.recordIp("198.51.100.1", "Alice", "asn:64500");
        Entry before = onlyEntry(s);

        sleep(TIME_STEP_MS);
        s.touchIp("198.51.100.1");
        Entry after = onlyEntry(s);

        assertEquals(2, after.hits());
        assertTrue(after.lastSeen() >= before.lastSeen());
        assertEquals(before.firstSeen(), after.firstSeen());
        assertEquals("asn:64500", after.reason());
        assertEquals("Alice", after.username());
    }

    @Test
    void touchNonExistingIpIsIgnored() {
        SuspectStore s = open();
        s.recordIp("198.51.100.2", null, "asn:64500");
        int sizeBefore = s.size();

        s.touchIp("198.51.100.99");

        assertEquals(sizeBefore, s.size());
        assertFalse(s.isIpBlacklisted("198.51.100.99"));
    }

    @Test
    void recordSameIpTwiceUpdatesSingleEntry() {
        SuspectStore s = open();
        s.recordIp("192.0.2.5", "Alice", "asn:1 hits:5");
        s.recordIp("192.0.2.5", "Bob", "asn:2 hits:6");

        assertEquals(1, s.size());
        Entry entry = onlyEntry(s);
        assertEquals(2, entry.hits());
        // 首个原因信息量最大，后续不再覆盖
        assertEquals("asn:1 hits:5", entry.reason());
        // 新账号名要补上
        assertEquals("Bob", entry.username());
    }

    @Test
    void persistenceRoundTrip() throws IOException {
        SuspectStore first = open();
        first.recordIp("203.0.113.9", "Eve", "asn:9009");
        first.recordIp("203.0.113.9", "Eve", "asn:9009");
        first.recordName("ScannerBot", "203.0.113.9", "name-filter");
        first.close();

        Path file = tempDir.resolve(SuspectStore.FILE_NAME);
        assertTrue(Files.exists(file));
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        assertFalse(lines.isEmpty());
        assertTrue(lines.get(0).startsWith("# caeruleus suspects"));

        store = new SuspectStore(LOGGER, tempDir);
        assertTrue(store.isIpBlacklisted("203.0.113.9"));
        assertTrue(store.isNameBlacklisted("ScannerBot"));
        assertEquals(2, store.size());

        Entry ip = entryOfKind(store, Type.IP);
        assertEquals(2, ip.hits());
        assertEquals("asn:9009", ip.reason());
        assertEquals("Eve", ip.username());
    }

    @Test
    void unblockRemovesRecords() {
        SuspectStore s = open();
        s.recordIp("192.0.2.10", null, "asn:1");
        s.recordName("Sc4nner", null, "name-filter");
        assertEquals(2, s.size());

        assertTrue(s.unblock("192.0.2.10"));
        assertFalse(s.isIpBlacklisted("192.0.2.10"));
        assertFalse(s.unblock("192.0.2.10"));

        assertTrue(s.unblock("Sc4nner"));
        assertFalse(s.isNameBlacklisted("Sc4nner"));

        assertFalse(s.unblock("never-seen"));
        assertEquals(0, s.size());
    }

    @Test
    void pageReturnsNewestFirstAndSlicesCorrectly() {
        SuspectStore s = open();
        s.recordIp("10.0.0.1", null, "asn:1");
        sleep(TIME_STEP_MS);
        s.recordIp("10.0.0.2", null, "asn:1");
        sleep(TIME_STEP_MS);
        s.recordIp("10.0.0.3", null, "asn:1");

        List<Entry> firstPage = s.page(1, 2);
        assertEquals(2, firstPage.size());
        assertEquals("10.0.0.3", firstPage.get(0).key());
        assertEquals("10.0.0.2", firstPage.get(1).key());

        List<Entry> secondPage = s.page(2, 2);
        assertEquals(1, secondPage.size());
        assertEquals("10.0.0.1", secondPage.get(0).key());

        assertTrue(s.page(3, 2).isEmpty());
        assertTrue(s.page(99, 2).isEmpty());
    }

    @Test
    void pageTreatsNonPositivePageAsFirstPage() {
        SuspectStore s = open();
        s.recordIp("10.0.0.11", null, "asn:1");
        s.recordIp("10.0.0.12", null, "asn:1");

        List<Entry> firstPage = s.page(1, 1);
        assertEquals(firstPage, s.page(0, 1));
        assertEquals(firstPage, s.page(-5, 1));
    }

    @Test
    void corruptedLinesAreSkipped() throws IOException {
        Path file = tempDir.resolve(SuspectStore.FILE_NAME);
        String content = """
                # caeruleus suspects v1
                IP\t203.0.113.20\t3\t1000\t2000\tasn:64500\talice
                this-is-not-a-valid-line
                BOGUS\twhatever\t1\t1\t2\tx\t
                IP\thalf-broken\tNaN\t1\t2\treason
                IP\t\t1\t1\t2\treason\t
                IP\t203.0.113.21\tnot-a-number\t1000\t2000\tasn:64501\t
                NAME\tSc4nner\t1\t1500\t2500\tname-filter\t203.0.113.20
                """;
        Files.writeString(file, content, StandardCharsets.UTF_8);

        store = new SuspectStore(LOGGER, tempDir);

        assertEquals(2, store.size());
        assertTrue(store.isIpBlacklisted("203.0.113.20"));
        assertTrue(store.isNameBlacklisted("Sc4nner"));
        assertFalse(store.isIpBlacklisted("half-broken"));

        Entry ip = entryOfKind(store, Type.IP);
        assertEquals(3, ip.hits());
        assertEquals(1000L, ip.firstSeen());
        assertEquals(2000L, ip.lastSeen());
        assertEquals("asn:64500", ip.reason());
        assertEquals("alice", ip.username());
    }

    @Test
    void ipAndNameRecordsBothAppearInPage() {
        SuspectStore s = open();
        s.recordIp("198.51.100.5", "Dave", "asn:1234");
        s.recordName("DaveBot", "198.51.100.5", "name-filter");

        assertEquals(2, s.size());
        List<Entry> page = s.page(1, 10);
        assertEquals(2, page.size());
        assertTrue(page.stream().anyMatch(e -> e.type() == Type.IP && e.key().equals("198.51.100.5")));
        assertTrue(page.stream().anyMatch(e -> e.type() == Type.NAME && e.key().equals("DaveBot")));
    }

    @Test
    void tabsAndNewlinesCannotCorruptFileFormat() throws IOException {
        SuspectStore s = open();
        s.recordIp("203.0.113.30", "bad\tuser", "asn:1\thits:2");
        s.flush();
        s.close();

        Path file = tempDir.resolve(SuspectStore.FILE_NAME);
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        assertEquals(2, lines.size());
        String[] fields = lines.get(1).split("\t", -1);
        assertEquals(7, fields.length);
        assertEquals("asn:1 hits:2", fields[5]);
        assertEquals("bad user", fields[6]);

        store = new SuspectStore(LOGGER, tempDir);
        Entry reloaded = onlyEntry(store);
        assertEquals("asn:1 hits:2", reloaded.reason());
        assertEquals("bad user", reloaded.username());
    }

    @Test
    void hardCapEvictsOldestRecord() {
        SuspectStore s = open();
        int total = 20_001;
        for (int i = 0; i < total; i++) {
            // 生成 20k+ 个互不相同的 IP
            s.recordIp("10.1." + (i / 250) + "." + (i % 250), null, "asn:1");
        }
        assertEquals(20_000, s.size());
        assertNotNull(onlyEntryOfAnyPage(s));
    }

    /**
     * 回归测试：定时落盘线程与显式 flush 可能同时写盘，串行化后文件必须始终是合法 TSV
     */
    @Test
    void concurrentRecordAndFlushKeepsFileReadable() throws IOException, InterruptedException {
        SuspectStore s = open();
        int writers = 6;
        int perWriter = 300;
        CountDownLatch start = new CountDownLatch(1);
        List<Thread> workers = new ArrayList<>();
        for (int w = 0; w < writers; w++) {
            int id = w;
            Thread worker = new Thread(() -> {
                await(start);
                for (int i = 0; i < perWriter; i++) {
                    s.recordIp("10.9." + id + "." + i, "user" + id, "asn:1");
                }
            }, "suspect-writer-" + w);
            workers.add(worker);
        }
        Thread flusher = new Thread(() -> {
            await(start);
            for (int i = 0; i < 60; i++) {
                s.flush();
                Thread.yield();
            }
        }, "suspect-flusher");
        workers.add(flusher);

        workers.forEach(Thread::start);
        start.countDown();
        for (Thread worker : workers) {
            worker.join(10_000);
            assertFalse(worker.isAlive(), "worker did not finish: " + worker.getName());
        }
        s.close();

        store = new SuspectStore(LOGGER, tempDir);
        assertEquals(writers * perWriter, store.size());
        assertTrue(store.isIpBlacklisted("10.9.0.0"));

        List<String> lines = Files.readAllLines(tempDir.resolve(SuspectStore.FILE_NAME), StandardCharsets.UTF_8);
        for (String line : lines) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            assertEquals(7, line.split("\t", -1).length, "corrupt TSV line: " + line);
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static Entry onlyEntryOfAnyPage(SuspectStore store) {
        List<Entry> page = store.page(1, 1);
        assertEquals(1, page.size());
        return page.get(0);
    }
}
