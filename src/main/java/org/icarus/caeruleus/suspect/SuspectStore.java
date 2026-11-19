package org.icarus.caeruleus.suspect;

import org.jetbrains.annotations.Nullable;
import org.slf4j.Logger;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public final class SuspectStore implements AutoCloseable {
    public static final String FILE_NAME = "suspects.tsv";
    private static final String HEADER = "# caeruleus suspects v1";
    private static final String SEPARATOR = "\t";
    /**
     * kind key hits firstSeen lastSeen reason，共计 6 个必填字段
     * username 可选
     */
    private static final int MIN_FIELDS = 6;
    private static final int FIELD_COUNT = 7;
    private static final String EMPTY = "";

    private static final int MAX_RECORDS_PER_KIND = 20_000;
    private static final long FLUSH_INTERVAL_SECONDS = 10;
    private static final Comparator<Entry> BY_LAST_SEEN_DESC =
            Comparator.comparingLong(Entry::lastSeen).reversed()
                    .thenComparing(Entry::key)
                    .thenComparing(Entry::type);

    /**
     * 记录类型
     */
    public enum Type {
        IP,
        NAME
    }

    /**
     * 可疑记录
     */
    public record Entry(Type type, String key, int hits, long firstSeen, long lastSeen,
                        String reason, @Nullable String username) {
    }

    private final Logger logger;
    private final Path dataDir;
    private final Path file;
    /**
     * 索引分离查询
     */
    private final ConcurrentHashMap<String, Entry> ipEntries = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Entry> nameEntries = new ConcurrentHashMap<>();
    private final ScheduledExecutorService scheduler;
    private final Object flushLock = new Object();
    private volatile boolean dirty;

    public SuspectStore(Logger logger, Path dataDir) {
        this.logger = logger;
        this.dataDir = dataDir;
        this.file = dataDir.resolve(FILE_NAME);
        load();
        this.scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "caeruleus-suspects");
            thread.setDaemon(true);
            return thread;
        });
        scheduler.scheduleWithFixedDelay(this::flushQuietly,
                FLUSH_INTERVAL_SECONDS, FLUSH_INTERVAL_SECONDS, TimeUnit.SECONDS);
    }

    public boolean isIpBlacklisted(String ip) {
        return ip != null && ipEntries.containsKey(ip);
    }

    public boolean isNameBlacklisted(String name) {
        return name != null && nameEntries.containsKey(name);
    }

    public synchronized void recordIp(String ip, @Nullable String username, String reason) {
        if (ip == null || ip.isBlank()) {
            return;
        }
        long now = System.currentTimeMillis();
        Entry existing = ipEntries.get(ip);
        if (existing == null) {
            insertWithCap(ipEntries, new Entry(Type.IP,
                    ip,
                    1,
                    now,
                    now,
                    normalizeReason(reason),
                    username));
        } else {
            ipEntries.put(ip, new Entry(Type.IP,
                    ip,
                    nextHits(existing.hits()),
                    existing.firstSeen(),
                    now,
                    existing.reason(),
                    username != null ? username : existing.username()));
        }
        dirty = true;
    }

    public synchronized void recordName(String name, @Nullable String ip, String reason) {
        if (name == null || name.isBlank()) {
            return;
        }
        long now = System.currentTimeMillis();
        Entry existing = nameEntries.get(name);
        if (existing == null) {
            insertWithCap(nameEntries, new Entry(Type.NAME,
                    name,
                    1,
                    now,
                    now,
                    normalizeReason(reason),
                    ip));
        } else {
            nameEntries.put(name, new Entry(Type.NAME,
                    name,
                    nextHits(existing.hits()),
                    existing.firstSeen(),
                    now,
                    existing.reason(),
                    ip != null ? ip : existing.username()));
        }
        dirty = true;
    }

    public synchronized void touchIp(String ip) {
        if (ip == null) {
            return;
        }
        Entry existing = ipEntries.get(ip);
        if (existing == null) {
            return;
        }
        ipEntries.put(ip, new Entry(Type.IP, ip, nextHits(existing.hits()), existing.firstSeen(),
                System.currentTimeMillis(), existing.reason(), existing.username()));
        dirty = true;
    }

    public int size() {
        return ipEntries.size() + nameEntries.size();
    }

    public List<Entry> page(int page, int pageSize) {
        if (pageSize <= 0) {
            return List.of();
        }
        int effectivePage = Math.max(page, 1);
        List<Entry> all = new ArrayList<>(ipEntries.size() + nameEntries.size());
        all.addAll(ipEntries.values());
        all.addAll(nameEntries.values());
        all.sort(BY_LAST_SEEN_DESC);
        long from = (long) (effectivePage - 1) * pageSize;
        if (from >= all.size()) {
            return List.of();
        }
        int start = (int) from;
        int end = (int) Math.min((long) start + pageSize, all.size());
        return List.copyOf(all.subList(start, end));
    }

    public synchronized boolean unblock(String key) {
        if (key == null) {
            return false;
        }
        if (ipEntries.remove(key) != null) {
            dirty = true;
            return true;
        }
        if (nameEntries.remove(key) != null) {
            dirty = true;
            return true;
        }
        return false;
    }

    public void flush() {
        synchronized (flushLock) {
            List<Entry> snapshot;
            synchronized (this) {
                if (!dirty) {
                    return;
                }
                snapshot = new ArrayList<>(ipEntries.size() + nameEntries.size());
                snapshot.addAll(ipEntries.values());
                snapshot.addAll(nameEntries.values());
                dirty = false;
            }
            try {
                writeSnapshot(snapshot);
                logger.debug("Persisted {} suspect record(s) to {}", snapshot.size(), file);
            } catch (IOException | RuntimeException e) {
                synchronized (this) {
                    dirty = true;
                }
                logger.warn("Failed to persist suspect store to {}", file, e);
            }
        }
    }

    @Override
    public void close() {
        try {
            flush();
        } finally {
            scheduler.shutdownNow();
        }
    }

    private void flushQuietly() {
        try {
            flush();
        } catch (Exception e) {
            logger.warn("Periodic suspect store flush failed", e);
        }
    }

    private void load() {
        if (!Files.exists(file)) {
            logger.debug("No suspect store at {}, starting empty", file);
            return;
        }
        int loaded = 0;
        int skipped = 0;
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                try {
                    Entry entry = parseLine(line);
                    mapFor(entry.type()).put(entry.key(), entry);
                    loaded++;
                } catch (RuntimeException e) {
                    skipped++;
                    logger.debug("Skipping malformed suspect line: {}", line);
                }
            }
        } catch (IOException e) {
            logger.warn("Failed to load suspect store from {}, keeping whatever was parsed", file, e);
        }
        trimToCap(ipEntries);
        trimToCap(nameEntries);
        if (skipped > 0) {
            logger.warn("Skipped {} malformed line(s) while loading {}", skipped, file);
        }
        logger.info("Loaded {} suspect record(s) from {}", loaded, file);
    }

    private static Entry parseLine(String line) {
        String[] parts = line.split(SEPARATOR, -1);
        if (parts.length < MIN_FIELDS) {
            throw new IllegalArgumentException("expected at least " + MIN_FIELDS + " fields, got " + parts.length);
        }
        Type type = Type.valueOf(parts[0].trim());
        String key = parts[1];
        if (key.isEmpty()) {
            throw new IllegalArgumentException("empty key");
        }
        int hits = Math.max(1, Integer.parseInt(parts[2].trim()));
        long firstSeen = Long.parseLong(parts[3].trim());
        long lastSeen = Long.parseLong(parts[4].trim());
        String reason = parts[5];
        String username = parts.length >= FIELD_COUNT && !parts[6].isEmpty() ? parts[6] : null;
        return new Entry(type, key, hits, firstSeen, lastSeen, reason, username);
    }

    private ConcurrentHashMap<String, Entry> mapFor(Type type) {
        return type == Type.IP ? ipEntries : nameEntries;
    }

    private static void insertWithCap(ConcurrentHashMap<String, Entry> map, Entry entry) {
        if (map.size() >= MAX_RECORDS_PER_KIND) {
            for (String key : map.keySet()) {
                map.remove(key);
                break;
            }
        }
        map.put(entry.key(), entry);
    }

    private static void trimToCap(ConcurrentHashMap<String, Entry> map) {
        int overflow = map.size() - MAX_RECORDS_PER_KIND;
        if (overflow <= 0) {
            return;
        }
        List<Entry> oldestFirst = new ArrayList<>(map.values());
        oldestFirst.sort(Comparator.comparingLong(Entry::lastSeen));
        for (int i = 0; i < overflow; i++) {
            map.remove(oldestFirst.get(i).key());
        }
    }

    private void writeSnapshot(List<Entry> entries) throws IOException {
        Files.createDirectories(dataDir);
        Path tmp = dataDir.resolve(FILE_NAME + ".tmp");
        try (BufferedWriter writer = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE)) {
            writer.write(HEADER);
            writer.newLine();
            for (Entry entry : entries) {
                writer.write(formatLine(entry));
                writer.newLine();
            }
        }
        try {
            Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            Files.deleteIfExists(file);
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static String formatLine(Entry entry) {
        return entry.type().name()
                + SEPARATOR + sanitize(entry.key())
                + SEPARATOR + entry.hits()
                + SEPARATOR + entry.firstSeen()
                + SEPARATOR + entry.lastSeen()
                + SEPARATOR + sanitize(entry.reason())
                + SEPARATOR + (entry.username() == null ? EMPTY : sanitize(entry.username()));
    }

    private static String sanitize(String value) {
        return value.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ');
    }

    private static String normalizeReason(@Nullable String reason) {
        return reason == null ? EMPTY : reason;
    }

    private static int nextHits(int hits) {
        return hits == Integer.MAX_VALUE ? Integer.MAX_VALUE : hits + 1;
    }
}
