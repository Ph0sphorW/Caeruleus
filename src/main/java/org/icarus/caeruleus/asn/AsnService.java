package org.icarus.caeruleus.asn;

import org.jetbrains.annotations.Nullable;
import org.slf4j.Logger;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

public final class AsnService {

    /**
     * 赞颂万 ASN 之神 bgp.tools
     */
    private static final URI TABLE_URL = URI.create("https://bgp.tools/table.jsonl");
    private static final String CACHE_FILE = "table.bin";
    private static final String DOWNLOAD_FILE = "table.jsonl";

    /**
     * STE老师我喜欢你
     */
    private static final URI TYPE_CSV_URL = URI.create(
            "https://raw.githubusercontent.com/Steve0807/NeverBecomeYourDownstream/main/csv_plain/all.csv");
    private static final String TYPE_CACHE_FILE = "asn_types.bin";
    private static final String TYPE_DOWNLOAD_FILE = "asn_types.csv";

    private static final Duration MAX_AGE = Duration.ofDays(7);
    private static final long CHECK_INTERVAL_HOURS = 24;
    private static final String USER_AGENT = "caeruleus/1.0.0 (asn-table; contact: server admin)";

    private static final String TABLE_UNSET_INFO = "ASN table not loaded and auto-update is disabled; use /caeruleus update to fetch it manually";

    /**
     * 单次更新任务的最大下载尝试次数，RST 时自动重试
     */
    private static final int MAX_DOWNLOAD_ATTEMPTS = 3;
    /**
     * 重试之间的等待时间
     */
    private static final long RETRY_DELAY_MS = 2_000;

    private final Logger logger;
    private final Path dataDir;
    private final HttpClient httpClient = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NORMAL)
            .connectTimeout(Duration.ofSeconds(15))
            .build();
    private final ScheduledExecutorService scheduler =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "caeruleus-asn");
                t.setDaemon(true);
                return t;
            });
    private final AtomicBoolean updating = new AtomicBoolean(false);

    /**
     * 我要狠狠的 volatile😋
     */
    private volatile boolean autoUpdate;
    private volatile ScheduledFuture<?> scheduledTask;
    private volatile PrefixTable table;
    private volatile AsnTypeTable typeTable;

    public AsnService(Logger logger, Path dataDir, boolean autoUpdate) {
        this.logger = logger;
        this.dataDir = dataDir;
        this.autoUpdate = autoUpdate;
    }

    /**
     * 加载缓存，自动更新开启时调度定期检查并处理缺失
     */
    public void start() {
        ensureDataDir();
        Path cache = dataDir.resolve(CACHE_FILE);
        Path raw = dataDir.resolve(DOWNLOAD_FILE);

        // 照顾到 bgp.tools 的破烂网速，你可以先下载.jsonl然后扔数据文件夹下面
        // 直接解析生成 bin 缓存并删除源文件，免去重新下载
        if (Files.exists(raw)) {
            consumeExistingRaw(raw, cache);
        }
        if (table == null && Files.exists(cache)) {
            try {
                table = PrefixTable.loadCache(cache);
                logger.info("Loaded ASN cache: {} prefixes, generated {}",
                        table.size(), Instant.ofEpochMilli(table.generatedAt()));
            } catch (IOException e) {
                logger.warn("Failed to load ASN cache, will re-download", e);
            }
        }
        applyAutoUpdate();
        if (!autoUpdate && table == null) {
            logger.warn(TABLE_UNSET_INFO);
        }

        // 同样，你如果受不了 gh 的破烂连接，也会先读一次数据文件夹
        Path typeCache = dataDir.resolve(TYPE_CACHE_FILE);
        Path typeRaw = dataDir.resolve(TYPE_DOWNLOAD_FILE);
        if (Files.exists(typeRaw)) {
            consumeExistingTypeCsv(typeRaw, typeCache);
        }
        if (typeTable == null && Files.exists(typeCache)) {
            try {
                typeTable = AsnTypeTable.loadCache(typeCache);
                logger.info("Loaded ASN type cache: {} entries", typeTable.size());
            } catch (IOException e) {
                logger.warn("Failed to load ASN type cache, will re-download", e);
            }
        }
        if (typeTable == null && autoUpdate) {
            triggerTypeUpdate();
        }
    }

    /**
     * 使❤用已经存在的 asn_types.csv
     */
    private void consumeExistingTypeCsv(Path raw, Path cache) {
        AsnTypeTable parsed;
        try {
            parsed = AsnTypeTable.fromCsv(raw);
        } catch (IOException e) {
            logger.warn("Failed to parse existing {}, deleting it", raw, e);
            deleteQuietly(raw);
            return;
        }
        if (parsed.size() == 0) {
            logger.warn("Existing {} is empty/corrupt, deleting it", raw);
            deleteQuietly(raw);
            return;
        }
        try {
            parsed.writeCache(cache);
        } catch (IOException e) {
            logger.warn("Failed to write cache from {}, keeping {} for retry", raw, raw, e);
            return;
        }
        typeTable = parsed;
        logger.info("Loaded ASN types from existing file: {} entries", parsed.size());
        deleteQuietly(raw);
    }

    /**
     * 后台下载 ASN 分类表（失败不致命，降级为仅 hits 判定）。
     */
    public void triggerTypeUpdate() {
        scheduler.execute(() -> {
            try {
                AsnTypeTable parsed = fetchTypeTable();
                typeTable = parsed;
                logger.info("ASN types updated: {} entries", parsed.size());
            } catch (Exception e) {
                logger.warn("ASN types update failed (type-based filtering disabled)", e);
            }
        });
    }

    /**
     * 标记某人户籍
     * @param asn 要标记的asn
     * @param category 户籍
     * @param overwrite 是否覆写此人原有户籍
     * @return 标记结果
     */
    public synchronized MarkResult mark(int asn, AsnCategory category, boolean overwrite) {
        AsnTypeTable current = typeTable == null ? AsnTypeTable.empty() : typeTable;
        AsnCategory existing = current.categoryOf(asn);
        if (existing != null && !overwrite) {
            return new MarkResult(false, existing);
        }
        AsnTypeTable updated = current.copy();
        AsnCategory previous = updated.put(asn, category);
        typeTable = updated;
        try {
            updated.writeCache(dataDir.resolve(TYPE_CACHE_FILE));
        } catch (IOException e) {
            logger.warn("Failed to persist ASN type cache after mark", e);
        }
        return new MarkResult(true, previous);
    }

    private AsnTypeTable fetchTypeTable() throws IOException, InterruptedException {
        Files.createDirectories(dataDir);
        Path raw = dataDir.resolve(TYPE_DOWNLOAD_FILE);
        try {
            downloadWithRetry(TYPE_CSV_URL, raw);
            AsnTypeTable parsed = AsnTypeTable.fromCsv(raw);
            parsed.writeCache(dataDir.resolve(TYPE_CACHE_FILE));
            return parsed;
        } finally {
            Files.deleteIfExists(raw);
        }
    }

    /**
     * 运行时动态切换是否自动更新
     */
    public synchronized void setAutoUpdate(boolean enabled) {
        if (autoUpdate == enabled) {
            return;
        }
        autoUpdate = enabled;
        applyAutoUpdate();
        if (!autoUpdate && table == null) {
            logger.warn(TABLE_UNSET_INFO);
        }
    }

    /**
     * 根据当前 autoUpdate 开关应用调度状态
     */
    private synchronized void applyAutoUpdate() {
        if (autoUpdate) {
            if (scheduledTask == null) {
                Path cache = dataDir.resolve(CACHE_FILE);
                if (table == null || isStale(cache)) {
                    triggerUpdate();
                }
                scheduledTask = scheduler.scheduleAtFixedRate(
                        this::checkUpdate, CHECK_INTERVAL_HOURS, CHECK_INTERVAL_HOURS, TimeUnit.HOURS);
            }
        } else if (scheduledTask != null) {
            scheduledTask.cancel(false);
            scheduledTask = null;
        }
    }

    /**
     * 使用已有的 table.jsonl
     */
    private void consumeExistingRaw(Path raw, Path cache) {
        PrefixTable parsed;
        try {
            parsed = PrefixTable.fromJsonl(raw);
        } catch (IOException e) {
            logger.warn("Failed to parse existing {}, deleting it", raw, e);
            deleteQuietly(raw);
            return;
        }
        if (parsed.size() == 0) {
            logger.warn("Existing {} is empty/corrupt, deleting it", raw);
            deleteQuietly(raw);
            return;
        }
        try {
            parsed.writeCache(cache);
        } catch (IOException e) {
            logger.warn("Failed to write cache from {}, keeping {} for retry", raw, raw, e);
            return;
        }
        table = parsed;
        logger.info("Loaded ASN table from existing file: {} prefixes", parsed.size());
        deleteQuietly(raw);
    }

    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            // 我会一直尝试到你受不了那个带宽为止。
        }
    }

    private void ensureDataDir() {
        try {
            Files.createDirectories(dataDir);
        } catch (IOException e) {
            logger.warn("Failed to create data directory {}", dataDir, e);
        }
    }

    public void shutdown() {
        scheduler.shutdownNow();
    }

    /**
     * 查询 IP 对应的 ASN。户口可能为空
     */
    public @Nullable AsnInfo lookup(InetAddress ip) {
        PrefixTable current = table;
        return current == null ? null : current.lookup(ip);
    }

    /**
     * 当前 ASN 分类表，可能为棍母。
     */
    public @Nullable AsnTypeTable typeTable() {
        return typeTable;
    }

    /**
     * 手动触发一次更新
     */
    public void triggerUpdate() {
        if (!updating.compareAndSet(false, true)) {
            return;
        }
        scheduler.execute(() -> {
            try {
                PrefixTable parsed = fetchAndParse();
                parsed.writeCache(dataDir.resolve(CACHE_FILE));
                table = parsed;
                logger.info("ASN table updated: {} prefixes", parsed.size());
            } catch (Exception e) {
                logger.warn("ASN table update failed", e);
            } finally {
                updating.set(false);
            }
        });
    }

    /**
     * 当前 ASN 表状态描述
     */
    public String status() {
        PrefixTable current = table;
        if (current == null) {
            return "ASN table not loaded yet.";
        }
        return "ASN table: " + current.size() + " prefixes, generated "
                + Instant.ofEpochMilli(current.generatedAt());
    }

    private void checkUpdate() {
        Path cache = dataDir.resolve(CACHE_FILE);
        if (isStale(cache)) {
            triggerUpdate();
        }
    }

    private boolean isStale(Path cache) {
        try {
            return Files.getLastModifiedTime(cache).toInstant().isBefore(Instant.now().minus(MAX_AGE));
        } catch (IOException e) {
            return true;
        }
    }

    /**
     * 下载路由表原始文件并解析
     * <p>
     * 下载过程带断点续传与自动重试
     * 其实虽然但是，bgp.tools不支持断点续传，这个功能有一半没用
     * 但是以防万一未来我做了 maxmind 支持呢
     */
    private PrefixTable fetchAndParse() throws IOException, InterruptedException {
        Files.createDirectories(dataDir);
        Path raw = dataDir.resolve(DOWNLOAD_FILE);
        try {
            downloadWithRetry(TABLE_URL, raw);
            return PrefixTable.fromJsonl(raw);
        } finally {
            Files.deleteIfExists(raw);
        }
    }

    /**
     * 坚持与努力。
     */
    private void downloadWithRetry(URI url, Path raw) throws IOException, InterruptedException {
        long downloaded = 0;
        if (Files.exists(raw)) {
            downloaded = Files.size(raw);
            if (downloaded > 0) {
                logger.info("Found partial download ({} bytes), attempting to resume", downloaded);
            }
        }
        // 哦先生，但是这里其实是为了捋顺逻辑才这么写的
        for (int attempt = 1; attempt <= MAX_DOWNLOAD_ATTEMPTS; attempt++) {
            DownloadResult result;
            try {
                result = downloadOnce(url, raw, downloaded);
            } catch (IOException e) {
                if (attempt == MAX_DOWNLOAD_ATTEMPTS) {
                    throw new IOException("Download failed after " + attempt + " attempts ("
                            + downloaded + " bytes saved), last error: " + e.getMessage(), e);
                }
                logger.warn("Download attempt {}/{} interrupted ({} bytes saved): {}",
                        attempt, MAX_DOWNLOAD_ATTEMPTS, downloaded, e.getMessage());
                Thread.sleep(RETRY_DELAY_MS);
                continue;
            }
            downloaded = result.written();
            if (result.total() < 0 || downloaded >= result.total()) {
                return;
            }
            if (attempt == MAX_DOWNLOAD_ATTEMPTS) {
                throw new IOException("Download incomplete: got " + downloaded
                        + " of " + result.total() + " bytes after " + attempt + " attempts");
            }
            logger.warn("Download incomplete ({} of {} bytes), resuming", downloaded, result.total());
            Thread.sleep(RETRY_DELAY_MS);
        }
    }

    /**
     * 我要开始下载了
     *
     * @param url        文件URI
     * @param target     要弄在哪里呢❤
     * @param resumeFrom 中断点
     * @return 下载结果，一个文件
     * @throws IOException          下载失败了呢亲亲
     * @throws InterruptedException 下载被打断了呢亲亲
     */
    private DownloadResult downloadOnce(URI url, Path target, long resumeFrom) throws IOException, InterruptedException {
        HttpRequest.Builder requestBuilder = HttpRequest.newBuilder(url)
                .timeout(Duration.ofMinutes(10))
                .header("User-Agent", USER_AGENT)
                .GET();
        if (resumeFrom > 0) {
            requestBuilder.header("Range", "bytes=" + resumeFrom + "-");
        }
        HttpResponse<InputStream> response =
                httpClient.send(requestBuilder.build(), HttpResponse.BodyHandlers.ofInputStream());

        try (InputStream body = response.body()) {
            int status = response.statusCode();
            if (resumeFrom > 0 && status == 200) {
                logger.info("Server ignored Range request, restarting download from scratch");
                resumeFrom = 0;
            } else if (status != 200 && status != 206) {
                throw new IOException("Download failed with HTTP " + status);
            }

            long total = totalBytes(response, status);
            long written = resumeFrom;
            StandardOpenOption[] options = resumeFrom > 0
                    ? new StandardOpenOption[]{
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND}
                    : new StandardOpenOption[]{
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING};
            try (OutputStream out = Files.newOutputStream(target, options)) {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = body.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    written += n;
                }
            }
            return new DownloadResult(written, total);
        }
    }

    /**
     * 解析期望总大小。206 Content-Range 尾部，200 Content-Length，未知 -1
     */
    private static long totalBytes(HttpResponse<?> response, int status) {
        if (status == 206) {
            return response.headers().firstValue("Content-Range")
                    .map(AsnService::parseContentRangeTotal)
                    .orElse(-1L);
        }
        return response.headers().firstValueAsLong("Content-Length").orElse(-1L);
    }

    /**
     * 返回下载文件大小总量
     *
     * @param contentRange bytes 起-止/总量；然而实际上bgp.tools根本不会回显总量😡
     * @return bytes 总量，同上
     */
    private static long parseContentRangeTotal(String contentRange) {
        try {
            int slash = contentRange.lastIndexOf('/');
            return slash >= 0 ? Long.parseLong(contentRange.substring(slash + 1)) : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * 一次下载尝试的结果
     */
    private record DownloadResult(long written, long total) {
    }

    /**
     * 标定成分的结果
     */
    public record MarkResult(boolean success, @Nullable AsnCategory previous) {
    }
}
