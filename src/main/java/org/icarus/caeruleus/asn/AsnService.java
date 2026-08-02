package org.icarus.caeruleus.asn;

import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import lombok.Setter;
import net.kyori.adventure.text.Component;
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
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * ASN 数据服务，负责路由表缓存的加载、后台更新（定时 + 手动）与查询
 * <p>
 * 数据来源为 bgp.tools {@code table.jsonl} BGP 快照，
 * 首次下载后解析为 {@link PrefixTable} 并序列化成本地二进制缓存；
 * 启动时优先加载缓存，过期（超过 {@link #MAX_AGE} 天）或缺失时后台重新拉取
 */
public final class AsnService {

    private static final URI TABLE_URL = URI.create("https://bgp.tools/table.jsonl");
    private static final String CACHE_FILE = "table.bin";
    private static final String DOWNLOAD_FILE = "table.jsonl";
    private static final Duration MAX_AGE = Duration.ofDays(7);
    private static final long CHECK_INTERVAL_HOURS = 24;
    private static final String USER_AGENT = "caeruleus/1.0.0 (asn-table; contact: server admin)";

    /** 父节点覆盖全部子命令 */
    private static final String PERMISSION_BASE = "caeruleus.command";

    /** 单次更新任务的最大下载尝试次数，RST 时自动重试 */
    private static final int MAX_DOWNLOAD_ATTEMPTS = 3;
    /** 重试之间的等待时间 */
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

    private volatile boolean autoUpdate;
    private volatile ScheduledFuture<?> scheduledTask;
    /**
     * -- SETTER --
     *  设置
     *  子命令触发的回调，由插件主类提供配置重载逻辑。
     */
    @Setter
    private volatile Runnable reloadHandler;

    private volatile PrefixTable table;

    /**
     * @param autoUpdate 是否自动更新：{@code false} 时只加载已有缓存，不自动下载/定时检查，
     *                   但手动 {@code /caeruleus update} 仍可触发更新；
     *                   可通过 {@link #setAutoUpdate} 在运行时动态切换
     */
    public AsnService(Logger logger, Path dataDir, boolean autoUpdate) {
        this.logger = logger;
        this.dataDir = dataDir;
        this.autoUpdate = autoUpdate;
    }

    /** 加载缓存，自动更新开启时调度定期检查并处理缺失/过期 */
    public void start() {
        ensureDataDir();
        Path cache = dataDir.resolve(CACHE_FILE);
        Path raw = dataDir.resolve(DOWNLOAD_FILE);

        // 优先：数据目录已存在 table.jsonl（用户手动放置或上次完整下载遗留），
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
            logger.warn("ASN table not loaded and auto-update is disabled; "
                    + "use /caeruleus update to fetch it manually");
        }
    }

    /**
     * 运行时动态切换自动更新：{@code true} 启动定时检查，
     * {@code false} 停止定时检查
     */
    public synchronized void setAutoUpdate(boolean enabled) {
        if (autoUpdate == enabled) {
            return;
        }
        autoUpdate = enabled;
        applyAutoUpdate();
        if (!autoUpdate && table == null) {
            logger.warn("ASN table not loaded and auto-update is disabled; "
                    + "use /caeruleus update to fetch it manually");
        }
    }

    /** 根据当前 autoUpdate 开关应用调度状态 */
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
            // 下次启动会再次尝试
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

    /** 查询 IP 对应的 ASN，表未就绪或未命中返回 null */
    public AsnInfo lookup(InetAddress ip) {
        PrefixTable current = table;
        return current == null ? null : current.lookup(ip);
    }

    /** 手动触发一次更新 */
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
     * <ul>
     *   <li>RST/断线等网络异常时保留已下载部分，下轮用 {@code Range} 头从断点续传；</li>
     *   <li>每次最多尝试 {@link #MAX_DOWNLOAD_ATTEMPTS} 次，间隔 {@link #RETRY_DELAY_MS}ms；</li>
     *   <li>上次未完成的残留文件（含重启前）也会作为续传起点；</li>
     *   <li>服务端不支持 Range（忽略后返回 200 全量）时自动从头重下。</li>
     * </ul>
     */
    private PrefixTable fetchAndParse() throws IOException, InterruptedException {
        Files.createDirectories(dataDir);
        Path raw = dataDir.resolve(DOWNLOAD_FILE);
        try {
            downloadWithRetry(raw);
            return PrefixTable.fromJsonl(raw);
        } finally {
            Files.deleteIfExists(raw);
        }
    }

    /** 带重试与续传的下载循环，直到完整下载或达到最大尝试次数。 */
    private void downloadWithRetry(Path raw) throws IOException, InterruptedException {
        long downloaded = 0;
        if (Files.exists(raw)) {
            downloaded = Files.size(raw);
            if (downloaded > 0) {
                logger.info("Found partial download ({} bytes), attempting to resume", downloaded);
            }
        }
        for (int attempt = 1; attempt <= MAX_DOWNLOAD_ATTEMPTS; attempt++) {
            DownloadResult result;
            try {
                result = downloadOnce(raw, downloaded);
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
     * 单次下载尝试：从 {@code resumeFrom} 字节处续传（{@code Range} 头），流式写入文件。
     *
     * @return 本次写入后的累计字节数与期望总大小（未知为 -1）
     */
    private DownloadResult downloadOnce(Path raw, long resumeFrom) throws IOException, InterruptedException {
        HttpRequest.Builder requestBuilder = HttpRequest.newBuilder(TABLE_URL)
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
                // 服务端忽略 Range 头、返回全量内容：丢弃已下载部分，从头覆盖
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
            try (OutputStream out = Files.newOutputStream(raw, options)) {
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

    /** 从响应头解析期望总大小：206 看 Content-Range 尾部，200 看 Content-Length，未知返回 -1。 */
    private static long totalBytes(HttpResponse<?> response, int status) {
        if (status == 206) {
            return response.headers().firstValue("Content-Range")
                    .map(AsnService::parseContentRangeTotal)
                    .orElse(-1L);
        }
        return response.headers().firstValueAsLong("Content-Length").orElse(-1L);
    }

    /** 解析 {@code Content-Range: bytes start-end/total} 中的 total。 */
    private static long parseContentRangeTotal(String contentRange) {
        try {
            int slash = contentRange.lastIndexOf('/');
            return slash >= 0 ? Long.parseLong(contentRange.substring(slash + 1)) : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** 一次下载尝试的结果。 */
    private record DownloadResult(long written, long total) {
    }

    /** 注册命令，status 查看状态，update 强制刷新，reload 重载配置。
     *  权限：控制台自动可用；玩家需 {@code caeruleus.command}（全部）或
     *  {@code caeruleus.command.<子命令>} 节点。 */
    public void registerCommand(CommandManager commands) {
        commands.register(commands.metaBuilder("caeruleus").aliases("cae").build(),
                new SimpleCommand() {
                    @Override
                    public boolean hasPermission(Invocation invocation) {
                        CommandSource source = invocation.source();
                        String[] args = invocation.arguments();
                        String sub = args.length == 0 ? "status" : args[0].toLowerCase(Locale.ROOT);
                        return source.hasPermission(PERMISSION_BASE)
                                || source.hasPermission(PERMISSION_BASE + "." + sub);
                    }

                    @Override
                    public void execute(Invocation invocation) {
                        String[] args = invocation.arguments();
                        if (args.length == 0 || args[0].equalsIgnoreCase("status")) {
                            status(invocation);
                        } else if (args[0].equalsIgnoreCase("update")) {
                            invocation.source().sendMessage(Component.text("Updating ASN table in background..."));
                            triggerUpdate();
                        } else if (args[0].equalsIgnoreCase("reload")) {
                            Runnable handler = reloadHandler;
                            if (handler == null) {
                                invocation.source().sendMessage(Component.text("Reload handler not available."));
                            } else {
                                handler.run();
                                invocation.source().sendMessage(Component.text("Configuration reloaded."));
                            }
                        } else {
                            invocation.source().sendMessage(Component.text(
                                    "Unknown subcommand '" + args[0] + "'. Usage: /caeruleus [status|update|reload]"));
                        }
                    }

                    @Override
                    public List<String> suggest(Invocation invocation) {
                        return List.of("status", "update", "reload");
                    }
                });
    }

    private void status(SimpleCommand.Invocation invocation) {
        PrefixTable current = table;
        if (current == null) {
            invocation.source().sendMessage(Component.text("ASN table not loaded yet."));
        } else {
            invocation.source().sendMessage(Component.text("ASN table: " + current.size()
                    + " prefixes, generated " + Instant.ofEpochMilli(current.generatedAt())));
        }
    }
}
