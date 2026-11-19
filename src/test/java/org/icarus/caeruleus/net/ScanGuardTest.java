package org.icarus.caeruleus.net;

import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.embedded.EmbeddedChannel;
import org.icarus.caeruleus.suspect.SuspectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.UnknownHostException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link ScanGuard} 的 JUnit 版本测试：channelActive 阶段的放行/拦截/短路/跳过逻辑。
 * <p>
 * 用 {@link EmbeddedChannel} 驱动真实 pipeline 生命周期。stock EmbeddedChannel 的
 * remoteAddress 是 {@code EmbeddedSocketAddress}（非 IP），门卫会直接跳过，所以这里用
 * {@link AddressChannel} 覆写 {@code remoteAddress0()} 注入受控的 InetSocketAddress。
 * <p>
 * 注意：字段只能在 super() 之后赋值，而 EmbeddedChannel 构造时就会触发 channelActive，
 * 因此本测试统一采用"构造空 channel -> addLast 门卫 -> 手动 fireChannelActive()"的写法，
 * 保证门卫第一次看到 remoteAddress 时地址已经就位（无 sleep，完全同步确定）。
 */
class ScanGuardTest {

    private static final Logger LOGGER = LoggerFactory.getLogger(ScanGuardTest.class);

    private static final String SUSPECT_IP = "198.51.100.11";
    private static final int REMOTE_PORT = 12_345;

    @TempDir
    Path tempDir;

    private SuspectStore store;

    @BeforeEach
    void setUp() {
        store = new SuspectStore(LOGGER, tempDir);
    }

    @AfterEach
    void tearDown() {
        if (store != null) {
            store.close();
        }
    }

    @Test
    void keepsChannelOpenAndCallsJudgeOnceForCleanIp() throws Exception {
        AtomicInteger judgeCalls = new AtomicInteger();
        AtomicReference<InetAddress> judged = new AtomicReference<>();
        AtomicBoolean lifecycleForwarded = new AtomicBoolean(false);

        AddressChannel channel = new AddressChannel(resolved(SUSPECT_IP));
        try {
            channel.pipeline().addLast(new ScanGuard(LOGGER, store, address -> {
                judgeCalls.incrementAndGet();
                judged.set(address);
                return null;
            }));
            channel.pipeline().addLast(new ChannelInboundHandlerAdapter() {
                @Override
                public void channelActive(ChannelHandlerContext ctx) {
                    lifecycleForwarded.set(true);
                    ctx.fireChannelActive();
                }
            });
            channel.pipeline().fireChannelActive();

            assertEquals(1, judgeCalls.get(), "干净 IP 应恰好判定一次");
            assertNotNull(judged.get(), "judge 必须收到远端地址");
            assertEquals(InetAddress.getByName(SUSPECT_IP), judged.get(), "judge 应收到解析后的客户端地址");
            assertTrue(lifecycleForwarded.get(), "channelActive 应先照常向下传播，再做判定");
            assertTrue(channel.isOpen(), "放行的连接必须保持打开");
            assertTrue(store.page(1, 10).isEmpty(), "放行不应写入可疑记录");
        } finally {
            channel.close();
        }
    }

    @Test
    void closesChannelAndRecordsIpWhenJudgeReturnsReason() throws Exception {
        AtomicInteger judgeCalls = new AtomicInteger();

        AddressChannel channel = new AddressChannel(resolved(SUSPECT_IP));
        try {
            channel.pipeline().addLast(new ScanGuard(LOGGER, store, address -> {
                judgeCalls.incrementAndGet();
                return "asn:64500 hits:0";
            }));
            channel.pipeline().fireChannelActive();

            assertEquals(1, judgeCalls.get(), "可疑 IP 应恰好判定一次");
            assertFalse(channel.isOpen(), "判定为可疑的连接应在 channelActive 阶段关闭");
            assertTrue(store.isIpBlacklisted(SUSPECT_IP), "可疑 IP 应写入黑名单");

            List<SuspectStore.Entry> page = store.page(1, 10);
            assertEquals(1, page.size(), "可疑 IP 应写入 SuspectStore，实际为 " + page);
            SuspectStore.Entry entry = page.get(0);
            assertEquals(SUSPECT_IP, entry.key());
            assertEquals(1, entry.hits(), "首次检测 hits 应为 1");
            assertEquals("asn:64500 hits:0", entry.reason());
        } finally {
            channel.close();
        }
    }

    @Test
    void closesBlacklistedChannelAndTouchesHitsWithoutCallingJudge() throws Exception {
        store.recordIp(SUSPECT_IP, null, "known");
        AtomicBoolean judged = new AtomicBoolean(false);

        AddressChannel channel = new AddressChannel(resolved(SUSPECT_IP));
        try {
            channel.pipeline().addLast(new ScanGuard(LOGGER, store, address -> {
                judged.set(true);
                throw new AssertionError("黑名单 IP 必须短路，不允许再调用 judge");
            }));
            channel.pipeline().fireChannelActive();

            assertFalse(judged.get(), "黑名单 IP 不应再调用 judge（短路证明）");
            assertFalse(channel.isOpen(), "黑名单连接应在 channelActive 阶段关闭");

            List<SuspectStore.Entry> page = store.page(1, 10);
            assertEquals(1, page.size(), "黑名单路径不应新增记录，实际为 " + page);
            SuspectStore.Entry entry = page.get(0);
            assertEquals(SUSPECT_IP, entry.key());
            assertEquals(2, entry.hits(), "touchIp 应把 hits 从 1 累加到 2");
            assertEquals("known", entry.reason(), "黑名单路径只 touch，不应改写原有原因");
        } finally {
            channel.close();
        }
    }

    @Test
    void skipsJudgeWhenProxyProtocolDecoderIsInPipeline() throws Exception {
        AtomicBoolean judged = new AtomicBoolean(false);

        AddressChannel channel = new AddressChannel(resolved(SUSPECT_IP));
        try {
            // 模拟开了 proxy-protocol 的 pipeline：此时 remoteAddress 是前端代理地址，真客户端 IP 还没解出来
            channel.pipeline().addLast("HAProxyMessageDecoder#0", new ChannelInboundHandlerAdapter());
            channel.pipeline().addLast(new ScanGuard(LOGGER, store, address -> {
                judged.set(true);
                return "must not happen";
            }));
            channel.pipeline().fireChannelActive();

            assertFalse(judged.get(), "proxy-protocol 下不应按代理地址判定");
            assertTrue(channel.isOpen(), "proxy-protocol 连接应留给 PreLogin 兜底，channel 必须保持打开");
            assertTrue(store.page(1, 10).isEmpty(), "跳过的连接不应写入可疑记录");
        } finally {
            channel.close();
        }
    }

    @Test
    void skipsJudgeWhenRemoteAddressIsUnresolved() throws Exception {
        AtomicBoolean judged = new AtomicBoolean(false);

        AddressChannel channel = new AddressChannel(InetSocketAddress.createUnresolved("scanner.invalid", 1));
        try {
            channel.pipeline().addLast(new ScanGuard(LOGGER, store, address -> {
                judged.set(true);
                return "must not happen";
            }));
            channel.pipeline().fireChannelActive();

            assertFalse(judged.get(), "拿不到已解析 IP 时不能判定");
            assertTrue(channel.isOpen(), "未解析地址不应误杀连接");
        } finally {
            channel.close();
        }
    }

    private static InetSocketAddress resolved(String ip) {
        try {
            return new InetSocketAddress(InetAddress.getByName(ip), REMOTE_PORT);
        } catch (UnknownHostException e) {
            throw new AssertionError("字面量 IP 不应触发 DNS 解析: " + ip, e);
        }
    }

    /**
     * 可以指定远端地址的 EmbeddedChannel：只覆写 {@code remoteAddress0()}，
     * 不动任何真实实现，让 ScanGuard 的地址解析分支可被确定性地驱动。
     */
    private static final class AddressChannel extends EmbeddedChannel {

        private final SocketAddress remote;

        AddressChannel(SocketAddress remote) {
            this.remote = remote;
        }

        @Override
        protected SocketAddress remoteAddress0() {
            return remote;
        }
    }
}
