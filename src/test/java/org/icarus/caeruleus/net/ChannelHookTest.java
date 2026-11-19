package org.icarus.caeruleus.net;

import com.velocitypowered.proxy.connection.MinecraftConnection;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.embedded.EmbeddedChannel;
import org.icarus.caeruleus.suspect.SuspectStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link ChannelHook} 的 JUnit 版本测试，替掉 .tmp/hook-verify 里的一次性 Verify harness。
 * <p>
 * 打交道的都是真实实现：{@link ChannelHook#wrap}、{@link ScanGuard}、{@link SuspectStore}，
 * 以及测试 classpath 里同包同名的 {@link MinecraftConnection} 测试替身。
 */
class ChannelHookTest {

    private static final Logger LOGGER = LoggerFactory.getLogger(ChannelHookTest.class);

    /**
     * Velocity 一侧用来定位插入点的目标类名，测试替身必须能靠它命中
     */
    private static final String MINECRAFT_CONNECTION_FQN =
            "com.velocitypowered.proxy.connection.MinecraftConnection";

    private static final String GUARD_NAME = "caeruleus-guard";

    private static final IpJudge ALLOW_ALL = address -> null;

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
    void wrapInsertsGuardImmediatelyBeforeMinecraftConnectionHandler() throws Exception {
        ChannelInitializer<Channel> delegate = new ChannelInitializer<Channel>() {
            @Override
            protected void initChannel(Channel channel) {
                channel.pipeline().addLast("frame-decoder", new ChannelHandlerAdapter() {
                });
                channel.pipeline().addLast("handler", new MinecraftConnection());
                // 故意再挂一个 handler：门卫必须用 addBefore 插到 MinecraftConnection 前面，
                // 而不是偷懒 addLast 排到最后
                channel.pipeline().addLast("post-handler", new ChannelHandlerAdapter() {
                });
            }
        };

        EmbeddedChannel channel = new EmbeddedChannel(ChannelHook.wrap(delegate, LOGGER, store, ALLOW_ALL));
        try {
            List<String> names = realHandlerNames(channel);
            int guardIndex = names.indexOf(GUARD_NAME);
            int handlerIndex = names.indexOf("handler");

            assertEquals(List.of("frame-decoder", GUARD_NAME, "handler", "post-handler"), names,
                    "门卫应插在 frame-decoder 与 MinecraftConnection 之间，后续 handler 保持原样");
            assertTrue(guardIndex >= 0, "pipeline 里应该有 " + GUARD_NAME + "，实际为 " + names);
            assertTrue(handlerIndex >= 0, "pipeline 里应该有目标 handler，实际为 " + names);
            assertEquals(handlerIndex - 1, guardIndex,
                    GUARD_NAME + " 必须紧挨在 MinecraftConnection 之前，实际 pipeline 为 " + names);
            assertInstanceOf(ScanGuard.class, channel.pipeline().get(GUARD_NAME));
            assertEquals(MINECRAFT_CONNECTION_FQN, channel.pipeline().get("handler").getClass().getName(),
                    "按类名命中的目标必须是 MinecraftConnection 测试替身");
            assertTrue(channel.isOpen(), "插入门卫不应影响 channel 存活");
        } finally {
            channel.close();
        }
    }

    @Test
    void wrapFallsBackToAddLastWhenMinecraftConnectionIsMissing() throws Exception {
        ChannelInitializer<Channel> delegate = new ChannelInitializer<Channel>() {
            @Override
            protected void initChannel(Channel channel) {
                channel.pipeline().addLast("frame-decoder", new ChannelHandlerAdapter() {
                });
            }
        };

        EmbeddedChannel channel = new EmbeddedChannel(ChannelHook.wrap(delegate, LOGGER, store, ALLOW_ALL));
        try {
            List<String> names = realHandlerNames(channel);
            assertEquals(List.of("frame-decoder", GUARD_NAME), names,
                    "找不到 MinecraftConnection 时门卫应退化为 addLast");
            assertInstanceOf(ScanGuard.class, channel.pipeline().get(GUARD_NAME));
            assertTrue(channel.isOpen(), "兜底安装不应影响 channel 存活");
        } finally {
            channel.close();
        }
    }

    @Test
    void wrapDoesNotInjectGuardTwiceForSameChannel() throws Exception {
        ChannelInitializer<Channel> base = new ChannelInitializer<Channel>() {
            @Override
            protected void initChannel(Channel channel) {
                channel.pipeline().addLast("handler", new MinecraftConnection());
            }
        };
        // 包两层：外层 initChannel 先跑内层包装（内层装一次门卫），再轮到自己装，
        // 正好覆盖"同一 channel 上 installGuard 跑两次"的防重入分支
        ChannelInitializer<Channel> wrappedOnce = ChannelHook.wrap(base, LOGGER, store, ALLOW_ALL);
        ChannelInitializer<Channel> wrappedTwice = ChannelHook.wrap(wrappedOnce, LOGGER, store, ALLOW_ALL);

        EmbeddedChannel channel = new EmbeddedChannel(wrappedTwice);
        try {
            List<String> names = realHandlerNames(channel);
            assertEquals(List.of(GUARD_NAME, "handler"), names,
                    "同一 channel 上只能有一个门卫，且必须紧挨在 MinecraftConnection 之前");
            assertEquals(1, Collections.frequency(names, GUARD_NAME),
                    "同一 channel 上只能有一个门卫，实际为 " + names);
            assertTrue(channel.isOpen(), "重复包装不应影响 channel 存活");
        } finally {
            channel.close();
        }
    }

    @Test
    void injectWithNullProxyReturnsFalseWithoutThrowing() {
        // inject 里全是反射 + Throwable 兜底：拿不到 ConnectionManager 时只报 false，
        // 绝不能把异常甩进插件初始化流程
        boolean installed;
        try {
            installed = ChannelHook.inject(null, LOGGER, store, ALLOW_ALL);
        } catch (Throwable t) {
            throw new AssertionError("inject(null proxy) 不允许把异常抛出插件初始化流程", t);
        }
        assertFalse(installed, "proxy 为 null 时 inject 应在内部兜底并返回 false");
    }

    /**
     * netty 4.2.15 的 {@code DefaultChannelPipeline#names()} 会把 pipeline 的
     * TailContext（"DefaultChannelPipeline$TailContext#0"）也列进来，那是内部 sentinel、
     * 不是真实 handler。这里统一过滤掉，免得断言被 netty 版本细节绊倒。
     */
    private static List<String> realHandlerNames(EmbeddedChannel channel) {
        return channel.pipeline().names().stream()
                .filter(name -> !name.startsWith("DefaultChannelPipeline$"))
                .toList();
    }
}
