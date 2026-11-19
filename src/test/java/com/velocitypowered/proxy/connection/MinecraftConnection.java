package com.velocitypowered.proxy.connection;

import io.netty.channel.ChannelInboundHandlerAdapter;

/**
 * 测试替身（test double）：只存在于测试 classpath 的 MinecraftConnection 空壳，不是 Velocity 的真实类。
 * <p>
 * velocity-proxy 不在测试依赖里，而 {@link org.icarus.caeruleus.net.ChannelHook} 是
 * 按 handler 的完整类名 {@code "com.velocitypowered.proxy.connection.MinecraftConnection"}
 * 在 pipeline 里找插入点的，所以需要这个同名空壳来驱动"插到 MinecraftConnection 前面"的分支。
 * 它没有任何真实逻辑，别挪进 src/main，也别在这里塞行为。
 */
public class MinecraftConnection extends ChannelInboundHandlerAdapter {
}
