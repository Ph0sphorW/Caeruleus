package org.icarus.caeruleus.net;

import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import org.icarus.caeruleus.suspect.SuspectStore;
import org.slf4j.Logger;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 小朋友们你们好啊，我是反扫程序，我现在要干掉你们所有人了
 */
public final class ScanGuard extends ChannelInboundHandlerAdapter {
    private static final String HAPROXY_DECODER_PREFIX = "HAProxyMessageDecoder";
    private static final AtomicBoolean PROXY_PROTOCOL_NOTICED = new AtomicBoolean(false);
    private static final long WARN_INTERVAL_MS = 60_000;

    private final Logger logger;
    private final SuspectStore store;
    private final IpJudge judge;
    private final AtomicLong lastWarnAt = new AtomicLong(0);

    public ScanGuard(Logger logger, SuspectStore store, IpJudge judge) {
        this.logger = logger;
        this.store = store;
        this.judge = judge;
    }

    @Override
    public void channelActive(ChannelHandlerContext ctx) throws Exception {
        ctx.fireChannelActive();

        InetAddress address = remoteAddress(ctx.channel());
        if (address == null) return;
        if (hasProxyProtocol(ctx.channel())) {
            if (PROXY_PROTOCOL_NOTICED.compareAndSet(false, true)) {
                logger.debug("proxy-protocol enabled, scan checks defer to PreLogin");
            }
            return;
        }
        String ip = address.getHostAddress();
        if (store.isIpBlacklisted(ip)) {
            store.touchIp(ip);
            logger.debug("Blocked blacklisted connection from {} at channel level", ip);
            ctx.close();
            return;
        }
        String reason = judge.judge(address);
        if (reason != null) {
            store.recordIp(ip, null, reason);
            logBlocked(ip, reason);
            ctx.close();
        }
    }

    private void logBlocked(String ip, String reason) {
        long now = System.currentTimeMillis();
        long last = lastWarnAt.get();
        if (now - last >= WARN_INTERVAL_MS && lastWarnAt.compareAndSet(last, now)) {
            logger.warn("Blocked scan connection from {} at channel level ({})", ip, reason);
        } else {
            logger.debug("Blocked scan connection from {} at channel level ({})", ip, reason);
        }
    }

    private static InetAddress remoteAddress(Channel channel) {
        SocketAddress remote = channel.remoteAddress();
        if (!(remote instanceof InetSocketAddress socketAddress)) {
            return null;
        }
        return socketAddress.getAddress();
    }

    private static boolean hasProxyProtocol(Channel channel) {
        for (String name : channel.pipeline().names()) {
            if (name.startsWith(HAPROXY_DECODER_PREFIX)) {
                return true;
            }
        }
        return false;
    }
}
