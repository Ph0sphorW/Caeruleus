package org.icarus.caeruleus.net;

import com.velocitypowered.api.proxy.ProxyServer;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelPipeline;
import org.icarus.caeruleus.suspect.SuspectStore;
import org.slf4j.Logger;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

public final class ChannelHook {
    private static final String GUARD_NAME = "caeruleus-guard";

    /**
     * ！？反射？！
     */
    private static final String MINECRAFT_CONNECTION =
            "com.velocitypowered.proxy.connection.MinecraftConnection";

    private static final AtomicBoolean INJECTED = new AtomicBoolean(false);

    /**
     * ChannelInitializer.initChannel()
     */
    private static volatile Method initChannelMethod;

    private ChannelHook() {
    }

    public static boolean inject(ProxyServer proxy, Logger logger, SuspectStore store, IpJudge judge) {
        if (!INJECTED.compareAndSet(false, true)) {
            return true;
        }
        try {
            if (proxyProtocolEnabled(proxy)) {
                INJECTED.set(false);
                logger.warn("proxy-protocol is enabled; channel-level guard disabled.");
                return false;
            }
            Object connectionManager = connectionManager(proxy);
            Object holder = channelInitializerHolder(connectionManager);
            ChannelInitializer<Channel> delegate = currentInitializer(holder);
            setInitializer(holder, wrap(delegate, logger, store, judge));
            logger.info("Caeruleus channel-level scan guard injected. \\o/");
            return true;
        } catch (Throwable t) {
            INJECTED.set(false);
            logger.warn("Failed to inject channel-level scan guard, falling back to PreLogin checks", t);
            return false;
        }
    }

    private static boolean proxyProtocolEnabled(ProxyServer proxy) {
        try {
            Method getConfiguration = findMethod(proxy.getClass(), "getConfiguration");
            if (getConfiguration == null) {
                return false;
            }
            getConfiguration.setAccessible(true);
            Object configuration = getConfiguration.invoke(proxy);
            if (configuration == null) {
                return false;
            }
            Method isProxyProtocol = findMethod(configuration.getClass(), "isProxyProtocol");
            if (isProxyProtocol == null) {
                return false;
            }
            isProxyProtocol.setAccessible(true);
            return Boolean.TRUE.equals(isProxyProtocol.invoke(configuration));
        } catch (Throwable ignored) {
            return false;
        }
    }

    static ChannelInitializer<Channel> wrap(ChannelInitializer<Channel> delegate,
                                            Logger logger,
                                            SuspectStore store,
                                            IpJudge judge) throws ReflectiveOperationException {
        Method initChannel = initChannelMethod();
        return new ChannelInitializer<>() {
            @Override
            protected void initChannel(Channel channel) throws Exception {
                try {
                    initChannel.invoke(delegate, channel);
                } catch (InvocationTargetException e) {
                    Throwable cause = e.getCause();
                    if (cause instanceof Exception exception) {
                        throw exception;
                    }
                    throw e;
                }
                injectGuard(channel, logger, store, judge);
            }
        };
    }

    private static void injectGuard(Channel channel, Logger logger, SuspectStore store, IpJudge judge) {
        try {
            ChannelPipeline pipeline = channel.pipeline();
            if (pipeline.get(GUARD_NAME) != null) return;
            String target = null;
            for (String name : pipeline.names()) {
                ChannelHandler handler = pipeline.get(name);
                if (handler != null && MINECRAFT_CONNECTION.equals(handler.getClass().getName())) {
                    target = name;
                    break;
                }
            }
            ScanGuard guard = new ScanGuard(logger, store, judge);
            if (target != null) {
                pipeline.addBefore(target, GUARD_NAME, guard);
            } else {
                pipeline.addLast(GUARD_NAME, guard);
            }
        } catch (Throwable t) {
            logger.warn("Failed to attach scan guard to channel pipeline", t);
        }
    }

    private static Object connectionManager(ProxyServer proxy) throws ReflectiveOperationException {
        Method getter = findMethod(proxy.getClass(), "getConnectionManager");
        if (getter != null) {
            getter.setAccessible(true);
            return getter.invoke(proxy);
        }
        Field field = proxy.getClass().getDeclaredField("cm");
        field.setAccessible(true);
        return field.get(proxy);
    }

    private static Object channelInitializerHolder(Object connectionManager) throws ReflectiveOperationException {
        Method getter = findMethod(connectionManager.getClass(), "getServerChannelInitializer");
        if (getter != null) {
            getter.setAccessible(true);
            return getter.invoke(connectionManager);
        }
        Field field = connectionManager.getClass().getDeclaredField("serverChannelInitializer");
        field.setAccessible(true);
        return field.get(connectionManager);
    }

    @SuppressWarnings("unchecked")
    private static ChannelInitializer<Channel> currentInitializer(Object holder) {
        if (holder instanceof Supplier<?> supplier) {
            return (ChannelInitializer<Channel>) supplier.get();
        }
        throw new IllegalStateException("ServerChannelInitializerHolder is not a Supplier: " + holder.getClass());
    }

    private static void setInitializer(Object holder, ChannelInitializer<Channel> initializer)
            throws ReflectiveOperationException {
        Method setter = holder.getClass().getMethod("set", ChannelInitializer.class);
        setter.setAccessible(true);
        setter.invoke(holder, initializer);
    }

    private static Method findMethod(Class<?> type, String name) {
        for (Class<?> current = type; current != null; current = current.getSuperclass()) {
            try {
                return current.getDeclaredMethod(name);
            } catch (NoSuchMethodException ignored) {
            }
        }
        return null;
    }

    private static Method initChannelMethod() throws ReflectiveOperationException {
        Method method = initChannelMethod;
        if (method == null) {
            method = ChannelInitializer.class.getDeclaredMethod("initChannel", Channel.class);
            method.setAccessible(true);
            initChannelMethod = method;
        }
        return method;
    }
}
