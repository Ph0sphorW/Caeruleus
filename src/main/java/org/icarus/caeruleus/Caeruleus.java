package org.icarus.caeruleus;

import com.google.inject.Inject;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ProxyServer;
import lombok.Getter;
import net.kyori.adventure.text.Component;
import org.icarus.caeruleus.asn.AsnInfo;
import org.icarus.caeruleus.asn.AsnService;
import org.slf4j.Logger;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.Set;

import static com.velocitypowered.api.event.connection.PreLoginEvent.PreLoginComponentResult;

/**
 * Caeruleus 代理防护插件主类。
 * <p>
 * 拦截链路（受 {@code config.hocon} 控制）：
 * <ol>
 *   <li>{@code strict-mode} 开启时，用户名命中屏蔽关键字（忽略大小写）——直接拒绝；</li>
 *   <li>来源 IP 查 BGP 路由表得到 ASN，命中可疑特征（低路由可见度）
 *       且不在 {@code whitelisted-asns} 白名单内——拒绝。</li>
 * </ol>
 */
@Getter
public class Caeruleus {

    /** 路由可见度低于该值视为低可见度前缀，常见于新建/隐蔽托管网段。 */
    private static final int LOW_HITS = 3;

    @Inject
    private Logger logger;

    @Inject
    private ProxyServer proxy;

    @Inject
    @DataDirectory
    private Path dataDirectory;

    private volatile NameFilter nameFilter = NameFilter.defaults();
    private volatile boolean strictMode = true;
    private volatile Set<Integer> allowlist = Set.of();

    private AsnService asnService;

    @Subscribe
    public void onProxyInitialization(ProxyInitializeEvent event) {
        CaeruleusConfig config = loadConfig();
        applyConfig(config);

        asnService = new AsnService(logger, dataDirectory, config.update());
        asnService.setReloadHandler(this::reload);
        asnService.start();
        asnService.registerCommand(proxy.getCommandManager());
        logger.info("Caeruleus - Anti-scan shield");
        logger.info("Made by Ph0sphorW & STE87 with ❤");
        logger.info("Caeruleus enabled: strict-mode={}, filters={}, whitelisted-asns={}, auto-update={}",
                strictMode, nameFilter.keywords(), allowlist, config.update());
    }

    @Subscribe
    public void onProxyShutdown(ProxyShutdownEvent event) {
        asnService.shutdown();
    }

    @Subscribe
    public void onPreLogin(PreLoginEvent event) {
        InetAddress address = event.getConnection().getRemoteAddress().getAddress();
        if (strictMode && nameFilter.isBlocked(event.getUsername())) {
            logger.info("Blocked by username '{}' from {}", event.getUsername(), address);
            deny(event);
            return;
        }
        AsnInfo asn = asnService.lookup(address);
        if (asn != null && isSuspicious(asn) && !allowlist.contains(asn.asn())) {
            logger.warn("Blocked suspicious ASN {} for '{}' from {}, hits={}",
                    asn.asn(), event.getUsername(), address, asn.hits());
            deny(event);
        }
    }

    private static boolean isSuspicious(AsnInfo asn) {
        return asn.hits() <= LOW_HITS;
    }

    /**
     * {@code /caeruleus reload} 回调：重新加载配置文件并应用其中所有配置项。
     * 由命令线程调用，通过 volatile 字段发布新值，事件线程无锁读取安全。
     */
    private void reload() {
        CaeruleusConfig config = loadConfig();
        applyConfig(config);
        asnService.setAutoUpdate(config.update());
        logger.info("Caeruleus config reloaded: strict-mode={}, filters={}, whitelisted-asns={}, auto-update={}",
                strictMode, nameFilter.keywords(), allowlist, config.update());
    }

    /** 将配置项应用到运行时状态（启动与 reload 共用）。 */
    private void applyConfig(CaeruleusConfig config) {
        nameFilter = new NameFilter(config.filters());
        strictMode = config.strictMode();
        allowlist = Set.copyOf(config.whitelistedAsns());
    }

    private void deny(PreLoginEvent event) {
        event.setResult(PreLoginComponentResult.denied(Component.text("Connection rejected by Caeruleus.")));
    }

    private CaeruleusConfig loadConfig() {
        try {
            return CaeruleusConfig.load(dataDirectory);
        } catch (IOException e) {
            logger.warn("Failed to load config, using defaults", e);
            return CaeruleusConfig.defaults();
        }
    }
}
