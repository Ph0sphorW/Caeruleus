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
import org.icarus.caeruleus.asn.AsnCategory;
import org.icarus.caeruleus.asn.AsnInfo;
import org.icarus.caeruleus.asn.AsnService;
import org.icarus.caeruleus.asn.AsnTypeTable;
import org.icarus.caeruleus.command.CaeruleusCommand;
import org.slf4j.Logger;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Path;
import java.util.Set;

import static com.velocitypowered.api.event.connection.PreLoginEvent.PreLoginComponentResult;

@Getter
public class Caeruleus {

    /**
     * sus very sus
     */
    private static int suspiciousThreshold;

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
        asnService.start();
        new CaeruleusCommand(asnService, this::reload).register(proxy.getCommandManager());
        suspiciousThreshold = config.suspiciousThreshold();
        logger.info("Caeruleus - Anti-scan shield");
        logger.info("Made by Ph0sphorW & STE87 with ❤");
        logger.info("Caeruleus enabled: strict-mode={}, filters={}, whitelisted-asns={}, auto-update={}, suspicious-threshold={}",
                strictMode, nameFilter.keywords(), allowlist, config.update(), suspiciousThreshold);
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
        if (asn != null && isSuspicious(asn, asnService.typeTable()) && !allowlist.contains(asn.asn())) {
            logger.warn("Blocked suspicious ASN {} for '{}' from {}, hits={}",
                    asn.asn(), event.getUsername(), address, asn.hits());
            deny(event);
        }
    }

    /**
     * are you sus?
     */
    private static boolean isSuspicious(AsnInfo asn, AsnTypeTable types) {
        if (asn.hits() <= suspiciousThreshold) {
            return true;
        }
        if (types == null) {
            return false;
        }
        AsnCategory category = types.categoryOf(asn.asn());
        return category != AsnCategory.LARGE && category != AsnCategory.DSL && category != AsnCategory.UNI;
    }

    /**
     * 重新加载配置文件并应用其中所有配置项
     * 我要狠狠修改你的 volatile 字段❤
     */
    private void reload() {
        CaeruleusConfig config = loadConfig();
        applyConfig(config);
        asnService.setAutoUpdate(config.update());
        logger.info("Caeruleus config reloaded: strict-mode={}, filters={}, whitelisted-asns={}, auto-update={}, suspicious-threshold={}",
                strictMode, nameFilter.keywords(), allowlist, config.update(), config.suspiciousThreshold());
    }

    /**
     * 将配置项应用到运行时状态
     */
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
