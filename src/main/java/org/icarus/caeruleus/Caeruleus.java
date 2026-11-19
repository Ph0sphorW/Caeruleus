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
import org.icarus.caeruleus.net.ChannelHook;
import org.icarus.caeruleus.suspect.SuspectStore;
import org.jetbrains.annotations.Nullable;
import org.slf4j.Logger;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static com.velocitypowered.api.event.connection.PreLoginEvent.PreLoginComponentResult;

@Getter
public class Caeruleus {

    /**
     * sus very sus
     */
    private volatile int suspiciousThreshold;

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
    private SuspectStore suspectStore;

    @Subscribe
    public void onProxyInitialization(ProxyInitializeEvent event) {
        CaeruleusConfig config = loadConfig();
        applyConfig(config);

        asnService = new AsnService(logger, dataDirectory, config.update());
        asnService.start();
        suspectStore = new SuspectStore(logger, dataDirectory);
        boolean guardInstalled = ChannelHook.inject(proxy, logger, suspectStore, this::judgeAddress);
        if (!guardInstalled) {
            logger.warn("Cannot inject to MinecraftConnection.class, falling back to PreLogin checks only");
        }
        new CaeruleusCommand(asnService, suspectStore, this::reload).register(proxy.getCommandManager());
        logger.info("Caeruleus - Anti-scan shield");
        logger.info("Made by Ph0sphorW & STE87 with ❤");
        logger.info("Caeruleus enabled: strict-mode={}, filters={}, whitelisted-asns={}, auto-update={}, suspicious-threshold={}, early-guard={}",
                strictMode, nameFilter.keywords(), allowlist, config.update(), suspiciousThreshold, guardInstalled);
        purgeResolvedBlacklist();
    }

    @Subscribe
    public void onProxyShutdown(ProxyShutdownEvent event) {
        if (suspectStore != null) {
            suspectStore.close();
        }
        if (asnService != null) {
            asnService.shutdown();
        }
    }

    @Subscribe
    public void onPreLogin(PreLoginEvent event) {
        InetSocketAddress remote = event.getConnection().getRemoteAddress();
        InetAddress address = remote == null ? null : remote.getAddress();
        String ip = address == null ? null : address.getHostAddress();
        String username = printable(event.getUsername());
        if (strictMode && (nameFilter.isBlocked(username) || suspectStore.isNameBlacklisted(username))) {
            suspectStore.recordName(username, ip, "name-filter");
            logger.info("Blocked by username '{}' from {}", username, ip);
            deny(event);
            return;
        }
        if (address == null) {
            return;
        }
        if (suspectStore.isIpBlacklisted(ip)) {
            suspectStore.touchIp(ip);
            logger.debug("Blocked blacklisted IP {} at PreLogin", ip);
            deny(event);
            return;
        }
        AsnInfo asn = asnService.lookup(address);
        if (asn != null && isSuspicious(asn, asnService.typeTable()) && !allowlist.contains(asn.asn())) {
            String reason = describe(asn, asnService.typeTable());
            suspectStore.recordIp(ip, username, reason);
            logger.warn("Blocked suspicious ASN {} for '{}' from {}, hits={}",
                    asn.asn(), username, ip, asn.hits());
            deny(event);
        }
    }

    private @Nullable String judgeAddress(InetAddress address) {
        AsnInfo asn = asnService.lookup(address);
        if (asn == null || allowlist.contains(asn.asn())) {
            return null;
        }
        AsnTypeTable types = asnService.typeTable();
        if (!isSuspicious(asn, types)) {
            return null;
        }
        return describe(asn, types);
    }

    /**
     * are you sus?
     */
    private boolean isSuspicious(AsnInfo asn, @Nullable AsnTypeTable types) {
        if (asn.hits() <= suspiciousThreshold) {
            return true;
        }
        if (types == null) {
            return false;
        }
        AsnCategory category = types.categoryOf(asn.asn());
        return category != AsnCategory.LARGE && category != AsnCategory.DSL && category != AsnCategory.UNI;
    }

    private static String describe(AsnInfo asn, @Nullable AsnTypeTable types) {
        AsnCategory category = types == null ? null : types.categoryOf(asn.asn());
        return "asn:" + asn.asn() + (category == null ? "" : "(" + category + ")") + " hits:" + asn.hits();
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
                strictMode, nameFilter.keywords(), allowlist, config.update(), suspiciousThreshold);
        purgeResolvedBlacklist();
    }

    private void purgeResolvedBlacklist() {
        if (suspectStore == null || asnService == null || suspectStore.size() == 0) {
            return;
        }
        AsnTypeTable types = asnService.typeTable();
        List<String> resolved = new ArrayList<>();
        for (SuspectStore.Entry entry : suspectStore.page(1, suspectStore.size())) {
            if (entry.type() != SuspectStore.Type.IP) {
                continue;
            }
            InetAddress address = parseAddress(entry.key());
            if (address == null) {
                continue;
            }
            AsnInfo asn = asnService.lookup(address);
            if (asn == null) {
                continue;
            }
            if (allowlist.contains(asn.asn()) || !isSuspicious(asn, types)) {
                resolved.add(entry.key());
            }
        }
        for (String key : resolved) {
            suspectStore.unblock(key);
        }
        if (!resolved.isEmpty()) {
            logger.info("Released {} no-longer-suspicious IP(s) from the suspect blacklist", resolved.size());
        }
    }

    private static @Nullable InetAddress parseAddress(String key) {
        try {
            if (key.indexOf(':') < 0 && key.indexOf('.') < 0) {
                return null;
            }
            return InetAddress.getByName(key);
        } catch (Exception e) {
            return null;
        }
    }

    private static String printable(String value) {
        StringBuilder builder = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            builder.append(Character.isISOControl(c) ? '?' : c);
        }
        return builder.toString();
    }

    /**
     * 将配置项应用到运行时状态
     */
    private void applyConfig(CaeruleusConfig config) {
        nameFilter = new NameFilter(config.filters());
        strictMode = config.strictMode();
        allowlist = Set.copyOf(config.whitelistedAsns());
        suspiciousThreshold = config.suspiciousThreshold();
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
