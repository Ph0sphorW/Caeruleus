package org.icarus.caeruleus;

import org.spongepowered.configurate.CommentedConfigurationNode;
import org.spongepowered.configurate.ConfigurationNode;
import org.spongepowered.configurate.yaml.YamlConfigurationLoader;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Caeruleus 配置（YAML 格式，数据目录下的 {@code config.yml}）。
 *
 * @param update          是否自动更新 ASN 路由表（定时检查 + 过期自动拉取）
 * @param strictMode      是否按玩家名称关键字直接筛选连接
 * @param filters         名称屏蔽关键字列表（strict-mode 开启时生效，忽略大小写）
 * @param whitelistedAsns ASN 白名单，命中的 ASN 不做拦截
 */
public record CaeruleusConfig(boolean update, boolean strictMode,
                              List<String> filters, List<Integer> whitelistedAsns) {

    /** 配置文件默认名（位于数据目录下）。 */
    public static final String FILE_NAME = "config.yml";

    /** 默认配置。 */
    public static CaeruleusConfig defaults() {
        return new CaeruleusConfig(true, true, List.of("probe", "scan"), List.of());
    }

    /**
     * 从数据目录加载配置；文件不存在时写出默认配置并返回。
     *
     * @throws IOException 配置文件存在但解析失败时抛出
     */
    public static CaeruleusConfig load(Path dataDir) throws IOException {
        Path file = dataDir.resolve(FILE_NAME);
        if (!Files.exists(file)) {
            CaeruleusConfig defaults = defaults();
            save(file, defaults);
            return defaults;
        }
        ConfigurationNode root = loader(file).load();
        return new CaeruleusConfig(
                root.node("update").getBoolean(true),
                root.node("strict-mode", "enabled").getBoolean(true),
                root.node("strict-mode", "filters").getList(String.class, List.of("probe", "scan")),
                readAsnList(root.node("whitelisted-asns")));
    }

    private static List<Integer> readAsnList(ConfigurationNode node) {
        List<Integer> asns = new ArrayList<>();
        for (ConfigurationNode child : node.childrenList()) {
            asns.add(child.getInt());
        }
        return List.copyOf(asns);
    }

    private static void save(Path file, CaeruleusConfig config) throws IOException {
        Files.createDirectories(file.toAbsolutePath().getParent());
        CommentedConfigurationNode root = loader(file).createNode();
        root.node("update").set(config.update());
        root.node("strict-mode", "enabled").set(config.strictMode());
        root.node("strict-mode", "filters").set(config.filters());
        root.node("whitelisted-asns").set(config.whitelistedAsns());
        loader(file).save(root);
    }

    private static YamlConfigurationLoader loader(Path file) {
        return YamlConfigurationLoader.builder().path(file).build();
    }
}
