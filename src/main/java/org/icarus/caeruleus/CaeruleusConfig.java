package org.icarus.caeruleus;

import org.spongepowered.configurate.CommentedConfigurationNode;
import org.spongepowered.configurate.ConfigurationNode;
import org.spongepowered.configurate.yaml.YamlConfigurationLoader;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public record CaeruleusConfig(boolean update,
                              boolean strictMode,
                              List<String> filters,
                              List<Integer> whitelistedAsns,
                              int suspiciousThreshold) {

    public static final String FILE_NAME = "config.yml";

    /**
     * 默认配置
     */
    public static CaeruleusConfig defaults() {
        return new CaeruleusConfig(true, true, List.of("probe", "scan"), List.of(), 3);
    }

    public static CaeruleusConfig load(Path dataDir) throws IOException {
        Path file = dataDir.resolve(FILE_NAME);
        if (!Files.exists(file)) {
            CaeruleusConfig defaults = defaults();
            save(file, defaults);
            return defaults;
        }
        ConfigurationNode root = loader(file).load();
        return new CaeruleusConfig(root.node("update").getBoolean(true), root.node("strict-mode", "enabled").getBoolean(true), root.node("strict-mode", "filters").getList(String.class, List.of("probe", "scan")), readAsnList(root.node("whitelisted-asns")), root.node("suspicious-threshold").getInt(3));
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
        root.node("suspicious-threshold").set(config.suspiciousThreshold());
        loader(file).save(root);
    }

    private static YamlConfigurationLoader loader(Path file) {
        return YamlConfigurationLoader.builder().path(file).build();
    }
}
