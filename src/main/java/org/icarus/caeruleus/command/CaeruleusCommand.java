package org.icarus.caeruleus.command;

import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import net.kyori.adventure.text.Component;
import org.icarus.caeruleus.asn.AsnCategory;
import org.icarus.caeruleus.asn.AsnService;
import org.icarus.caeruleus.asn.AsnService.MarkResult;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class CaeruleusCommand implements SimpleCommand {

    private static final String PERMISSION_BASE = "caeruleus.command";

    private final AsnService asnService;
    private final Runnable reloadHandler;

    public CaeruleusCommand(AsnService asnService, Runnable reloadHandler) {
        this.asnService = asnService;
        this.reloadHandler = reloadHandler;
    }

    /**
     * 注册到命令管理器
     */
    public void register(CommandManager commands) {
        commands.register(commands.metaBuilder("caeruleus").aliases("cae", "shield").build(), this);
    }

    @Override
    public boolean hasPermission(Invocation invocation) {
        CommandSource source = invocation.source();
        String[] args = invocation.arguments();
        String sub = args.length == 0 ? "status" : args[0].toLowerCase(Locale.ROOT);
        return source.hasPermission(PERMISSION_BASE)
                || source.hasPermission(PERMISSION_BASE + "." + sub);
    }

    @Override
    public void execute(Invocation invocation) {
        String[] args = invocation.arguments();
        if (args.length == 0) {
            invocation.source().sendMessage(Component.text(asnService.status()));
        } else {
            String subCommand = args[0];
            switch (subCommand) {
                case "status" -> invocation.source().sendMessage(Component.text(asnService.status()));
                case "reload" -> {
                    reloadHandler.run();
                    invocation.source().sendMessage(Component.text("Configuration reloaded."));
                }
                case "update" -> {
                    invocation.source().sendMessage(Component.text("Updating ASN table in background..."));
                    asnService.triggerUpdate();
                }
                case "mark" -> executeMark(invocation);
                default -> invocation.source().sendMessage(Component.text(
                        "Unknown subcommand '" + args[0] + "'. Usage: /caeruleus [status|update|reload|mark]"));
            }
        }
    }

    /**
     * 标记某人户籍
     */
    private void executeMark(Invocation invocation) {
        String[] args = invocation.arguments();
        if (args.length < 3) {
            invocation.source().sendMessage(Component.text(
                    "Usage: /caeruleus mark <asn> <type> [--overwrite]"));
            return;
        }
        int asn;
        try {
            asn = Integer.parseInt(args[1]);
        } catch (NumberFormatException e) {
            invocation.source().sendMessage(Component.text("Invalid ASN: '" + args[1] + "'"));
            return;
        }
        AsnCategory category = AsnCategory.fromString(args[2]);
        if (category == null) {
            invocation.source().sendMessage(Component.text(
                    "Unknown type: '" + args[2] + "'. Valid: T1, GOV, LARGE, COMPANY, DSL"));
            return;
        }
        boolean overwrite = args.length >= 4 && args[3].equalsIgnoreCase("--overwrite");

        MarkResult result = asnService.mark(asn, category, overwrite);
        if (result.success()) {
            String verb = result.previous() == null ? "Marked" : "Overwritten";
            invocation.source().sendMessage(Component.text(verb + " ASN " + asn + " as " + category.name()
                    + (result.previous() == null ? "" : " (was " + result.previous().name() + ")")));
        } else {
            // 铸币 IDEA。这里必定是存在的所以不会 NPE
            invocation.source().sendMessage(Component.text(
                    "ASN " + asn + " is already marked as " + result.previous().name()
                            + "; use --overwrite to force."));
        }
    }

    /**
     * 对不起哥，等我什么时候学会 Cloud API 或者弄到 ds harness 了我就 refac 这里😭
     *
     */
    @Override
    public List<String> suggest(Invocation invocation) {
        String[] args = invocation.arguments();
        if (args.length == 1) {
            return List.of("status", "update", "reload", "mark");
        }
        if (args.length == 3 && args[0].equalsIgnoreCase("mark")) {
            // 孩子们，喜欢我们ASN类型吗
            ArrayList<String> suggestions = new ArrayList<>();
            for (AsnCategory asnCategory : AsnCategory.values()) {
                suggestions.add(asnCategory.name());
            }
            return suggestions;
        }
        return List.of();
    }
}
