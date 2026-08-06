package org.icarus.caeruleus.command;

import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import net.kyori.adventure.text.Component;
import org.icarus.caeruleus.asn.AsnService;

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

    /** 注册到命令管理器 */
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
        if (args.length == 0 || args[0].equalsIgnoreCase("status")) {
            invocation.source().sendMessage(Component.text(asnService.status()));
        } else if (args[0].equalsIgnoreCase("update")) {
            invocation.source().sendMessage(Component.text("Updating ASN table in background..."));
            asnService.triggerUpdate();
        } else if (args[0].equalsIgnoreCase("reload")) {
            reloadHandler.run();
            invocation.source().sendMessage(Component.text("Configuration reloaded."));
        } else {
            invocation.source().sendMessage(Component.text(
                    "Unknown subcommand '" + args[0] + "'. Usage: /caeruleus [status|update|reload]"));
        }
    }

    /**
     * 对不起哥，等我什么时候学会 Cloud API 或者弄到 ds harness 了我就 refac 这里😭
     * */
    @Override
    public List<String> suggest(Invocation invocation) {
        return List.of("status", "update", "reload");
    }
}
