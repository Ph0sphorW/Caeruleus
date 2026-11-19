package org.icarus.caeruleus.command;

import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import net.kyori.adventure.text.Component;
import org.icarus.caeruleus.asn.AsnCategory;
import org.icarus.caeruleus.asn.AsnService;
import org.icarus.caeruleus.asn.AsnService.MarkResult;
import org.icarus.caeruleus.suspect.SuspectStore;
import org.icarus.caeruleus.suspect.SuspectStore.Entry;
import org.icarus.caeruleus.suspect.SuspectStore.Type;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public final class CaeruleusCommand implements SimpleCommand {

    private static final String PERMISSION_BASE = "caeruleus.command";
    private static final int SUSPECT_PAGE_SIZE = 10;
    private static final DateTimeFormatter TIME_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private final AsnService asnService;
    private final SuspectStore suspectStore;
    private final Runnable reloadHandler;

    public CaeruleusCommand(AsnService asnService, SuspectStore suspectStore, Runnable reloadHandler) {
        this.asnService = asnService;
        this.suspectStore = suspectStore;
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
                case "suspects" -> executeSuspects(invocation);
                case "unblock" -> executeUnblock(invocation);
                default -> invocation.source().sendMessage(Component.text(
                        "Unknown subcommand '" + args[0]
                                + "'. Usage: /caeruleus [status|update|reload|mark|suspects|unblock]"));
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
     * 天机阁大能正在出你户籍
     */
    private void executeSuspects(Invocation invocation) {
        String[] args = invocation.arguments();
        int page = 1;
        if (args.length >= 2) {
            try {
                page = Integer.parseInt(args[1]);
            } catch (NumberFormatException e) {
                page = -1;
            }
            if (page < 1) {
                invocation.source().sendMessage(Component.text(
                        "Invalid page: '" + args[1] + "' (expected a number >= 1)"));
                return;
            }
        }
        int total = suspectStore.size();
        if (total <= 0) {
            invocation.source().sendMessage(Component.text("No suspects recorded yet."));
            return;
        }
        int pages = Math.max(1, (total + SUSPECT_PAGE_SIZE - 1) / SUSPECT_PAGE_SIZE);
        if (page > pages) {
            invocation.source().sendMessage(Component.text(
                    "Page " + page + " out of range (1-" + pages + ")"));
            return;
        }

        int ipCount = 0;
        int nameCount = 0;
        for (Entry entry : suspectStore.page(1, total)) {
            if (entry.type() == Type.IP) {
                ipCount++;
            } else {
                nameCount++;
            }
        }

        StringBuilder output = new StringBuilder("Caeruleus suspects: total ").append(total)
                .append(" (ip ").append(ipCount).append(", name ").append(nameCount)
                .append("), page ").append(page).append('/').append(pages);
        for (Entry entry : suspectStore.page(page, SUSPECT_PAGE_SIZE)) {
            output.append('\n').append(formatEntry(entry));
        }
        invocation.source().sendMessage(Component.text(output.toString()));
    }

    private static String formatEntry(Entry entry) {
        StringBuilder line = new StringBuilder()
                .append('[').append(entry.type()).append("] ").append(entry.key())
                .append(" visits=").append(entry.hits())
                .append(" last=").append(TIME_FORMAT.format(Instant.ofEpochMilli(entry.lastSeen())))
                .append(" reason=").append(entry.reason());
        if (entry.username() != null) {
            line.append(entry.type() == Type.IP ? " name=" : " ip=").append(entry.username());
        }
        return line.toString();
    }

    private void executeUnblock(Invocation invocation) {
        String[] args = invocation.arguments();
        if (args.length < 2) {
            invocation.source().sendMessage(Component.text("Usage: /caeruleus unblock <ip|name>"));
            return;
        }
        String key = args[1];
        invocation.source().sendMessage(Component.text(suspectStore.unblock(key)
                ? "Unblocked '" + key + "'."
                : "No suspect record for '" + key + "'."));
    }

    /**
     * 对不起哥，等我什么时候学会 Cloud API 或者弄到 ds harness 了我就 refac 这里😭
     */
    @Override
    public List<String> suggest(Invocation invocation) {
        String[] args = invocation.arguments();
        if (args.length == 1) {
            return List.of("status", "update", "reload", "mark", "suspects", "unblock");
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("mark")) {
            // 孩子们，喜欢我们ASN类型吗
            return Arrays.stream(AsnCategory.values()).map(AsnCategory::toString).toList();
        }
        return List.of();
    }
}
