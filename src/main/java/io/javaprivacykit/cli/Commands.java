package io.javaprivacykit.cli;

import io.javaprivacykit.metadata.Version;
import io.javaprivacykit.internal.json.Json;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 명령 등록과 공통 명령(help, version) 처리. 현재 단계에서 실제 동작하는 명령만 등록한다(미구현 명령 등록 금지).
 */
final class Commands {

    private Commands() {
    }

    /** 등록부를 만든다. 정식 이름·약어는 CLI-04 표를 따른다. */
    static CommandRegistry registry() {
        CommandRegistry r = new CommandRegistry();
        r.register(new CommandSpec("help", Collections.singletonList("h"), Access.OPEN,
                Collections.<OptionSpec>emptyList(), "cmd.help.summary", "cmd.help.usage", Commands::help));
        r.register(new CommandSpec("version", Collections.singletonList("ver"), Access.OPEN,
                Collections.<OptionSpec>emptyList(), "cmd.version.summary", "cmd.version.usage", Commands::version));
        r.register(new CommandSpec("type", Collections.<String>emptyList(), Access.OPEN,
                Collections.<OptionSpec>emptyList(), "cmd.type.summary", "cmd.type.usage", TypeCommand::list)
                .withSubcommands(TypeCommand.operations()));
        DataCommands.register(r);
        InfoCommands.register(r);
        ManagedCommands.register(r);
        BusinessSettingsCommands.register(r);
        ScanCommand.register(r);
        return r;
    }

    /** 도움말과 일반 실행이 같은 정식 명령과 하위 명령을 해석한다. */
    static ExitCode help(Invocation inv) {
        if (inv.args.size() > 2) {
            throw CliException.usage("err.tooManyArguments", inv.msg.get("cmd.help.usage"));
        }
        if (!inv.args.isEmpty()) {
            CommandSpec c = inv.registry.resolve(inv.args.get(0));
            if (c == null) {
                String hint = inv.registry.suggest(inv.args.get(0));
                throw hint == null ? CliException.usage("err.unknownCommand", JpkCli.safe(inv.args.get(0)))
                        : CliException.usage("err.unknownCommandHint", JpkCli.safe(inv.args.get(0)), hint);
            }
            CommandSpec selected = inv.args.size() == 1 ? c : c.subcommand(inv.args.get(1));
            if (selected == null) {
                throw JpkCli.subcommandError(c, inv.args.get(1), inv.msg);
            }
            return printCommandHelp(inv, c, selected);
        }
        return printHelp(inv);
    }

    /** 전체 도움말: 명령(정식 이름·약어), 공통 옵션 */
    static ExitCode printHelp(Invocation inv) {
        String v = JpkCli.productVersion();
        if (inv.json) {
            List<Object> cmds = new ArrayList<Object>();
            for (CommandSpec c : inv.registry.commands()) {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                m.put("name", c.name);
                m.put("aliases", c.aliases);
                m.put("access", c.access);
                m.put("summary", inv.msg.get(c.summaryKey));
                cmds.add(m);
            }
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            data.put("commands", cmds);
            data.put("globalOptions", optionNames(CommandRegistry.GLOBAL));
            ok(inv, "help", data);
            return ExitCode.OK;
        }
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), inv.msg.get("app.title", v));
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), inv.msg.get("help.usage", v));
        inv.out.println();
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), inv.msg.get("help.commands"));
        int width = CliOutput.columns();
        for (CommandSpec c : inv.registry.commands()) {
            CliOutput.row(inv.out, width, names(c), 16, inv.msg.get(c.summaryKey));
            if (c.hasSubcommands()) {
                printChildren(inv, c, width);
            }
        }
        inv.out.println();
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), inv.msg.get("help.globalOptions"));
        printOptions(inv, CommandRegistry.GLOBAL);
        inv.out.println();
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), inv.msg.get("help.more"));
        return ExitCode.OK;
    }

    /** 명령별 도움말: 정식 이름·약어·사용법·옵션을 함께 표시(CLI-05) */
    static ExitCode printCommandHelp(Invocation inv, CommandSpec parent, CommandSpec c) {
        String path = parent == c ? c.name : parent.name + " " + c.name;
        String key = "cli.usage." + path.replace(' ', '.');
        String usage = parent == c ? inv.msg.get(c.usageKey) : leafUsage(inv, c, key, path);
        String summary = inv.msg.get(parent.summaryKey);
        if (inv.json) {
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            data.put("name", c.name);
            data.put("aliases", c.aliases);
            data.put("access", c.access);
            data.put("summary", summary);
            data.put("usage", usage);
            data.put("options", optionNames(c.options));
            ok(inv, parent.name, data);
            return ExitCode.OK;
        }
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), (parent == c ? "" : parent.name + " ") + names(c) + " - " + summary);
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), inv.msg.get("help.command.usage", usage));
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), c.aliases.isEmpty() ? inv.msg.get("help.command.noAliases")
                : inv.msg.get("help.command.aliases", join(c.aliases)));
        if (c.hasSubcommands()) {
            inv.out.println();
            CliOutput.wrapped(inv.out, CliOutput.listColumns(), inv.msg.get("help.subcommands"));
            printChildren(inv, c, CliOutput.columns());
        } else if (!c.options.isEmpty()) {
            CliOutput.wrapped(inv.out, CliOutput.listColumns(), inv.msg.get("help.command.options"));
            printOptions(inv, c.options);
        }
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), inv.msg.get("help.globalOptions"));
        printOptions(inv, CommandRegistry.GLOBAL);
        inv.out.println();
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), inv.msg.get("help.examples"));
        String jar = "java -jar java-privacy-kit-" + JpkCli.productVersion() + ".jar ";
        CliOutput.wrapped(inv.out, CliOutput.listColumns(), "  " + jar + path + " --help");
        if (!c.aliases.isEmpty() || parent != c && !parent.aliases.isEmpty()) {
            String root = parent.aliases.isEmpty() ? parent.name : parent.aliases.get(0);
            String aliasPath = parent == c ? root : root + " "
                    + (c.aliases.isEmpty() ? c.name : c.aliases.get(0));
            CliOutput.wrapped(inv.out, CliOutput.listColumns(), "  " + jar + aliasPath + " -h");
        }
        String exampleKey = "cli.example." + path.replace(' ', '.');
        if (inv.msg.keys().contains(exampleKey)) {
            CliOutput.wrapped(inv.out, CliOutput.listColumns(), "  " + jar + inv.msg.get(exampleKey));
        }
        return ExitCode.OK;
    }

    private static String leafUsage(Invocation inv, CommandSpec leaf, String key, String path) {
        if (inv.msg.keys().contains(key)) {
            return path + " " + inv.msg.get(key);
        }
        return leaf.options.isEmpty() ? path : path + " " + inv.msg.get("help.optionalOptions");
    }

    private static void printChildren(Invocation inv, CommandSpec parent, int width) {
        List<String> items = new ArrayList<String>();
        for (CommandSpec child : parent.children()) {
            items.add(child.name + (child.aliases.isEmpty() ? "" : "/" + String.join("/", child.aliases)));
        }
        CliOutput.row(inv.out, width, parent.name, 16, String.join("  ", items));
    }

    /** version: 제품·설정 schema·카탈로그 버전과 실행 Java */
    static ExitCode version(Invocation inv) {
        if (!inv.args.isEmpty()) {
            throw CliException.usage("err.tooManyArguments", inv.msg.get("cmd.version.usage"));
        }
        Version v = Version.current();
        String java = System.getProperty("java.version") + " (" + System.getProperty("java.vendor") + ")";
        if (inv.json) {
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            data.put("product", v.product());
            data.put("schema", v.schema());
            data.put("catalog", v.catalog());
            data.put("java", java);
            ok(inv, "version", data);
            return ExitCode.OK;
        }
        inv.out.println(inv.msg.get("app.title", v.product()));
        inv.out.println("  " + inv.msg.get("version.schema") + ": " + v.schema());
        inv.out.println("  " + inv.msg.get("version.catalog") + ": " + v.catalog());
        inv.out.println("  " + inv.msg.get("version.java") + ": " + java);
        return ExitCode.OK;
    }

    /** 성공 JSON 봉투를 stdout에 쓴다(CLI-06). */
    static void ok(Invocation inv, String command, Object data) {
        ok(inv, command, data, ExitCode.OK);
    }

    /**
     * 처리는 성공했지만 결과에 따른 종료 코드(발견 1, 부분 검사 3)를 함께 알리는 JSON 봉투. 오류 봉투(error)와 구분한다.
     */
    static void ok(Invocation inv, String command, Object data, ExitCode exit) {
        Map<String, Object> env = new LinkedHashMap<String, Object>();
        env.put("schema", JpkCli.SCHEMA);
        env.put("command", command);
        env.put("ok", Boolean.TRUE);
        env.put("exitCode", exit.code());
        env.put("data", data);
        if(inv.rulePreview!=null)env.put("preview",inv.rulePreview);
        inv.out.println(Json.write(env));
    }

    private static void printOptions(Invocation inv, List<OptionSpec> options) {
        int width = CliOutput.columns();
        for (OptionSpec o : options) {
            CliOutput.row(inv.out, width, o.display(inv.msg.get("opt.value")), 27, inv.msg.get(o.helpKey));
        }
    }

    private static List<Object> optionNames(List<OptionSpec> options) {
        List<Object> out = new ArrayList<Object>();
        for (OptionSpec o : options) {
            Map<String, Object> m = new LinkedHashMap<String, Object>();
            m.put("name", "--" + o.name);
            m.put("short", o.shortName == 0 ? null : "-" + o.shortName);
            m.put("takesValue", o.takesValue);
            if (!o.aliases.isEmpty()) {
                List<String> aliases = new ArrayList<String>();
                for (String alias : o.aliases) {
                    aliases.add("--" + alias);
                }
                m.put("aliases", aliases);
            }
            out.add(m);
        }
        return out;
    }

    /** "version, ver" 형식의 정식 이름 + 약어 */
    static String names(CommandSpec c) {
        List<String> all = new ArrayList<String>();
        all.add(c.name);
        all.addAll(c.aliases);
        return join(all);
    }

    static String join(List<String> items) {
        StringBuilder b = new StringBuilder();
        for (String s : items) {
            if (b.length() > 0) {
                b.append(", ");
            }
            b.append(s);
        }
        return b.toString();
    }

    static String pad(String s, int width) {
        return CliOutput.pad(s, width);
    }
}
