package io.javaprivacykit.cli;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;

/**
 * 명령 정의(CLI-04): 정식 이름, 약어, 접근 수준, 명령 전용 옵션, 메시지 키, 처리기.
 * 정식 이름과 약어는 같은 처리기(동일 실행 경로)를 사용한다.
 */
final class CommandSpec {

    /** 명령 처리기. 종료 코드를 돌려준다. */
    interface Handler {
        ExitCode run(Invocation inv);
    }

    final String name;
    final List<String> aliases;
    final Access access;
    final List<OptionSpec> options;
    /** 요약 메시지 키 */
    final String summaryKey;
    /** 사용법 메시지 키 */
    final String usageKey;
    final Handler handler;
    final boolean requiresInitialization;
    private final Map<String, CommandSpec> subcommands;

    CommandSpec(String name, List<String> aliases, Access access, List<OptionSpec> options,
                String summaryKey, String usageKey, Handler handler) {
        this(name, aliases, access, options, summaryKey, usageKey, handler, false);
    }

    CommandSpec(String name, List<String> aliases, Access access, List<OptionSpec> options,
                String summaryKey, String usageKey, Handler handler, boolean requiresInitialization) {
        this(name, aliases, access, options, summaryKey, usageKey, handler, requiresInitialization,
                Collections.<String, CommandSpec>emptyMap());
    }

    private CommandSpec(String name, List<String> aliases, Access access, List<OptionSpec> options,
                String summaryKey, String usageKey, Handler handler, boolean requiresInitialization,
                Map<String, CommandSpec> subcommands) {
        this.name = name;
        this.aliases = Collections.unmodifiableList(new ArrayList<String>(aliases));
        this.access = access;
        this.options = Collections.unmodifiableList(new ArrayList<OptionSpec>(options));
        this.summaryKey = summaryKey;
        this.usageKey = usageKey;
        this.handler = handler;
        this.requiresInitialization = requiresInitialization;
        this.subcommands = subcommands;
    }

    /** 하위 명령의 처리기와 접근 수준은 동일한 등록 항목에서 결정한다. */
    CommandSpec withSubcommands(List<CommandSpec> children) {
        Map<String, CommandSpec> names = new LinkedHashMap<String, CommandSpec>();
        Map<String, OptionSpec> combined = new LinkedHashMap<String, OptionSpec>();
        for (OptionSpec option : options) {
            combined.put(option.name, option);
        }
        for (CommandSpec child : children) {
            List<String> childNames = new ArrayList<String>(child.aliases);
            childNames.add(child.name);
            for (String name : childNames) {
                if (names.put(name, child) != null) {
                    throw new IllegalArgumentException("duplicate subcommand");
                }
            }
            for (OptionSpec option : child.options) {
                OptionSpec previous = combined.put(option.name, option);
                if (previous != null && previous != option) {
                    throw new IllegalArgumentException("conflicting subcommand option");
                }
            }
        }
        return new CommandSpec(name, aliases, access, new ArrayList<OptionSpec>(combined.values()), summaryKey,
                usageKey, handler, requiresInitialization, Collections.unmodifiableMap(names));
    }

    boolean hasSubcommands() {
        return !subcommands.isEmpty();
    }

    CommandSpec subcommand(String name) {
        return subcommands.get(name);
    }

    List<CommandSpec> children() {
        return new ArrayList<CommandSpec>(new LinkedHashSet<CommandSpec>(subcommands.values()));
    }

    String suggestSubcommand(String name) {
        return CommandRegistry.suggest(name, subcommands);
    }

    /** 이 명령의 전용 옵션을 긴 이름으로 찾는다(없으면 null). */
    OptionSpec option(String longName) {
        for (OptionSpec o : options) {
            if (o.matches(longName)) {
                return o;
            }
        }
        return null;
    }

    /** 이 명령의 전용 옵션을 짧은 이름으로 찾는다(없으면 null). */
    OptionSpec option(char shortName) {
        for (OptionSpec o : options) {
            if (o.shortName == shortName) {
                return o;
            }
        }
        return null;
    }
}
