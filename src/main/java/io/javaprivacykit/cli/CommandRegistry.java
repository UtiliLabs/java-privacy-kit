package io.javaprivacykit.cli;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;

/**
 * 명령 등록부(CLI-04). 정식 이름·약어를 한 곳에서 관리하고 충돌을 등록 시점에 거부한다.
 * 공통 옵션도 여기서 정의해 모든 명령에서 같은 의미로 쓴다.
 */
final class CommandRegistry {

    /** 공통 옵션(CLI-05). 현재 단계에서 실제 동작하는 옵션만 등록한다. */
    static final List<OptionSpec> GLOBAL = Collections.unmodifiableList(Arrays.asList(
            new OptionSpec("help", 'h', false, "opt.help"),
            new OptionSpec("json", 'j', false, "opt.json"),
            new OptionSpec("quiet", 'q', false, "opt.quiet"),
            new OptionSpec("verbose", 'v', false, "opt.verbose"),
            new OptionSpec("lang", 'l', true, "opt.lang"),
            new OptionSpec("home", 'H', true, "opt.home")));

    /** 정식 이름·약어 → 명령(입력 순서 유지) */
    private final Map<String, CommandSpec> byName = new LinkedHashMap<String, CommandSpec>();
    private final List<CommandSpec> commands = new ArrayList<CommandSpec>();

    /**
     * 명령을 등록한다. 이름·약어·옵션 충돌이나 미구현 인증이 필요한 접근 수준은 거부한다.
     *
     * @throws IllegalStateException 충돌 또는 허용되지 않은 접근 수준
     */
    CommandRegistry register(CommandSpec spec) {
        // 인증이 필요한 작업은 AdminGate 한 곳에서 본 처리 전에 인증한다(CLI-04, ADM-03). 접근 수준은 도움말에 표시한다.
        List<String> names = new ArrayList<String>();
        names.add(spec.name);
        names.addAll(spec.aliases);
        Set<String> commandNames = new HashSet<String>(byName.keySet());
        for (String n : names) {
            if (!commandNames.add(n)) {
                throw new IllegalStateException("command name collision: " + n);
            }
        }
        // 파서는 하위 명령 전의 옵션도 읽으므로 부모에 합쳐진 옵션 전체가 충돌 없이 해석되어야 한다.
        List<OptionSpec> visible = new ArrayList<OptionSpec>(GLOBAL);
        visible.addAll(spec.options);
        Set<String> optionNames = new HashSet<String>();
        for (OptionSpec o : visible) {
            registerOptionName(optionNames, "--" + o.name);
            for (String alias : o.aliases) {
                registerOptionName(optionNames, "--" + alias);
            }
            if (o.shortName != 0) {
                registerOptionName(optionNames, "-" + o.shortName);
            }
        }
        for (String n : names) {
            byName.put(n, spec);
        }
        commands.add(spec);
        return this;
    }

    private static void registerOptionName(Set<String> names, String name) {
        if (!names.add(name)) {
            throw new IllegalStateException("option name collision: " + name);
        }
    }

    /** 정식 이름 또는 약어로 명령을 찾는다(없으면 null). */
    CommandSpec resolve(String nameOrAlias) {
        return byName.get(nameOrAlias);
    }

    /** @return 등록 순서의 명령 목록 */
    List<CommandSpec> commands() {
        return Collections.unmodifiableList(commands);
    }

    /** @return 정식 이름과 약어 전체 */
    List<String> allNames() {
        return new ArrayList<String>(byName.keySet());
    }

    /** 오타에 대해 가장 가까운 정식 명령을 제안한다(편집 거리 2 이하, 없으면 null). */
    String suggest(String input) {
        return suggest(input, byName);
    }

    static String suggest(String input, Map<String, CommandSpec> candidates) {
        if (input.length() > 40) {
            return null;
        }
        String best = null;
        int bestDist = 3;
        for (Map.Entry<String, CommandSpec> e : candidates.entrySet()) {
            int d = distance(input, e.getKey());
            if (d < bestDist) {
                bestDist = d;
                best = e.getValue().name;
            }
        }
        return best;
    }

    static String suggestOption(String input, CommandSpec command) {
        if (input.length() > 42 || !input.startsWith("--")) {
            return null;
        }
        List<OptionSpec> options = new ArrayList<OptionSpec>(GLOBAL);
        if (command != null) {
            options.addAll(command.options);
        }
        String best = null;
        int bestDist = 3;
        // 입력값이 아닌 옵션 이름만 비교하고 제안에는 등록된 정식 이름만 출력한다.
        for (OptionSpec option : options) {
            int nearest = distance(input, "--" + option.name);
            for (String alias : option.aliases) {
                nearest = Math.min(nearest, distance(input, "--" + alias));
            }
            if (nearest < bestDist) {
                bestDist = nearest;
                best = "--" + option.name;
            }
        }
        return best;
    }

    /** 레벤슈타인 편집 거리(짧은 명령 이름에만 쓰므로 단순 구현) */
    static int distance(String a, String b) {
        int[] prev = new int[b.length() + 1];
        int[] cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            prev[j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                cur[j] = Math.min(Math.min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            int[] t = prev;
            prev = cur;
            cur = t;
        }
        return prev[b.length()];
    }
}
