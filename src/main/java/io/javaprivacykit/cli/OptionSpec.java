package io.javaprivacykit.cli;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * 옵션 정의(CLI-05): 긴 이름, 선택적 짧은 이름, 값 필요 여부, 도움말 메시지 키.
 */
final class OptionSpec {

    /** 긴 이름(앞의 "--" 제외) */
    final String name;
    /** 짧은 이름 문자(없으면 0) */
    final char shortName;
    /** 값이 필요한 옵션인지 */
    final boolean takesValue;
    /** 도움말 메시지 키 */
    final String helpKey;
    final List<String> aliases;

    OptionSpec(String name, char shortName, boolean takesValue, String helpKey, String... aliases) {
        this.name = name;
        this.shortName = shortName;
        this.takesValue = takesValue;
        this.helpKey = helpKey;
        this.aliases = Collections.unmodifiableList(Arrays.asList(aliases.clone()));
    }

    boolean matches(String longName) {
        return name.equals(longName) || aliases.contains(longName);
    }

    /** 도움말 표시용 이름("-j, --json" 또는 "    --group <값>") */
    String display(String valueLabel) {
        String s = (shortName != 0 ? "-" + shortName + ", " : "    ") + "--" + name;
        for (String alias : aliases) {
            s += ", --" + alias;
        }
        return takesValue ? s + " <" + valueLabel + ">" : s;
    }
}
