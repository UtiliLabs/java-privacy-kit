package io.javaprivacykit.internal.i18n;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * 한·영 메시지 정합성(BASE-07): 같은 키·같은 자리표시자, UTF-8 읽기(Java 8 포함), MessageFormat 따옴표 규칙.
 */
class MessagesTest {

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{(\\d+)[^}]*}");

    @Test
    void koreanAndEnglishKeysAndPlaceholdersMatch() {
        Messages ko = Messages.of(Messages.KO);
        Messages en = Messages.of(Messages.EN);
        assertEquals(ko.keys(), en.keys());
        Properties kp = Messages.load(Messages.KO);
        Properties ep = Messages.load(Messages.EN);
        for (String k : ko.keys()) {
            assertEquals(placeholders(kp.getProperty(k)), placeholders(ep.getProperty(k)), "placeholders of " + k);
            // 홑따옴표 하나는 MessageFormat에서 사라지므로 ''만 허용한다.
            assertFalse(kp.getProperty(k).replace("''", "").contains("'"), "single quote in ko " + k);
            assertFalse(ep.getProperty(k).replace("''", "").contains("'"), "single quote in en " + k);
        }
    }

    @Test
    void utf8IsDecodedAndFormatted() {
        Messages ko = Messages.of(Messages.KO);
        assertEquals("값", ko.get("opt.value"));
        assertEquals("알 수 없는 명령입니다: x. 혹시 'help' 명령인가요?", ko.get("err.unknownCommandHint", "x", "help"));
        assertEquals("유형 1234개 · 기본 활성 1개 · 필수 보호층 0개 · 탐지 구현 0개",
                ko.get("type.summary", 1234, 1, 0, 0));
        assertEquals("[missing.key]", ko.get("missing.key"));
    }

    /** 자리표시자 번호 → 개수 */
    private static Map<String, Integer> placeholders(String s) {
        Map<String, Integer> m = new TreeMap<String, Integer>();
        Matcher x = PLACEHOLDER.matcher(s);
        while (x.find()) {
            Integer c = m.get(x.group(1));
            m.put(x.group(1), c == null ? 1 : c + 1);
        }
        return m;
    }
}
