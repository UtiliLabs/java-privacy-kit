package io.javaprivacykit.internal.core;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.WorkLimit;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 안전 정규식 VM 회귀(QA31): 문자 클래스 범위 의미(M74), Unicode 일반 범주와 POSIX Punct(M75), 깊은 중첩 클래스의 안정 오류(M76),
 * 공개 API의 작업량 초과 내부 예외 비노출(M62)을 Java Pattern 기준과 비교한다.
 */
class RegexVmRegressionTest {

    @Test void unicodeSearchUsesScalarBoundaries(){
        String input="😀A";
        RulePattern.Cursor cursor=RulePattern.compile("(?=.)",0).matcher(input,new WorkLimit(BUDGET));
        assertTrue(cursor.find());
        assertEquals(0,cursor.start());
        assertTrue(cursor.find());
        assertEquals(2,cursor.start());
        assertFalse(cursor.find());
        assertNull(RulePattern.compile(".",0).search(input,1,BUDGET));
        assertEquals("A",firstMatch("(?<=😀)A",input));
        assertEquals("A",firstMatch("(?<=.)A",input));
    }

    private static final long BUDGET = 10_000_000L;

    private static String firstMatch(String regex, String text) {
        RulePattern.Cursor c = RulePattern.compile(regex, 0).matcher(text, new WorkLimit(BUDGET));
        return c.find() ? text.substring(c.start(), c.end()) : null;
    }

    @Test
    void classRangesFollowJavaSemantics() {
        // M74: [\d-a]는 숫자·'-'·'a'의 합집합이다('A' 오탐·'-' 미탐 금지). [a-\w] 같은 범위 끝 단축 클래스는 거부한다.
        assertEquals("-a1", firstMatch("[\\d-a]+", "A-a1"));
        Matcher java = Pattern.compile("[\\d-a]+").matcher("A-a1");
        assertTrue(java.find());
        assertEquals(java.group(), firstMatch("[\\d-a]+", "A-a1"));
        assertThrows(RulePattern.RegexRejected.class, () -> RulePattern.compile("[a-\\w]+", 0));
    }

    @Test
    void unicodeGeneralCategoriesAndPosixPunctMatchJava() {
        // M75: 지원하는 Unicode 일반 범주는 Java와 같은 문자 집합이고, \p{Punct}는 밑줄을 포함한다(Java POSIX 정의).
        String[] categories = {"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Me", "Nd", "Nl", "No", "Pc", "Pd", "Ps", "Pe", "Pi", "Pf",
                "Po", "Sm", "Sc", "Sk", "So", "Zs", "Zl", "Zp", "Cc", "Cf", "Co", "L", "N", "P", "S", "Z"};
        for (String cat : categories) {
            String regex = "\\p{" + cat + "}";
            RulePattern ours = RulePattern.compile(regex, 0);
            Pattern theirs = Pattern.compile(regex);
            for (int cp = 0; cp < 0x3100; cp += 7) {
                if (cp >= 0xD800 && cp <= 0xDFFF) {
                    continue;
                }
                String s = new String(Character.toChars(cp));
                boolean expected = theirs.matcher(s).matches();
                RulePattern.Cursor c = ours.matcher(s, new WorkLimit(BUDGET));
                boolean actual = c.find() && c.start() == 0 && c.end() == s.length();
                assertEquals(expected, actual, regex + " U+" + Integer.toHexString(cp));
            }
        }
        assertEquals("_", firstMatch("\\p{Punct}", "a_b"));
    }

    @Test
    void deeplyNestedClassesFailWithAStableError() throws Exception {
        // M76: 깊은 중첩 문자 클래스는 StackOverflowError가 아니라 명시 거부(또는 정상 처리)여야 한다. 작은 스레드 스택에서도 같다.
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 2000; i++) {
            deep.append('[');
        }
        deep.append('a');
        for (int i = 0; i < 2000; i++) {
            deep.append(']');
        }
        String pattern = deep.toString();
        AtomicReference<Throwable> failure = new AtomicReference<Throwable>();
        Thread t = new Thread(null, () -> {
            try {
                RulePattern.compile(pattern, 0);
            } catch (RulePattern.RegexRejected expected) {
                // 명시 거부는 허용되는 결과다.
            } catch (Throwable e) {
                failure.set(e);
            }
        }, "jpk-regex-depth", 256 * 1024);
        t.start();
        t.join();
        assertNull(failure.get(), String.valueOf(failure.get()));
    }

    @Test
    void publicMaskingNeverLeaksInternalWorkLimitExceptions() {
        // M62: 긴 입력의 반복 정규식 가림은 내부 WorkLimit 예외를 공개 API로 내보내지 않는다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (int n : new int[] {5000, 10000}) {
                StringBuilder value = new StringBuilder();
                for (int i = 0; i < n; i++) {
                    value.append('a');
                }
                try {
                    String masked = kit.mask(PrivacyType.CUSTOMER_ID, value, "REGEX:(a|aa)+b");
                    assertFalse(masked.contains("aaaa"), "unmasked result for " + n);
                } catch (PrivacyKitException expected) {
                    // 공개 오류 코드로 알리는 것은 허용된다.
                } catch (RuntimeException e) {
                    throw new AssertionError("internal exception leaked for " + n + ": " + e.getClass().getName(), e);
                }
            }
        }
    }
}
