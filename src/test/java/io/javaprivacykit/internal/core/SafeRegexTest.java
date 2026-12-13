package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.WorkLimit;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 신규 엔진 공통 안전 정규식 VM(RulePattern) 검증(RX-01/02/05, FORCE-04): 지원 문법의 Java Pattern 차등 비교(find·그룹 위치·matches·lookingAt),
 * 치환 문법 비교, 미지원 문법 명시 거부, 선형 시간·작업량 한도. 무작위 패턴·입력은 고정 시드로 재현 가능하다.
 */
class SafeRegexTest {

    private static final long BUDGET = 10_000_000L;
    /** Java 19+에서 \b가 ASCII \w 기준으로 바뀌었으므로 그 이전 런타임에서는 \b 비교를 생략한다(RX-01 문서화 차이). */
    private static final boolean JAVA19 = javaVersion() >= 19;

    private static int javaVersion() {
        String v = System.getProperty("java.specification.version");
        return v.startsWith("1.") ? Integer.parseInt(v.substring(2)) : Integer.parseInt(v);
    }

    /** 무작위 패턴 생성기(지원 문법만) */
    private static final class Gen {
        final Random r;
        int names;
        /** 캡처 그룹 번호(여는 괄호 순서, Java와 같음) */
        int groups;
        /** 반복(수량자) 그룹 안에서 생성 중인 깊이 */
        int quantDepth;
        /**
         * 그룹 위치 비교에서 제외할 그룹: 반복되는 그룹이거나 그 안의 캡처. Java GroupCurly는 반복을 되돌릴 때 안쪽 캡처를
         * 복원하지 않아 실제 일치에 쓰이지 않은 반복의 위치를 보고할 수 있다(RX-02 문서화 차이, 전체 일치 위치는 비교).
         */
        final java.util.Set<Integer> excluded = new java.util.HashSet<Integer>();

        Gen(long seed) {
            r = new Random(seed);
        }

        String pattern() {
            names = 0;
            groups = 0;
            quantDepth = 0;
            excluded.clear();
            String[] prefix = {"", "", "", "(?i)", "(?m)", "(?s)", "(?d)", "(?im)", "(?x)"};
            String p = prefix[r.nextInt(prefix.length)];
            return p + alt(0);
        }

        String alt(int d) {
            StringBuilder b = new StringBuilder(seq(d));
            int n = r.nextInt(4) == 0 ? 1 + r.nextInt(2) : 0;
            for (int k = 0; k < n; k++) {
                b.append('|').append(seq(d));
            }
            return b.toString();
        }

        String seq(int d) {
            StringBuilder b = new StringBuilder();
            int n = 1 + r.nextInt(4);
            for (int k = 0; k < n; k++) {
                b.append(atom(d));
            }
            return b.toString();
        }

        /** 캡처 그룹 1개 생성(번호 부여 후 내용 생성) */
        String capture(String open, int d, boolean quantified) {
            int gnum = ++groups;
            if (quantified || quantDepth > 0) {
                excluded.add(gnum);
            }
            return open + inner(d, quantified) + ")";
        }

        String inner(int d, boolean quantified) {
            if (quantified) {
                quantDepth++;
            }
            String a = alt(d + 1);
            if (quantified) {
                quantDepth--;
            }
            return a;
        }

        String atom(int d) {
            int k = r.nextInt(d < 3 ? 30 : 18);
            String a;
            boolean quantifiable = true;
            boolean q = r.nextInt(10) < 3;
            switch (k) {
                case 0: case 1: case 2: a = "a"; break;
                case 3: a = "b"; break;
                case 4: a = "가"; break;
                case 5: a = "1"; break;
                case 6: a = "\\."; break;
                case 7: a = "[ab가]"; break;
                case 8: a = "[^a\\n]"; break;
                case 9: a = "[a-cA]"; break;
                case 10: a = "\\d"; break;
                case 11: a = "\\w"; break;
                case 12: a = "\\s"; break;
                case 13: a = "."; break;
                case 14: a = r.nextBoolean() ? "\\p{L}" : "\\p{IsHangul}"; break;
                case 15: a = "[\\w&&[^_1]]"; break;
                case 16: a = "\\n"; break;
                case 17: a = "B"; break;
                case 18: a = capture("(", d, q); break;
                case 19: a = "(?:" + inner(d, q) + ")"; break;
                case 20: a = capture("(?<g" + (++names) + ">", d, q); break;
                case 21: {
                    String[] an = {"^", "$", "\\A", "\\z", "\\Z"};
                    a = an[r.nextInt(an.length)];
                    quantifiable = false;
                    break;
                }
                case 22: {
                    if (!JAVA19) {
                        a = "a";
                        break;
                    }
                    a = r.nextBoolean() ? "\\b" : "\\B";
                    quantifiable = false;
                    break;
                }
                case 23: case 24: {
                    String[] lk = {"(?=", "(?!", "(?<=", "(?<!"};
                    a = lk[r.nextInt(lk.length)] + bounded() + ")";
                    quantifiable = false;
                    break;
                }
                case 25: {
                    String[] f = {"(?i:", "(?s:", "(?m:", "(?-i:"};
                    a = f[r.nextInt(f.length)] + inner(d, q) + ")";
                    break;
                }
                case 26: a = "\\x61"; break;
                case 27: a = "\\Qa.\\E"; break;
                case 28: a = "[.\\-]"; break;
                default: a = "\\R"; break;
            }
            if (quantifiable && q) {
                String[] qs = {"*", "+", "?", "{0,2}", "{1,3}", "{2}", "{1,}"};
                a += qs[r.nextInt(qs.length)] + (r.nextInt(10) < 3 ? "?" : "");
            }
            return a;
        }

        /** lookaround 내용(길이 제한) */
        String bounded() {
            StringBuilder b = new StringBuilder();
            int n = 1 + r.nextInt(3);
            String[] simple = {"a", "b", "가", "\\d", "[ab]", ".", "\\s", "A"};
            for (int k = 0; k < n; k++) {
                b.append(simple[r.nextInt(simple.length)]);
                if (r.nextInt(4) == 0) {
                    b.append(r.nextBoolean() ? "?" : "{0,2}");
                }
            }
            if (r.nextInt(5) == 0) {
                b.append('|').append(simple[r.nextInt(simple.length)]);
            }
            return b.toString();
        }

        String input() {
            String alphabet = "aaabbAB가나12 \n\r_.";
            int n = r.nextInt(13);
            StringBuilder b = new StringBuilder();
            for (int k = 0; k < n; k++) {
                b.append(alphabet.charAt(r.nextInt(alphabet.length())));
            }
            return b.toString();
        }
    }

    /**
     * JPK 정규식 계약(실행 JDK 무관): 빈 문자열과 일치할 수 있는 하위식의 무한 반복은 한 회차가 빈 문자열과 일치하면
     * 반복을 끝낸다. 기대값은 Java 8·11·21의 java.util.regex 결과와 같다(차등 시험과 별도로 고정 계약을 확인).
     */
    @Test
    void emptyIterationTerminatesUnboundedLoops() {
        String[][] cases = {{"(?:1*?){1,}", "1", "[0,0][1,1]"}, {"(?:a*?)+", "aa", "[0,0][1,1][2,2]"},
            {"(?:a*?)*", "aa", "[0,0][1,1][2,2]"}, {"(?:a*)*b", "aab", "[0,3]"}, {"(?:a|)+", "aa", "[0,2][2,2]"},
            {"(?:|a)+", "aa", "[0,0][1,1][2,2]"}, {"(?:a?)+?b", "aab", "[0,3]"}, {"x(?:y*?)+z", "xyyz", "[0,4]"},
            {"(?:\\d*?){2,}", "123", "[0,0][1,1][2,2][3,3]"}, {"(?:b*?)+a", "bba", "[0,3]"},
            {"(?im)(?:1*?){1,}", "A1\nbA\r", "[0,0][1,1][2,2][3,3][4,4][5,5][6,6]"}};
        for (String[] c : cases) {
            RulePattern re = RulePattern.compile(c[0], 0);
            StringBuilder found = new StringBuilder();
            int from = 0;
            while (from <= c[1].length()) {
                RulePattern.Match m = re.search(c[1], from, BUDGET);
                if (m == null) {
                    break;
                }
                found.append('[').append(m.start()).append(',').append(m.end()).append(']');
                from = m.end() > m.start() ? m.end() : m.end() + 1;
            }
            assertEquals(c[2], found.toString(), c[0]);
            assertTrue(re.matchesAll(c[1], BUDGET) || c[0].startsWith("(?im)"), c[0] + " matches");
        }
    }

    /**
     * FQA-11 고정 회귀: 빈 반복 안 그룹 재진입 좌표, 대소문자 무시 시 대소문자 속성 클래스, x 모드 문자 클래스 공백·주석,
     * 빈 입력·줄 끝 다중행 ^ 위치를 Java Pattern과 같은 결과로 고정한다(런타임 차등 비교와 별개로 기대값을 독립 확정).
     */
    @Test
    void fixedSemanticContracts() {
        // {패턴, 입력, 기대 find 목록(그룹 0..n 좌표)}
        String[][] cases = {
            {"(a?)*", "a", "[0,1|1,1][1,1|1,1]"},
            {"(a?)*b", "b", "[0,1|0,0]"},
            {"(?i)\\p{Lu}+", "aB", "[0,2]"},
            {"(?i)\\p{Lower}", "A", "[0,1]"},
            {"(?x)[a b]+", "a b", "[0,1][2,3]"},
            {"(?x)[a#b\n c]+", "ac#", "[0,2]"},
            // Java Pattern과 같이 다중행 ^는 입력 끝(빈 입력 포함)에서 일치하지 않는다.
            {"(?m)^", "", ""},
            {"(?m)^", "a\n", "[0,0]"},
            {"(?m)^a", "b\na", "[2,3]"}};
        for (String[] c : cases) {
            RulePattern re = RulePattern.compile(c[0], 0);
            StringBuilder found = new StringBuilder();
            int from = 0;
            while (from <= c[1].length()) {
                RulePattern.Match m = re.search(c[1], from, BUDGET);
                if (m == null) {
                    break;
                }
                found.append('[');
                for (int g = 0; g <= re.groupCount(); g++) {
                    found.append(g == 0 ? "" : "|").append(m.start(g)).append(',').append(m.end(g));
                }
                found.append(']');
                from = m.end() > m.start() ? m.end() : m.end() + 1;
            }
            assertEquals(c[2], found.toString(), c[0].replace("\n", "\\n"));
        }
    }

    @Test
    void differentialAgainstJavaPattern() {
        Gen g = new Gen(20261127L);
        int compared = 0;
        int rejectedByUs = 0;
        int patterns = 0;
        List<String> mismatches = new ArrayList<String>();
        for (int t = 0; t < 4000 && mismatches.size() < 10; t++) {
            String p = g.pattern();
            Pattern jp;
            try {
                jp = Pattern.compile(p);
            } catch (PatternSyntaxException e) {
                try {
                    RulePattern.compile(p, 0);
                    mismatches.add("accepted invalid Java pattern: " + p);
                } catch (RulePattern.RegexRejected ok) {
                    // 둘 다 거부: 일치
                }
                continue;
            }
            RulePattern re;
            try {
                re = RulePattern.compile(p, 0);
            } catch (RulePattern.RegexRejected e) {
                rejectedByUs++; // 지원 범위 밖(명시 거부)
                continue;
            }
            patterns++;
            assertEquals(jp.matcher("").groupCount(), re.groupCount(), "group count: " + p);
            for (int k = 0; k < 12 && mismatches.size() < 10; k++) {
                String s = g.input();
                Matcher m = jp.matcher(s);
                for (int from = 0; from <= s.length(); from++) {
                    boolean jf = m.find(from);
                    RulePattern.Match ours = re.search(s, from, BUDGET);
                    compared++;
                    String where = "pattern=" + p + " input=" + escape(s) + " from=" + from;
                    if (jf != (ours != null)) {
                        mismatches.add("find " + jf + " vs " + (ours != null) + " " + where);
                        break;
                    }
                    if (jf) {
                        for (int gi = 0; gi <= m.groupCount(); gi++) {
                            if (g.excluded.contains(gi)) {
                                continue; // 반복 그룹 캡처는 전체 일치 위치만 비교(문서화 차이)
                            }
                            if (m.start(gi) != ours.start(gi) || m.end(gi) != ours.end(gi)) {
                                mismatches.add("group " + gi + " java[" + m.start(gi) + "," + m.end(gi) + "] ours["
                                        + ours.start(gi) + "," + ours.end(gi) + "] " + where);
                                break;
                            }
                        }
                    }
                }
                boolean jm = jp.matcher(s).matches();
                if (jm != re.matchesAll(s, BUDGET)) {
                    mismatches.add("matches " + jm + " pattern=" + p + " input=" + escape(s));
                }
                Matcher lm = jp.matcher(s);
                boolean jl = lm.lookingAt();
                RulePattern.Match ol = re.at(s, 0, new WorkLimit(BUDGET));
                if (jl != (ol != null) || (jl && lm.end() != ol.end())) {
                    mismatches.add("lookingAt pattern=" + p + " input=" + escape(s));
                }
                compared += 2;
            }
        }
        // 검수 증거: 비교 건수·지원 패턴 수·명시 거부 수(원문 없음)
        System.out.println("RulePattern differential: compared=" + compared + " patterns=" + patterns + " rejected="
                + rejectedByUs + " java=" + System.getProperty("java.version"));
        assertTrue(mismatches.isEmpty(), mismatches.size() + " mismatch(es), first: " + mismatches);
        assertTrue(compared > 50000, "too few comparisons: " + compared);
        assertTrue(patterns > 2000, "too few supported patterns: " + patterns + " rejected=" + rejectedByUs);
    }

    @Test
    void replacementMatchesJavaMatcherSyntax() {
        String[][] cases = {
            {"(\\d{3})-(\\d{4})-(\\d{4})", "$1-****-$3", "tel 010-1234-5678 end"},
            {"(?<user>[a-z]+)@(?<host>[a-z.]+)", "${user}@***", "mail kim@example.com x"},
            {"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)", "$11-$1", "abcdefghijk"},
            {"(a)", "$10", "a"},
            {"(x)?y", "[$1]", "y"},
            {"(\\w+)", "\\$1 \\\\ $1", "word"},
        };
        for (String[] c : cases) {
            RulePattern re = RulePattern.compile(c[0], 0);
            RulePattern.Replacement rep = RulePattern.Replacement.parse(c[1], re);
            RulePattern.Match m = re.search(c[2], 0, BUDGET);
            assertNotNull(m, c[0]);
            Matcher jm = Pattern.compile(c[0]).matcher(c[2]);
            assertTrue(jm.find());
            StringBuffer sb = new StringBuffer();
            jm.appendReplacement(sb, c[1]);
            String javaRep = sb.substring(jm.start());
            assertEquals(javaRep, rep.expand(c[2], m, 1000), "replacement " + c[1]);
        }
        RulePattern re = RulePattern.compile("(a)(?<n>b)", 0);
        for (String bad : new String[] {"$2", "${x}", "$", "abc\\", "$a"}) {
            assertThrows(RulePattern.RegexRejected.class, () -> RulePattern.Replacement.parse(bad.equals("$2") ? "$3" : bad,
                    re), bad);
        }
        assertEquals(1, RulePattern.Replacement.parse("$1", re).referencedGroups().size());
        assertNull(RulePattern.Replacement.parse("$1$1$1", re).expand("ab", re.search("ab", 0, BUDGET), 2));
    }

    @Test
    void unsupportedSyntaxIsRejectedExplicitly() {
        String[][] cases = {
            {"(a)\\1", "BACKREFERENCE_UNSUPPORTED"}, {"(?<n>a)\\k<n>", "BACKREFERENCE_UNSUPPORTED"},
            {"(?>a)", "ATOMIC_UNSUPPORTED"}, {"a++", "POSSESSIVE_UNSUPPORTED"}, {"a*+", "POSSESSIVE_UNSUPPORTED"},
            {"(?=a*)b", "LOOKAROUND_UNBOUNDED"}, {"(?<=a+)b", "LOOKAROUND_UNBOUNDED"},
            {"(?=a{256})", "LOOKAROUND_TOO_LONG"}, {"(?=(a))", "CAPTURE_IN_LOOKAROUND"},
            {"\\G", "ESCAPE_UNSUPPORTED"}, {"\\X", "ESCAPE_UNSUPPORTED"}, {"(?U)a", "FLAG_UNSUPPORTED"},
            {"a{1001}", "REPEAT_LIMIT"}, {"a{", "BRACE_NOT_QUANTIFIER"}, {"[^a&&b]", "NEGATED_CLASS_OPERATION"},
            {"[^a[b]]", "NEGATED_CLASS_OPERATION"}, {"\\p{NoSuch}", "PROPERTY_UNKNOWN"}, {"(a", "UNBALANCED_PAREN"},
            {"a)", "UNBALANCED_PAREN"}, {"*a", "DANGLING_QUANTIFIER"}, {"^*", "REPEAT_ASSERTION"},
            {"[]", "CLASS_EMPTY"}, {"(?<1a>x)", "GROUP_NAME_INVALID"}, {"(?<a>x)(?<a>y)", "GROUP_NAME_DUPLICATE"},
            {"\\q", "ESCAPE_UNSUPPORTED"}, {"a**", "NESTED_QUANTIFIER"},
        };
        for (String[] c : cases) {
            RulePattern.RegexRejected e = assertThrows(RulePattern.RegexRejected.class, () -> RulePattern.compile(c[0], 0),
                    c[0]);
            assertEquals(c[1], e.code(), c[0]);
            assertFalse(e.hint().isEmpty());
            assertFalse(e.getMessage().contains(c[0]), "message must not echo the pattern");
        }
        StringBuilder big = new StringBuilder();
        for (int k = 0; k < 5000; k++) {
            big.append('a');
        }
        assertEquals("PATTERN_TOO_LONG", assertThrows(RulePattern.RegexRejected.class,
                () -> RulePattern.compile(big.toString(), 0)).code());
        assertEquals("PROGRAM_TOO_LARGE", assertThrows(RulePattern.RegexRejected.class,
                () -> RulePattern.compile("(?:a{1000}){1000}", 0)).code());
    }

    @Test
    void koreanUnicodeFlagsAndNamedGroups() {
        RulePattern re = RulePattern.compile("(?<name>\\p{IsHangul}{2,4})\\s*님", 0);
        RulePattern.Match m = re.search("고객 홍길동 님 안녕하세요", 0, BUDGET);
        assertNotNull(m);
        assertEquals(3, m.start("name"));
        assertEquals(6, m.end("name"));
        assertTrue(RulePattern.compile("\\p{InHangul_Syllables}+", 0).matchesAll("한글", BUDGET));
        assertTrue(RulePattern.compile("(?iu)straße", 0).matchesAll("STRAßE", BUDGET));
        assertTrue(RulePattern.compile("(?<=주민번호:)\\d{6}", 0).search("주민번호:000000", 0, BUDGET) != null);
        assertNull(RulePattern.compile("(?<!주민번호:)\\d{6}", 0).search("주민번호:000000", 0, BUDGET));
        assertTrue(RulePattern.compile("a.b", Pattern.DOTALL).matchesAll("a\nb", BUDGET));
        assertFalse(RulePattern.compile("a.b", 0).matchesAll("a\nb", BUDGET));
        assertTrue(RulePattern.compile("^b$", Pattern.MULTILINE).search("a\nb\nc", 0, BUDGET) != null);
        assertTrue(RulePattern.compile(" a  b # comment", Pattern.COMMENTS).matchesAll("ab", BUDGET));
        // 선택 순서상 짧은 일치가 먼저여도 전체 일치를 찾는다(허용 목록 판정)
        assertTrue(RulePattern.compile("a|ab", 0).matchesAll("ab", BUDGET));
    }

    @Test
    void linearTimeAndBudget() {
        StringBuilder sb = new StringBuilder();
        for (int k = 0; k < 20000; k++) {
            sb.append('a');
        }
        String s = sb.toString();
        long t0 = System.nanoTime();
        for (String p : new String[] {"(a|a)*b", "(a*)*b", "(a|aa)+$c", "(?:a+)+b", "(?=a{0,10}b)a"}) {
            assertNull(RulePattern.compile(p, 0).search(s, 0, Long.MAX_VALUE), p);
        }
        long ms = (System.nanoTime() - t0) / 1_000_000L;
        assertTrue(ms < 20000, "pathological patterns must stay linear: " + ms + "ms");
        assertThrows(RulePattern.BudgetExceeded.class, () -> RulePattern.compile("(a|a)*b", 0).search(s, 0, 1000));
    }

    private static String escape(String s) {
        return s.replace("\n", "\\n").replace("\r", "\\r");
    }
}
