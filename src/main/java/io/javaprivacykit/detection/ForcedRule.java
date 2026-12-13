package io.javaprivacykit.detection;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.policy.ProtectionAction;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 강제 탐지 규칙(FORCE-01~05, 확정 계약). 자동 탐지 신뢰도와 관계없이 조건을 만족하면 적용된다. 불변 객체.
 *
 * <pre>{@code
 * // ABC 뒤 3자를 건너뛴 후 한글 3자를 이름으로 보호: "ABC001홍길동" → "ABC001홍*동"
 * ForcedRule r = ForcedRule.builder("CUSTOM_NAME_001").type(PrivacyType.NAME_KR)
 *     .anchor("ABC").skip(3).target(3, ForcedRule.CharClass.HANGUL).format("NAME").build();
 * }</pre>
 *
 * <p>조건 단계(skip/expect/expectClass/notExpect)와 대상(target*)을 분리하며, {@link Builder#or()}로 대안 경로(OR)를,
 * 한 경로 안의 단계 나열로 AND를, notExpect·notClass로 NOT을 표현한다. 단위는 code point(기본) 또는 지정 문자셋의
 * 바이트이며, 바이트 경계가 문자 중간에 떨어지면 그 위치에서는 규칙이 맞지 않는다(FORCE-103).</p>
 */
public final class ForcedRule {

    /** 문자 클래스 */
    public enum CharClass {
        /** 모든 문자(줄바꿈은 LINE 범위에서 제외) */
        ANY,
        /** ASCII 숫자 */
        DIGIT,
        /** ASCII 영문자 */
        ALPHA,
        /** ASCII 영문자·숫자 */
        ALNUM,
        /** 한글 음절 */
        HANGUL,
        /** 공백이 아닌 문자 */
        NON_SPACE
    }

    /** 위치·길이 단위 */
    public enum Unit {
        /** Unicode code point(기본) */
        CODE_POINT,
        /** 지정 문자셋의 인코딩 바이트 */
        BYTE
    }

    /** 검색 범위 */
    public enum Scope {
        /** 줄 안에서만(조건·대상이 줄바꿈을 넘지 않음, 기본) */
        LINE,
        /** 전체 입력 */
        WHOLE,
        /**
         * 레코드 안에서만: CSV/TSV 행(인용 셀 안 줄바꿈 포함), Properties 논리 행(역슬래시 연속 행), JSON·XML·YAML 문서,
         * 일반 텍스트는 한 행과 공백·탭으로 시작하는 연속 행(여러 줄 로그 레코드). 조건·대상이 레코드 경계를 넘지 않는다.
         */
        RECORD,
        /** 필드 값 안에서만: 구조 형식의 말단 값, 일반 텍스트의 key=value·key: value 값. 조건·대상이 값 경계를 넘지 않는다. */
        FIELD
    }

    /** 단계 종류(내부 실행 계획용, 공개 계약은 Builder 메서드) */
    public enum StepKind {
        /** 지정 개수만큼 건너뜀 */
        SKIP,
        /** 고정 문자열이 있어야 함 */
        EXPECT,
        /** 문자 종류가 지정 개수 있어야 함 */
        EXPECT_CLASS,
        /** 고정 문자열이 없어야 함 */
        NOT_EXPECT,
        /** 다음 문자가 문자 종류가 아니어야 함 */
        NOT_CLASS,
        /** 보호 대상(고정·가변 길이) */
        TARGET,
        /** 끝 문자열 전까지 보호 대상 */
        TARGET_UNTIL
    }

    /** 조건·대상 단계(불변) */
    public static final class Step {
        /** 단계 종류 */
        public final StepKind kind;
        /** 최소 개수 */
        public final int min;
        /** 최대 개수 */
        public final int max;
        /** 문자 종류 */
        public final CharClass charClass;
        /** 고정 문자열 */
        public final String literal;

        Step(StepKind kind, int min, int max, CharClass charClass, String literal) {
            this.kind = kind;
            this.min = min;
            this.max = max;
            this.charClass = charClass;
            this.literal = literal;
        }
    }

    private final String id;
    private final String name;
    private final String group;
    private final String description;
    private final PrivacyType type;
    private final String anchor;
    private final String pattern;
    /** 정규식 규칙의 보호 대상 그룹(번호 또는 이름, 없으면 전체 일치) */
    private final String targetGroup;
    private final List<List<Step>> alternatives;
    private final Unit unit;
    private final Charset charset;
    private final Scope scope;
    private final boolean caseInsensitive;
    private final int nth;
    private final boolean all;
    private final int maxMatches;
    private final int priority;
    private final boolean enabled;
    private final LocalDate expires;
    private final ProtectionAction action;
    private final String format;
    private final List<String[]> testCases;

    private ForcedRule(Builder b) {
        this.id = b.id;
        this.name = b.name;
        this.group = b.group;
        this.description = b.description;
        this.type = b.type;
        this.anchor = b.anchor;
        this.pattern = b.pattern;
        this.targetGroup = b.targetGroup;
        List<List<Step>> alts = new ArrayList<List<Step>>();
        for (List<Step> a : b.alternatives) {
            alts.add(Collections.unmodifiableList(new ArrayList<Step>(a)));
        }
        this.alternatives = Collections.unmodifiableList(alts);
        this.unit = b.unit;
        this.charset = b.charset;
        this.scope = b.scope;
        this.caseInsensitive = b.caseInsensitive;
        this.nth = b.nth;
        this.all = b.all;
        this.maxMatches = b.maxMatches;
        this.priority = b.priority;
        this.enabled = b.enabled;
        this.expires = b.expires;
        this.action = b.action;
        this.format = b.format;
        List<String[]> cases = new ArrayList<String[]>(b.testCases.size());
        for (String[] tc : b.testCases) {
            cases.add(tc.clone());
        }
        this.testCases = Collections.unmodifiableList(cases);
    }

    /**
     * 빌더를 만든다.
     *
     * @param id 규칙 ID(영문 대문자로 시작, 대문자·숫자·밑줄 2~64자)
     * @return 빌더
     */
    public static Builder builder(String id) {
        return new Builder(id);
    }

    /**
     * 규칙 ID를 돌려준다.
     *
     * @return 규칙 ID
     */
    public String id() {
        return id;
    }

    /**
     * 이름을 돌려준다.
     *
     * @return 이름
     */
    public String name() {
        return name;
    }

    /**
     * 그룹(일괄 활성화·조회용)을 돌려준다.
     *
     * @return 그룹(일괄 활성화·조회용)
     */
    public String group() {
        return group;
    }

    /**
     * 설명을 돌려준다.
     *
     * @return 설명
     */
    public String description() {
        return description;
    }

    /**
     * 보호 유형을 돌려준다.
     *
     * @return 보호 유형
     */
    public PrivacyType type() {
        return type;
    }

    /**
     * 시작 문자열(없으면 null)을 돌려준다.
     *
     * @return 시작 문자열(없으면 null)
     */
    public String anchor() {
        return anchor;
    }

    /**
     * 안전 정규식(없으면 null)을 돌려준다.
     *
     * @return 안전 정규식(없으면 null)
     */
    public String pattern() {
        return pattern;
    }

    /**
     * 정규식 규칙의 보호 대상 그룹(번호·이름, 없으면 null = 전체 일치)을 돌려준다.
     *
     * @return 정규식 규칙의 보호 대상 그룹(번호·이름, 없으면 null = 전체 일치)
     */
    public String targetGroup() {
        return targetGroup;
    }

    /**
     * 대안 경로별 단계 목록(OR × AND)을 돌려준다.
     *
     * @return 대안 경로별 단계 목록(OR × AND)
     */
    public List<List<Step>> alternatives() {
        return alternatives;
    }

    /**
     * 단위를 돌려준다.
     *
     * @return 단위
     */
    public Unit unit() {
        return unit;
    }

    /**
     * 바이트 단위 문자셋을 돌려준다.
     *
     * @return 바이트 단위 문자셋
     */
    public Charset charset() {
        return charset;
    }

    /**
     * 검색 범위를 돌려준다.
     *
     * @return 검색 범위
     */
    public Scope scope() {
        return scope;
    }

    /**
     * 대소문자 무시 여부(시작 문자열·문자열 조건).
     *
     * @return 대소문자 무시 여부(시작 문자열·문자열 조건)
     */
    public boolean caseInsensitive() {
        return caseInsensitive;
    }

    /**
     * 이 규칙을 적용할 일치 순번을 돌려준다(1부터). 0은 순번 미지정으로, {@link #all()}이면 모든 일치에, 아니면 첫 일치에 적용한다.
     *
     * @return 적용할 일치 순번(미지정이면 0)
     */
    public int nth() {
        return nth;
    }

    /**
     * 모든 일치 적용 여부(false면 첫 일치만).
     *
     * @return 모든 일치 적용 여부(false면 첫 일치만)
     */
    public boolean all() {
        return all;
    }

    /**
     * 입력당 최대 일치 수를 돌려준다.
     *
     * @return 입력당 최대 일치 수
     */
    public int maxMatches() {
        return maxMatches;
    }

    /**
     * 우선순위(클수록 우선, 같으면 ID 순)를 돌려준다.
     *
     * @return 우선순위(클수록 우선, 같으면 ID 순)
     */
    public int priority() {
        return priority;
    }

    /**
     * 활성 여부(만료일이 지나면 비활성으로 취급).
     *
     * @return 활성 여부(만료일이 지나면 비활성으로 취급)
     */
    public boolean enabled() {
        return enabled && (expires == null || !LocalDate.now().isAfter(expires));
    }

    /**
     * 만료일(없으면 null)을 돌려준다.
     *
     * @return 만료일(없으면 null)
     */
    public LocalDate expires() {
        return expires;
    }

    /**
     * 처리 액션을 돌려준다.
     *
     * @return 처리 액션
     */
    public ProtectionAction action() {
        return action;
    }

    /**
     * 보호 포맷(없으면 유형 기본)을 돌려준다.
     *
     * @return 보호 포맷(없으면 유형 기본)
     */
    public String format() {
        return format;
    }

    /**
     * 테스트 케이스 [입력, 기대 출력] 목록(합성 값)을 돌려준다.
     *
     * @return 테스트 케이스 [입력, 기대 출력] 목록(합성 값)
     */
    public List<String[]> testCases() {
        // 불변 계약: 호출자가 반환 배열을 바꿔도 등록된 규칙의 시험 기대값은 바뀌지 않는다(배열 사본 반환, API-05).
        List<String[]> copy = new ArrayList<String[]>(testCases.size());
        for (String[] tc : testCases) {
            copy.add(tc.clone());
        }
        return Collections.unmodifiableList(copy);
    }

    @Override
    public String toString() {
        return "ForcedRule[" + id + ", " + type + ", " + action + (enabled() ? "" : ", disabled") + "]";
    }

    /**
     *  그룹 이름·번호를 번호로(없으면 -1). 내부 매처와 등록 검증이 같은 규칙을 쓴다. 
     *
     * @param re re 값
     * @param g 문자열
     * @return 값
     */
    private static int groupIndex(RulePattern re, String g) {
        Integer n = re.groupNames().get(g);
        if (n == null) {
            try {
                n = Integer.parseInt(g);
            } catch (NumberFormatException e) {
                return -1;
            }
        }
        return n >= 0 && n <= re.groupCount() ? n : -1;
    }

    /** 규칙 빌더 */
    public static final class Builder {

        private final String id;
        private String name;
        private String group = "default";
        private String description = "";
        private PrivacyType type;
        private String anchor;
        private String pattern;
        private String targetGroup;
        private final List<List<Step>> alternatives = new ArrayList<List<Step>>();
        private Unit unit = Unit.CODE_POINT;
        private Charset charset = StandardCharsets.UTF_8;
        private Scope scope = Scope.LINE;
        private boolean caseInsensitive;
        private int nth;
        private boolean all = true;
        private int maxMatches = 10000;
        private int priority;
        private boolean enabled = true;
        private LocalDate expires;
        private ProtectionAction action = ProtectionAction.MASK;
        private String format;
        private final List<String[]> testCases = new ArrayList<String[]>();

        private Builder(String id) {
            if (id == null || !id.matches("[A-Z][A-Z0-9_]{1,63}")) {
                throw invalid("rule id must match [A-Z][A-Z0-9_]{1,63}");
            }
            this.id = id;
            this.name = id;
            alternatives.add(new ArrayList<Step>());
        }

        private List<Step> current() {
            return alternatives.get(alternatives.size() - 1);
        }

        /**
         *  이름 
         *
         * @param v 문자열
         * @return 이 빌더
         */
        public Builder name(String v) {
            this.name = text(v, 128);
            return this;
        }

        /**
         *  그룹 
         *
         * @param v 문자열
         * @return 이 빌더
         */
        public Builder group(String v) {
            this.group = text(v, 64);
            return this;
        }

        /**
         *  설명 
         *
         * @param v 문자열
         * @return 이 빌더
         */
        public Builder description(String v) {
            this.description = text(v, 512);
            return this;
        }

        /**
         *  보호 유형(필수) 
         *
         * @param t 개인정보 유형
         * @return 이 빌더
         */
        public Builder type(PrivacyType t) {
            this.type = t;
            return this;
        }

        /**
         *  시작 문자열(1~256자) 
         *
         * @param a 문자열
         * @return 이 빌더
         */
        public Builder anchor(String a) {
            if (a == null || a.isEmpty() || a.length() > 256) {
                throw invalid("anchor must be 1..256 chars");
            }
            this.anchor = a;
            return this;
        }

        /**
         * 안전 정규식(자체 선형 엔진, 역참조·전후방 탐색 등 거부). 시작 문자열과 함께 쓰면 시작 문자열 바로 뒤에서
         * 일치해야 하며, 일치 구간 전체가 대상이 된다.
         *
         * @param regex 정규식
         * @return 이 빌더
         */
        public Builder pattern(String regex) {
            if (regex == null || regex.isEmpty() || regex.length() > 1024) {
                throw invalid("pattern must be 1..1024 chars");
            }
            this.pattern = regex;
            return this;
        }

        /**
         * 정규식 규칙에서 보호할 캡처 그룹(번호 또는 이름). 나머지 일치 부분은 조건으로만 쓰고 보존한다(RX-05).
         * 예: {@code pattern("CUST(?<no>\\d{6})").targetGroup("no")}
         *
         * @param group 그룹
         * @return 이 빌더
         */
        public Builder targetGroup(String group) {
            if (group == null || group.trim().isEmpty() || group.length() > 32) {
                throw invalid("target group must be a group number or name");
            }
            this.targetGroup = group.trim();
            return this;
        }

        /**
         *  n 단위 건너뛰기(문자 종류 무관) 
         *
         * @param n 수
         * @return 이 빌더
         */
        public Builder skip(int n) {
            return skip(n, CharClass.ANY);
        }

        /**
         *  n 단위 건너뛰기(건너뛰는 문자는 지정 클래스여야 함) 
         *
         * @param n 수
         * @param cls 문자 종류
         * @return 이 빌더
         */
        public Builder skip(int n, CharClass cls) {
            current().add(new Step(StepKind.SKIP, count(n, 0), count(n, 0), cls, null));
            return this;
        }

        /**
         *  현재 위치에 문자열이 와야 함(조건, 보호 대상 아님) 
         *
         * @param literal 문자열
         * @return 이 빌더
         */
        public Builder expect(String literal) {
            current().add(new Step(StepKind.EXPECT, 0, 0, null, literal(literal)));
            return this;
        }

        /**
         *  현재 위치에 클래스 문자 n개가 와야 함(조건) 
         *
         * @param cls 문자 종류
         * @param n 수
         * @return 이 빌더
         */
        public Builder expectClass(CharClass cls, int n) {
            current().add(new Step(StepKind.EXPECT_CLASS, count(n, 1), count(n, 1), cls, null));
            return this;
        }

        /**
         *  현재 위치에 문자열이 오면 안 됨(NOT, 위치 이동 없음) 
         *
         * @param literal 문자열
         * @return 이 빌더
         */
        public Builder notExpect(String literal) {
            current().add(new Step(StepKind.NOT_EXPECT, 0, 0, null, literal(literal)));
            return this;
        }

        /**
         *  현재 위치의 문자가 클래스이면 안 됨(NOT, 위치 이동 없음) 
         *
         * @param cls 문자 종류
         * @return 이 빌더
         */
        public Builder notClass(CharClass cls) {
            current().add(new Step(StepKind.NOT_CLASS, 0, 0, cls, null));
            return this;
        }

        /**
         *  고정 길이 대상(보호 구간) 
         *
         * @param length 길이
         * @param cls 문자 종류
         * @return 이 빌더
         */
        public Builder target(int length, CharClass cls) {
            current().add(new Step(StepKind.TARGET, count(length, 1), count(length, 1), cls, null));
            return this;
        }

        /**
         *  가변 길이 대상(min~max, 클래스가 이어지는 동안 최대한) 
         *
         * @param min 최소값
         * @param max 최대값
         * @param cls 문자 종류
         * @return 이 빌더
         */
        public Builder targetRange(int min, int max, CharClass cls) {
            if (max < min) {
                throw invalid("target max must be >= min");
            }
            current().add(new Step(StepKind.TARGET, count(min, 1), count(max, 1), cls, null));
            return this;
        }

        /**
         *  종료 문자열 직전까지 대상(최대 maxLength 단위, 종료 문자열은 보호하지 않음) 
         *
         * @param endAnchor 문자열
         * @param maxLength 최대 길이
         * @return 이 빌더
         */
        public Builder targetUntil(String endAnchor, int maxLength) {
            current().add(new Step(StepKind.TARGET_UNTIL, 1, count(maxLength, 1), CharClass.ANY, literal(endAnchor)));
            return this;
        }

        /**
         *  대안 경로 시작(OR) 
         *
         * @return 이 빌더
         */
        public Builder or() {
            alternatives.add(new ArrayList<Step>());
            return this;
        }

        /**
         *  단위(BYTE면 charset 사용) 
         *
         * @param u 좌표 단위
         * @param cs 문자셋
         * @return 이 빌더
         */
        public Builder unit(Unit u, Charset cs) {
            this.unit = u;
            if (cs != null) {
                this.charset = cs;
            }
            return this;
        }

        /**
         *  검색 범위 
         *
         * @param s 범위
         * @return 이 빌더
         */
        public Builder scope(Scope s) {
            this.scope = s;
            return this;
        }

        /**
         *  시작 문자열·문자열 조건 대소문자 무시 
         *
         * @param on 사용 여부
         * @return 이 빌더
         */
        public Builder caseInsensitive(boolean on) {
            this.caseInsensitive = on;
            return this;
        }

        /**
         *  첫 일치만 적용 
         *
         * @return 이 빌더
         */
        public Builder firstOnly() {
            this.all = false;
            this.nth = 0;
            return this;
        }

        /**
         * n번째 일치에만 적용한다(1부터).
         *
         * @param n 수
         * @return 이 빌더
         */
        public Builder nth(int n) {
            this.nth = count(n, 1);
            this.all = false;
            return this;
        }

        /**
         *  입력당 최대 일치 수(1~100000) 
         *
         * @param n 수
         * @return 이 빌더
         */
        public Builder maxMatches(int n) {
            if (n < 1 || n > 100000) {
                throw invalid("maxMatches must be 1..100000");
            }
            this.maxMatches = n;
            return this;
        }

        /**
         *  우선순위 
         *
         * @param p 수
         * @return 이 빌더
         */
        public Builder priority(int p) {
            this.priority = p;
            return this;
        }

        /**
         *  활성 여부 
         *
         * @param on 사용 여부
         * @return 이 빌더
         */
        public Builder enabled(boolean on) {
            this.enabled = on;
            return this;
        }

        /**
         *  만료일(이후 비활성) 
         *
         * @param d d 값
         * @return 이 빌더
         */
        public Builder expires(LocalDate d) {
            this.expires = d;
            return this;
        }

        /**
         *  처리 액션(기본 MASK) 
         *
         * @param a 보호 액션
         * @return 이 빌더
         */
        public Builder action(ProtectionAction a) {
            this.action = a;
            return this;
        }

        /**
         *  보호 포맷(유형별 노출 상한 검증) 
         *
         * @param f 문자열
         * @return 이 빌더
         */
        public Builder format(String f) {
            this.format = f;
            return this;
        }

        /**
         *  합성 테스트 케이스(입력 → 기대 보호 결과) 
         *
         * @param input 입력
         * @param expected 문자열
         * @return 이 빌더
         */
        public Builder testCase(String input, String expected) {
            if (input == null || expected == null || input.length() > 4096) {
                throw invalid("test case must be non-null and <= 4096 chars");
            }
            testCases.add(new String[] {input, expected});
            return this;
        }

        /**
         * 규칙을 검증해 만든다(FORCE-105: 구문·포맷·정규식 안전성). 실패하면 아무것도 등록되지 않는다.
         *
         * @throws PrivacyKitException 검증 실패({@link ErrorCode#INVALID_CONFIG})
         * @return ForcedRule 결과
         */
        public ForcedRule build() {
            if (type == null) {
                throw invalid("type is required");
            }
            if (anchor == null && pattern == null) {
                throw invalid("anchor or pattern is required");
            }
            if (alternatives.size() > 16) {
                throw invalid("at most 16 alternatives");
            }
            for (List<Step> alt : alternatives) {
                int targets = 0;
                for (Step s : alt) {
                    if (s.kind == StepKind.TARGET || s.kind == StepKind.TARGET_UNTIL) {
                        targets++;
                    }
                }
                if (pattern == null && targets != 1) {
                    throw invalid("each alternative needs exactly one target step");
                }
                if (pattern != null && targets != 0) {
                    throw invalid("pattern rules use the whole match as target");
                }
                if (alt.size() > 32) {
                    throw invalid("at most 32 steps per alternative");
                }
            }
            if (pattern != null && alternatives.size() > 1) {
                throw invalid("pattern rules cannot have alternatives");
            }
            if (targetGroup != null && pattern == null) {
                throw invalid("target group needs a pattern");
            }
            if (pattern != null) {
                RulePattern re;
                try {
                    re = RulePattern.compile(pattern, caseInsensitive); // 등록 시 안전성 검증(실행용 컴파일은 내부 매처가 수행)
                } catch (RulePattern.RegexRejected e) {
                    throw invalid("unsafe or unsupported pattern: " + e.code() + " at " + e.position() + " - "
                            + e.hint());
                }
                if (targetGroup != null && groupIndex(re, targetGroup) < 0) {
                    throw invalid("target group does not exist in the pattern");
                }
            }
            if (format != null && (action == ProtectionAction.MASK || action == ProtectionAction.REDACT
                    || action == ProtectionAction.REPLACE)) {
                MaskPlan.parse(format, type); // 문법 오류·노출 상한 위반 시 등록 거부(REDACT 라벨·REPLACE 값 포함)
            }
            if (action == ProtectionAction.CUSTOM) {
                // CUSTOM은 개발자가 PrivacyKit 빌더에 등록한 처리기로만 실행(설정에서 임의 클래스 실행 금지)
                format = null;
            }
            return new ForcedRule(this);
        }

        private static int count(int n, int min) {
            if (n < min || n > 4096) {
                throw invalid("length must be " + min + "..4096");
            }
            return n;
        }

        private static String literal(String s) {
            if (s == null || s.isEmpty() || s.length() > 256) {
                throw invalid("literal must be 1..256 chars");
            }
            return s;
        }

        private static String text(String v, int max) {
            if (v == null || v.length() > max) {
                throw invalid("text too long");
            }
            return v;
        }

        private static PrivacyKitException invalid(String why) {
            return new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid forced rule: " + why);
        }
    }
}
