package io.javaprivacykit.detection;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.i18n.Messages;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.RegexExclusions;
import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.policy.ProtectionAction;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * 사용자 자동 탐지 패턴(RX-03/04): 기존 유형에 정규식 탐지를 "추가"하거나 사용자 정의 유형(예: {@code PrivacyType.of("MEMBER_NO")})을
 * 정규식으로 탐지한다. 내장 코드 기반 탐지기를 바꾸지 않으며, 비필수 내장 규칙을 대신하려면 {@link io.javaprivacykit.policy.Policy.Builder#excludeRule}로
 * 내장 규칙을 끄고 이 패턴을 등록한다("교체"). 필수 보호층 유형은 추가만 가능하다.
 *
 * <p>점수(DET-08): 기본 점수 + 문맥 키워드(+20) + 검증기 통과(+10) − 부정 키워드(−40), 0~100. 모드 임계 미만이면 보고하지
 * 않는다. 검증기 실패 또는 문맥 필수인데 문맥이 없으면 후보를 버린다. 패턴은 공통 안전 정규식 엔진으로 등록 시 컴파일·검증한다.
 * 불변·스레드 안전.</p>
 */
public final class DetectionPattern {

    /** 사용자 패턴에 붙일 수 있는 내장 검증기(체크섬 통과는 실재·소유권 증명이 아님) */
    public enum Validator {
        /** 검증 없음 */
        NONE,
        /** Luhn 체크섬(카드번호 등) */
        LUHN,
        /** 주민등록번호 날짜·성별 자리(13자리) */
        RRN,
        /** 외국인등록번호 날짜·성별 자리(13자리) */
        FOREIGNER_RRN,
        /** 사업자등록번호 체크섬(10자리) */
        BRN,
        /** 법인등록번호 체크섬(13자리) */
        CRN,
        /** IBAN mod-97 */
        IBAN,
        /** 차대번호(VIN) 검사 자리 */
        VIN,
        /** 날짜(yyyyMMdd, 구분자 허용, 윤년 포함) */
        DATE,
        /** IPv4 주소 */
        IPV4,
        /** IPv6 주소 */
        IPV6,
        /** 이메일 주소 형식 */
        EMAIL;

        /**
         * 설명(언어: 한국어이면 한국어, 그 밖에는 영어)을 돌려준다.
         *
         * @return 설명(언어: 한국어이면 한국어, 그 밖에는 영어)
         * @param locale 표시 언어
         */
        public String description(Locale locale) {
            String lang = locale != null && "ko".equals(locale.getLanguage()) ? Messages.KO : Messages.EN;
            return Messages.of(lang).get("validator." + name());
        }
    }

    private final String id;
    private final PrivacyType type;
    private final String pattern;
    private final int group;
    private final Validator validator;
    private final List<String> context;
    private final List<String> negative;
    private final List<String> excludePatterns;
    private final boolean contextRequired;
    private final int score;
    private final int priority;
    private final boolean enabled;
    private final ProtectionAction action;
    private final String format;

    private DetectionPattern(Builder b, int group) {
        this.id = b.id;
        this.type = b.type;
        this.pattern = b.pattern;
        this.group = group;
        this.validator = b.validator;
        this.context = Collections.unmodifiableList(new ArrayList<String>(b.context));
        this.negative = Collections.unmodifiableList(new ArrayList<String>(b.negative));
        this.excludePatterns = Collections.unmodifiableList(new ArrayList<String>(b.excludePatterns));
        this.contextRequired = b.contextRequired;
        this.score = b.score;
        this.priority = b.priority;
        this.enabled = b.enabled;
        this.action = b.action;
        this.format = b.format;
    }

    /**
     * 지정한 ID로 사용자 자동 탐지 패턴 빌더를 만든다.
     *
     * @param id 패턴 ID({@code [A-Z][A-Z0-9_]{1,63}}, 결과의 규칙 ID는 {@code USER:id})
     * @return 빌더
     */
    public static Builder builder(String id) {
        return new Builder(id);
    }

    /**
     * ID를 돌려준다.
     *
     * @return ID
     */
    public String id() {
        return id;
    }

    /**
     * 결과 규칙 ID({@code USER:id})를 돌려준다.
     *
     * @return 결과 규칙 ID({@code USER:id})
     */
    public String ruleId() {
        return "USER:" + id;
    }

    /**
     * 유형을 돌려준다.
     *
     * @return 유형
     */
    public PrivacyType type() {
        return type;
    }

    /**
     * 정규식(사용자 설정값)을 돌려준다.
     *
     * @return 정규식(사용자 설정값)
     */
    public String pattern() {
        return pattern;
    }

    /**
     * 탐지 구간으로 쓸 그룹 번호(0이면 전체 일치)를 돌려준다.
     *
     * @return 탐지 구간으로 쓸 그룹 번호(0이면 전체 일치)
     */
    public int group() {
        return group;
    }

    /**
     * 검증기를 돌려준다.
     *
     * @return 검증기
     */
    public Validator validator() {
        return validator;
    }

    /**
     * 문맥 키워드(근처에 있으면 점수 가산)를 돌려준다.
     *
     * @return 문맥 키워드(근처에 있으면 점수 가산)
     */
    public List<String> contextKeywords() {
        return context;
    }

    /**
     * 부정 키워드(근처에 있으면 점수 감산)를 돌려준다.
     *
     * @return 부정 키워드(근처에 있으면 점수 감산)
     */
    public List<String> negativeKeywords() {
        return negative;
    }

    /**
     * 이 패턴의 후보 전체 일치 오탐 제외 정규식(불변)을 돌려준다.
     *
     * @return 이 패턴의 후보 전체 일치 오탐 제외 정규식(불변)
     */
    public List<String> excludePatterns() { return excludePatterns; }

    /**
     * 문맥 키워드가 반드시 있어야 하는지 알려 준다.
     *
     * @return 문맥 키워드가 반드시 있어야 하는지
     */
    public boolean contextRequired() {
        return contextRequired;
    }

    /**
     * 기본 점수를 돌려준다.
     *
     * @return 기본 점수
     */
    public int score() {
        return score;
    }

    /**
     * 우선순위(높을수록 먼저 실행, 같으면 ID 순)를 돌려준다.
     *
     * @return 우선순위(높을수록 먼저 실행, 같으면 ID 순)
     */
    public int priority() {
        return priority;
    }

    /**
     * 활성 여부를 알려 준다.
     *
     * @return 활성 여부
     */
    public boolean enabled() {
        return enabled;
    }

    /**
     * 패턴별 보호 액션(없으면 유형 정책)을 돌려준다.
     *
     * @return 패턴별 보호 액션(없으면 유형 정책)
     */
    public ProtectionAction action() {
        return action;
    }

    /**
     * 패턴별 보호 포맷(없으면 유형 정책)을 돌려준다.
     *
     * @return 패턴별 보호 포맷(없으면 유형 정책)
     */
    public String format() {
        return format;
    }

    @Override
    public String toString() {
        return "DetectionPattern[" + id + " " + type + (enabled ? "" : " disabled") + "]";
    }

    /** 패턴 빌더 */
    public static final class Builder {
        private final String id;
        private PrivacyType type;
        private String pattern;
        private String group;
        private Validator validator = Validator.NONE;
        private final List<String> context = new ArrayList<String>();
        private final List<String> negative = new ArrayList<String>();
        private final List<String> excludePatterns = new ArrayList<String>();
        private boolean contextRequired;
        private int score = 70;
        private int priority;
        private boolean enabled = true;
        private ProtectionAction action;
        private String format;

        private Builder(String id) {
            if (id == null || !id.matches("[A-Z][A-Z0-9_]{1,63}")) {
                throw invalid("pattern id must match [A-Z][A-Z0-9_]{1,63}");
            }
            this.id = id;
        }

        /**
         *  유형(내장 또는 사용자 정의, 필수) 
         *
         * @param t 개인정보 유형
         * @return 이 빌더
         */
        public Builder type(PrivacyType t) {
            this.type = t;
            return this;
        }

        /**
         *  정규식(공통 안전 엔진, 1~4096자) 
         *
         * @param regex 정규식
         * @return 이 빌더
         */
        public Builder pattern(String regex) {
            this.pattern = regex;
            return this;
        }

        /**
         *  탐지 구간으로 쓸 캡처 그룹(번호 또는 이름, 기본 전체 일치) 
         *
         * @param g 문자열
         * @return 이 빌더
         */
        public Builder group(String g) {
            this.group = g;
            return this;
        }

        /**
         *  내장 검증기 
         *
         * @param v v 값
         * @return 이 빌더
         */
        public Builder validator(Validator v) {
            this.validator = v == null ? Validator.NONE : v;
            return this;
        }

        /**
         *  문맥 키워드(2~64자, 대소문자 무시) 
         *
         * @param words 낱말 목록
         * @return 이 빌더
         */
        public Builder contextKeywords(String... words) {
            for (String w : words) {
                context.add(word(w));
            }
            return this;
        }

        /**
         *  부정 키워드(예: 주문번호, 상품코드) 
         *
         * @param words 낱말 목록
         * @return 이 빌더
         */
        public Builder negativeKeywords(String... words) {
            for (String w : words) {
                negative.add(word(w));
            }
            return this;
        }

        /**
         *  선택적 오탐 제외 정규식(후보 전체 일치, OR, 반복 호출은 추가). 
         *
         * @param regexes 정규식 목록
         * @return 이 빌더
         */
        public Builder excludePatterns(String... regexes) {
            if (regexes == null) { throw invalid("exclusion patterns required"); }
            Collections.addAll(excludePatterns, regexes);
            return this;
        }

        /**
         *  문맥 키워드가 없으면 보고하지 않음 
         *
         * @param on 사용 여부
         * @return 이 빌더
         */
        public Builder contextRequired(boolean on) {
            this.contextRequired = on;
            return this;
        }

        /**
         *  기본 점수(1~100, 기본 70) 
         *
         * @param s 수
         * @return 이 빌더
         */
        public Builder score(int s) {
            if (s < 1 || s > 100) {
                throw invalid("score must be 1..100");
            }
            this.score = s;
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
         *  패턴별 보호 액션(필수 보호층 유형의 비보호 액션은 보호로 올라감) 
         *
         * @param a 보호 액션
         * @return 이 빌더
         */
        public Builder action(ProtectionAction a) {
            this.action = a;
            return this;
        }

        /**
         *  패턴별 보호 포맷(PROT-04 표현식, 유형별 노출 상한 검증) 
         *
         * @param f 문자열
         * @return 이 빌더
         */
        public Builder format(String f) {
            this.format = f;
            return this;
        }

        /**
         * 패턴(정규식·그룹·포맷 검증)을 돌려준다.
         *
         * @return 패턴(정규식·그룹·포맷 검증)
         * @throws PrivacyKitException 검증 실패({@link ErrorCode#INVALID_CONFIG}, 정규식 오류 위치·대체 안내 포함)
         */
        public DetectionPattern build() {
            if (type == null) {
                throw invalid("type is required");
            }
            if (pattern == null || pattern.isEmpty() || pattern.length() > RulePattern.MAX_PATTERN) {
                throw invalid("pattern must be 1.." + RulePattern.MAX_PATTERN + " chars");
            }
            if (!excludePatterns.isEmpty() && MandatoryProtection.appliesTo(type)) {
                throw invalid("mandatory type cannot have exclusion patterns");
            }
            // 제외 패턴도 등록 단계에서 안전 정규식 VM 문법을 검증하고 원인 코드와 함께 거부한다.
            for (String x : excludePatterns) {
                if (x == null || x.isEmpty()) { throw invalid("exclusion pattern must not be empty"); }
            }
            try {
                RegexExclusions.compile(excludePatterns);
            } catch (RulePattern.RegexRejected e) {
                throw invalid("exclusion pattern " + e.code() + " at " + e.position() + ": " + e.hint());
            } catch (IllegalArgumentException e) {
                throw invalid("invalid exclusion patterns: " + e.getMessage());
            }
            RulePattern re;
            try {
                re = RulePattern.compile(pattern, 0);
            } catch (RulePattern.RegexRejected e) {
                throw invalid("pattern " + e.code() + " at " + e.position() + ": " + e.hint());
            }
            int g = 0;
            if (group != null) {
                Integer n = re.groupNames().get(group);
                if (n == null) {
                    try {
                        n = Integer.parseInt(group.trim());
                    } catch (NumberFormatException e) {
                        throw invalid("unknown group name");
                    }
                }
                if (n < 0 || n > re.groupCount()) {
                    throw invalid("group " + n + " does not exist (pattern has " + re.groupCount() + ")");
                }
                g = n;
            }
            if (format != null) {
                MaskPlan.parse(format, type);
            }
            return new DetectionPattern(this, g);
        }

        private static String word(String w) {
            if (w == null || w.trim().length() < 2 || w.length() > 64) {
                throw invalid("keyword must be 2..64 chars");
            }
            return w.trim().toLowerCase(Locale.ROOT);
        }

        private static PrivacyKitException invalid(String why) {
            return new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid detection pattern: " + why);
        }
    }
}
