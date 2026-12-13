package io.javaprivacykit.policy;

import io.javaprivacykit.classification.LegalCategory;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeGroup;
import io.javaprivacykit.classification.TypeInfo;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.i18n.Messages;
import io.javaprivacykit.internal.rule.BuiltinPresets;
import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.rule.RuleMetadata;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.RegexExclusions;
import io.javaprivacykit.internal.text.WorkLimit;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 보호 정책(POL-01~05, UX-03, EXT-05, 확정 계약). 불변 객체이며 스레드 안전하다.
 *
 * <p>결정 순서(POL-02): 필수 보호층(KR-09) &gt; 강제 규칙 액션 &gt; 유형별 정책 &gt; 프리셋 &gt; 카탈로그 기본값.
 * 필수 보호층 유형에는 비보호 액션(DETECT, ALLOW, WARN, NOTIFY)이 적용되지 않으며 기본 보호 액션으로
 * 올라간다. 업무 프리셋은 DEFAULT 범위를 기반으로 강화할 뿐 필수 보호를 약화하지 않으며, 특정 법령 준수 인증을 뜻하지
 * 않는다. 탐지·보고 중심 프리셋(AUDIT)은 {@link Preset#protecting()}이 false이며 그 차이를 {@link #differencesFrom}로
 * 확인할 수 있다.</p>
 */
public final class Policy {

    /** 업무 프리셋(UX-03). 이름·설명·권장 환경은 언어별로 조회한다. */
    public enum Preset {
        /** 국내 개인정보·민감정보·신용정보·비밀정보 기본 보호(내장 기본값) */
        DEFAULT,
        /** WAS·애플리케이션 로그 보호 강화(파일 경로 탐지 활성, 인증·비밀 탐지 강화) */
        WAS_LOG,
        /** 금융·신용·거래정보 보호 강화 */
        FINANCE,
        /** 의료·건강·민감정보 보호 강화 */
        MEDICAL,
        /** 인사·직원·급여 정보 보호 강화 */
        HR,
        /** 인증정보·비밀번호·토큰·비밀정보 탐지 강화(개인정보 범위 축소 없음) */
        SECRET,
        /** 탐지·보고 중심 진단(비필수 유형은 탐지만, 보호 호출에서도 필수 보호층은 유지) */
        AUDIT,
        /** 더 엄격한 보호(PROTECTION 모드, 옵트인 유형 활성, 가능한 범위 전체 마스킹) */
        STRICT;

        /**
         * 실제 보호(값 변경)를 수행하는 프리셋이면 true, 탐지·보고 중심이면 false.
         *
         * @return 실제 보호(값 변경)를 수행하는 프리셋이면 true, 탐지·보고 중심이면 false
         */
        public boolean protecting() {
            return this != AUDIT;
        }

        /**
         * 표시 이름(언어: 한국어이면 한국어, 그 밖에는 영어)을 돌려준다.
         *
         * @return 표시 이름(언어: 한국어이면 한국어, 그 밖에는 영어)
         * @param locale 표시 언어
         */
        public String displayName(Locale locale) {
            return text(locale, "name");
        }

        /**
         * 설명을 돌려준다.
         *
         * @return 설명
         * @param locale 표시 언어
         */
        public String description(Locale locale) {
            return text(locale, "desc");
        }

        /**
         * 권장 사용 환경을 돌려준다.
         *
         * @return 권장 사용 환경
         * @param locale 표시 언어
         */
        public String useCase(Locale locale) {
            return text(locale, "use");
        }

        private String text(Locale locale, String kind) {
            String lang = locale != null && "ko".equals(locale.getLanguage()) ? Messages.KO : Messages.EN;
            return Messages.of(lang).get("preset." + name() + "." + kind);
        }
    }

    /** 정책 간 차이 1건(원문·비밀 없음) */
    public static final class Difference {
        private final PrivacyType type;
        private final String item;
        private final String from;
        private final String to;
        private final boolean reduction;

        Difference(PrivacyType type, String item, String from, String to, boolean reduction) {
            this.type = type;
            this.item = item;
            this.from = from;
            this.to = to;
            this.reduction = reduction;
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
         * 항목(action, format, enabled, detection)을 돌려준다.
         *
         * @return 항목(action, format, enabled, detection)
         */
        public String item() {
            return item;
        }

        /**
         * 기준 정책 값을 돌려준다.
         *
         * @return 기준 정책 값
         */
        public String from() {
            return from;
        }

        /**
         * 이 정책 값을 돌려준다.
         *
         * @return 이 정책 값
         */
        public String to() {
            return to;
        }

        /**
         * 보호 범위가 줄어드는 변경인지(값 변경 액션 → 비변경 액션).
         *
         * @return 보호 범위가 줄어드는 변경인지(값 변경 액션 → 비변경 액션)
         */
        public boolean reduction() {
            return reduction;
        }

        @Override
        public String toString() {
            return type + " " + item + ": " + from + " -> " + to + (reduction ? " (reduction)" : "");
        }
    }

    private static final Policy DEFAULTS = builder().build();

    private final Map<PrivacyType, ProtectionAction> actions;
    private final Map<PrivacyType, MaskPlan> formats;
    private final Map<PrivacyType, String> formatSpecifications;
    private final Map<String, List<RulePattern>> ruleExclusions;
    private final Set<String> excludedRules;
    private final Set<String> disabledBuiltInRules;
    private final Map<String, Integer> rulePriorities;
    private final Map<String, ProtectionAction> ruleActions;
    private final Map<String, MaskPlan> ruleFormats;
    private final Set<PrivacyType> extraTypes;
    private final Set<PrivacyType> strengthened;
    private final Preset preset;
    private final DetectionMode preferredMode;
    private final long revision;

    private Policy(Builder b) {
        this.actions = Collections.unmodifiableMap(new HashMap<PrivacyType, ProtectionAction>(b.actions));
        this.formats = Collections.unmodifiableMap(new HashMap<PrivacyType, MaskPlan>(b.formats));
        Map<PrivacyType, String> specs = new HashMap<PrivacyType, String>();
        for (Map.Entry<PrivacyType, MaskPlan> e : formats.entrySet()) specs.put(e.getKey(), e.getValue().spec());
        this.formatSpecifications = Collections.unmodifiableMap(specs);
        Map<String, List<RulePattern>> exclusions = new HashMap<String, List<RulePattern>>();
        for (Map.Entry<String, List<String>> e : b.ruleExclusions.entrySet()) {
            if (!e.getValue().isEmpty()) { exclusions.put(e.getKey(), RegexExclusions.compile(e.getValue())); }
        }
        this.ruleExclusions = Collections.unmodifiableMap(exclusions);
        this.excludedRules = Collections.unmodifiableSet(new HashSet<String>(b.excludedRules));
        Set<String> disabled = new HashSet<String>();
        if (!b.disabledRuleGroups.isEmpty()) {
            for (RuleMetadata.Rule rule : RuleMetadata.rules()) {
                if (!rule.mandatory() && b.disabledRuleGroups.contains(rule.detector())) {
                    disabled.add(rule.id());
                }
            }
        }
        for (Map.Entry<String, Boolean> e : b.ruleEnabled.entrySet()) {
            if (e.getValue()) {
                disabled.remove(e.getKey()); // 규칙별 명시 설정이 그룹 설정보다 우선한다.
            } else {
                disabled.add(e.getKey());
            }
        }
        this.disabledBuiltInRules = Collections.unmodifiableSet(disabled);
        this.rulePriorities = Collections.unmodifiableMap(new HashMap<String, Integer>(b.rulePriorities));
        this.ruleActions = Collections.unmodifiableMap(new HashMap<String, ProtectionAction>(b.ruleActions));
        this.ruleFormats = Collections.unmodifiableMap(new HashMap<String, MaskPlan>(b.ruleFormats));
        this.extraTypes = Collections.unmodifiableSet(new HashSet<PrivacyType>(b.extraTypes));
        this.strengthened = Collections.unmodifiableSet(new HashSet<PrivacyType>(b.strengthened));
        this.preset = b.preset;
        this.preferredMode = b.preferredMode;
        this.revision = b.revision;
        // 유효 정책 지문(M16): 같은 revision에서 액션·포맷·규칙 제외·우선순위가 바뀌어도 증분 검사 기록·기준선이 구분되도록
        // 정규 문자열의 요약만 내부 등록소에 남긴다(공개 API·원문 정규식 노출 없음).
        io.javaprivacykit.internal.store.KitFingerprints.put(this, io.javaprivacykit.internal.store.KitFingerprints.digest(canonical(b)));
    }

    /** 정책 내용의 정규 문자열(키 정렬). 지문 계산 전용이며 외부로 내보내지 않는다. */
    private static String canonical(Builder b) {
        StringBuilder t = new StringBuilder(1024);
        java.util.TreeMap<String, String> sorted = new java.util.TreeMap<String, String>();
        for (Map.Entry<PrivacyType, ProtectionAction> e : b.actions.entrySet()) sorted.put("action:" + e.getKey().id(), e.getValue().name());
        for (Map.Entry<PrivacyType, MaskPlan> e : b.formats.entrySet()) sorted.put("format:" + e.getKey().id(), e.getValue().spec());
        for (Map.Entry<String, List<String>> e : b.ruleExclusions.entrySet()) sorted.put("exclude:" + e.getKey(), String.valueOf(e.getValue()));
        for (String id : b.excludedRules) sorted.put("excludedRule:" + id, "");
        for (String g : b.disabledRuleGroups) sorted.put("disabledGroup:" + g, "");
        for (Map.Entry<String, Boolean> e : b.ruleEnabled.entrySet()) sorted.put("ruleEnabled:" + e.getKey(), String.valueOf(e.getValue()));
        for (Map.Entry<String, Integer> e : b.rulePriorities.entrySet()) sorted.put("priority:" + e.getKey(), String.valueOf(e.getValue()));
        for (Map.Entry<String, ProtectionAction> e : b.ruleActions.entrySet()) sorted.put("ruleAction:" + e.getKey(), e.getValue().name());
        for (Map.Entry<String, MaskPlan> e : b.ruleFormats.entrySet()) sorted.put("ruleFormat:" + e.getKey(), e.getValue().spec());
        for (PrivacyType x : b.extraTypes) sorted.put("extra:" + x.id(), "");
        for (PrivacyType x : b.strengthened) sorted.put("strengthened:" + x.id(), "");
        t.append(b.preset).append('|').append(b.preferredMode).append('|').append(b.revision).append('\n');
        for (Map.Entry<String, String> e : sorted.entrySet()) t.append(e.getKey()).append('=').append(e.getValue()).append('\n');
        return t.toString();
    }

    /**
     * 내장 기본 정책(DEFAULT 프리셋)을 돌려준다.
     *
     * @return 내장 기본 정책(DEFAULT 프리셋)
     */
    public static Policy defaults() {
        return DEFAULTS;
    }

    /**
     * 프리셋만 적용한 정책(간편 설정).
     *
     * @param preset 프리셋
     * @return 정책
     */
    public static Policy of(Preset preset) {
        return builder().preset(preset).build();
    }

    /**
     * 새 정책 빌더를 만든다.
     *
     * @return 빌더
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * 유형의 유효 액션을 정한다(필수 보호층·강제 규칙·정책·기본값 순).
     *
     * @param type       유형
     * @param ruleAction 강제 규칙 액션(없으면 null)
     * @return 유효 액션
     */
    public ProtectionAction effectiveAction(PrivacyType type, ProtectionAction ruleAction) {
        ProtectionAction a = ruleAction != null ? ruleAction : actions.get(type);
        if (a == null) {
            MaskPlan selected = formatPlan(type);
            a = selected.detectOnly() ? ProtectionAction.DETECT : selected.replacing()
                    ? (selected.redacting() ? ProtectionAction.REDACT : ProtectionAction.REPLACE)
                    : ProtectionAction.MASK;
        }
        if (MandatoryProtection.appliesTo(type) && !modifying(a)) {
            a = catalogDefault(type); // 필수 보호층: 비보호 액션을 기본 보호 액션으로 올림
            if (!modifying(a)) {
                a = ProtectionAction.MASK;
            }
        }
        return a;
    }

    /** 내장 카탈로그의 불변 기본 포맷만 지연 컴파일한다. 사용자 포맷·민감 값·정책 상태는 공유하지 않는다. */
    private static final class DefaultFormats {
        static final Map<PrivacyType, MaskPlan> BUILT_IN = compile();
        private static Map<PrivacyType, MaskPlan> compile() {
            Map<PrivacyType, MaskPlan> result = new HashMap<PrivacyType, MaskPlan>();
            for (TypeInfo i : TypeCatalog.builtIn().all()) {
                String spec = i.defaultFormat();
                if ("DETECT_ONLY".equals(spec) && i.mandatory()) spec = "ALL";
                result.put(i.type(), MaskPlan.parse(spec, i.type()));
            }
            return Collections.unmodifiableMap(result);
        }
    }

    /**
     * 유형의 유효 포맷(정책 지정 → 카탈로그 기본 프로파일).
     *
     * @param type 유형
     * @return 포맷
     */
    public String effectiveFormat(PrivacyType type) {
        return formatPlan(type).spec();
    }

    private MaskPlan formatPlan(PrivacyType type) {
        MaskPlan f = formats.get(type);
        if (f != null) {
            return f;
        }
        // 내장 타입 수로 제한된 불변 자료. 사용자 정의 타입으로 확장하지 않는다.
        MaskPlan compiled = DefaultFormats.BUILT_IN.get(type);
        return compiled != null ? compiled : MaskPlan.parse("ALL", type);
    }

    /**
     * 자동 탐지 제외 조건의 존재 여부를 알려 준다.
     *
     * @return 자동 탐지 제외 조건의 존재 여부
     */
    public boolean hasDetectionExclusions() {
        return !ruleExclusions.isEmpty();
    }

    /**
     * 해당 자동 후보에 적용할 제외 조건 존재 여부 (내부 엔진용).
     *
     * @return 해당 자동 후보에 적용할 제외 조건 존재 여부 (내부 엔진용)
     * @param type 개인정보 유형
     * @param ruleId 규칙 ID
     */
    public boolean hasDetectionExclusions(PrivacyType type, String ruleId) {
        return hasDetectionExclusions() && !MandatoryProtection.appliesTo(type)
                && ruleExclusions.containsKey(ruleId);
    }

    /**
     *  자동 후보의 값 전체 일치 제외 판정. 강제·레이아웃 후보에는 호출하지 않는다(내부 엔진용). 
     *
     * @param type 개인정보 유형
     * @param ruleId 규칙 ID
     * @param value 값
     * @param budget budget 값
     * @return 조건을 만족하면 true
     */
    private boolean detectionExcluded(PrivacyType type, String ruleId, CharSequence value, WorkLimit budget) {
        if (!hasDetectionExclusions(type, ruleId)) { return false; }
        List<RulePattern> local = ruleExclusions.get(ruleId);
        return local != null && RegexExclusions.matches(local, value, budget);
    }

    static {
        io.javaprivacykit.internal.rule.PolicyExclusionAccess.<Policy>install(Policy::detectionExcluded);
    }

    /**
     * 비교용 포맷 정규형: 의미가 대소문자와 무관한 지시어 이름·키워드·charset은 대문자로 맞추고, 의미가 대소문자에 민감한
     * 치환 문자열(REPLACE·REDACT 라벨)·템플릿·가림 문자(CHAR)·정규식 본문과 그 치환값은 그대로 비교한다(UX-06, CFG-04).
     */
    private static String canonicalFormat(String spec) {
        if (spec == null) {
            return "";
        }
        int colon = spec.indexOf(':');
        String head = (colon < 0 ? spec : spec.substring(0, colon)).toUpperCase(Locale.ROOT);
        if (head.equals("REGEX") || head.equals("REPLACE") || head.equals("REDACT") || head.equals("TEMPLATE")) {
            return head + (colon < 0 ? "" : spec.substring(colon));
        }
        StringBuilder out = new StringBuilder();
        for (String section : spec.split(";", -1)) {
            if (out.length() > 0) {
                out.append(';');
            }
            int c = section.indexOf(':');
            String key = (c < 0 ? section : section.substring(0, c)).toUpperCase(Locale.ROOT);
            out.append(key);
            if (c >= 0) {
                String value = section.substring(c);
                out.append(key.equals("CHAR") ? value : value.toUpperCase(Locale.ROOT));
            }
        }
        return out.toString();
    }

    /**
     * 이 정책이 기준 정책과 다른 점(유형별 액션·포맷·활성·탐지 강화). 프리셋 비교(DEFAULT 대비)와 설정 변경 영향
     * 분석(UX-06)에 쓴다. 설정의 정규식 값 자체는 노출하지 않는다.
     *
     * @param base 기준 정책(null이면 {@link #defaults()})
     * @return 차이 목록(카탈로그 순서)
     */
    public List<Difference> differencesFrom(Policy base) {
        Policy b = base == null ? DEFAULTS : base;
        List<Difference> out = new ArrayList<Difference>();
        for (TypeInfo i : TypeCatalog.builtIn().all()) {
            PrivacyType t = i.type();
            ProtectionAction a0 = b.effectiveAction(t, null);
            ProtectionAction a1 = effectiveAction(t, null);
            if (a0 != a1) {
                out.add(new Difference(t, "action", a0.name(), a1.name(), modifying(a0) && !modifying(a1)));
            }
            String f0 = canonicalFormat(b.effectiveFormat(t));
            String f1 = canonicalFormat(effectiveFormat(t));
            if (!f0.equals(f1) && modifying(a1)) {
                out.add(new Difference(t, "format", f0, f1, false));
            }
            boolean e0 = i.enabledByDefault() || b.extraTypes.contains(t);
            boolean e1 = i.enabledByDefault() || extraTypes.contains(t);
            if (e0 != e1) {
                out.add(new Difference(t, "enabled", String.valueOf(e0), String.valueOf(e1), e0 && !e1));
            }
            boolean s0 = b.strengthened.contains(t);
            boolean s1 = strengthened.contains(t);
            if (s0 != s1) {
                out.add(new Difference(t, "detection", s0 ? "STRENGTHENED" : "STANDARD",
                        s1 ? "STRENGTHENED" : "STANDARD", s0 && !s1));
            }
        }
        return Collections.unmodifiableList(out);
    }

    /**
     * 제외된 자동 규칙 ID(비필수 유형에만 적용)를 돌려준다.
     *
     * @return 제외된 자동 규칙 ID(비필수 유형에만 적용)
     */
    public Set<String> excludedRules() {
        return excludedRules;
    }

    /**
     * 이름으로 지정한 규칙이 그룹·개별 설정에 의해 비활성화되었는지 알려 준다.
     *
     * @return 이름으로 지정한 규칙이 그룹·개별 설정에 의해 비활성화되었는지
     * @param ruleId 규칙 ID
     */
    public boolean isBuiltInRuleDisabled(String ruleId) {
        return disabledBuiltInRules.contains(ruleId);
    }

    /**
     * 동일 유형·구간 후보 경합에 적용할 내장 규칙 우선순위(기본 0)를 돌려준다.
     *
     * @return 동일 유형·구간 후보 경합에 적용할 내장 규칙 우선순위(기본 0)
     * @param ruleId 규칙 ID
     */
    public int rulePriority(String ruleId) {
        Integer priority = rulePriorities.get(ruleId);
        return priority == null ? 0 : priority;
    }

    /**
     * 내장 규칙별 명시 액션(지정되지 않으면 null)을 돌려준다.
     *
     * @return 내장 규칙별 명시 액션(지정되지 않으면 null)
     * @param ruleId 규칙 ID
     */
    public ProtectionAction ruleAction(String ruleId) {
        return ruleActions.get(ruleId);
    }

    /**
     * 내장 규칙별 검증된 마스킹 포맷(지정되지 않으면 null)을 돌려준다.
     *
     * @return 내장 규칙별 검증된 마스킹 포맷(지정되지 않으면 null)
     * @param ruleId 규칙 ID
     */
    public String ruleFormat(String ruleId) {
        MaskPlan plan = ruleFormats.get(ruleId);
        return plan == null ? null : plan.spec();
    }

    /**
     * 프리셋이 추가로 활성화하는 유형을 돌려준다.
     *
     * @return 프리셋이 추가로 활성화하는 유형
     */
    public Set<PrivacyType> extraTypes() {
        return extraTypes;
    }

    /**
     * 탐지 강화 유형(현재 모드 임계 대신 PROTECTION 임계 적용)을 돌려준다.
     *
     * @return 탐지 강화 유형(현재 모드 임계 대신 PROTECTION 임계 적용)
     */
    public Set<PrivacyType> strengthenedTypes() {
        return strengthened;
    }

    /**
     * 프리셋 권장 탐지 모드(빌더에서 모드를 지정하지 않았을 때 적용, 없으면 null)를 돌려준다.
     *
     * @return 프리셋 권장 탐지 모드(빌더에서 모드를 지정하지 않았을 때 적용, 없으면 null)
     */
    public DetectionMode preferredMode() {
        return preferredMode;
    }

    /**
     * 프리셋을 돌려준다.
     *
     * @return 프리셋
     */
    public Preset preset() {
        return preset;
    }

    /**
     * 정책 revision을 돌려준다.
     *
     * @return 정책 revision
     */
    public long revision() {
        return revision;
    }

    /**
     * 유형별 지정 액션(변경 불가)을 돌려준다.
     *
     * @return 유형별 지정 액션(변경 불가)
     */
    public Map<PrivacyType, ProtectionAction> actions() {
        return actions;
    }

    /**
     * 유형별 지정 포맷 정의 문자열을 돌려준다.
     *
     * @return 유형별 지정 포맷 정의 문자열
     */
    public Map<PrivacyType, String> formatSpecs() {
        return formatSpecifications;
    }

    /**
     *  값을 바꾸는 액션인지 
     *
     * @param a 보호 액션
     * @return 조건을 만족하면 true
     */
    public static boolean modifying(ProtectionAction a) {
        switch (a) {
            case MASK: case REDACT: case REPLACE: case HASH: case HMAC: case ENCRYPT: case BLOCK: case CUSTOM:
                return true;
            default:
                return false;
        }
    }

    static ProtectionAction catalogDefault(PrivacyType t) {
        TypeInfo i = TypeCatalog.builtIn().find(t);
        if (i == null) {
            return ProtectionAction.MASK;
        }
        switch (i.defaultFormat()) {
            case "REDACT":
                return ProtectionAction.REDACT;
            case "DETECT_ONLY":
                return ProtectionAction.DETECT;
            default:
                return ProtectionAction.MASK;
        }
    }

    @Override
    public String toString() {
        return "Policy[" + preset + ", actions=" + actions.size() + ", formats=" + formats.size() + ", rev=" + revision + "]";
    }

    /** 정책 빌더(스레드 안전하지 않음, build 결과는 불변) */
    public static final class Builder {

        private final Map<PrivacyType, ProtectionAction> actions = new HashMap<PrivacyType, ProtectionAction>();
        private final Map<PrivacyType, MaskPlan> formats = new HashMap<PrivacyType, MaskPlan>();
        private final Map<String, List<String>> ruleExclusions = new HashMap<String, List<String>>();
        private final Set<String> excludedRules = new HashSet<String>();
        private final Set<String> disabledRuleGroups = new HashSet<String>();
        private final Map<String, Boolean> ruleEnabled = new HashMap<String, Boolean>();
        private final Map<String, Integer> rulePriorities = new HashMap<String, Integer>();
        private final Map<String, ProtectionAction> ruleActions = new HashMap<String, ProtectionAction>();
        private final Map<String, MaskPlan> ruleFormats = new HashMap<String, MaskPlan>();
        private final Set<PrivacyType> extraTypes = new LinkedHashSet<PrivacyType>();
        private final Set<PrivacyType> strengthened = new LinkedHashSet<PrivacyType>();
        private Preset preset = Preset.DEFAULT;
        private boolean presetSet;
        private DetectionMode preferredMode;
        private long revision;

        private Builder() {
        }

        /**
         * 업무 프리셋을 적용한다(한 번만, 다른 설정보다 먼저). 이후 지정한 액션·포맷이 프리셋 값보다 우선한다.
         * 필수 보호층은 어떤 프리셋으로도 약화되지 않는다.
         *
         * @throws PrivacyKitException 두 번 지정하거나 다른 설정 뒤에 지정({@link ErrorCode#INVALID_CONFIG})
         * @param p p 값
         * @return 이 빌더
         */
        public Builder preset(Preset p) {
            if (p == null) {
                throw invalid("preset required");
            }
            if (presetSet || !actions.isEmpty() || !formats.isEmpty()) {
                throw invalid("preset must be set once, before actions and formats");
            }
            presetSet = true;
            this.preset = p;
            List<TypeInfo> all = TypeCatalog.builtIn().all();
            // YAML owns the preset-specific data; generic enforcement remains in this builder.
            Map<String,Object> d=presetDefinition(p);
            for(String t:presetStrings(d,"enable"))extraTypes.add(PrivacyType.of(t));
            for(String t:presetStrings(d,"strengthenTypes"))strengthened.add(PrivacyType.of(t));
            for(String v:presetStrings(d,"strengthenCategories"))strengthen(all,LegalCategory.valueOf(v));
            for(String v:presetStrings(d,"strengthenGroups"))for(TypeInfo i:all)if(i.group()==TypeGroup.valueOf(v))strengthened.add(i.type());
            Object fm=d.get("formats");if(fm instanceof Map)for(Map.Entry<?,?> item:((Map<?,?>)fm).entrySet()){
                PrivacyType t=PrivacyType.of((String)item.getKey());formats.put(t,MaskPlan.parse((String)item.getValue(),t));
            }
            if(d.get("mode")!=null)preferredMode=DetectionMode.valueOf((String)d.get("mode"));
            for(TypeInfo i:all){
                PrivacyType t=i.type();
                if(Boolean.TRUE.equals(d.get("detectNonMandatory"))&&!i.mandatory())actions.put(t,ProtectionAction.DETECT);
                if(Boolean.TRUE.equals(d.get("strengthenAll")))strengthened.add(t);
                if(Boolean.TRUE.equals(d.get("enableOptIn"))&&!i.enabledByDefault())extraTypes.add(t);
                if(Boolean.TRUE.equals(d.get("fullMaskNonSecrets"))){
                    String spec=i.defaultFormat();
                    if(i.legalCategory()==LegalCategory.AUTHENTICATION_INFO||"REDACT".equals(spec)||"ALL".equals(spec))continue;
                    if("DETECT_ONLY".equals(spec))actions.put(t,ProtectionAction.MASK);
                    formats.put(t,MaskPlan.parse("ALL",t));
                }
            }
            return this;
        }

        @SuppressWarnings("unchecked")
        private static List<String> presetStrings(Map<String,Object> d,String name){Object x=d.get(name);return x==null?Collections.<String>emptyList():(List<String>)x;}

        private void strengthen(List<TypeInfo> all, LegalCategory legal) {
            for (TypeInfo i : all) {
                if (i.legalCategory() == legal) {
                    strengthened.add(i.type());
                }
            }
        }

        /**
         *  유형별 액션(필수 보호층의 비보호 액션은 적용 시 기본 보호로 올라감) 
         *
         * @param type 개인정보 유형
         * @param a 보호 액션
         * @return 이 빌더
         */
        public Builder action(PrivacyType type, ProtectionAction a) {
            if (type == null || a == null) {
                throw invalid("type and action required");
            }
            actions.put(type, a);
            return this;
        }

        /**
         *  유형별 마스킹 포맷(노출 상한 위반 시 거부, PROT-05) 
         *
         * @param type 개인정보 유형
         * @param spec 포맷 정의
         * @return 이 빌더
         */
        public Builder format(PrivacyType type, String spec) {
            if (type == null) {
                throw invalid("type required");
            }
            formats.put(type, MaskPlan.parse(spec, type));
            return this;
        }

        /**
         *  내장 비필수 규칙별 오탐 제외 목록 설정(반복 호출은 교체, 빈 목록은 해제). 
         *
         * @param ruleId 규칙 ID
         * @param regexes 정규식 목록
         * @return 이 빌더
         */
        public Builder ruleExcludePatterns(String ruleId, String... regexes) {
            RuleMetadata.Rule rule = knownRule(ruleId);
            if (regexes == null) { throw invalid("exclusion patterns required"); }
            if (regexes.length > 0 && (rule.mandatory() || MandatoryProtection.appliesTo(rule.type()))) {
                throw invalid("mandatory built-in rule cannot have exclusion patterns");
            }
            List<String> copy = new ArrayList<String>();
            for (String regex : regexes) {
                // 등록 단계에서 안전 정규식 VM 문법을 검증한다(빈 패턴·역참조 등 미지원 문법은 실행 전에 원인과 함께 거부).
                if (regex == null || regex.isEmpty()) { throw invalid("exclusion pattern must not be empty"); }
                try {
                    RulePattern.compile(regex, 0);
                } catch (RulePattern.RegexRejected e) {
                    throw invalid("invalid exclusion pattern: " + e.code() + " (" + e.hint() + ")");
                }
                copy.add(regex);
            }
            ruleExclusions.put(ruleId, copy);
            return this;
        }

        /**
         *  자동 탐지 규칙 제외(예: "PHONE_LANDLINE.pattern"). 필수 보호층 유형 규칙은 제외되지 않는다. 
         *
         * @param ruleId 규칙 ID
         * @return 이 빌더
         */
        public Builder excludeRule(String ruleId) {
            if (ruleId == null || ruleId.length() > 128) {
                throw invalid("rule id required");
            }
            excludedRules.add(ruleId);
            return this;
        }

        /**
         *  내장 규칙의 탐지 여부를 설정한다. 필수 보호 규칙의 비활성화는 거부한다. 
         *
         * @param ruleId 규칙 ID
         * @param enabled 사용 여부
         * @return 이 빌더
         */
        public Builder ruleEnabled(String ruleId, boolean enabled) {
            RuleMetadata.Rule rule = knownRule(ruleId);
            if (!enabled && rule.mandatory()) {
                throw invalid("mandatory built-in rule cannot be disabled");
            }
            ruleEnabled.put(ruleId, enabled);
            return this;
        }

        /**
         *  비필수 내장 규칙을 탐지기 그룹 단위로 끈다. 규칙별 명시 활성화는 유지한다. 
         *
         * @param group 그룹
         * @return 이 빌더
         */
        public Builder disableRuleGroup(String group) {
            for (RuleMetadata.Rule rule : RuleMetadata.rules()) {
                if (rule.detector().equals(group)) {
                    disabledRuleGroups.add(group);
                    return this;
                }
            }
            throw invalid("unknown built-in rule group");
        }

        /**
         *  내장 규칙의 동일 구간 경쟁 우선순위를 지정한다. 
         *
         * @param ruleId 규칙 ID
         * @param priority 우선순위
         * @return 이 빌더
         */
        public Builder rulePriority(String ruleId, int priority) {
            knownRule(ruleId);
            rulePriorities.put(ruleId, priority);
            return this;
        }

        /**
         *  내장 규칙에 보호 액션을 지정하며 필수 보호층에 비보호 액션을 허용하지 않는다. 
         *
         * @param ruleId 규칙 ID
         * @param action 보호 액션
         * @return 이 빌더
         */
        public Builder ruleAction(String ruleId, ProtectionAction action) {
            RuleMetadata.Rule rule = knownRule(ruleId);
            if (action == null || rule.mandatory() && !modifying(action)) {
                throw invalid("invalid built-in rule action");
            }
            ruleActions.put(ruleId, action);
            return this;
        }

        /**
         *  내장 규칙의 마스킹 포맷을 유형별 노출 상한으로 검증한다. 
         *
         * @param ruleId 규칙 ID
         * @param format 보호 포맷
         * @return 이 빌더
         */
        public Builder ruleFormat(String ruleId, String format) {
            RuleMetadata.Rule rule = knownRule(ruleId);
            ruleFormats.put(ruleId, MaskPlan.parse(format, rule.type()));
            return this;
        }

        private static RuleMetadata.Rule knownRule(String id) {
            RuleMetadata.Rule rule = RuleMetadata.find(id);
            if (rule == null) {
                throw invalid("unknown built-in rule ID");
            }
            return rule;
        }

        /**
         *  정책 revision 
         *
         * @param rev revision
         * @return 이 빌더
         */
        public Builder revision(long rev) {
            if (rev < 0) {
                throw invalid("revision must be >= 0");
            }
            this.revision = rev;
            return this;
        }

        /**
         * 정책을 돌려준다.
         *
         * @return 정책
         */
        public Policy build() {
            return new Policy(this);
        }

        /** 이름으로 프리셋 찾기(대소문자 무시) */
        static Preset presetOf(String name) {
            try {
                return Preset.valueOf(name.trim().toUpperCase(Locale.ROOT));
            } catch (RuntimeException e) {
                throw invalid("unknown preset (allowed: DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT)");
            }
        }

        /**
         * 내장 프리셋 정의(배포 YAML)를 돌려준다. 정의 ID 집합이 공개 프리셋 열거형과 정확히 같아야 하며 다르면 배포 결함으로
         * INVALID_CONFIG를 던진다(정의는 깊은 불변 구조이므로 복사 없이 읽는다).
         */
        private static Map<String, Object> presetDefinition(Preset p) {
            if (!PresetIds.MATCH) {
                throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid built-in preset definitions");
            }
            return BuiltinPresets.get(p.name());
        }

        /** 프리셋 열거형과 내장 정의 ID 집합의 일치 여부(최초 사용 시 한 번 계산). */
        private static final class PresetIds {
            static final boolean MATCH = match();
            private static boolean match() {
                Set<String> names = new HashSet<String>();
                for (Preset x : Preset.values()) {
                    names.add(x.name());
                }
                return names.equals(new HashSet<String>(BuiltinPresets.ids()));
            }
        }

        private static PrivacyKitException invalid(String why) {
            return new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid policy: " + why);
        }
    }
}
