package io.javaprivacykit.detection;

import io.javaprivacykit.classification.DetectionMethod;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.internal.rule.RuleMetadata;
import io.javaprivacykit.internal.rule.MandatoryProtection;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 내장 자동 탐지 규칙 카탈로그(RX-03): 규칙 ID·유형·탐지 방식·검증기·탐지기·필수 보호 여부를 조회한다. 비필수 유형 규칙은
 * {@link io.javaprivacykit.policy.Policy.Builder#ruleEnabled(String, boolean)}로 끄고 {@link DetectionPattern}으로 교체할 수 있으며, 필수 보호층 유형 규칙은
 * 끌 수 없다(추가만 가능). 불변·스레드 안전.
 */
public final class RuleCatalog {

    /** 규칙 1건 */
    public static final class RuleInfo {
        private final String id;
        private final PrivacyType type;
        private final DetectionMethod method;
        private final String validator;
        private final String detector;

        RuleInfo(String id, PrivacyType type, DetectionMethod method, String validator, String detector) {
            this.id = id;
            this.type = type;
            this.method = method;
            this.validator = validator;
            this.detector = detector;
        }

        /**
         * 규칙 ID(탐지 결과의 ruleId와 같음)를 돌려준다.
         *
         * @return 규칙 ID(탐지 결과의 ruleId와 같음)
         */
        public String id() {
            return id;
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
         * 탐지 방식을 돌려준다.
         *
         * @return 탐지 방식
         */
        public DetectionMethod method() {
            return method;
        }

        /**
         * 검증기 이름(없으면 빈 문자열)을 돌려준다.
         *
         * @return 검증기 이름(없으면 빈 문자열)
         */
        public String validator() {
            return validator;
        }

        /**
         * 탐지기(NUMBER, TOKEN, SYSTEM, FIELD, KOREAN)를 돌려준다.
         *
         * @return 탐지기(NUMBER, TOKEN, SYSTEM, FIELD, KOREAN)
         */
        public String detector() {
            return detector;
        }

        /** @return 필수 보호층 유형 규칙이면 true(비활성화·교체 불가) */
        /**
         * 규칙이 보호하는 유형의 법적 근거 ID(유형 카탈로그 legal-basis.tsv 항목, M24). 근거 상세는
         * {@link io.javaprivacykit.classification.TypeCatalog#legalBasis(String)}로 조회한다.
         *
         * @return 근거 ID 목록(변경 불가, 카탈로그에 없는 유형이면 빈 목록)
         */
        public java.util.List<String> legalBasis() {
            io.javaprivacykit.classification.TypeInfo t = io.javaprivacykit.classification.TypeCatalog.builtIn().find(type());
            return t == null ? java.util.Collections.<String>emptyList() : t.legalBasis();
        }

        /**
         * 규칙 유형의 법적 분류(카탈로그에 없는 유형이면 null)를 돌려준다.
         *
         * @return 규칙 유형의 법적 분류(카탈로그에 없는 유형이면 null)
         */
        public io.javaprivacykit.classification.LegalCategory legalCategory() {
            io.javaprivacykit.classification.TypeInfo t = io.javaprivacykit.classification.TypeCatalog.builtIn().find(type());
            return t == null ? null : t.legalCategory();
        }

        /**
         * 필수 보호층 유형 규칙이면 true(비활성화·교체 불가).
         *
         * @return 필수 보호층 유형 규칙이면 true(비활성화·교체 불가)
         */
        public boolean mandatory() {
            return MandatoryProtection.appliesTo(type);
        }

        @Override
        public String toString() {
            return id + " " + type + " " + method;
        }
    }

    private static final RuleCatalog BUILT_IN = new RuleCatalog();

    private final List<RuleInfo> all;
    private final Map<String, RuleInfo> byId;

    private RuleCatalog() {
        List<RuleInfo> list = new ArrayList<RuleInfo>();
        Map<String, RuleInfo> map = new LinkedHashMap<String, RuleInfo>();
        // 정책 검증과 같은 내장 규칙 원본(RuleMetadata)에서 공개 조회 객체를 만든다.
        for (RuleMetadata.Rule r : RuleMetadata.rules()) {
            RuleInfo i = new RuleInfo(r.id(), r.type(), r.method(), r.validator(), r.detector());
            list.add(i);
            map.put(i.id(), i);
        }
        this.all = Collections.unmodifiableList(list);
        this.byId = Collections.unmodifiableMap(map);
    }

    /**
     * 내장 규칙 카탈로그를 돌려준다.
     *
     * @return 내장 규칙 카탈로그
     */
    public static RuleCatalog builtIn() {
        return BUILT_IN;
    }

    /**
     * 전체 규칙을 돌려준다.
     *
     * @return 전체 규칙
     */
    public List<RuleInfo> all() {
        return all;
    }

    /**
     * ID로 찾은 규칙(없으면 null)을 돌려준다.
     *
     * @return ID로 찾은 규칙(없으면 null)
     * @param id ID
     */
    public RuleInfo find(String id) {
        return byId.get(id);
    }

    /**
     * 유형별 규칙을 돌려준다.
     *
     * @return 유형별 규칙
     * @param type 개인정보 유형
     */
    public List<RuleInfo> byType(PrivacyType type) {
        List<RuleInfo> out = new ArrayList<RuleInfo>();
        for (RuleInfo i : all) {
            if (i.type().equals(type)) {
                out.add(i);
            }
        }
        return Collections.unmodifiableList(out);
    }
}
