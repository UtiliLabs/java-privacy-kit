package io.javaprivacykit.advisor;

import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.internal.rule.KeyVault;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 추천 후보 하나(ADV-06·08·09). 기존 설정 스키마의 최소 변경 YAML과 샘플 검증 결과를 담는 불변 객체다.
 *
 * <p>YAML에는 샘플의 실제 값이 들어가지 않음을 생성 시 확인한다(ADV-13). 적용은 {@link #applyTo(JpkConfig)}로 새 설정
 * 스냅샷을 만든 뒤 새 인스턴스를 생성하거나, CLI의 기존 관리 경로({@code config apply})로만 한다(ADV-12).</p>
 */
public final class RuleSuggestion {

    /** 후보 방식 */
    public enum Kind {
        /** 이미 탐지되는 유형의 보호 형식만 변경({@code policy.formats.<유형>}) */
        TYPE_FORMAT,
        /** 필드 이름·구분자 뒤 값을 보호하는 강제 규칙({@code anchor} + {@code pattern}) */
        FIELD_RULE,
        /** 값 형식(문자 종류·길이·구분자)으로 보호하는 강제 패턴 규칙 */
        PATTERN_RULE,
        /** 레코드 식별 접두어로 시작하는 줄 전체를 보호하는 강제 패턴 규칙(레코드 전체 선택) */
        RECORD_RULE,
        /** 기존 선택형 탐지 유형을 켜거나 현재 보호 형식을 조정한다. */
        TYPE_ENABLE,
        /** 요청한 고정폭 레코드의 기존 레이아웃 스키마를 사용한다. */
        RECORD_LAYOUT,
        /** 제품이 아는 공개 문맥 키만 보조 사전에 추가한다. */
        CONTEXT_DICTIONARY
    }

    /** 후보 검증 상태 */
    public enum Status {
        /** 모든 샘플에서 대상 보호, 추가 보호·음성 변경·기존 보호 감소 없음(운영 전체 정확도 보장은 아님) */
        VERIFIED,
        /** 일부 대상 미보호, 추가 보호, 음성 샘플 변경, 기존 보호 감소 또는 불완전 결과가 있어 확인 필요 */
        NEEDS_REVIEW
    }

    private final Kind kind;
    private final Status status;
    private final String type;
    private final List<String> ruleIds;
    private final String yaml;
    private final List<String> reasons;
    private final int targets;
    private final int protectedTargets;
    private final int extraProtected;
    private final int negativeChanged;
    private final int reducedProtection;
    private final List<String> preview;
    private final List<String> details;
    /** @return 원문 없는 샘플별 판정과 UTF-16 반열린 구간 목록 */
    public List<String> details() { return details; }
    private final String basis;
    private final boolean standaloneApply;

    RuleSuggestion(Kind kind, Status status, String type, List<String> ruleIds, String yaml, List<String> reasons,
                   int targets, int protectedTargets, int extraProtected, int negativeChanged, int reducedProtection,
                   List<String> preview, List<String> details, JpkConfig base, boolean standaloneApply) {
        this.details = Collections.unmodifiableList(new ArrayList<String>(details));
        this.kind = kind;
        this.status = status;
        this.type = type;
        this.ruleIds = Collections.unmodifiableList(new ArrayList<String>(ruleIds));
        this.yaml = yaml;
        this.reasons = Collections.unmodifiableList(new ArrayList<String>(reasons));
        this.targets = targets;
        this.protectedTargets = protectedTargets;
        this.extraProtected = extraProtected;
        this.negativeChanged = negativeChanged;
        this.reducedProtection = reducedProtection;
        this.preview = Collections.unmodifiableList(new ArrayList<String>(preview));
        this.basis = basis(base);
        this.standaloneApply = standaloneApply;
    }

    /**
     * 후보 방식(여러 그룹을 합친 후보는 첫 그룹의 방식)을 돌려준다.
     *
     * @return 후보 방식(여러 그룹을 합친 후보는 첫 그룹의 방식)
     */
    public Kind kind() {
        return kind;
    }

    /**
     * 검증 상태를 돌려준다.
     *
     * @return 검증 상태
     */
    public Status status() {
        return status;
    }

    /**
     * 보호 유형 ID를 돌려준다.
     *
     * @return 보호 유형 ID
     */
    public String type() {
        return type;
    }

    /**
     * 새로 만드는 규칙 ID(형식 변경만이면 빈 목록). 값과 무관한 이름이며 기존 ID와 겹치지 않는다.
     *
     * @return 새로 만드는 규칙 ID(형식 변경만이면 빈 목록). 값과 무관한 이름이며 기존 ID와 겹치지 않는다.
     */
    public List<String> ruleIds() {
        return ruleIds;
    }

    /**
     * 현재 설정에 병합할 최소 변경 YAML(기존 스키마, 실제 값 미포함)을 돌려준다.
     *
     * @return 현재 설정에 병합할 최소 변경 YAML(기존 스키마, 실제 값 미포함)
     */
    public String yaml() {
        return yaml;
    }

    /**
     * 근거·경고 코드(언어 독립)를 돌려준다.
     *
     * @return 근거·경고 코드(언어 독립)
     */
    public List<String> reasons() {
        return reasons;
    }

    /**
     *  추천된 정규식과 보호 그룹의 구성 요소 설명(샘플 원문 미포함). 
     *
     * @param locale 표시 언어
     * @return 목록(변경 불가)
     */
    public List<String> regexExplanations(java.util.Locale locale) {
        List<String> result=new ArrayList<String>();
        explain(Yaml.parse(yaml).root(), "", locale==null||"ko".equals(locale.getLanguage()), result);
        return Collections.unmodifiableList(result);
    }

    private static void explain(Object value,String key,boolean ko,List<String> result) {
        if(result.size()>=256)return;
        if(value instanceof java.util.Map) {
            for(java.util.Map.Entry<?,?> e:((java.util.Map<?,?>)value).entrySet())explain(e.getValue(),String.valueOf(e.getKey()),ko,result);
        } else if(value instanceof List) {
            for(Object item:(List<?>)value)explain(item,key,ko,result);
        } else if(value instanceof String) {
            String v=(String)value;
            if("pattern".equals(key))result.addAll(io.javaprivacykit.internal.text.RulePattern.compile(v,0).explain(ko));
            else if(v.startsWith("REGEX:"))result.addAll(io.javaprivacykit.internal.rule.MaskPlan.parse(v,null).regexExplanation(ko));
        }
    }

    /**
     * 전체 대상 수를 돌려준다.
     *
     * @return 전체 대상 수
     */
    public int targets() {
        return targets;
    }

    /**
     * 후보 적용 시 요청 수준으로 보호되는 대상 수를 돌려준다.
     *
     * @return 후보 적용 시 요청 수준으로 보호되는 대상 수
     */
    public int protectedTargets() {
        return protectedTargets;
    }

    /**
     * 양성 샘플에서 대상 밖으로 새로 가려지는 문자 수를 돌려준다.
     *
     * @return 양성 샘플에서 대상 밖으로 새로 가려지는 문자 수
     */
    public int extraProtected() {
        return extraProtected;
    }

    /**
     * 음성 샘플에서 새로 가려지는 문자 수를 돌려준다.
     *
     * @return 음성 샘플에서 새로 가려지는 문자 수
     */
    public int negativeChanged() {
        return negativeChanged;
    }

    /**
     * 현재 설정보다 덜 가려지는 문자 수(0이어야 적용 가능)를 돌려준다.
     *
     * @return 현재 설정보다 덜 가려지는 문자 수(0이어야 적용 가능)
     */
    public int reducedProtection() {
        return reducedProtection;
    }

    /**
     * 양성 샘플의 보호 위치만 표현한 합성 미리보기. 원문 값은 담지 않는다.
     *
     * @return 양성 샘플의 보호 위치만 표현한 합성 미리보기. 원문 값은 담지 않는다.
     */
    public List<String> preview() {
        return preview;
    }

    /**
     * 이 후보를 설정 스냅샷에 병합한다(기존 ID 병합·현재 설정 보존 계약, 원본 불변).
     *
     * @param base 기준 설정
     * @return 후보를 병합한 새 설정
     */
    public JpkConfig applyTo(JpkConfig base) {
        if (status != Status.VERIFIED || !standaloneApply || base == null || !basis.equals(basis(base))) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "suggestion requires the verified configuration basis");
        }
        return base.override(yaml);
    }

    /** 독립 설정은 리비전이 같을 수 있다. 선언층과 유효층을 모두 비교하되 원문 설정은 후보에 보관하지 않는다. */
    private static String basis(JpkConfig base) {
        return KeyVault.sha256(Yaml.write(base.tree()) + "\n---\n" + Yaml.write(base.declaredTree()));
    }

    @Override
    public String toString() {
        // 미리보기·YAML 대신 요약만 표시한다.
        return "RuleSuggestion[" + kind + "," + status + ",protected=" + protectedTargets + "/" + targets + ",extra="
                + extraProtected + ",negative=" + negativeChanged + ",reduced=" + reducedProtection + "]";
    }
}
