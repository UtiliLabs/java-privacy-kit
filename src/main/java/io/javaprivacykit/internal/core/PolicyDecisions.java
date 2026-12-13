package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.DetectionMode;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * 요청 하나의 정책 해석(활성·액션·포맷·명시 의도). 공개 API·CLI·Agent와 내부 시험이 같은 판정을 사용하도록
 * 후보 해결 경계에서 단일 구현으로 둔다. 원문은 제외 조건 판정과 후보 경쟁의 효과 비교에만 사용한다.
 */
public final class PolicyDecisions implements CandidateResolver.Decisions {
    private final String text;private final Policy policy;private final Set<PrivacyType> enabled;
    private final DetectionMode mode;private final boolean maskOnly;private final long budgetPerChar;
    public PolicyDecisions(String text,Policy policy,Set<PrivacyType> enabled,DetectionMode mode,boolean maskOnly,long budgetPerChar){
        this.text=text==null?"":text;this.policy=Objects.requireNonNull(policy);this.enabled=Collections.unmodifiableSet(new LinkedHashSet<PrivacyType>(enabled));
        this.mode=Objects.requireNonNull(mode);this.maskOnly=maskOnly;this.budgetPerChar=Math.max(1,budgetPerChar);
    }
    /** 내장 전체 유형 + 정책 추가 유형, BALANCED 모드의 기본 판정(내부 시험·도구용) */
    public static PolicyDecisions of(Policy policy,String text){
        Set<PrivacyType> types=new LinkedHashSet<PrivacyType>(PrivacyType.builtIns().values());types.addAll(policy.extraTypes());
        return new PolicyDecisions(text,policy,types,DetectionMode.BALANCED,false,256);
    }
    @Override public String text(){return text;}
    @Override public boolean enabled(Candidate c){return enabled(c,new WorkLimit(Math.max(1024L,(long)text.length()*budgetPerChar)));}
    @Override public boolean enabled(Candidate c,WorkLimit exclusions){
        // 강제 규칙·레코드 레이아웃은 자동 탐지 활성·임계와 독립이다.
        if(c.origin==Candidate.Origin.FORCED||c.origin==Candidate.Origin.LAYOUT)return true;
        if(!enabled.contains(c.type))return false;
        boolean mandatory=MandatoryProtection.appliesTo(c.type);
        // 필수 보호층은 규칙 비활성·오탐 제외로 해제되지 않는다.
        if(!mandatory&&(policy.isBuiltInRuleDisabled(c.ruleId)||policy.excludedRules().contains(c.ruleId)))return false;
        if(!mandatory&&c.end<=text.length()&&io.javaprivacykit.internal.rule.PolicyExclusionAccess.matches(policy,c.type,c.ruleId,text.substring(c.start,c.end),exclusions))return false;
        return threshold(c,mandatory);
    }
    /** 탐지 모드 임계(감사·필수 보호층은 임계와 무관) */
    // 프리셋 강화 대상 유형(strengthen*)은 현재 모드와 관계없이 PROTECTION 임계(40)로 탐지한다(UX-03 탐지 강화, M13).
    private boolean threshold(Candidate c,boolean mandatory){int min=mode==DetectionMode.PRECISION?85:mode==DetectionMode.BALANCED?65:40;if(policy.strengthenedTypes().contains(c.type))min=40;return c.origin==Candidate.Origin.AUDIT||c.score>=min||mandatory;}
    /** 규칙 비활성·제외로만 빠진 후보인지(결과 항목에 RULE_EXCLUDED로 보고, 보호·재검사 대상 아님) */
    @Override public boolean excluded(Candidate c,WorkLimit exclusions){
        if(c.origin==Candidate.Origin.FORCED||c.origin==Candidate.Origin.LAYOUT||!enabled.contains(c.type))return false;
        boolean mandatory=MandatoryProtection.appliesTo(c.type);if(mandatory||!threshold(c,false))return false;
        // 값 단위 오탐 예외(ruleExcludePatterns)는 해당 값이 개인정보가 아니라는 판정이므로 항목으로 남기지 않는다. 규칙 자체 제외만 보고한다.
        return policy.isBuiltInRuleDisabled(c.ruleId)||policy.excludedRules().contains(c.ruleId);
    }
    @Override public ProtectionAction action(Candidate c){
        ProtectionAction a=policy.effectiveAction(c.type,c.action!=null?c.action:policy.ruleAction(c.ruleId));
        // 마스킹 전용 실행: 값을 바꾸는 비마스크 액션은 포맷에 맞는 마스크/제거/대체로 낮추고 알림은 탐지로 둔다.
        if(maskOnly&&a!=ProtectionAction.ALLOW&&a!=ProtectionAction.DETECT&&a!=ProtectionAction.MASK&&a!=ProtectionAction.REDACT&&a!=ProtectionAction.REPLACE){
            if(a==ProtectionAction.NOTIFY)return ProtectionAction.DETECT;
            MaskPlan f=MaskPlan.compile(policy.effectiveFormat(c.type),c.type);return f.redacting()?ProtectionAction.REDACT:f.replacing()?ProtectionAction.REPLACE:ProtectionAction.MASK;
        }
        return a;
    }
    /**
     * 독립 감사 의무의 정책 적용(POL-04, RX-04): 비활성 유형은 감사하지 않는다. 필수 보호층은 항상 감사한다. 비필수 유형은 승인된 규칙 제외를
     * 같은 유형의 의무에도 적용한다 — 그 유형의 내장 규칙이 모두 비활성이거나, 활성 규칙의 값 단위 제외 패턴이 감사 값(원문)과 전체 일치하면 해제한다.
     * 감사는 탐지 후보·판정을 참조하지 않으며 정책 사실(규칙 활성·제외 패턴)만 쓴다.
     */
    @Override public boolean auditEnabled(Candidate c,WorkLimit work){
        if(!enabled.contains(c.type))return false;
        if(MandatoryProtection.appliesTo(c.type))return true;
        java.util.List<io.javaprivacykit.detection.RuleCatalog.RuleInfo> rules=io.javaprivacykit.detection.RuleCatalog.builtIn().byType(c.type);
        if(rules.isEmpty())return true;
        String value=c.end<=text.length()?text.substring(c.start,c.end):null;boolean anyActive=false;
        for(io.javaprivacykit.detection.RuleCatalog.RuleInfo r:rules){work.spend(1);
            if(policy.isBuiltInRuleDisabled(r.id())||policy.excludedRules().contains(r.id()))continue;
            anyActive=true;if(value!=null&&io.javaprivacykit.internal.rule.PolicyExclusionAccess.matches(policy,c.type,r.id(),value,work))return false;}
        return anyActive;
    }
    @Override public String requiredFormat(Candidate c){return policy.effectiveFormat(c.type);}
    @Override public String format(Candidate c){String rule=policy.ruleFormat(c.ruleId);return c.format!=null?c.format:rule!=null?rule:policy.effectiveFormat(c.type);}
    /** 후보·규칙·유형에 명시된 액션(기본값이 아닌 의도) */
    @Override public boolean explicitAction(Candidate c){return c.action!=null||policy.ruleAction(c.ruleId)!=null||policy.actions().containsKey(c.type);}
    /** 후보·규칙·유형에 명시된 포맷 */
    @Override public boolean explicitFormat(Candidate c){return c.format!=null||policy.ruleFormat(c.ruleId)!=null||policy.formatSpecs().containsKey(c.type);}
    /** 후보 우선순위 + 정책 규칙 우선순위 */
    @Override public int priority(Candidate c){return c.priority+policy.rulePriority(c.ruleId);}
    /** 명시 요청 액션: 후보(강제 규칙) → 규칙별 → 유형별 지정 순 */
    @Override public ProtectionAction requestedAction(Candidate c){ProtectionAction r=policy.ruleAction(c.ruleId);return c.action!=null?c.action:r!=null?r:policy.actions().get(c.type);}
}
