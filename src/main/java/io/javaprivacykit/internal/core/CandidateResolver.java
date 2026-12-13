package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.*;
import io.javaprivacykit.detection.ConfidenceBand;
import io.javaprivacykit.detection.Finding;
import io.javaprivacykit.detection.OffsetUnit;
import io.javaprivacykit.policy.*;
import java.util.*;

/**
 * 유형 확정과 보호 의무를 분리하며 겹침 그룹 전체를 보존한다.
 * 정책 활성 후보에 후보 경쟁(병합·명시 유형 판정·반박된 문맥·포함 구간)을 적용한 뒤, 보호 효과가 증명되지 않은
 * 겹침 후보는 모두 같은 그룹으로 유지한다.
 */
public final class CandidateResolver {
    /** 요청 하나의 정책 해석 */
    public interface Decisions {
        boolean enabled(Candidate c);
        default boolean enabled(Candidate c,WorkLimit work){return enabled(c);}
        ProtectionAction action(Candidate c);
        String format(Candidate c);
        default String requiredFormat(Candidate c){return format(c);}
        default boolean auditEnabled(Candidate c,WorkLimit work){return enabled(c,work);}
        /** 경쟁 효과 비교에 사용할 원문. null이면 후보 경쟁을 적용하지 않는다(모든 후보 유지). */
        default String text(){return null;}
        /** 후보·규칙·유형에 명시된 액션 의도가 있는지 */
        default boolean explicitAction(Candidate c){return c.action!=null;}
        /** 후보·규칙·유형에 명시된 포맷 의도가 있는지 */
        default boolean explicitFormat(Candidate c){return c.format!=null;}
        /** 경쟁에 적용할 우선순위(후보 + 정책 규칙 우선순위) */
        default int priority(Candidate c){return c.priority;}
        /** 규칙 비활성·오탐 제외로만 빠진 후보(보호하지 않고 결과 항목에 사유로 보고) */
        default boolean excluded(Candidate c,WorkLimit work){return false;}
        /** 필수 보호층 승격 전 명시 요청 액션(후보·규칙·유형). 없으면 null */
        default ProtectionAction requestedAction(Candidate c){return c.action;}
    }
    public static final class Selection {
        public final Candidate candidate;public final ProtectionAction action;public final String format;
        /** 결정 사유(예: MANDATORY_FLOOR = 필수 보호층이 비보호 의도를 보호 액션으로 승격) */
        public final List<String> reasons;
        Selection(Candidate c,ProtectionAction action,String format){this(c,action,format,Collections.<String>emptyList());}
        Selection(Candidate c,ProtectionAction action,String format,List<String> reasons){candidate=c;this.action=action;this.format=format;this.reasons=Collections.unmodifiableList(new ArrayList<String>(reasons));}
        /** 공개 탐지 결과로 변환한다(근거: 출처 + 의미 근거). */
        public Finding finding(String text,long revision){return CandidateResolver.finding(candidate,action,text,revision);}
    }
    public static final class Group {
        public final int start,end;public final List<Selection> members;
        Group(int start,int end,List<Selection> members){this.start=start;this.end=end;this.members=Collections.unmodifiableList(new ArrayList<Selection>(members));}
    }
    public List<Group> resolve(List<Candidate> candidates,Decisions policy,WorkLimit budget){
        List<Candidate> active=new ArrayList<Candidate>(candidates.size()),excluded=new ArrayList<Candidate>();
        for(Candidate c:candidates){budget.spend(1);if(policy.enabled(c,budget))active.add(c);else if(policy.excluded(c,budget))excluded.add(c);}
        // 정책이 원문을 제공하면 의미 경쟁을 적용한다. 증명되지 않은 제거는 하지 않는다.
        String text=policy.text();if(text!=null)active=CandidateCompetition.apply(active,text,policy,budget);
        java.util.Set<Candidate> skipped=java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<Candidate,Boolean>());skipped.addAll(excluded);active=new ArrayList<Candidate>(active);active.addAll(excluded);
        List<Candidate> sorted=new ArrayList<Candidate>(active);budget.spend((long)sorted.size()*(1+Integer.SIZE-Integer.numberOfLeadingZeros(Math.max(1,sorted.size()))));
        sorted.sort(Comparator.comparingInt((Candidate c)->c.start).thenComparingInt(c->c.end).thenComparing(c->c.type.id()).thenComparing(c->c.ruleId).thenComparingInt(c->-c.priority));
        List<Group> result=new ArrayList<Group>();List<Selection> members=new ArrayList<Selection>();int start=-1,end=-1;
        Set<String> seen=new HashSet<String>();
        for(Candidate c:sorted){budget.spend(1);
            // 규칙 제외 후보: 보호하지 않는 ALLOW 항목으로만 남긴다(편집·재검사·탐지 결과 제외).
            if(skipped.contains(c)){if(start>=0&&c.start>=end){result.add(new Group(start,end,members));members=new ArrayList<Selection>();start=-1;}
                if(start<0){start=c.start;end=c.end;}else end=Math.max(end,c.end);members.add(new Selection(c,ProtectionAction.ALLOW,null,Collections.singletonList(RULE_EXCLUDED)));continue;}
            ProtectionAction action=Objects.requireNonNull(policy.action(c));String format=policy.format(c);
            TypeInfo info=TypeCatalog.builtIn().find(c.type);boolean mandatory=info!=null&&info.mandatory();
            ProtectionAction requested=policy.requestedAction(c);
            // 필수 보호층: 비보호 요청(DETECT·ALLOW·NOTIFY)은 보호 액션으로 승격하고 사유를 남긴다.
            boolean floor=mandatory&&(!modifies(action)||requested!=null&&!modifies(requested));
            if(mandatory&&!modifies(action))action=ProtectionAction.REDACT;
            String key=c.start+":"+c.end+":"+c.innerStart+":"+c.innerEnd+":"+c.innerDepth+":"+c.type.id()+":"+c.ruleId+":"+action+":"+format+":"+c.encodingDepth;
            if(!seen.add(key))continue;
            if(start>=0&&c.start>=end){result.add(new Group(start,end,members));members=new ArrayList<Selection>();start=-1;}
            if(start<0){start=c.start;end=c.end;}else end=Math.max(end,c.end);
            members.add(new Selection(c,action,format,floor?Collections.singletonList("MANDATORY_FLOOR"):Collections.<String>emptyList()));
        }
        if(start>=0)result.add(new Group(start,end,members));return Collections.unmodifiableList(result);
    }
    /** 한도 초과 시 정책 미확정 후보를 제한된 선형 처리로 보존한다.
     * DETECT는 확정 액션이 아니며 호출 결과 PARTIAL/WORK_LIMIT과 함께만 노출된다.
     * 정상 정렬·정책 해석·보호는 다시 시도하지 않는다.
     */
    List<Group> unresolved(List<Candidate> observed){
        List<Group> result=new ArrayList<Group>(observed.size());
        for(Candidate c:observed)result.add(new Group(c.start,c.end,
            Collections.singletonList(new Selection(c,ProtectionAction.DETECT,null))));
        return Collections.unmodifiableList(result);
    }
    /** 규칙 비활성·오탐 제외 사유 */
    public static final String RULE_EXCLUDED="RULE_EXCLUDED";
    public static boolean modifies(ProtectionAction action){switch(action){case MASK:case REDACT:case REPLACE:case HASH:case HMAC:case ENCRYPT:case BLOCK:case CUSTOM:return true;default:return false;}}
    /** 후보를 공개 탐지 결과로 변환한다. 근거는 출처 이름 뒤에 의미 근거를 중복 없이 붙인다. */
    public static Finding finding(Candidate c,ProtectionAction action,String text,long revision){
        ProtectionState state=ProtectionMarks.classify(text.substring(c.start,c.end));
        ConfidenceBand band=c.score>=85?ConfidenceBand.HIGH:c.score>=65?ConfidenceBand.MEDIUM:ConfidenceBand.LOW;
        List<String> evidence=new ArrayList<String>(c.evidence.size()+1);evidence.add(c.origin.name());
        for(String e:c.evidence)if(!evidence.contains(e))evidence.add(e);
        return new Finding(c.ruleId,c.type,c.start,c.end,OffsetUnit.UTF16,band,c.score,Collections.unmodifiableList(evidence),c.validation,state,action,revision);
    }
}
