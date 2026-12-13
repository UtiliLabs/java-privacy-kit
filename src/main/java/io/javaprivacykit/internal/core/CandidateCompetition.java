package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.ProtectionState;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeInfo;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 후보 경쟁(DET-10/POL-02). 유형 확정과 보호 의무를 분리하여, 명확한 의미 근거가 있고 정책·필수·강제 보호 효과의
 * 보존이 증명된 경우에만 후보를 줄인다. 증명할 수 없으면 모든 후보를 유지한다(보호 합집합 보존).
 * <ul>
 *   <li>병합: 같은 유형·구간·인코딩이고 액션·포맷·우선순위가 같은 후보를 하나로 합치며 근거와 검증 결과를 보존한다.
 *       PASSED/FAILED가 함께 있으면 VALIDATION_CONFLICT 근거를 남긴다.</li>
 *   <li>명시 유형 판정: 같은 구간에서 명시 필드 근거(FIELD_NAME)를 가진 유일한 유형이 원문 상태·검증을 충족하면,
 *       형식 근거만 있는 다른 유형 후보를 그 유형의 실제 마스크가 해당 후보의 요구 위치를 모두 가리는 경우에만 제거한다.</li>
 *   <li>반박된 문맥: REFUTED_FIELD_ROLE:X 후보는 같은 구간에 BOUND_FIELD_ROLE:X와 형식 확인(FORMATTED_FIELD_ROLE:X)이
 *       모두 있을 때만 제거한다. 명시 액션·강제·차단·알림 의도가 있으면 유지한다.</li>
 *   <li>포함 구간: 같은 유형의 넓은 후보가 좁은 후보의 요구 위치를 실제로 모두 가리고 명시 포맷·액션이 없을 때만 좁은 후보를 제거한다.</li>
 * </ul>
 * 모든 판정은 입력 순서와 무관하며 원래 후보 객체를 수정하지 않는다. 작업량은 요청 공통 예산으로 계상한다.
 */
public final class CandidateCompetition {
    public static final String DISAMBIGUATION="EXPLICIT_TYPE_DISAMBIGUATION";
    public static final String CONFLICT="VALIDATION_CONFLICT";
    static final String REFUTED="REFUTED_FIELD_ROLE:",BOUND="BOUND_FIELD_ROLE:",FORMATTED="FORMATTED_FIELD_ROLE:";
    private CandidateCompetition(){}
    /** 결정적 순서: 구간, Base64 내부 구간, 유형, 점수 내림차순, 규칙 ID, 인코딩 깊이 */
    static final Comparator<Candidate> ORDER=Comparator.comparingInt((Candidate c)->c.start).thenComparingInt(c->c.end)
            .thenComparingInt(c->c.innerStart).thenComparingInt(c->c.innerEnd).thenComparingInt(c->c.innerDepth).thenComparing(c->c.type.id()).thenComparingInt(c->-c.score).thenComparing(c->c.ruleId).thenComparingInt(c->c.encodingDepth);

    /**
     * 같은 구간 유형 경쟁을 원자적으로 적용한다. 전체 판정이 끝난 경우에만 목록을 교체하며, 예산이 소진되면
     * 부분 판정을 반영하지 않고 원래 후보를 그대로 둔다(budget.exceeded()로 확인). budget이 null이면 후보 수와
     * 구간 길이에 비례한 내부 예산을 사용한다.
     */
    public static void resolve(List<Candidate> candidates,String raw,CandidateResolver.Decisions policy,WorkLimit budget){
        WorkLimit work=budget!=null?budget:internal(candidates,raw);
        try{List<Candidate> out=compete(new ArrayList<Candidate>(candidates),raw,policy,work);candidates.clear();candidates.addAll(out);}
        catch(WorkLimit.Exhausted e){/* 미확정 경쟁은 반영하지 않는다(원래 후보 보존). */}
    }
    /** 같은 유형 포함 구간 판정 결과(원래 목록은 바꾸지 않는다). 예산 소진 시 원래 후보 전체를 반환한다. */
    public static List<Candidate> contained(List<Candidate> candidates,String raw,CandidateResolver.Decisions policy,WorkLimit budget){
        WorkLimit work=budget!=null?budget:internal(candidates,raw);
        try{return Collections.unmodifiableList(containment(new ArrayList<Candidate>(candidates),raw,policy,work));}
        catch(WorkLimit.Exhausted e){return Collections.unmodifiableList(new ArrayList<Candidate>(candidates));}
    }
    /** 후보 해결 경로: 병합 → 유형 경쟁 → 포함 구간. 예산 소진은 호출자(엔진 PARTIAL)로 전파한다. */
    static List<Candidate> apply(List<Candidate> candidates,String raw,CandidateResolver.Decisions policy,WorkLimit work){
        if(raw==null||candidates.size()<2||!overlapping(candidates,work))return candidates;
        List<Candidate> merged=merge(candidates,policy,work);
        return containment(compete(merged,raw,policy,work),raw,policy,work);
    }
    /** 서로 겹치는(같은 구간 포함) 후보가 있는지. 없으면 경쟁할 대상이 없으므로 정렬·병합을 하지 않는다(선형 확인 후 정렬 1회). */
    private static boolean overlapping(List<Candidate> candidates,WorkLimit work){
        int[][] spans=new int[candidates.size()][];for(int i=0;i<spans.length;i++){Candidate c=candidates.get(i);spans[i]=new int[]{c.start,c.end};}
        int n=Math.max(1,spans.length);work.spend((long)n*(1+Integer.SIZE-Integer.numberOfLeadingZeros(n))/4+n);
        java.util.Arrays.sort(spans,(x,y)->x[0]!=y[0]?Integer.compare(x[0],y[0]):Integer.compare(x[1],y[1]));
        int end=-1;for(int[] x:spans){if(x[0]<end)return true;end=Math.max(end,x[1]);}
        return false;
    }
    private static WorkLimit internal(List<Candidate> candidates,String raw){
        long n=raw==null?1:raw.length()+1L;return new WorkLimit(Math.max(4096L,(candidates.size()+1L)*(candidates.size()+1L)*n*16L));
    }

    /** 같은 유형·구간·인코딩·효과(액션·포맷·우선순위) 후보 병합. 근거·출처·검증 결과는 대표 후보에 보존한다. */
    static List<Candidate> merge(List<Candidate> candidates,CandidateResolver.Decisions policy,WorkLimit work){
        List<Candidate> sorted=sorted(candidates,work);
        Map<String,List<Candidate>> groups=new LinkedHashMap<String,List<Candidate>>();List<Candidate> out=new ArrayList<Candidate>(sorted.size());
        for(Candidate c:sorted){work.spend(1);
            // 강제·레이아웃·감사 후보와 고정폭 레코드는 각 의도와 폭을 보존해야 하므로 병합하지 않는다.
            if(c.origin==Candidate.Origin.FORCED||c.origin==Candidate.Origin.LAYOUT||c.origin==Candidate.Origin.AUDIT||c.recordWidth>0){out.add(c);continue;}
            String key=c.start+":"+c.end+":"+c.innerStart+":"+c.innerEnd+":"+c.innerDepth+":"+c.type.id()+":"+c.encodingDepth+":"+policy.action(c)+":"+policy.format(c)+":"+policy.priority(c);
            List<Candidate> g=groups.get(key);if(g==null){g=new ArrayList<Candidate>();groups.put(key,g);}g.add(c);
        }
        for(List<Candidate> g:groups.values())out.add(g.size()==1?g.get(0):combine(g,work));
        return sorted(out,work);
    }
    /** 대표 후보(최고 점수·최소 규칙 ID)에 다른 후보의 출처·근거·검증 결과를 합친다. */
    private static Candidate combine(List<Candidate> group,WorkLimit work){
        Candidate best=group.get(0);boolean passed=false,failed=false,field=false;List<String> evidence=new ArrayList<String>();
        for(Candidate c:group){work.spend(1+c.evidence.size());
            passed|=c.validation==ValidatorResult.PASSED;failed|=c.validation==ValidatorResult.FAILED;field|=c.explicitField();
            if(c!=best&&c.origin!=best.origin&&!evidence.contains(c.origin.name()))evidence.add(c.origin.name());
            for(String e:c.evidence)if(!evidence.contains(e))evidence.add(e);
        }
        Candidate merged=best.evidence(evidence);
        if(field)merged=merged.evidence(Candidate.FIELD_NAME);
        // 서로 다른 검증 결과는 어느 한쪽으로 확정하지 않고 충돌 근거로 남긴다(다른 유형 제거 근거로 쓰지 않음).
        if(passed&&failed)merged=merged.evidence(CONFLICT);
        else if(passed&&merged.validation!=ValidatorResult.PASSED)merged=merged.validator(ValidatorResult.PASSED);
        return merged;
    }

    /** 같은 구간 다른 유형의 명시 유형 판정과 반박된 문맥 제거 */
    static List<Candidate> compete(List<Candidate> candidates,String raw,CandidateResolver.Decisions policy,WorkLimit work){
        List<Candidate> sorted=sorted(candidates,work);
        Map<Candidate,Boolean> removed=new IdentityHashMap<Candidate,Boolean>();Map<Candidate,Candidate> annotated=new IdentityHashMap<Candidate,Candidate>();
        for(int i=0;i<sorted.size();){
            int j=i;Candidate first=sorted.get(i);
            while(j<sorted.size()&&sorted.get(j).start==first.start&&sorted.get(j).end==first.end&&sorted.get(j).innerStart==first.innerStart&&sorted.get(j).innerEnd==first.innerEnd&&sorted.get(j).innerDepth==first.innerDepth){work.spend(1);j++;}
            List<Candidate> span=sorted.subList(i,j);i=j;
            if(span.size()<2||first.end>raw.length())continue;
            // Base64 컨테이너 후보는 같은 내부 논리 구간끼리만 경쟁하며 판정 값은 디코딩 논리값이다.
            String value=first.encodingDepth==EncodedSpan.BASE64?EncodedSpan.value(raw,first,work):raw.substring(first.start,first.end);
            explicitType(span,value,policy,work,removed,annotated);
            refuted(span,policy,work,removed);
        }
        List<Candidate> out=new ArrayList<Candidate>(sorted.size());
        for(Candidate c:sorted){if(removed.containsKey(c))continue;Candidate a=annotated.get(c);out.add(a!=null?a:c);}
        return out;
    }
    private static void explicitType(List<Candidate> span,String value,CandidateResolver.Decisions policy,WorkLimit work,Map<Candidate,Boolean> removed,Map<Candidate,Candidate> annotated){
        List<Candidate> winners=new ArrayList<Candidate>();
        for(Candidate c:span){work.spend(1);if(c.explicitField())winners.add(c);}
        if(winners.isEmpty())return;
        // 명시 유형이 둘 이상이면 동률(모호)이므로 어느 쪽도 제거하지 않는다.
        for(Candidate w:winners)if(!w.type.equals(winners.get(0).type))return;
        for(Candidate w:winners){
            // 검증 실패·검증 충돌·이미 보호되었거나 상태가 불명확한 값은 원문 근거를 이길 수 없다.
            if(w.validation==ValidatorResult.FAILED||w.evidence.contains(CONFLICT)||w.origin==Candidate.Origin.AUDIT)return;
            if(state(w,value,work)!=ProtectionState.RAW)return;
        }
        boolean any=false;
        for(Candidate loser:span){work.spend(1);
            if(loser.type.equals(winners.get(0).type)||loser.explicitField()||!formatOnly(loser)||!removable(loser,policy,true))continue;
            if(!effectCovered(winners,loser,value,policy,work))continue;
            removed.put(loser,Boolean.TRUE);any=true;
        }
        if(any)for(Candidate w:winners)annotated.put(w,w.evidence(DISAMBIGUATION));
    }
    private static void refuted(List<Candidate> span,CandidateResolver.Decisions policy,WorkLimit work,Map<Candidate,Boolean> removed){
        for(Candidate loser:span){
            for(String e:loser.evidence){work.spend(1);
                if(!e.startsWith(REFUTED))continue;String role=e.substring(REFUTED.length());
                boolean bound=false,formatted=false;
                for(Candidate other:span){work.spend(1+other.evidence.size());if(other==loser||other.validation==ValidatorResult.FAILED)continue;
                    bound|=other.evidence.contains(BOUND+role);formatted|=other.evidence.contains(FORMATTED+role);}
                // 직접 필드 역할과 형식 확인이 모두 같은 역할을 가리킬 때만 간접 문맥 해석을 반박된 것으로 본다.
                if(bound&&formatted&&removable(loser,policy,false)){removed.put(loser,Boolean.TRUE);break;}
            }
        }
    }
    /** 형식 근거만 있는 후보(관계·문맥·역할 근거가 없는 형식 출처) */
    private static boolean formatOnly(Candidate c){
        if(c.origin!=Candidate.Origin.FORMAT)return false;
        for(String e:c.evidence)if(e.contains("CONTEXT")||e.contains("ROLE")||e.contains("RELATION"))return false;
        return true;
    }
    /**
     * 제거 가능한 의도인지: 강제·레이아웃·감사 출처, 명시 액션, 차단·알림 효과는 유지한다.
     * 유형 판정(mandatoryGuard=true)에서는 필수 보호층 유형도 유지한다.
     */
    private static boolean removable(Candidate c,CandidateResolver.Decisions policy,boolean mandatoryGuard){
        if(c.origin==Candidate.Origin.FORCED||c.origin==Candidate.Origin.LAYOUT||c.origin==Candidate.Origin.AUDIT)return false;
        if(policy.explicitAction(c))return false;
        if(mandatoryGuard){TypeInfo info=TypeCatalog.builtIn().find(c.type);if(info!=null&&info.mandatory())return false;}
        ProtectionAction a=policy.action(c);
        return a!=ProtectionAction.BLOCK&&a!=ProtectionAction.NOTIFY;
    }
    /** 제거 후보의 보호 효과(규칙 포맷·유형 필수 포맷)를 남는 명시 유형의 실제 마스크가 모두 가리는지 */
    private static boolean effectCovered(List<Candidate> winners,Candidate loser,String value,CandidateResolver.Decisions policy,WorkLimit work){
        ProtectionAction need=policy.action(loser);
        if(need==ProtectionAction.DETECT||need==ProtectionAction.ALLOW)return true;
        if(need!=ProtectionAction.MASK)return false;
        String[] required={MaskPlan.compile(policy.format(loser),loser.type).apply(loser.type,value,work),MaskPlan.compile(policy.requiredFormat(loser),loser.type).apply(loser.type,value,work)};
        for(Candidate w:winners){
            if(policy.action(w)!=ProtectionAction.MASK)return false;
            String preferred=MaskPlan.compile(policy.format(w),w.type).apply(w.type,value,work);
            for(String alternative:required)if(!covers(value,preferred,alternative,work))return false;
        }
        return true;
    }
    /** alternative 마스크가 바꾼 모든 위치를 preferred 마스크가 같은 마스크 문자로 가리는지(길이 보존 마스크만 비교) */
    private static boolean covers(String raw,String preferred,String alternative,WorkLimit work){
        if(preferred.length()!=raw.length()||alternative.length()!=raw.length())return false;
        for(int i=0;i<raw.length();i++){work.spend(1);
            if(alternative.charAt(i)!=raw.charAt(i)&&preferred.charAt(i)!=alternative.charAt(i))return false;
        }
        return true;
    }
    /** 탐지 시 확정된 상태가 없으면 원문 값의 보호 표식을 다시 분류한다. */
    private static ProtectionState state(Candidate c,String value,WorkLimit work){
        if(c.state!=null)return c.state;work.spend(value.length());return ProtectionMarks.classify(value);
    }

    /** 같은 유형 포함 구간: 넓은 후보의 실제 보호가 좁은 후보의 요구 위치를 모두 가리면 좁은 후보를 제거한다. */
    static List<Candidate> containment(List<Candidate> candidates,String raw,CandidateResolver.Decisions policy,WorkLimit work){
        List<Candidate> sorted=new ArrayList<Candidate>(candidates);work.spend(sorted.size()+1L);
        // 시작 오름차순·끝 내림차순: 넓은 후보가 먼저 온다.
        sorted.sort(Comparator.comparingInt((Candidate c)->c.start).thenComparingInt(c->-c.end).thenComparing(ORDER));
        Map<Candidate,Boolean> removed=new IdentityHashMap<Candidate,Boolean>();Map<String,String> masked=new java.util.HashMap<String,String>();
        for(int i=0;i<sorted.size();i++){Candidate outer=sorted.get(i);
            if(outer.end>raw.length()||outer.recordWidth>0)continue;
            for(int j=i+1;j<sorted.size();j++){Candidate inner=sorted.get(j);work.spend(1);
                if(inner.start>=outer.end)break;
                // Base64 컨테이너 후보의 포함 관계는 원문 구간으로 판정할 수 없으므로 모두 유지한다(보호 합집합 보존).
                if(removed.containsKey(inner)||!inner.type.equals(outer.type)||inner.encodingDepth!=outer.encodingDepth||inner.recordWidth>0||inner.encodingDepth==EncodedSpan.BASE64)continue;
                if(inner.end>outer.end||inner.start==outer.start&&inner.end==outer.end)continue;
                if(containedCovered(outer,inner,raw,policy,work,masked))removed.put(inner,Boolean.TRUE);
            }
        }
        List<Candidate> out=new ArrayList<Candidate>(candidates.size());for(Candidate c:candidates)if(!removed.containsKey(c))out.add(c);
        return out;
    }
    private static boolean containedCovered(Candidate outer,Candidate inner,String raw,CandidateResolver.Decisions policy,WorkLimit work,Map<String,String> cache){
        // 명시 포맷·액션·우선순위 차이는 넓은 후보가 기하학적으로 덮어도 별도 의도로 보존한다.
        // 넓은 필드 추정만으로 검증된 내부 값의 독립 보호 의무를 지우지 않는다.
        if(outer.origin==Candidate.Origin.FIELD&&outer.validation!=ValidatorResult.PASSED&&inner.validation==ValidatorResult.PASSED)return false;
        if(policy.explicitAction(inner)||policy.explicitFormat(inner)||policy.explicitAction(outer)||policy.explicitFormat(outer))return false;
        if(policy.priority(inner)!=policy.priority(outer))return false;
        if(inner.origin==Candidate.Origin.FORCED||inner.origin==Candidate.Origin.LAYOUT||inner.origin==Candidate.Origin.AUDIT)return false;
        ProtectionAction need=policy.action(inner),have=policy.action(outer);
        if(need==ProtectionAction.BLOCK||need==ProtectionAction.NOTIFY)return false;
        if(need==ProtectionAction.DETECT||need==ProtectionAction.ALLOW)return CandidateResolver.modifies(have)||have==need;
        if(have==ProtectionAction.REDACT)return true;
        if(need!=ProtectionAction.MASK||have!=ProtectionAction.MASK)return false;
        String outerValue=raw.substring(outer.start,outer.end),innerValue=raw.substring(inner.start,inner.end);
        String key=outer.start+":"+outer.end+":"+outer.type.id()+":"+policy.format(outer);
        String outerMasked=cache.get(key);if(outerMasked==null){outerMasked=MaskPlan.compile(policy.format(outer),outer.type).apply(outer.type,outerValue,work);cache.put(key,outerMasked);}
        if(outerMasked.length()!=outerValue.length())return false;
        for(String spec:new String[]{policy.format(inner),policy.requiredFormat(inner)}){
            String innerMasked=MaskPlan.compile(spec,inner.type).apply(inner.type,innerValue,work);
            if(innerMasked.length()!=innerValue.length())return false;
            int offset=inner.start-outer.start;
            for(int k=0;k<innerMasked.length();k++){work.spend(1);
                if(innerMasked.charAt(k)==innerValue.charAt(k))continue;
                if(outerMasked.charAt(offset+k)==outerValue.charAt(offset+k))return false;
            }
        }
        return true;
    }
    private static List<Candidate> sorted(List<Candidate> candidates,WorkLimit work){
        List<Candidate> out=new ArrayList<Candidate>(candidates);int n=Math.max(1,out.size());
        work.spend((long)n*(1+Integer.SIZE-Integer.numberOfLeadingZeros(n)));out.sort(ORDER);return out;
    }
}
