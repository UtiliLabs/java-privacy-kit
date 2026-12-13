package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.policy.Policy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * 시험 전용 독립 감사 접근점. 최초 탐지 후보를 거치지 않고 {@link IndependentAudit}의 원문 의무와
 * 완전성(감사 불완전·작업량 소진 여부)을 원래 시험 예산과 좌표로 확인한다.
 */
public final class AuditProbe {
    private AuditProbe(){}
    /** 의무 구간의 보호 여부 판정 콜백(유형, 원문 시작, 원문 끝) */
    public interface Coverage{boolean covers(PrivacyType t,int a,int b);}

    /** 감사 대상 유형 설정: 기본은 전체 내장 유형 활성. */
    public static final class Config{
        public final Set<PrivacyType> enabledTypes=Collections.unmodifiableSet(new HashSet<PrivacyType>(PrivacyType.builtIns().values()));
    }
    /**
     * 감사 요청. facts는 같은 요청에서 탐지와 공유하는 원문 사실(SourceText)이며 null이면 감사가 직접 만든다.
     * 감사 예산은 탐지 예산과 분리된 입력 길이 비례 예산이다.
     */
    public static final class Request{
        final SourceText facts;
        public Request(Config config,SourceText facts){this.facts=facts;}
        /** 입력 길이 비례 독립 감사 예산(엔진 최소 예산 65,536 이상) */
        public WorkLimit budget(int length){return new WorkLimit(Math.max(1L<<16,length*4096L));}
    }
    /** 위치·유형만 비교하는 의무 값 객체(후보 근거·규칙 ID는 비교하지 않는다). */
    public static final class Obligation{
        public final PrivacyType type;public final int start,end;
        Obligation(Candidate c){type=c.type;start=c.start;end=c.end;}
        @Override public boolean equals(Object o){if(!(o instanceof Obligation))return false;Obligation x=(Obligation)o;return type.equals(x.type)&&start==x.start&&end==x.end;}
        @Override public int hashCode(){return Objects.hash(type,start,end);}
        @Override public String toString(){return type.id()+"["+start+","+end+")";}
    }
    /** 독립 감사 결과. complete=false이면 의무 목록이 불완전하므로 어떤 보호도 충분하지 않다. */
    public static final class Report{
        public final boolean complete;public final List<Obligation> obligations;
        Report(boolean complete,List<Obligation> obligations){this.complete=complete;this.obligations=Collections.unmodifiableList(obligations);}
        /** 감사가 완전하고 모든 의무가 coverage로 덮일 때만 true. 예산 소진은 false. */
        public boolean covered(WorkLimit work,Coverage coverage){
            if(!complete)return false;
            try{for(Obligation o:obligations){work.spend(1);if(!coverage.covers(o.type,o.start,o.end))return false;}return true;}
            catch(WorkLimit.Exhausted e){return false;}
        }
    }
    /** 원문 독립 감사를 실행한다. facts가 같은 원문이면 그 공유 사실을 재사용하고, 다르면 새 원문으로 감사한다. */
    public static Report inspect(String raw,Policy p,Request request,WorkLimit work,Set<PrivacyType> enabled,InputFormat format){
        try{
            SourceText input=request!=null&&request.facts!=null&&request.facts.original().equals(raw)&&request.facts.format()==format
                    ?request.facts:new SourceText(raw,Math.max(1,raw.length()),work,format);
            List<Obligation> out=new ArrayList<Obligation>();
            for(Candidate c:new IndependentAudit().obligations(input,work,100000))if(enabled==null||enabled.contains(c.type))out.add(new Obligation(c));
            return new Report(true,out);
        }catch(WorkLimit.Exhausted|IllegalArgumentException e){return new Report(false,Collections.<Obligation>emptyList());}
    }
    public static boolean covered(String raw,Policy p,WorkLimit work,Set<PrivacyType> enabled,Coverage coverage){return covered(raw,p,work,enabled,InputFormat.AUTO,coverage);}
    public static boolean coveredJson(String raw,Policy p,WorkLimit work,Coverage coverage){return covered(raw,p,work,null,InputFormat.JSON,coverage);}
    public static boolean coveredJson(String raw,Policy p,WorkLimit work,Set<PrivacyType> enabled,Coverage coverage){return covered(raw,p,work,enabled,InputFormat.JSON,coverage);}
    public static boolean covered(String raw,Policy p,WorkLimit work,Set<PrivacyType> enabled,InputFormat format,Coverage coverage){
        try{SourceText input=new SourceText(raw,Math.max(1,raw.length()),work,format);
            for(Candidate c:new IndependentAudit().obligations(input,work,100000))if((enabled==null||enabled.contains(c.type))&&!coverage.covers(c.type,c.start,c.end))return false;
            return true;
        }catch(WorkLimit.Exhausted|IllegalArgumentException e){return false;}
    }
    /** SQL 원문 결과·조건 위치의 독립 교차 감사. 미지원 구문·예산 소진은 false(불완전). */
    public static boolean sqlCovered(String source,WorkLimit work,Coverage coverage){
        try{return SqlTupleAudit.covered(source,work,coverage::covers);}
        catch(WorkLimit.Exhausted|IllegalArgumentException e){return false;}
    }
}
