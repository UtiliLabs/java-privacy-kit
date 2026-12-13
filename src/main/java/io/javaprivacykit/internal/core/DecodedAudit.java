package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.protection.InputFormat;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** 중립 디코딩 좌표만 공유하고 원문 감사로 별도의 보호 의무를 도출한다(탐지 후보·판정은 받지 않음). */
final class DecodedAudit {
    private DecodedAudit() { }
    static void collect(SourceText source,CandidateSink target,WorkLimit work,int max,IndependentAudit audit){
        collectDecoded(source,target,work,max,audit);
        for(Base64Payloads.Value v:source.payloads(work)){
            if(v.decoded==null||v.decoded.isEmpty())continue;
            SourceText decoded=new SourceText(v.decoded,v.decoded.length(),work,InputFormat.AUTO);
            CandidateSink local=new CandidateSink(decoded,work,max);audit.rawObligations(decoded,local,work);
            // payload 논리값 안의 escape·참조·퍼센트 표기도 같은 제한 디코딩으로 한 단계 연다(payload 안의 payload는 열지 않음).
            collectDecoded(decoded,local,work,max,audit);
            // 디코딩 논리값의 감사 의무는 payload 원문 구간의 Base64 컨테이너 의무로 옮기고 논리 구간·내부 단계를 보존한다(S09).
            for(Candidate c:local.snapshot())target.add(c.encodedIn(v.start,v.end,EncodedSpan.BASE64,c.start,c.end));
            // 이중 Base64 payload(M36): 안쪽 텍스트를 한 단계만 열어 원문 감사 의무가 있으면 바깥 논리값 전체를 의무로 둔다.
            String inner=Base64Payloads.inner(v.decoded,work);
            if(inner!=null&&!inner.isEmpty()){
                SourceText text=new SourceText(inner,inner.length(),work,InputFormat.AUTO);CandidateSink nested=new CandidateSink(text,work,max);audit.rawObligations(text,nested,work);
                List<Candidate> found=nested.snapshot();int len=v.decoded.length();
                if(!found.isEmpty())target.add(found.get(0).remap(0,len,0).encodedIn(v.start,v.end,EncodedSpan.BASE64,0,len));
            }
        }
    }
    /** 원문(또는 payload 논리값)의 단일 단계 혼합 디코딩·구조 스칼라 디코딩·이스케이프 JSON 조각 감사 의무 */
    private static void collectDecoded(SourceText source,CandidateSink target,WorkLimit work,int max,IndependentAudit audit){
        String raw=source.original();work.spend(raw.length());
        if(StructuredFields.format(source)==InputFormat.TEXT){
            EncodedView v=EncodedView.of(raw);
            if(v!=null)scan(v,0,-1,InputFormat.TEXT,raw,target,work,max,audit);
        }else{
            Set<Long> seen=new HashSet<Long>();
            for(StructuredFields.Value f:StructuredFields.read(source,work)){
                long key=((long)f.start<<32)|f.end;
                if(!seen.add(key))continue;
                work.spend(f.end-f.start);
                EncodedView v=EncodedView.of(raw.substring(f.start,f.end));
                if(v!=null)scan(v,f.start,-1,InputFormat.TEXT,raw,target,work,max,audit);
            }
        }
        for(EncodedView.JsonFragment f:EncodedView.jsonFragments(raw,work))
            scan(f.view,0,f.layers,InputFormat.JSON,raw,target,work,max,audit);
    }
    private static void scan(EncodedView v,int base,int depth,InputFormat format,String raw,
                             CandidateSink target,WorkLimit work,int max,IndependentAudit audit){
        SourceText decoded=new SourceText(v.text(),Math.max(1,v.text().length()),work,format);
        CandidateSink local=new CandidateSink(decoded,work,max);
        audit.rawObligations(decoded,local,work);
        java.util.List<int[]> ranges=depth>0?v.jsonStrings(work):java.util.Collections.<int[]>emptyList();
        for(Candidate c:local.snapshot()){
            work.spend(1);
            int a=base+v.originalStart(c.start),b=base+v.originalEnd(c.end);
            // 원문 HTTP 요청 대상의 query 값은 원문 구성요소 하나 안의 디코딩 값만 감사한다(디코딩으로 생긴 공백·&는 경계가 아니다).
            if(depth<0&&HttpRequestFacts.insideRequestTarget(raw,a,work)&&!EncodedEvidence.singleComponent(raw,a,b,work))continue;
            boolean unchanged=b-a==c.end-c.start&&raw.regionMatches(a,v.text(),c.start,c.end-c.start);
            // 인코딩 단계: 원문과 같은 구간은 0, 이스케이프 JSON 조각 안의 문자열 값은 조각 단계+1, 조각의 문자열 밖 값은 원문 그대로(0)
            int encoding=unchanged?0:depth;
            if(depth>0&&!unchanged)encoding=EncodedView.withinString(ranges,c.start,c.end)?depth+1:0;
            target.add(c.remap(a,b,encoding));
        }
        // 이스케이프 JSON 조각 안 문자열 값의 자체 escape(조각 단계+1)도 값 하나를 한 단계 디코딩해 감사한다.
        if(depth>0&&depth<EncodedSpan.MAX_JSON_DEPTH)for(int[] r:ranges){
            if(!EncodedEvidence.escaped(v.text(),r[0],r[1],work))continue;
            EncodedSpan inner=EncodedSpan.of(v.text().substring(r[0],r[1]),1,work);if(inner==null||EncodedEvidence.nestedDocument(inner.logical()))continue;
            SourceText value=new SourceText(inner.logical(),Math.max(1,inner.logical().length()),work,InputFormat.TEXT);
            CandidateSink found=new CandidateSink(value,work,max);audit.rawObligations(value,found,work);
            for(Candidate c:found.snapshot()){work.spend(1);
                int va=r[0]+inner.rawStart(c.start),vb=r[0]+inner.rawEnd(c.end);
                target.add(c.remap(base+v.originalStart(va),base+v.originalEnd(vb),depth+1));
            }
        }
    }
}
