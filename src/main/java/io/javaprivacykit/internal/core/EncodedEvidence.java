package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.protection.InputFormat;
import java.util.*;

/** 제한 디코딩 뷰를 원본 좌표 후보로 변환한다. 재귀 일반 디코딩은 하지 않는다. */
final class EncodedEvidence implements Detector {
    private final List<Detector> valueSources,fragmentSources;
    EncodedEvidence(FormatEvidence format,FieldEvidence fields,RelationEvidence relations){
        valueSources=Arrays.<Detector>asList(format,relations);fragmentSources=Arrays.<Detector>asList(format,fields,relations);
    }
    public void collect(SourceText source,LexicalIndex index,CandidateSink sink,WorkLimit work){
        collectDecoded(source,sink,work);
        for(Base64Payloads.Value value:source.payloads(work)){
            if(value.decoded==null||value.decoded.isEmpty())continue;
            SourceText decoded=new SourceText(value.decoded,value.decoded.length(),work,InputFormat.AUTO);LexicalIndex lex=new LexicalIndex(decoded,work);
            CandidateSink local=new CandidateSink(decoded,work,sink.remainingCapacity());
            for(Detector d:fragmentSources)d.collect(decoded,lex,local,work);
            // payload 논리값 안의 escape·문자 참조·퍼센트 표기도 같은 제한 디코딩으로 한 단계 연다(payload 안의 payload는 열지 않음).
            collectDecoded(decoded,local,work);
            // 디코딩 논리값에서 확정한 후보는 payload 원문 구간의 Base64 컨테이너 후보로 옮기고 논리 구간·내부 단계를 보존한다(정책 액션을 그대로 적용, S09).
            for(Candidate c:local.snapshot())sink.add(c.encodedIn(value.start,value.end,EncodedSpan.BASE64,c.start,c.end).evidence(EncodedView.EVIDENCE));
            nested(value,sink,work);
        }
    }
    /**
     * payload 논리값 전체가 다시 Base64인 이중 표기(M36): 안쪽 텍스트를 한 단계만 열어 보호 대상이 있으면 바깥 논리값 전체를 완전 제거한다.
     * 두 단계 재인코딩 합성은 하지 않으므로 논리값 전체 제거(안전 대체)로 보호하며, 인증 유형을 우선 대표 유형으로 쓴다.
     */
    private void nested(Base64Payloads.Value value,CandidateSink sink,WorkLimit work){
        String inner=Base64Payloads.inner(value.decoded,work);if(inner==null||inner.isEmpty())return;
        SourceText text=new SourceText(inner,inner.length(),work,InputFormat.AUTO);LexicalIndex lex=new LexicalIndex(text,work);
        CandidateSink local=new CandidateSink(text,work,sink.remainingCapacity());
        for(Detector d:fragmentSources)d.collect(text,lex,local,work);
        Candidate chosen=null;
        for(Candidate c:local.snapshot()){if(chosen==null||MandatoryProtection.authentication(c.type)&&!MandatoryProtection.authentication(chosen.type))chosen=c;}
        if(chosen==null)return;
        int len=value.decoded.length();
        sink.add(chosen.remap(0,len,0).encodedIn(value.start,value.end,EncodedSpan.BASE64,0,len).action(io.javaprivacykit.policy.ProtectionAction.REDACT).evidence(EncodedView.EVIDENCE).evidence(NESTED_PAYLOAD));
    }
    /** 이중 Base64 payload 안쪽에서 확인한 보호 대상(바깥 논리값 전체 제거 근거) */
    static final String NESTED_PAYLOAD="ENCODED_NESTED_PAYLOAD";
    /** 원문(또는 payload 논리값)의 단일 단계 혼합 디코딩·구조 스칼라 디코딩·이스케이프 JSON 조각 후보 */
    private void collectDecoded(SourceText source,CandidateSink sink,WorkLimit work){
        String raw=source.original();work.spend(raw.length());
        if(StructuredFields.format(source)==InputFormat.TEXT){
            EncodedView v=EncodedView.of(raw);if(v!=null)scan(v,0,-1,fragmentSources,InputFormat.TEXT,raw,sink,work);
        }else{
            // 실제 구조 스칼라 경계에서만 값을 디코딩한다. 값 내부의 구분자는 원본 구조가 아니다.
            Set<Long> seen=new HashSet<Long>();for(StructuredFields.Value f:StructuredFields.read(source,work)){
                long key=((long)f.start<<32)|f.end;if(!seen.add(key))continue;work.spend(f.end-f.start);
                EncodedView v=EncodedView.of(raw.substring(f.start,f.end));if(v!=null)scan(v,f.start,-1,valueSources,InputFormat.TEXT,raw,sink,work);
            }
        }
        for(EncodedView.JsonFragment f:EncodedView.jsonFragments(raw,work))scan(f.view,0,f.layers,fragmentSources,InputFormat.JSON,raw,sink,work);
    }
    private void scan(EncodedView v,int base,int depth,List<Detector> sources,InputFormat format,String raw,CandidateSink target,WorkLimit work){
        SourceText input=new SourceText(v.text(),Math.max(1,v.text().length()),work,format);LexicalIndex index=new LexicalIndex(input,work);
        CandidateSink local=new CandidateSink(input,work,target.remainingCapacity());for(Detector d:sources)d.collect(input,index,local,work);
        List<int[]> ranges=depth>0?v.jsonStrings(work):Collections.<int[]>emptyList();
        for(Candidate c:local.snapshot()){
            work.spend(1);int a=base+v.originalStart(c.start),b=base+v.originalEnd(c.end);
            // 원문 HTTP 요청 대상 안의 값은 원문 구성요소 하나(원문 구분자 없음) 안에 있을 때만 디코딩 후보로 쓴다(디코딩 뷰의 공백·&로 값을 늘리지 않음).
            if(depth<0&&HttpRequestFacts.insideRequestTarget(raw,a,work)&&!singleComponent(raw,a,b,work))continue;
            // 원문과 디코딩 뷰가 같은 구간(이스케이프 없는 값)은 원문 탐지와 같은 후보다(인코딩 깊이 0). 비필드 후보는 바로 옆이 인코딩 단위일 때만
            // 남긴다(원문에서는 %20 등 인코딩 표기가 경계를 가려 원문 탐지가 찾지 못한다).
            boolean unchanged=depth!=0&&raw.regionMatches(a,v.text(),c.start,c.end-c.start)&&b-a==c.end-c.start;
            if(unchanged&&c.origin!=Candidate.Origin.FIELD&&c.origin!=Candidate.Origin.RELATION&&!encodedNeighbor(v,base,raw,c.start,c.end))continue;
            int encoding=unchanged?0:depth;
            if(depth>0){if(!EncodedView.withinString(ranges,c.start,c.end)){if(!EncodedView.numericScalar(v.text(),c.start,c.end,work))continue;encoding=0;}else encoding=unchanged?0:depth+1;}
            // 디코딩 뷰에서 확정한 후보는 인코딩 근거(DECODED)를 남겨 결과에서 인코딩 표기 보호를 구분한다.
            target.add(c.remap(a,b,encoding).evidence(EncodedView.EVIDENCE));
        }
        // 이스케이프 JSON 조각 안 문자열 값의 자체 escape(조각 단계+1): 값 하나를 JSON 문자열 한 단계로 디코딩해 값 탐지를 적용한다.
        if(depth>0&&depth<EncodedSpan.MAX_JSON_DEPTH)for(int[] r:ranges){
            if(!escaped(v.text(),r[0],r[1],work))continue;
            EncodedSpan inner=EncodedSpan.of(v.text().substring(r[0],r[1]),1,work);if(inner==null||nestedDocument(inner.logical()))continue;
            SourceText value=new SourceText(inner.logical(),Math.max(1,inner.logical().length()),work,InputFormat.TEXT);LexicalIndex lex=new LexicalIndex(value,work);
            CandidateSink found=new CandidateSink(value,work,target.remainingCapacity());for(Detector d:valueSources)d.collect(value,lex,found,work);
            for(Candidate c:found.snapshot()){work.spend(1);
                int va=r[0]+inner.rawStart(c.start),vb=r[0]+inner.rawEnd(c.end);
                target.add(c.remap(base+v.originalStart(va),base+v.originalEnd(vb),depth+1).evidence(EncodedView.EVIDENCE));
            }
        }
    }
    /** 디코딩한 문자열 값이 이스케이프 JSON 객체·배열인지(다음 단계 조각으로 이미 검사하므로 값 검사를 중복하지 않음) */
    static boolean nestedDocument(String value){for(int i=0;i<value.length();i++){char c=value.charAt(i);if(c==' '||c=='\t'||c=='\r'||c=='\n')continue;return c=='{'||c=='[';}return false;}
    /** 뷰 구간 [a,b)에 백슬래시 escape가 있는지 */
    static boolean escaped(String text,int a,int b,WorkLimit work){work.spend(b-a);for(int i=a;i<b;i++)if(text.charAt(i)=='\\')return true;return false;}
    /** 디코딩 뷰 문자 k가 원문의 인코딩 표기(길이가 다르거나 다른 문자)에서 나왔는지 */
    private static boolean encoded(EncodedView v,int base,String raw,int k){
        if(k<0||k>=v.text().length())return false;int a=v.originalStart(k),b=v.originalEnd(k+1);
        return b-a!=1||raw.charAt(base+a)!=v.text().charAt(k);
    }
    /** 디코딩 후보 [start,end) 바로 앞이나 뒤 문자가 인코딩 표기인지 */
    static boolean encodedNeighbor(EncodedView v,int base,String raw,int start,int end){return encoded(v,base,raw,start-1)||encoded(v,base,raw,end);}
    /** 원문 구간 [a,b)에 요청 대상 구분자(& = ? # ; / 공백)가 없는지: 원문 구성요소(경로 조각·query 값) 하나 안의 디코딩 값 */
    static boolean singleComponent(String raw,int a,int b,WorkLimit work){
        work.spend(b-a);for(int i=a;i<b;i++)if("&=?#;/ ".indexOf(raw.charAt(i))>=0)return false;return true;
    }
}
