package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.KeyVault;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.*;

/** 원문 좌표의 편집을 사전 검사하고 원본을 한 번만 복사한다. */
public final class EditPlan {
    public static final class Edit {
        public final int start,end;private final String replacement;private final int encodingDepth;private final boolean trustedOpaque;
        /** 편집을 만든 선택의 유형들(편집 출처 증거). 비어 있으면 출처 미상이다. */
        private java.util.Set<io.javaprivacykit.classification.PrivacyType> sources=java.util.Collections.emptySet();
        public Edit(int start,int end,String replacement){this(start,end,replacement,0);}
        Edit(int start,int end,String replacement,int encodingDepth){this(start,end,replacement,encodingDepth,false);}
        /** 출처 유형을 기록한 편집 */
        Edit from(java.util.Set<io.javaprivacykit.classification.PrivacyType> types){sources=java.util.Collections.unmodifiableSet(new java.util.HashSet<io.javaprivacykit.classification.PrivacyType>(types));return this;}
        /** 이 편집이 해당 유형의 선택에서 나왔는지 */
        boolean from(io.javaprivacykit.classification.PrivacyType type){return sources.contains(type);}
        Edit(int start,int end,String replacement,int encodingDepth,boolean trustedOpaque){this.trustedOpaque=trustedOpaque;if(start<0||end<=start||replacement==null)throw new IllegalArgumentException("INVALID_EDIT");this.start=start;this.end=end;this.replacement=replacement;this.encodingDepth=encodingDepth;}
        public String replacement(){return replacement;}
        /** 인코딩 컨테이너 단계(0이면 원문 같은 단계 대체) */
        int depth(){return encodingDepth;}
        /** 보호기 자신의 불투명 토큰(해시·HMAC·암호화) 결과인지 */
        boolean trustedOpaque(){return trustedOpaque;}
        /** 인코딩 컨테이너 편집의 논리 좌표 편집 증거(디코딩 논리값 기준, 오름차순). 같은 단계 대체이면 null. */
        private List<Edit> logical;
        /** 대체 문자열만 바꾼 같은 편집(구간·단계·출처·논리 증거 보존) */
        Edit replaced(String value){Edit e=new Edit(start,end,value,encodingDepth,trustedOpaque);e.sources=sources;e.logical=logical;return e;}
        /** 논리 좌표 편집 증거를 기록한 편집 */
        Edit logical(List<Edit> edits){logical=edits==null?null:Collections.unmodifiableList(new ArrayList<Edit>(edits));return this;}
        List<Edit> logical(){return logical;}
        /**
         * 논리 편집 증거 검증: 원본 구간을 독립 디코딩해 기록된 논리 편집을 적용한 결과가 실제 대체 문자열의 디코딩과 같은지.
         * 디코딩할 수 없거나 다르면 false.
         */
        boolean logicalConsistent(String before,WorkLimit work){
            if(logical==null)return true;
            EncodedSpan from=EncodedSpan.of(before,encodingDepth,work),to=EncodedSpan.of(replacement,encodingDepth,work);
            if(from==null||to==null||!validPlan(logical,from.logical().length(),work))return false;
            StringBuilder out=new StringBuilder(from.logical().length()+16);int pos=0;
            for(Edit e:logical){work.spend(e.end-pos+(long)e.replacement.length());
                if(e.logical!=null&&!e.logicalConsistent(from.logical().substring(e.start,e.end),work))return false;
                out.append(from.logical(),pos,e.start).append(e.replacement);pos=e.end;}
            out.append(from.logical(),pos,from.logical().length());
            return out.toString().equals(to.logical());
        }
        public String toString(){return "Edit["+start+","+end+"]";}
    }
    public static final class Output {
        private final String text;private final BitSet removed,changed;private final List<Edit> edits;private final Trace trace;
        Output(String text,BitSet removed,BitSet changed,List<Edit> edits,Trace trace){this.text=text;this.removed=(BitSet)removed.clone();this.changed=(BitSet)changed.clone();this.edits=edits;this.trace=trace;}
        /** 편집별 출력 위치 기록(편집 증거) */
        public Trace trace(){return trace;}
        Edit enclosing(int start,int end,WorkLimit work){int lo=0,hi=edits.size()-1;while(lo<=hi){work.spend(1);int mid=(lo+hi)>>>1;Edit e=edits.get(mid);if(start<e.start)hi=mid-1;else if(start>=e.end)lo=mid+1;else return end<=e.end?e:null;}return null;}
        BitSet removedView(){return removed;}
        public BitSet changed(){return (BitSet)changed.clone();}
        public String text(){return text;}public BitSet removed(){return (BitSet)removed.clone();}
        public String toString(){return "Output[length="+text.length()+"]";}
    }
    /**
     * 편집 증거: 계획된 편집별 실제 출력 위치를 기록하고, 원본·계획 대비 실제 출력을 선형으로 검증한다. 누락·변조·위치 오류·다른 내용의
     * 출력은 거부하며, 검증을 통과한 기록만 이진 탐색으로 조회된다(결과 변조 결함 주입 대응, 인계서 4.3).
     */
    public static final class Trace {
        private final List<Edit> recorded=new ArrayList<Edit>();private final List<int[]> spans=new ArrayList<int[]>();private boolean verified;
        /** 편집 하나의 출력 구간 [outStart,outEnd)를 기록한다(기록이 바뀌면 다시 검증해야 한다). */
        public void record(Edit edit,int outStart,int outEnd){recorded.add(edit);spans.add(new int[]{outStart,outEnd});verified=false;}
        /** 원본에 계획 편집을 기록 위치대로 적용한 결과가 output과 정확히 같은지(작업량 초과면 false) */
        public boolean verify(String source,String output,List<Edit> planned,WorkLimit work){
            verified=false;
            try{
                if(planned.size()!=recorded.size()||!validPlan(planned,source.length(),work))return false;
                int src=0,out=0;
                for(int i=0;i<planned.size();i++){
                    work.spend(1);Edit p=planned.get(i),r=recorded.get(i);int[] span=spans.get(i);
                    if(p!=r&&!(p.start==r.start&&p.end==r.end&&p.replacement.equals(r.replacement)))return false;
                    int gap=p.start-src;
                    if(span[0]!=out+gap||span[1]-span[0]!=p.replacement.length()||span[1]>output.length())return false;
                    work.spend((long)gap+p.replacement.length());
                    if(!output.regionMatches(out,source,src,gap)||!output.regionMatches(span[0],p.replacement,0,p.replacement.length()))return false;
                    // 인코딩 컨테이너 편집은 실제 출력의 디코딩 논리값이 기록된 논리 편집 증거와 같아야 한다(S09).
                    if(!p.logicalConsistent(source.substring(p.start,p.end),work))return false;
                    src=p.end;out=span[1];
                }
                int tail=source.length()-src;work.spend(tail);
                if(output.length()!=out+tail||!output.regionMatches(out,source,src,tail))return false;
                verified=true;return true;
            }catch(WorkLimit.Exhausted e){return false;}
        }
        /** 검증된 출력 구간 [a,b)를 포함하는 편집(미검증·없음·작업량 초과면 null), 이진 탐색 */
        /** 출력 좌표 [a,b)가 어떤 편집의 대체 결과 구간 안에 완전히 들어가는지(재검사 잔여가 대체값에서 생긴 것인지 판정) */
        public boolean insideOutput(int a,int b){for(int[] x:spans)if(x[0]<=a&&b<=x[1])return true;return false;}
        /** 출력 구간 [a,b)를 대체 결과 안에 포함하는 편집의 원문 구간 {start,end}(없으면 null) */
        public int[] sourceOf(int a,int b){for(int i=0;i<spans.size();i++){int[] x=spans.get(i);if(x[0]<=a&&b<=x[1]){Edit e=recorded.get(i);return new int[]{e.start,e.end};}}return null;}
        public Edit containing(int a,int b,WorkLimit work){
            if(!verified)return null;
            try{int lo=0,hi=spans.size()-1;while(lo<=hi){work.spend(1);int mid=(lo+hi)>>>1;int[] span=spans.get(mid);if(a<span[0])hi=mid-1;else if(a>=span[1])lo=mid+1;else return b<=span[1]?recorded.get(mid):null;}}
            catch(WorkLimit.Exhausted e){return null;}
            return null;
        }
    }
    /** 편집 계획이 원본 길이 안의 겹치지 않는 오름차순 구간인지 */
    public static boolean validPlan(List<Edit> edits,int length,WorkLimit work){int end=0;for(Edit e:edits){work.spend(1);if(e.start<end||e.end>length)return false;end=e.end;}return true;}
    private final List<Edit> edits;
    public EditPlan(List<Edit> edits){List<Edit> copy=new ArrayList<Edit>(edits);copy.sort(Comparator.comparingInt(e->e.start));int end=0;for(Edit e:copy){if(e.start<end)throw new IllegalArgumentException("OVERLAPPING_EDITS");end=e.end;}this.edits=Collections.unmodifiableList(copy);}
    public List<Edit> edits(){return edits;}
    /** 인코딩 컨테이너 전체를 [REDACTED]로 재인코딩한 편집인지 */
    private static boolean encodedRedaction(String original,Edit edit,WorkLimit work){
        if(edit.encodingDepth==0)return false;
        EncodedSpan span=EncodedSpan.of(original,edit.encodingDepth,work);
        return span!=null&&edit.replacement.equals(span.encode(MaskPlan.REDACTED,work));
    }
    /** 인코딩 컨테이너 편집: 논리 편집 증거의 제거 위치를 원본 인코딩 단위로 옮긴다(단위의 논리 문자가 모두 제거되면 단위 전체 제거). */
    private static void logicalRemoved(String original,Edit edit,BitSet removed,WorkLimit work){
        EncodedSpan span=EncodedSpan.of(original,edit.encodingDepth,work);if(span==null)return;
        Output inner=new EditPlan(edit.logical).apply(new SourceText(span.logical(),span.logical().length()+1,work,io.javaprivacykit.protection.InputFormat.TEXT),work);
        span.removedUnits(inner.removedView(),removed,edit.start,work);
    }
    private static boolean allMasks(String v){if(v.isEmpty())return false;for(int i=0;i<v.length();i++)if(!ProtectionMarks.mask(v.charAt(i)))return false;return true;}
    public Output apply(SourceText source,WorkLimit work){String raw=source.original();StringBuilder out=new StringBuilder(raw.length());BitSet removed=new BitSet(raw.length()),changed=new BitSet(raw.length());int pos=0;Trace trace=new Trace();
        for(Edit e:edits){if(!source.boundary(e.start)||!source.boundary(e.end))throw new IllegalArgumentException("INVALID_EDIT_BOUNDARY");work.spend(e.end-pos+(long)e.replacement.length());out.append(raw,pos,e.start);int at=out.length();out.append(e.replacement);trace.record(e,at,out.length());
            String before=raw.substring(e.start,e.end);if(!before.equals(e.replacement))changed.set(e.start,e.end);if(e.replacement.equals("[REDACTED]")||e.replacement.equals(MaskPlan.ENCODED_REDACTED)||e.trustedOpaque&&KeyVault.isEnvelopeToken(e.replacement)||encodedRedaction(before,e,work)){removed.set(e.start,e.end);}
            else if(e.logical!=null)logicalRemoved(before,e,removed,work);
            else if(before.length()==e.replacement.length()){for(int j=0;j<before.length();j++)if(before.charAt(j)!=e.replacement.charAt(j)&&ProtectionMarks.mask(e.replacement.charAt(j)))removed.set(e.start+j);}
            // 길이가 다른 대체(고정폭 바이트 맞춤 등)는 대체 문자열 전체가 가림 문자일 때만 원문 구간 전체를 가린 것으로 본다.
            else if(allMasks(e.replacement))removed.set(e.start,e.end);
            pos=e.end;
        }work.spend(raw.length()-pos);out.append(raw,pos,raw.length());return new Output(out.toString(),removed,changed,edits,trace);
    }
}
