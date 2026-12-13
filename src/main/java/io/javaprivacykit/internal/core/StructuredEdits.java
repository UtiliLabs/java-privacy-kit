package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.protection.InputFormat;
import java.util.*;

/** 원본 스칼라 경계를 기준으로 출력 이스케이프(XML 문자 참조·CDATA, URL query 퍼센트 인코딩 등)를 선택하고 구조를 재검사한다. */
final class StructuredEdits {
    private final InputFormat format;private final List<StructuredFields.Value> values;private final List<StructuredFields.Value> ordered;
    private final String raw;
    StructuredEdits(SourceText input,WorkLimit work){raw=input.original();format=StructuredFields.format(input);values=format==InputFormat.TEXT?Collections.<StructuredFields.Value>emptyList():StructuredFields.read(input,work);ordered=new ArrayList<StructuredFields.Value>(values);work.spend((long)ordered.size()*(1+Integer.SIZE-Integer.numberOfLeadingZeros(Math.max(1,ordered.size()))));ordered.sort(Comparator.comparingInt((StructuredFields.Value v)->v.start).thenComparingInt(v->v.end));}
    private StructuredFields.Value enclosing(int a,int b,WorkLimit work){int lo=0,hi=ordered.size();while(lo<hi){work.spend(1);int mid=(lo+hi)>>>1;if(ordered.get(mid).start<=a)lo=mid+1;else hi=mid;}if(lo==0)return null;StructuredFields.Value v=ordered.get(lo-1);return b<=v.end?v:null;}
    String escape(int a,int b,String replacement,boolean encoded,WorkLimit work){
        if(format==InputFormat.TEXT){
            // HTTP 요청 대상(query) 안의 대체 문자열은 URL 문법을 유지하도록 퍼센트 인코딩한다("[REDACTED]" → "%5BREDACTED%5D").
            if(!encoded&&HttpRequestFacts.needsUrlEscaping(raw,a,work))return percent(replacement,work);
            return replacement;
        }
        StructuredFields.Value v=enclosing(a,b,work);
        if(v==null&&format==InputFormat.YAML&&!encoded){String lines=blockLines(a,b,replacement,work);if(lines!=null)return lines;}
        if(v==null)throw new IllegalArgumentException("EDIT_OUTSIDE_SCALAR");
        if(encoded)return replacement; // 디코딩 후보는 대응 원본 표기 방식으로 이미 역변환했다.
        switch(format){
            case JSON:if(v.quoted)return EncodedView.encodeJsonValue(replacement,1);if(a!=v.start||b!=v.end||JsonSyntax.numberEnd(replacement,0,replacement.length(),work)!=replacement.length())throw new IllegalArgumentException("UNSAFE_JSON_NUMBER_EDIT");return replacement;
            case XML:
                // CDATA 구간의 값은 문자 참조를 해석하지 않으므로 대체값을 그대로 쓰고, 종료 표기 "]]>"만 CDATA를 나눠 보존한다(M78).
                if(v.start>=9&&raw.startsWith("<![CDATA[",v.start-9)&&raw.startsWith("]]>",v.end))return replacement.replace("]]>","]]]]><![CDATA[>");
                return xmlText(replacement);
            case CSV:case TSV:{char delimiter=format==InputFormat.CSV?',':'\t';if(v.quoted)return replacement.replace("\"","\"\"");if(replacement.indexOf(delimiter)>=0||replacement.indexOf('\r')>=0||replacement.indexOf('\n')>=0||replacement.indexOf('"')>=0)throw new IllegalArgumentException("UNSAFE_DELIMITED_EDIT");return replacement;}
            case PROPERTIES:return replacement.replace("\\","\\\\").replace("\r","\\r").replace("\n","\\n").replace("\t","\\t");
            case YAML:{
                if(replacement.indexOf('\r')>=0||replacement.indexOf('\n')>=0)throw new IllegalArgumentException("UNSAFE_YAML_EDIT");
                // 한 줄 일반 스칼라 전체를 YAML 지시 문자로 시작하는 값("[REDACTED]")으로 바꾸면 흐름 컬렉션이 되므로 작은따옴표 스칼라로 쓴다.
                // YAML 값의 quoted는 문자열 형식 여부이므로 인용 여부는 원문 앞 글자로 판정한다.
                char opening=a>0?raw.charAt(a-1):0;boolean plain=opening!='\''&&opening!='"';
                if(plain&&a==v.start&&!blockContent(a)&&yamlIndicator(replacement)){
                    if(b!=v.end)throw new IllegalArgumentException("UNSAFE_YAML_EDIT");
                    return "'"+replacement.replace("'","''")+"'";
                }
                if(replacement.indexOf('"')>=0||replacement.indexOf('\'')>=0||replacement.indexOf('\\')>=0||replacement.indexOf('#')>=0)throw new IllegalArgumentException("UNSAFE_YAML_EDIT");
                return replacement;
            }
            default:return replacement;
        }
    }
    /**
     * YAML literal block의 연속 행(행마다 별도 스칼라)에 걸친 편집(M45): [a,b)가 같은 키의 block 행과 그 사이 줄바꿈·들여쓰기로만
     * 이루어지면 block 본문 전체를 대체값 한 행으로 바꾼다(키와 block 표시는 유지, 값은 논리적으로 대체값 한 행).
     * 조건이 맞지 않으면 null이다. 구조 재검사는 같은 키의 연속 block 행을 한 값으로 본다({@link #validate}).
     */
    private String blockLines(int a,int b,String replacement,WorkLimit work){
        if(replacement.indexOf('\r')>=0||replacement.indexOf('\n')>=0||replacement.indexOf('"')>=0||replacement.indexOf('\'')>=0
                ||replacement.indexOf('\\')>=0||replacement.indexOf('#')>=0||!blockContent(a))return null;
        String key=null;int pos=a;boolean multi=false;
        for(StructuredFields.Value v:ordered){work.spend(1);
            if(v.end<=a)continue;if(v.start>=b)break;
            if(v.start<a&&v.end>a||v.end>b)return null;
            if(key==null)key=v.key;else if(!key.equals(v.key))return null;
            if(v.start>pos){
                // 행 사이 구간은 줄바꿈과 들여쓰기만 허용한다.
                for(int i=pos;i<v.start;i++){char c=raw.charAt(i);if(c!='\n'&&c!='\r'&&c!=' '&&c!='\t')return null;if(c=='\n'||c=='\r')multi=true;}
            }
            pos=v.end;
        }
        return key!=null&&multi&&pos==b?replacement:null;
    }
    /** XML 텍스트·속성 값의 문자 참조 표기(독립 감사도 같은 규칙으로 기대 출력을 만든다) */
    static String xmlText(String replacement){return replacement.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\"","&quot;").replace("'","&apos;");}
    /** YAML 일반 스칼라 첫 글자로 쓰면 다른 구문이 되는 지시 문자 또는 ": "·" #"를 포함하는지 */
    private static boolean yamlIndicator(String r){return !r.isEmpty()&&("[]{}!&*|>'\"%@`,?:-#".indexOf(r.charAt(0))>=0||r.contains(": ")||r.contains(" #"));}
    /** a가 블록 스칼라(| 또는 >) 본문 줄의 값 시작인지: 앞쪽 공백 다음이 줄바꿈 */
    private boolean blockContent(int a){return blockContent(raw,a);}
    private static boolean blockContent(String text,int a){int p=a;while(p>0&&(text.charAt(p-1)==' '||text.charAt(p-1)=='\t'))p--;return p==0||text.charAt(p-1)=='\n'||text.charAt(p-1)=='\r';}
    /**
     * 구조 비교용 키 순서. YAML은 같은 키의 연속 block 행(앞이 줄바꿈·들여쓰기뿐인 행)을 값 하나로 본다: block 본문 전체를 한 행으로
     * 대체한 편집(M45)은 값의 행 수만 바뀌고 키·순서·개수는 그대로다.
     */
    private List<String> keys(List<StructuredFields.Value> list,String text,WorkLimit work){
        List<String> out=new ArrayList<String>(list.size());StructuredFields.Value prev=null;
        for(StructuredFields.Value v:list){work.spend(1);
            boolean merged=format==InputFormat.YAML&&prev!=null&&prev.key.equals(v.key)&&blockContent(text,prev.start)&&blockContent(text,v.start)&&gapOnly(text,prev.end,v.start);
            if(!merged)out.add(v.key);prev=v;}
        return out;
    }
    private static boolean gapOnly(String text,int a,int b){if(a>b)return false;boolean line=false;for(int i=a;i<b;i++){char c=text.charAt(i);if(c=='\n'||c=='\r')line=true;else if(c!=' '&&c!='\t')return false;}return line;}
    /**
     * URL 구성 요소에 그대로 둘 수 있는 문자(비예약·가림 문자·일부 하위 구분자). 그 밖은 UTF-8 %XX로 쓴다.
     * '+'는 폼 query 디코딩에서 공백이 되므로 %2B로 쓴다(M79). '&'·'='·'#'·'?'도 query 구조 문자라 인코딩한다.
     */
    private static final String URL_SAFE="-._~*!$'(),;:@/";
    static String percent(String replacement,WorkLimit work){
        StringBuilder out=new StringBuilder(replacement.length()+8);
        for(byte x:replacement.getBytes(java.nio.charset.StandardCharsets.UTF_8)){work.spend(1);int c=x&0xFF;
            if(c<128&&(Character.isLetterOrDigit(c)||URL_SAFE.indexOf(c)>=0))out.append((char)c);
            else out.append('%').append(Character.toUpperCase(Character.forDigit(c>>4,16))).append(Character.toUpperCase(Character.forDigit(c&15,16)));}
        return out.toString();
    }
    void validate(String output,WorkLimit work){if(format==InputFormat.TEXT)return;work.spend(output.length());SourceText result=new SourceText(output,Math.max(1,output.length()),work,format);List<StructuredFields.Value> after=StructuredFields.read(result,work);
        // 구조적 값의 키·순서·개수는 변경하지 않는다. 문법 오류도 COMPLETE로 반환하지 않는다.
        List<String> before=keys(values,raw,work),now=keys(after,output,work);
        if(before.size()!=now.size())throw new IllegalArgumentException("STRUCTURE_CHANGED");for(int i=0;i<before.size();i++){work.spend(1);if(!before.get(i).equals(now.get(i)))throw new IllegalArgumentException("STRUCTURE_KEY_CHANGED");}
    }
}
