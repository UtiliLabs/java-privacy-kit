package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.*;
import java.nio.*;
import java.nio.charset.*;
import io.javaprivacykit.protection.InputFormat;

/** 명시 payload 필드의 제한된 정규 Base64 해석(임의 토큰은 해석하지 않음). Bounded canonical Base64 in explicitly named payload fields. */
final class Base64Payloads {
    static final int MAX_ENCODED=4096;
    static final class Value { final int start,end;final String decoded;Value(int a,int b,String d){start=a;end=b;decoded=d;} }
    private Base64Payloads(){}
    static List<Value> read(SourceText source,WorkLimit work){
        String raw=source.original();boolean possible=false;
        // 사전 필터: 키 이름이 그대로 있거나, 인코딩된 키(JSON 유니코드 이스케이프·퍼센트 인코딩)일 수 있으면 구조 키로 확인한다(M36).
        for(int i=0;i+7<=raw.length();i++){work.spend(1);if(raw.regionMatches(true,i,"payload",0,7)){possible=true;break;}}
        if(!possible)for(int i=0;i+1<raw.length();i++){work.spend(1);char c=raw.charAt(i);if(c=='\\'&&raw.charAt(i+1)=='u'||c=='%'&&i+2<raw.length()&&SyntaxChars.hex(raw.charAt(i+1))&&SyntaxChars.hex(raw.charAt(i+2))){possible=true;break;}}
        if(!possible)return Collections.emptyList();
        List<Value> out=new ArrayList<Value>();Set<Long> seen=new HashSet<Long>();
        if(StructuredFields.format(source)==InputFormat.TEXT){
            for(FieldStructure.Field f:new FieldStructure().scan(source,work,source.sqlRegions(work)))
                if(f.closed&&key(source.view().substring(f.keyStart,f.keyEnd)))add(raw,source.start(f.valueStart),source.end(f.valueEnd),out,seen,work);
        }else for(StructuredFields.Value v:StructuredFields.read(source,work))if(key(v.key))add(raw,v.start,v.end,out,seen,work);
        out.sort(Comparator.comparingInt(v->v.start));return Collections.unmodifiableList(out);
    }
    private static boolean key(String key){String k=RoleDictionary.normalize(key);return k.equals("payload")||k.equals("base64payload")||k.equals("encodedpayload");}
    private static void add(String raw,int a,int b,List<Value> out,Set<Long> seen,WorkLimit work){
        // Base64 표기에는 공백이 없으므로 일반 텍스트 값의 첫 공백에서 payload가 끝난다("payload=<b64> ok").
        for(int i=a;i<b;i++){work.spend(1);char c=raw.charAt(i);if(c==' '||c=='\t'){b=i;break;}}
        int n=b-a;
        // 처리 한도를 넘는 Base64 payload는 해석하지 않은 채 정상 완료로 보고하지 않는다(검사 불완전, M36).
        if(n>MAX_ENCODED&&base64Alphabet(raw,a,b,work))throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_ENCODED_PAYLOAD");
        if(n<4||n>MAX_ENCODED||(n&3)!=0||!seen.add(((long)a<<32)|b))return;
        work.spend(n);String v=raw.substring(a,b);byte[] bytes;
        try{bytes=Base64.getDecoder().decode(v);}catch(IllegalArgumentException ex){return;}
        try{
            if(!Base64.getEncoder().encodeToString(bytes).equals(v))return;
            out.add(new Value(a,b,text(bytes,work)));
        }finally{Arrays.fill(bytes,(byte)0);}
    }
    /**
     * 명시 payload 논리값 전체가 다시 정규 Base64 텍스트인 경우 그 한 단계 안쪽 텍스트(M36). DET-05의 "payload Base64 안에서 제한 표기
     * 한 단계만 더 연다"에 따라 더 깊은 단계는 열지 않는다. 길이·알파벳·정규 재인코딩·엄격 UTF-8·제어 문자 조건을 모두 만족해야 한다.
     * @return 안쪽 텍스트, 조건을 만족하지 않으면 null
     */
    static String inner(String decoded,WorkLimit work){
        int n=decoded.length();
        if(n<8||n>MAX_ENCODED||(n&3)!=0||!base64Alphabet(decoded,0,n,work))return null;
        work.spend(n);byte[] bytes;
        try{bytes=Base64.getDecoder().decode(decoded);}catch(IllegalArgumentException ex){return null;}
        try{return Base64.getEncoder().encodeToString(bytes).equals(decoded)?text(bytes,work):null;}finally{Arrays.fill(bytes,(byte)0);}
    }
    /** 엄격 UTF-8 텍스트(제어 문자 없음)로 해석한 값. 이진 값이면 null */
    private static String text(byte[] bytes,WorkLimit work){
        {
            String d=null;try{d=StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();}catch(CharacterCodingException ex){/* valid binary payload: suppress path inference, not unrelated rules */}
            if(d!=null){work.spend(d.length());for(int i=0;i<d.length();i++){char c=d.charAt(i);if(Character.isISOControl(c)&&c!='\n'&&c!='\r'&&c!='\t'){d=null;break;}}}
            return d;
        }
    }
    /** [a,b)가 Base64 알파벳(패딩 포함)만으로 되어 있는지 */
    private static boolean base64Alphabet(String raw,int a,int b,WorkLimit work){for(int i=a;i<b;i++){work.spend(1);char c=raw.charAt(i);if(!(c>='A'&&c<='Z'||c>='a'&&c<='z'||c>='0'&&c<='9'||c=='+'||c=='/'||c=='='))return false;}return true;}
    static boolean inside(List<Value> values,int start,int end,WorkLimit work){int lo=0,hi=values.size();while(lo<hi){work.spend(1);int mid=(lo+hi)>>>1;if(values.get(mid).start<=start)lo=mid+1;else hi=mid;}if(lo==0)return false;Value v=values.get(lo-1);int width=v.end-v.start;return (width==64||width==88)&&v.end>=end;}
}
