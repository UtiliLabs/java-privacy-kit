package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.Predicate;

/**
 * 일반 텍스트(로그) 안에 포함된 JSON·XML 조각의 중립 구조 사실. 명시 구조 입력과 같은 구문 모델(JsonStructure·XmlStructure)로
 * 키와 스칼라 값 좌표를 열거하며, 값은 자신의 키와 모든 조상 키의 역할을 함께 가진다. 의미·정책 판정은 호출자가 한다.
 * <p>민감 역할(호출자 판정)을 가진 조각이 닫히지 않았거나 손상되었으면 값 경계를 추측하지 않고
 * {@code AUDIT_EMBEDDED_STRUCTURE_UNRESOLVED}로 불완전을 알린다.</p>
 */
final class EmbeddedStructures {
    private EmbeddedStructures(){}
    /** 키와 원문(뷰) 좌표 */
    static final class Value {
        final String key;final int start,end;
        Value(String key,int start,int end){this.key=key;this.start=start;this.end=end;}
    }
    /** 조각 하나의 최대 길이(작업량 보호) */
    private static final int MAX_FRAGMENT=1<<16;

    /** TEXT 뷰의 내장 조각 값 목록과 각 조각의 범위(구간 목록)를 함께 반환한다. failClosed=true(독립 감사)이면 손상된 민감 조각을 불완전으로 알린다. */
    static List<Value> scan(String s,WorkLimit work,Predicate<String> sensitive,List<int[]> fragments,boolean failClosed){
        List<Value> out=new ArrayList<Value>();
        for(int i=0;i<s.length();i++){
            work.spend(1);char c=s.charAt(i);
            if((c=='{'||c=='[')&&jsonStart(s,i)){
                JsonStructure.Document doc;
                // 로그에 포함된 객체에도 같은 JSON 문법을 적용한다. bare 키·값을 허용하면 손상된 조각이 정상으로 분류된다.
                try{doc=JsonStructure.document(s,i,work,true,true);}catch(IllegalArgumentException e){doc=null;}
                // 민감 키의 값으로 시작한 조각이 손상되었으면(괄호 불일치 등) 값 경계를 추측하지 않고 감사 불완전으로 알린다.
                // 조각 안에 민감 키가 있는 손상 조각("INFO {\"password\":\"…\",\"status\":" 처럼 닫히지 않음)도 같은 불완전이다(M49).
                if(doc==null&&failClosed){String key=keyBefore(s,i,work);if(key!=null&&sensitive.test(key)||s.charAt(i)=='{'&&sensitiveKeyInside(s,i,work,sensitive))throw new IllegalArgumentException("AUDIT_EMBEDDED_STRUCTURE_UNRESOLVED");}
                if(doc!=null&&doc.end>i&&doc.end-i<=MAX_FRAGMENT){json(s,doc,out,work);if(fragments!=null)fragments.add(new int[]{i,doc.end});i=doc.end-1;}
                continue;
            }
            if(c=='<'&&SyntaxChars.letter(SyntaxChars.at(s,i+1))){
                int end=xml(s,i,out,work,sensitive,failClosed);
                if(end>i){if(fragments!=null)fragments.add(new int[]{i,end});i=end-1;}
            }
        }
        return Collections.unmodifiableList(out);
    }
    /** 손상 조각 검사 창(작업량 보호): 조각 시작부터 이 길이 안의 인용 키만 본다. */
    private static final int BROKEN_WINDOW=4096;
    /**
     * 손상된 JSON 객체 조각 i 안에 민감 역할의 인용 키("key":)가 있는지(M49). 창 안에서 새 로그 레코드로 보이는 행(줄바꿈 뒤 공백·따옴표·괄호가
     * 아닌 문자)에서 멈춘다. 값 문자열은 키가 아니다(닫는 따옴표 뒤가 ':'인 문자열만 키).
     */
    private static boolean sensitiveKeyInside(String s,int i,WorkLimit work,Predicate<String> sensitive){
        int limit=Math.min(s.length(),i+BROKEN_WINDOW);
        for(int p=i+1;p<limit;p++){work.spend(1);char c=s.charAt(p);
            if(c=='\n'||c=='\r'){char next=SyntaxChars.at(s,p+1);if(next!=0&&next!='\n'&&next!='\r'&&!Character.isWhitespace(next)&&"\"{}[],".indexOf(next)<0)return false;continue;}
            if(c!='"')continue;
            int q=p+1;while(q<limit&&s.charAt(q)!='"'&&s.charAt(q)!='\n'){work.spend(1);if(s.charAt(q)=='\\')q++;q++;}
            if(q>=limit||s.charAt(q)!='"')return false;
            int r=q+1;while(r<limit&&(s.charAt(r)==' '||s.charAt(r)=='\t'))r++;
            if(r<limit&&s.charAt(r)==':'&&sensitive.test(unquote(s.substring(p+1,q))))return true;
            p=q;
        }
        return false;
    }
    /** JSON 조각 시작: 대입·구분자·공백 뒤이고 첫 내용이 키·값 시작이다(일반 괄호 문장 제외). */
    private static boolean jsonStart(String s,int i){
        int p=i-1;while(p>=0&&(s.charAt(p)==' '||s.charAt(p)=='\t'))p--;
        // 공백 뒤이거나 대입·구분자·작은따옴표 바로 뒤일 때만 조각 시작으로 본다(식별자에 붙은 괄호 제외).
        // 예외 메시지의 인용 JSON 본문("400 Bad Request: '{"a":1}'")도 조각이다.
        boolean spaced=p<i-1;char prev=p<0?'\n':s.charAt(p);
        if(!spaced&&"=:(,[\n\r'`".indexOf(prev)<0)return false;
        int q=i+1;while(q<s.length()&&(s.charAt(q)==' '||s.charAt(q)=='\t'))q++;
        char first=SyntaxChars.at(s,q);
        return s.charAt(i)=='{'?first=='"'||first=='}':first=='{'||first=='['||first=='"'||first=='-'||SyntaxChars.digit(first)||first==']';
    }
    private static void json(String s,JsonStructure.Document doc,List<Value> out,WorkLimit work){
        for(JsonStructure.Member m:doc.members.values()){
            String key=unquote(s.substring(m.keyStart,m.keyEnd));
            for(JsonStructure.Scalar v:m.scalars){work.spend(1);
                // 따옴표 없는 null·true·false는 값이 아니다.
                if(!v.quoted){String literal=s.substring(v.start,v.end);if(literal.equals("null")||literal.equals("true")||literal.equals("false"))continue;}
                if(v.end>v.start)out.add(new Value(key,v.start,v.end));}
        }
    }
    /** 조각 시작 i 바로 앞 "key": 또는 key: 의 키(없으면 null) */
    private static String keyBefore(String s,int i,WorkLimit work){
        int p=i;while(p>0&&(s.charAt(p-1)==' '||s.charAt(p-1)=='\t')){work.spend(1);p--;}
        if(p==0||(s.charAt(p-1)!=':'&&s.charAt(p-1)!='='))return null;p--;
        while(p>0&&(s.charAt(p-1)==' '||s.charAt(p-1)=='\t')){work.spend(1);p--;}
        int end=p;
        if(p>0&&s.charAt(p-1)=='"'){end=--p;while(p>0&&end-p<128&&s.charAt(p-1)!='"'){work.spend(1);p--;}return p>0&&end>p?s.substring(p,end):null;}
        while(p>0&&end-p<128&&(SyntaxChars.word(s.charAt(p-1))||s.charAt(p-1)=='-'||s.charAt(p-1)=='.')){work.spend(1);p--;}
        return end>p?s.substring(p,end):null;
    }
    private static String unquote(String key){
        String k=key.trim();if(k.length()>=2&&k.charAt(0)=='"'&&k.charAt(k.length()-1)=='"')k=k.substring(1,k.length()-1);
        String decoded=EncodedView.jsonValue(k,1);return decoded==null?k:decoded;
    }
    /**
     * XML 조각: 첫 요소의 같은 이름 닫는 태그까지를 구문 모델로 해석한다. 반환값은 조각 끝(없으면 -1).
     * 민감 요소 조각이 닫히지 않았거나 손상되었으면 불완전 예외를 던진다.
     */
    private static int xml(String s,int lt,List<Value> out,WorkLimit work,Predicate<String> sensitive,boolean failClosed){
        int a=lt+1,b=a;while(b<s.length()&&(SyntaxChars.word(s.charAt(b))||s.charAt(b)==':'||s.charAt(b)=='-'||s.charAt(b)=='.')){work.spend(1);b++;}
        String name=s.substring(a,b);char after=SyntaxChars.at(s,b);
        if(after!='>'&&after!=' '&&after!='/'&&after!='\t')return -1;
        boolean sensitiveRoot=sensitive.test(StructuredFields.localName(name));
        String closer="</"+name+">";
        // 닫는 태그·태그 끝은 조각 최대 길이 안에서만 찾는다(검사 위치 계상).
        int close=SyntaxChars.find(s,closer,b,lt+MAX_FRAGMENT+1,work);
        int end=close<0?-1:close+closer.length();
        if(end<0||end-lt>MAX_FRAGMENT){
            // 자체 종료 태그는 속성만 해석한다.
            int tag=SyntaxChars.find(s,'>',b,lt+MAX_FRAGMENT+1,work);
            if(tag>0&&s.charAt(tag-1)=='/'&&tag-lt<=MAX_FRAGMENT){end=tag+1;}
            else{if(sensitiveRoot&&failClosed)throw new IllegalArgumentException("AUDIT_EMBEDDED_STRUCTURE_UNRESOLVED");return -1;}
        }
        work.spend(end-lt);
        XmlStructure doc=XmlStructure.read(s.substring(lt,end),work);
        if(!doc.issues.isEmpty()){
            // 탐지와 독립 감사 모두 민감 요소가 있는 손상 조각을 완료로 판정하지 않는다.
            if(sensitiveRoot||anySensitive(doc,sensitive))throw new IllegalArgumentException("INPUT_STRUCTURE_INVALID_XML_FRAGMENT");
            // 손상된 비민감 조각은 구조로 인정하지 않는다: 조각 범위를 등록하지 않아 본문을 일반 텍스트로 계속 검사한다.
            return -1;
        }
        for(XmlStructure.Scalar v:doc.scalars){work.spend(1);
            if(v.end<=v.start)continue;
            if(v.attribute!=null){out.add(new Value(StructuredFields.localName(v.attribute),lt+v.start,lt+v.end));continue;}
            for(XmlStructure.Element e=v.owner;e!=null;e=e.parent){work.spend(1);out.add(new Value(StructuredFields.localName(e.name),lt+v.start,lt+v.end));}
        }
        return end;
    }
    private static boolean anySensitive(XmlStructure doc,Predicate<String> sensitive){
        for(XmlStructure.Issue i:doc.issues)for(XmlStructure.Element e=i.owner;e!=null;e=e.parent)if(sensitive.test(StructuredFields.localName(e.name)))return true;
        for(XmlStructure.Scalar v:doc.scalars)for(XmlStructure.Element e=v.owner;e!=null;e=e.parent)if(sensitive.test(StructuredFields.localName(e.name)))return true;
        return false;
    }
}
