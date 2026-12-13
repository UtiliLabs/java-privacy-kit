package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.protection.InputFormat;
import java.util.*;

/** 복구된 공통 구조 모델을 신규 필드 후보 경계에 연결한다. */
final class StructuredFields {
    static final class Value {
        final String key; final int start,end; final boolean quoted;
        Value(String key,int start,int end,boolean quoted){this.key=key;this.start=start;this.end=end;this.quoted=quoted;}
    }
    static InputFormat format(SourceText input){return input.resolvedFormat();}
    static InputFormat identify(SourceText input){
        if(input.format()!=InputFormat.AUTO)return input.format();
        // 앞뒤 공백 문자만 무시한다(String.trim은 ESC 등 제어 문자도 지워 "ESC[0m …" 터미널 색상 로그를 JSON 배열로 오인한다).
        String raw=input.original();int from=0,to=raw.length();
        while(from<to&&Character.isWhitespace(raw.charAt(from)))from++;
        while(to>from&&Character.isWhitespace(raw.charAt(to-1)))to--;
        String s=raw.substring(from,to);
        if(s.startsWith("{")||s.startsWith("[")){
            int a=1;while(a<s.length()&&Character.isWhitespace(s.charAt(a)))a++;
            if(a==s.length())return InputFormat.JSON;
            char c=s.charAt(a);if(s.charAt(0)=='{'&&(c=='"'||c=='}')||s.charAt(0)=='['&&(c=='"'||c=='{'||c=='['||c==']'))return InputFormat.JSON;
            // 스칼라로 시작하는 배열("[2026-12-05 …] INFO", "[0] …", "[null] …")은 로그 머리와 구별되지 않으므로
            // 입력 전체가 올바른 JSON일 때만 JSON이다. 그 밖은 일반 텍스트 전체 검사(구조 불완전 실패로 로그를 차단하지 않음).
            if(s.charAt(0)=='['&&(c=='-'||SyntaxChars.digit(c)||s.startsWith("true",a)||s.startsWith("false",a)||s.startsWith("null",a)))return wellFormedJson(s)?InputFormat.JSON:InputFormat.TEXT;
        }
        // XML은 요소 이름 시작 문자·선언(<?)·주석/CDATA(<!)로 시작할 때만이다("<14>" syslog, "<<<", "<-"는 일반 텍스트).
        if(s.startsWith("<")&&s.length()>1){char c=s.charAt(1);if(c=='?'||c=='!'||c=='_'||c==':'||Character.isLetter(c))return InputFormat.XML;}
        return InputFormat.TEXT;
    }
    /** 전체 문자열이 문법상 올바른 JSON인지(자동 판별 전용, 값은 사용하지 않음) */
    private static boolean wellFormedJson(String s){try{io.javaprivacykit.internal.json.Json.parse(s);return true;}catch(RuntimeException e){return false;}}
    static List<Value> read(SourceText input,WorkLimit work){return input.structuredValues(work);}
    static List<Value> parse(SourceText input,WorkLimit work){
        String s=input.original();List<Value> out=new ArrayList<Value>();
        switch(format(input)){
            case JSON:{
                int a=0;while(a<s.length()&&Character.isWhitespace(s.charAt(a))){work.spend(1);a++;}
                JsonStructure.Document doc=JsonStructure.document(s,a,work,true);
                if(doc==null)throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_JSON");
                work.spend(s.length());
                // 중복 키·전체 문법 검사. 문법 위반은 엔진 오류가 아니라 명시 구조 입력의 불완전(PARTIAL)이다.
                try{io.javaprivacykit.internal.json.Json.parse(s);}catch(RuntimeException e){throw new IllegalArgumentException("INPUT_STRUCTURE_INVALID_JSON");}
                for(int i=doc.end;i<s.length();i++){work.spend(1);if(!Character.isWhitespace(s.charAt(i)))throw new IllegalArgumentException("INPUT_STRUCTURE_JSON_TRAILING_DATA");}
                Set<Long> covered=new HashSet<Long>();
                for(JsonStructure.Member m:doc.members.values()){
                    String key=EncodedView.jsonValue(s.substring(m.keyStart,m.keyEnd),1);
                    if(key==null)throw new IllegalArgumentException("INPUT_STRUCTURE_INVALID_JSON_KEY");
                    for(JsonStructure.Scalar v:m.scalars){work.spend(1);add(out,key,v.start,v.end,v.quoted);covered.add(((long)v.start<<32)|v.end);}
                }
                JsonStructure.Container root=doc.containers.get(a);if(root!=null)for(JsonStructure.Scalar v:root.scalars){work.spend(1);if(!covered.contains(((long)v.start<<32)|v.end))add(out,"",v.start,v.end,v.quoted);}break;
            }
            case XML:{
                XmlStructure doc=XmlStructure.read(s,work);if(!doc.issues.isEmpty())throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_XML");
                // 요소·속성 역할은 네임스페이스 접두어를 제외한 지역 이름으로 판정하고, 텍스트 값은 모든 조상 요소의 역할을 상속한다.
                for(XmlStructure.Scalar v:doc.scalars){work.spend(1);if(v.attribute!=null)add(out,localName(v.attribute),v.start,v.end,true);/* 속성 값도 자신이 속한 요소와 조상 요소의 역할을 상속한다(민감 부모 요소 아래 속성, M40) */for(XmlStructure.Element e=v.owner;e!=null;e=e.parent){work.spend(1);add(out,localName(e.name),v.start,v.end,true);}}break;
            }
            case CSV:case TSV:{
                DelimitedStructure.Table t=DelimitedStructure.read(s,format(input)==InputFormat.CSV?',':'\t',work);
                if(!t.complete)throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_DELIMITED");
                if(t.rows.isEmpty())break;
                List<DelimitedStructure.Cell> headers=t.rows.get(0).cells;
                for(int row=1;row<t.rows.size();row++){
                    DelimitedStructure.Row record=t.rows.get(row);if(record.empty())continue;
                    if(record.cells.size()!=headers.size())throw new IllegalArgumentException("INPUT_STRUCTURE_INCONSISTENT_COLUMNS");
                    for(int i=0;i<headers.size();i++){work.spend(1);DelimitedStructure.Cell h=headers.get(i),v=record.cells.get(i);String key=s.substring(h.valueStart,h.valueEnd).replace("\"\"","\"").trim();add(out,key,v.valueStart,v.valueEnd,v.quoted);}
                }break;
            }
            case PROPERTIES:{
                PropertiesStructure p=PropertiesStructure.read(s,work);if(!p.complete)throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_PROPERTIES");
                for(PropertiesStructure.Entry v:p.entries){work.spend(1);add(out,v.key,v.start,v.end,false);}break;
            }
            case YAML:{
                YamlStructure y=YamlStructure.read(s,work);if(!y.complete)throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_YAML");
                // 스칼라는 전체 경로·말단 키와 함께 모든 조상 키의 역할을 상속한다(민감 부모 아래 시퀀스·중첩 값).
                for(YamlStructure.Scalar v:y.scalars){work.spend(1);add(out,String.join(".",v.keys),v.start,v.end,v.string);for(int k=0;k<v.keys.size()&&v.keys.size()>1;k++){work.spend(1);add(out,v.keys.get(k),v.start,v.end,v.string);}}break;
            }
            default:break;
        }return out;
    }
    private static void add(List<Value> out,String key,int a,int b,boolean quoted){if(b>a)out.add(new Value(key,a,b,quoted));}
    /** XML 이름의 네임스페이스 접두어(ns:)를 제외한 지역 이름 */
    static String localName(String name){int colon=name.lastIndexOf(':');return colon>=0&&colon<name.length()-1?name.substring(colon+1):name;}
}
