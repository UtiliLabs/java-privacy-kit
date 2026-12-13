package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** XML 구조 사실 모델. Neutral XML fragment facts. Never resolves a field name to a privacy type or expands an entity. */
final class XmlStructure {
    static final class Element {
        final String name;
        java.util.Set<String> namespaces;
        boolean bound(String qname, WorkLimit budget){
            int colon=qname.indexOf(':');
            if(colon<0)return true;
            if(colon==0||colon==qname.length()-1||qname.indexOf(':',colon+1)>=0)return false;
            String prefix=qname.substring(0,colon);
            if(prefix.equals("xml"))return true;
            for(Element e=this;e!=null;e=e.parent){
                budget.spend(1);
                if(e.namespaces!=null&&e.namespaces.contains(prefix))return true;
                // 로그 조각의 루트 접두어는 바깥 문서에서 상속될 수 있다. 내부의 새 접두어는 선언이 필요하다.
                if(e.parent==null&&e.name.startsWith(prefix+":"))return true;
            }
            return false;
        }
        final Element parent;
        final int start, depth;
        Element(String name,Element parent,int start){this.name=name;this.parent=parent;this.start=start;this.depth=parent==null?1:parent.depth+1;}
    }
    static final class Scalar {
        final Element owner;
        final String attribute;
        final int start,end;
        Scalar(Element owner,int start,int end){this(owner,start,end,null);}
        Scalar(Element owner,int start,int end,String attribute){this.owner=owner;this.start=start;this.end=end;this.attribute=attribute;}
    }
    static final class Issue {
        final Element owner;
        final int at;
        Issue(Element owner,int at){this.owner=owner;this.at=at;}
    }
    final List<Scalar> scalars;
    final List<Issue> issues;
    private XmlStructure(List<Scalar> scalars,List<Issue> issues){
        this.scalars=Collections.unmodifiableList(scalars);this.issues=Collections.unmodifiableList(issues);
    }
    static XmlStructure read(String s,WorkLimit budget){
        List<Scalar> values=new ArrayList<Scalar>();List<Issue> issues=new ArrayList<Issue>();
        boolean rootSeen=false;
        Element owner=null;int i=s.indexOf('<');
        while(i>=0&&i<s.length()){
            if(!budget.charge(1))break;
            if(s.charAt(i)!='<'){
                int e=s.indexOf('<',i);if(e<0)e=s.length();
                if(!budget.charge(e-i))break;
                // 루트 요소 밖의 공백이 아닌 텍스트는 문서 구조가 아니다(검사하지 않은 채 완료로 보지 않음).
                if(!validText(s,i,e,budget,true,true))issues.add(new Issue(owner,i));
                if(owner!=null)values.add(new Scalar(owner,i,e));else if(!blank(s,i,e))issues.add(new Issue(null,i));i=e;continue;
            }
            if(s.startsWith("<!DOCTYPE",i)||s.startsWith("<!ENTITY",i)){issues.add(new Issue(owner,i));break;}
            boolean cdata=s.startsWith("<![CDATA[",i);
            String marker=cdata?"]]>":s.startsWith("<!--",i)?"-->":s.startsWith("<?",i)?"?>":null;
            if(marker!=null){
                int prefix=cdata?9:marker.equals("-->")?4:2;
                int e=s.indexOf(marker,i+prefix);
                if(!budget.charge((e<0?s.length():e+marker.length())-i))break;
                if(e<0){issues.add(new Issue(owner,i));break;}
                if(!validText(s,i+prefix,e,budget,false,false))issues.add(new Issue(owner,i));
                if(marker.equals("-->")&&s.indexOf("--",i+prefix)!=e)issues.add(new Issue(owner,i));
                if(cdata&&owner!=null)values.add(new Scalar(owner,i+prefix,e));else if(cdata&&e>i+prefix)issues.add(new Issue(null,i));
                i=e+marker.length();continue;
            }
            boolean closing=SyntaxChars.at(s,i+1)=='/';int a=i+(closing?2:1),b=nameEnd(s,a,budget);
            if(b==a){if(owner!=null)issues.add(new Issue(owner,i));i++;continue;}
            String name=s.substring(a,b);
            Element next=closing?owner:new Element(name,owner,i);
            int e=tagEnd(s,b,budget);
            if(e<0){issues.add(new Issue(next,i));i++;continue;}
            if(!closing&&!attributes(s,b,e,next,values,budget)){issues.add(new Issue(next,i));break;}
            // 루트 개수·닫는 태그·네임스페이스를 같은 순회에서 검사한다.
            if(!closing&&owner==null){if(rootSeen)issues.add(new Issue(next,i));rootSeen=true;}
            if(!closing&&!next.bound(name,budget)||closing&&!blank(s,b,e))issues.add(new Issue(next,i));
            if(closing){
                if(owner==null||!owner.name.equals(name)){issues.add(new Issue(owner,i));owner=null;}
                else owner=owner.parent;
            }else if(SyntaxChars.at(s,e-1)!='/'){
                if(next.depth>64){issues.add(new Issue(next,i));break;}
                owner=next;
            }
            i=e+1;
        }
        if(owner!=null)issues.add(new Issue(owner,owner.start));
        return new XmlStructure(values,issues);
    }
    /** XML 1.0 Char 생성 규칙. 실제 문자와 숫자 참조가 같은 범위를 사용한다. */
    private static boolean allowed(int cp){
        return cp==9||cp==10||cp==13||cp>=0x20&&cp<=0xd7ff||cp>=0xe000&&cp<=0xfffd||cp>=0x10000&&cp<=0x10ffff;
    }
    /** 본문과 속성은 문자 참조를 해석하되 CDATA·주석에서는 코드 포인트만 검증한다. */
    private static boolean validText(String s,int a,int b,WorkLimit budget,boolean content,boolean references){
        for(int i=a;i<b;){
            budget.spend(1);
            int cp=s.codePointAt(i);
            if(!allowed(cp)||content&&cp==']'&&i+2<b&&s.startsWith("]]>",i))return false;
            i+=Character.charCount(cp);
            if(!references||cp!='&')continue;
            if(i<b&&s.charAt(i)=='#'){
                i++;
                int radix=10;
                if(i<b&&s.charAt(i)=='x'){radix=16;i++;}
                int start=i,value=0;
                while(i<b&&s.charAt(i)!=';'){
                    budget.spend(1);
                    char digit=s.charAt(i++);
                    int d=digit<128?Character.digit(digit,radix):-1;
                    if(d<0||(value=value*radix+d)>0x10ffff)return false;
                }
                if(i==start||i>=b||!allowed(value))return false;
            }else{
                int start=i;
                while(i<b&&i-start<=4&&s.charAt(i)!=';')i++;
                if(i>=b||s.charAt(i)!=';')return false;
                String ref=s.substring(start,i);
                if(!ref.equals("amp")&&!ref.equals("lt")&&!ref.equals("gt")&&!ref.equals("quot")&&!ref.equals("apos"))return false;
            }
            i++;
        }
        return true;
    }
    private static boolean blank(String s,int a,int b){for(int i=a;i<b;i++)if(!Character.isWhitespace(s.charAt(i)))return false;return true;}
    private static boolean attributes(String s,int a,int end,Element owner,List<Scalar> values,WorkLimit budget){
        java.util.Set<String> names=new java.util.HashSet<String>();int i=a;
        while(i<end){budget.spend(1);if(Character.isWhitespace(s.charAt(i))){i++;continue;}if(s.charAt(i)=='/'&&i+1==end)return true;
            int b=nameEnd(s,i,budget);if(b<=i)return false;String name=s.substring(i,b);if(!names.add(name))return false;i=b;
            while(i<end&&Character.isWhitespace(s.charAt(i))){budget.spend(1);i++;}if(i==end||s.charAt(i++)!='=')return false;
            while(i<end&&Character.isWhitespace(s.charAt(i))){budget.spend(1);i++;}if(i==end)return false;char q=s.charAt(i++);if(q!='"'&&q!='\'')return false;
            int start=i;while(i<end&&s.charAt(i)!=q){budget.spend(1);if(s.charAt(i)=='<')return false;i++;}if(i==end)return false;
            if(!validText(s,start,i,budget,false,true))return false;
            if(name.startsWith("xmlns:")&&i>start){
                if(owner.namespaces==null)owner.namespaces=new java.util.HashSet<>();
                owner.namespaces.add(name.substring(6));
            }
            if(i>start&&!name.equals("xmlns")&&!name.startsWith("xmlns:"))values.add(new Scalar(owner,start,i,name));i++;
        }
        // 속성보다 뒤에서 선언된 접두어도 같은 요소 전체에 적용한다.
        for(String name:names)if(!name.startsWith("xmlns:")&&!owner.bound(name,budget))return false;
        return true;
    }
    private static int nameEnd(String s,int a,WorkLimit budget){
        char first=SyntaxChars.at(s,a);if(!Character.isLetter(first)&&first!='_'&&first!=':')return a;
        int i=a;
        while(i<s.length()){
            char c=s.charAt(i);if(!Character.isLetterOrDigit(c)&&"_:-.".indexOf(c)<0)break;
            if(!budget.charge(1))return a;i++;
        }
        return i;
    }
    private static int tagEnd(String s,int a,WorkLimit budget){
        char q=0;
        for(int i=a;i<s.length();i++){
            if(!budget.charge(1))return -1;char c=s.charAt(i);
            if(q!=0){if(c==q)q=0;}
            else if(c=='\''||c=='"')q=c;
            else if(c=='>')return i;
            else if(c=='<')return -1;
        }
        return -1;
    }
}
