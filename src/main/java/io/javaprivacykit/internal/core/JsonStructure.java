package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** JSON 및 인용 로그 객체의 구문 사실. 하위 컨테이너는 같은 스칼라 배열의 구간을 공유한다. */
final class JsonStructure {
    static final class Scalar {
        final int start,end;
        final boolean quoted;
        Scalar(int start,int end,boolean quoted){this.start=start;this.end=end;this.quoted=quoted;}
    }
    static final class Container {
        final int end;
        final List<Scalar> scalars;
        Container(int end,List<Scalar> scalars){this.end=end;this.scalars=scalars;}
    }
    /** 원본 키, 대입 구분자 및 값의 스칼라 구간. 의미 판단 없이 구조만 보존한다. */
    static final class Member {
        final int keyStart,keyEnd,separator;
        final List<Scalar> scalars;
        Member(int keyStart,int keyEnd,int separator,List<Scalar> scalars){
            this.keyStart=keyStart;this.keyEnd=keyEnd;this.separator=separator;this.scalars=scalars;
        }
    }
    static final class Document {
        final Map<Integer,Container> containers;
        final Map<Integer,Member> members;
        final int end;
        Document(Map<Integer,Container> containers,Map<Integer,Member> members,int end){
            this.containers=Collections.unmodifiableMap(containers);this.members=Collections.unmodifiableMap(members);this.end=end;
        }
    }
    private static final class MemberRange {
        final int keyStart,keyEnd,separator,first,last;
        MemberRange(int keyStart,int keyEnd,int separator,int first,int last){
            this.keyStart=keyStart;this.keyEnd=keyEnd;this.separator=separator;this.first=first;this.last=last;
        }
    }
    private static final class Range {
        final int start,end,first,last;
        Range(int start,int end,int first,int last){this.start=start;this.end=end;this.first=first;this.last=last;}
    }
    private static final int MAX_DEPTH=64;
    private final String text;
    private final WorkLimit budget;
    private final boolean strict;
    private final boolean protectedScalars;
    private final List<Scalar> leaves=new ArrayList<Scalar>();
    private final List<Range> ranges=new ArrayList<Range>();
    private final List<MemberRange> members=new ArrayList<MemberRange>();
    private int p;
    private JsonStructure(String text,int start,WorkLimit budget,boolean strict,boolean protectedScalars){this.text=text;this.p=start;this.budget=budget;this.strict=strict;this.protectedScalars=protectedScalars;}
    /** 하나의 완전한 컨테이너를 읽는다. 불완전하면 부분 사실을 게시하지 않는다. */
    static Map<Integer,Container> read(String text,int start,WorkLimit budget,boolean strict){
        Document doc=document(text,start,budget,strict);
        return doc==null?Collections.<Integer,Container>emptyMap():doc.containers;
    }
    static Document document(String text,int start,WorkLimit budget,boolean strict){
        return document(text,start,budget,strict,false);
    }
    /** 로그 조각은 보호된 숫자 자리를 다시 읽을 수 있다. 키와 그 밖의 토큰은 JSON 문법을 유지한다. */
    static Document document(String text,int start,WorkLimit budget,boolean strict,boolean protectedScalars){
        JsonStructure parser=new JsonStructure(text,start,budget,strict,protectedScalars);
        if(!parser.container(0)||budget.exceeded())return null;
        List<Scalar> immutable=Collections.unmodifiableList(parser.leaves);
        Map<Integer,Container> result=new HashMap<Integer,Container>();
        for(Range range:parser.ranges){
            if(!budget.charge(1))return null;
            result.put(range.start,new Container(range.end,immutable.subList(range.first,range.last)));
        }
        Map<Integer,Member> fields=new java.util.LinkedHashMap<Integer,Member>();
        // Members are recorded after their values, including nested members. All views share one scalar array.
        for(MemberRange m:parser.members){
            if(!budget.charge(1))return null;
            fields.put(m.separator,new Member(m.keyStart,m.keyEnd,m.separator,immutable.subList(m.first,m.last)));
        }
        return new Document(result,fields,parser.p);
    }
    private char ch(){return SyntaxChars.at(text,p);}
    private boolean space(){while(" \t\r\n".indexOf(ch())>=0){if(!budget.charge(1))return false;p++;}return !budget.exceeded();}
    private boolean take(char c){if(ch()!=c||!budget.charge(1))return false;p++;return true;}
    private boolean quote(boolean value){
        char q=ch();if(q!='"'&&(strict||q!='\''))return false;
        if(!take(q))return false;
        int start=p;
        while(p<text.length()){
            if(!budget.charge(1))return false;
            char c=text.charAt(p++);
            if(c==q){if(value&&start<p-1)leaves.add(new Scalar(start,p-1,q=='"'));return true;}
            if(strict&&c<32)return false;
            if(c=='\\'){
                if(p>=text.length()||!budget.charge(1))return false;
                char e=text.charAt(p++);
                if(strict&&e=='u'){
                    for(int i=0;i<4;i++)if(p>=text.length()||!budget.charge(1)||"0123456789abcdefABCDEF".indexOf(text.charAt(p++))<0)return false;
                }else if(strict&&"\"\\/bfnrt".indexOf(e)<0)return false;
            }
        }
        return false;
    }
    private boolean container(int depth){
        if(depth>=MAX_DEPTH||!budget.charge(1))return false;
        int start=p,first=leaves.size();char open=ch();
        if(open!='{'&&open!='[')return false;
        boolean object=open=='{';char close=object?'}':']';p++;
        if(!space())return false;
        if(ch()!=close){
            while(true){
                int keyStart=-1,keyEnd=-1,separator=-1,memberFirst=leaves.size();
                if(object){
                    if(ch()=='"'||!strict&&ch()=='\''){keyStart=p+1;if(!quote(false))return false;keyEnd=p-1;}
                    else {keyStart=p;if(strict||!bare(false))return false;keyEnd=p;}
                    if(!space())return false;separator=p;if(!take(':'))return false;
                }
                if(!value(depth+1)||!space())return false;
                if(object)members.add(new MemberRange(keyStart,keyEnd,separator,memberFirst,leaves.size()));
                if(ch()==close)break;
                if(!take(',')||!space())return false;
            }
        }
        if(!take(close))return false;
        ranges.add(new Range(start,p,first,leaves.size()));return true;
    }
    private boolean value(int depth){
        if(!space())return false;
        char c=ch();
        if(c=='{'||c=='[')return container(depth);
        if(c=='"'||!strict&&c=='\'')return quote(true);
        if(!strict)return bare(true);
        if(protectedScalars&&io.javaprivacykit.internal.rule.ProtectionMarks.mask(c)){
            int start=p;
            while(io.javaprivacykit.internal.rule.ProtectionMarks.mask(ch())){
                if(!budget.charge(1))return false;
                p++;
            }
            leaves.add(new Scalar(start,p,false));return true;
        }
        for(String literal:new String[]{"true","false","null"})if(text.startsWith(literal,p)){
            if(!budget.charge(literal.length()))return false;p+=literal.length();return true;
        }
        int start=p,end=JsonSyntax.numberEnd(text,p,text.length(),budget);
        if(end<=p)return false;p=end;leaves.add(new Scalar(start,end,false));return true;
    }
    private boolean bare(boolean value){
        int start=p;
        while(p<text.length()&&",:{}[]\"' \t\r\n".indexOf(ch())<0){if(!budget.charge(1))return false;p++;}
        if(p==start)return false;
        if(value)leaves.add(new Scalar(start,p,false));return true;
    }
}
