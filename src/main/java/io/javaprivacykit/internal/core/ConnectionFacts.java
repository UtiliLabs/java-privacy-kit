package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** 연결 문자열의 중립 구문 모델: 키 순서와 무관하게 세미콜론, 인용 및 ODBC 중괄호 값을 처리한다. */
final class ConnectionFacts {
    private static final String[] MULTI={"data source","user id","initial catalog","network address","integrated security","server name"};
    private static final String[] TARGET={"server","data source","host","hostname","address","addr","network address","database","initial catalog","uid","user id","user","username","dsn","server name"};
    static final class Pair {
        final String key;
        final int valueStart,valueEnd;
        Pair(String k,int a,int b){key=k;valueStart=a;valueEnd=b;}
    }
    static final class Run {
        final int start,end;
        final List<Pair> pairs;
        Run(int a,int b,List<Pair> p){start=a;end=b;pairs=Collections.unmodifiableList(p);}
    }
    private static final class Key {
        final String name; final int value;
        Key(String n,int v){name=n;value=v;}
    }
    private ConnectionFacts(){}
    private static boolean horizontal(char c){return c==' '||c=='\t';}
    private static boolean keyChar(char c){return SyntaxChars.alnum(c)||c=='_';}
    private static int spaces(String s,int p,WorkLimit b){while(horizontal(SyntaxChars.at(s,p))){if(!b.charge(1))return -1;p++;}return p;}
    private static Key key(String s,int p,WorkLimit b){
        if(!SyntaxChars.letter(SyntaxChars.at(s,p)))return null;
        int e=p;
        while(keyChar(SyntaxChars.at(s,e))){if(!b.charge(1))return null;e++;}
        int eq=spaces(s,e,b);if(eq<0)return null;
        if(SyntaxChars.at(s,eq)!='='){
            for(String k:MULTI){
                if(s.regionMatches(true,p,k,0,k.length())){
                    int x=spaces(s,p+k.length(),b);if(x<0)return null;
                    if(SyntaxChars.at(s,x)=='='){e=p+k.length();eq=x;break;}
                }
            }
        }
        if(SyntaxChars.at(s,eq)!='=')return null;
        int v=spaces(s,eq+1,b);if(v<0)return null;
        return new Key(s.substring(p,e).toLowerCase(Locale.ROOT),v);
    }
    static boolean target(String key){for(String k:TARGET)if(k.equals(key))return true;return false;}
    private static boolean hard(char c){return c==0||c=='\r'||c=='\n'||c=='|'||c=='<'||c=='>'||c=='`';}
    private static int valueEnd(String s,int p,WorkLimit b){
        char q=SyntaxChars.at(s,p);char close=q=='{'?'}':q;
        if(q=='\''||q=='"'||q=='{'){
            p++;
            while(p<s.length()&&s.charAt(p)!='\r'&&s.charAt(p)!='\n'){
                if(!b.charge(1))return -1;
                if(s.charAt(p++)==close){
                    if(SyntaxChars.at(s,p)==close){if(!b.charge(1))return -1;p++;continue;}
                    return p;
                }
            }
            return p; // 불완전한 인용값도 행 경계까지 보호한다.
        }
        int e=p;
        while(e<s.length()){
            if(!b.charge(1))return -1;
            char c=s.charAt(e);
            if(hard(c)||c==';'||c=='\''||c=='"')break;
            if(horizontal(c)){
                int n=spaces(s,e,b);if(n<0)return -1;
                if(key(s,n,b)!=null||hard(SyntaxChars.at(s,n))||SyntaxChars.at(s,n)==';'||SyntaxChars.at(s,n)=='"'||SyntaxChars.at(s,n)=='\'')break;
                e=n;continue;
            }
            e++;
        }
        return e;
    }
    static List<Run> scan(String s,WorkLimit b){
        List<Run> out=new ArrayList<Run>();
        if(!b.charge(s.length())||s.indexOf(';')<0)return out;
        for(int i=0;i<s.length();){
            if(!b.charge(1))break;
            if(!SyntaxChars.letter(s.charAt(i))||keyChar(SyntaxChars.at(s,i-1))){i++;continue;}
            Key k=key(s,i,b);if(k==null){i++;continue;}
            // A log envelope (e.g. connectionString=Server=...) is not a member of the DB pair run.
            if(!target(k.name)&&!k.name.equals("password")&&!k.name.equals("pwd")&&!k.name.equals("passwd")){
                int nested=k.value;
                char quote=SyntaxChars.at(s,nested);
                if(quote=='\''||quote=='"')nested++;
                Key inner=key(s,nested,b);
                if(inner!=null&&(target(inner.name)||inner.name.equals("password")||inner.name.equals("pwd")||inner.name.equals("passwd"))){i=nested;k=inner;}
            }
            // 인접 업무 필드는 제외하고 연결 속성 사이에 놓인 드라이버 확장만 구간에 포함한다.
            int a=-1,last=-1,start=i,end=i;List<Pair> pairs=new ArrayList<Pair>();
            while(k!=null){
                int e=valueEnd(s,k.value,b);if(e<0)return out;
                if(target(k.name)||java.util.Arrays.asList("password","pwd","passwd","port","driver","provider","integrated security",
                        "encrypt","sslmode","trustservercertificate","pooling","timeout","charset").contains(k.name)){
                    if(a<0)a=start;
                    last=e;
                    pairs.add(new Pair(k.name,k.value,e));
                }
                end=e;
                int n=spaces(s,end,b);if(n<0)return out;
                if(SyntaxChars.at(s,n)!=';')break;
                n=spaces(s,n+1,b);if(n<0)return out;
                start=n;k=key(s,n,b);
            }
            if(pairs.size()>1)out.add(new Run(a,last,pairs));
            i=Math.max(i+1,end);
        }
        return out;
    }
}
