package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Properties;

/** Properties 논리 행 모델. Objective logical-record, key and raw value coordinates for explicit Java Properties. */
final class PropertiesStructure {
    static final class Entry {
        final String key;
        final int start,end;
        Entry(String key,int start,int end){this.key=key;this.start=start;this.end=end;}
    }
    final List<Entry> entries;
    final boolean complete;
    private PropertiesStructure(List<Entry> entries,boolean complete){this.entries=Collections.unmodifiableList(entries);this.complete=complete;}
    private static boolean space(char c){return c==' '||c=='\t'||c=='\f';}
    private static int lineEnd(String s,int a){while(a<s.length()&&s.charAt(a)!='\r'&&s.charAt(a)!='\n')a++;return a;}
    private static int nextLine(String s,int a){if(a<s.length()&&s.charAt(a++)=='\r'&&SyntaxChars.at(s,a)=='\n')a++;return a;}
    private static boolean continued(String s,int a,int b){int n=0;while(b>a&&s.charAt(--b)=='\\')n++;return(n&1)!=0;}
    static PropertiesStructure read(String s,WorkLimit budget){
        List<Entry> entries=new ArrayList<Entry>();boolean complete=true;
        for(int i=0;i<s.length();){
            int e=lineEnd(s,i),a=i;while(a<e&&space(s.charAt(a)))a++;
            if(a==e||s.charAt(a)=='#'||s.charAt(a)=='!'){if(!budget.charge(e-i+1L))return new PropertiesStructure(entries,false);i=nextLine(s,e);continue;}
            while(e<s.length()&&continued(s,i,e))e=lineEnd(s,nextLine(s,e));
            if(!budget.charge(e-i+1L))return new PropertiesStructure(entries,false);
            int k=a;
            while(k<e){
                char ch=s.charAt(k);
                if(ch=='\\'&&k+1<e){
                    if(SyntaxChars.at(s,k+1)=='\r'||SyntaxChars.at(s,k+1)=='\n'){k=nextLine(s,k+1);while(k<e&&space(s.charAt(k)))k++;}
                    else k+=2;
                    continue;
                }
                if(ch=='='||ch==':'||space(ch))break;k++;
            }
            int v=k;while(v<e&&space(s.charAt(v)))v++;
            if(v<e&&(s.charAt(v)=='='||s.charAt(v)==':'))v++;
            while(v<e&&space(s.charAt(v)))v++;
            try{
                Properties key=new Properties();key.load(new StringReader(s.substring(a,k)+"="));
                if(key.size()!=1)complete=false;
                else if(v<e)entries.add(new Entry(key.stringPropertyNames().iterator().next(),v,e));
            }catch(java.io.IOException|IllegalArgumentException ex){complete=false;}
            i=nextLine(s,e);
        }
        return new PropertiesStructure(entries,complete&&!budget.exceeded());
    }
}
