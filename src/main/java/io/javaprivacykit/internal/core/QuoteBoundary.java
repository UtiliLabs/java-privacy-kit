package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;


/** 객관적 인용 경계. Neutral lexical fact: single-line quote boundary, excluding delimiters. No role or risk information. */
final class QuoteBoundary {
    private QuoteBoundary() {}
    static char closing(char c){return c=='“'?'”':c=='‘'?'’':"\"'`".indexOf(c)>=0?c:0;}
    static char opening(char c){return c=='”'?'“':c=='’'?'‘':"\"'`".indexOf(c)>=0?c:0;}
    static boolean line(char c){return c=='\r'||c=='\n';}
    /** Scan up to the closing quote or physical line boundary. A backslash never escapes a newline. */
    static int end(String s,int start,int limit,char close,WorkLimit budget){
        int i=start;
        while(i<limit&&s.charAt(i)!=close&&!line(s.charAt(i))){
            if(!budget.charge(1))return -1;
            if(s.charAt(i)=='\\'&&i+1<limit&&!line(s.charAt(i+1))){if(!budget.charge(1))return -1;i++;}
            i++;
        }
        return i;
    }
    static boolean closed(String s,int end,int limit,char close){return end>=0&&end<limit&&s.charAt(end)==close;}
}
