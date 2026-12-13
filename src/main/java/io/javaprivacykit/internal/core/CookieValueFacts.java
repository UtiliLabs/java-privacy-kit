package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;


/** 쿠키 목록의 공통 구문 경계. 탐지 후보·정책·보호 결정과 독립적이다. */
final class CookieValueFacts {
    private CookieValueFacts() {}
    private static boolean name(char c) {
        return SyntaxChars.alnum(c) || "!#$%&*+-.^_`|~".indexOf(c)>=0 && c!=0;
    }
    private static boolean octet(char c){
        return c==0x21||c>=0x23&&c<=0x2b||c>=0x2d&&c<=0x3a||c>=0x3c&&c<=0x5b||c>=0x5d&&c<=0x7e;
    }
    private static boolean horizontal(char c){return c==' '||c=='\t';}
    private static boolean charge(WorkLimit b){return b==null||b.charge(1);}
    /** Returns the end of a cookie list, or -1 if the first item is not a cookie pair.
     * Whitespace outside a quoted value may separate log fields, whereas semicolon
     * followed by another pair belongs to the list. A protected first item must not
     * hide subsequent raw pairs. */
    private static int result(int end,int firstQuotedEnd){return end==firstQuotedEnd?-1:end;}
    static int end(String s,int start,WorkLimit budget){
        int p=start, end=-1, firstQuotedEnd=-1;
        while(p<s.length()){
            int a=p;
            char envelope=SyntaxChars.at(s,p);
            if(envelope=='"'||envelope=='\''){
                // A log may quote an entire pair, not just the value. A single
                // quoted field keeps its outer delimiters in the normal field path.
                int inner=++p;
                while(p<s.length()&&name(s.charAt(p))){if(!charge(budget))return -1;p++;}
                boolean hasName=p>inner;
                while(horizontal(SyntaxChars.at(s,p))){if(!charge(budget))return -1;p++;}
                boolean pair=hasName&&SyntaxChars.at(s,p)=='=';
                if(!pair&&!s.startsWith("[REDACTED]",inner))return result(end,firstQuotedEnd);
                p=inner;boolean closed=false;
                while(p<s.length()&&s.charAt(p)!='\r'&&s.charAt(p)!='\n'){
                    if(!charge(budget))return -1;
                    char ch=s.charAt(p++);
                    if(ch==envelope){closed=true;break;}
                    if(ch=='\\'&&p<s.length()&&s.charAt(p)!='\r'&&s.charAt(p)!='\n'){if(!charge(budget))return -1;p++;}
                }
                if(!closed)return result(end,firstQuotedEnd);
                if(a==start)firstQuotedEnd=p;
            }else if(s.startsWith("[REDACTED]",p)){
                if(budget!=null&&!budget.charge(10))return -1;
                p+=10;
            }else{
                while(p<s.length()&&name(s.charAt(p))){if(!charge(budget))return -1;p++;}
                if(p==a)return result(end,firstQuotedEnd);
                int keyEnd=p;
                while(horizontal(SyntaxChars.at(s,p))){if(!charge(budget))return -1;p++;}
                if(SyntaxChars.at(s,p)!='='){
                    if(end<0)return -1;
                    String key=s.substring(a,keyEnd);
                    if(!key.equalsIgnoreCase("Secure")&&!key.equalsIgnoreCase("HttpOnly")&&!key.equalsIgnoreCase("Partitioned"))return result(end,firstQuotedEnd);
                    p=keyEnd;
                }else{
                    p++;
                    while(horizontal(SyntaxChars.at(s,p))){if(!charge(budget))return -1;p++;}
                    char q=SyntaxChars.at(s,p);
                    if(s.startsWith("[REDACTED]",p)){
                        if(budget!=null&&!budget.charge(10))return -1;
                        p+=10;
                    }else if(q=='\"'){
                        p++;
                        while(p<s.length()&&s.charAt(p)!='\r'&&s.charAt(p)!='\n'){
                            if(!charge(budget))return -1;
                            if(s.charAt(p++)==q)break;
                        }
                    }else if(s.regionMatches(true,a,"Expires",0,7)&&keyEnd-a==7&&end>=0){
                        // A date attribute contains a weekday comma and spaces. Do not
                        // consume a following log field if no further attribute exists.
                        int dateStart=p;
                        while(p<s.length()&&";|<>\r\n\"".indexOf(s.charAt(p))<0){
                            if(!charge(budget))return -1;
                            if(p>dateStart&&s.regionMatches(true,p,"GMT",0,3)) {p+=3;break;}
                            p++;
                        }
                    }else{
                        while(p<s.length()&&octet(s.charAt(p))){if(!charge(budget))return -1;p++;}
                    }
                }
            }
            end=p;
            while(horizontal(SyntaxChars.at(s,p))){if(!charge(budget))return -1;p++;}
            if(SyntaxChars.at(s,p)!=';')return result(end,firstQuotedEnd);
            p++;
            while(horizontal(SyntaxChars.at(s,p))){if(!charge(budget))return -1;p++;}
        }
        return result(end,firstQuotedEnd);
    }
}
