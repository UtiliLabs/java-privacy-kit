package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import java.util.*;

/** 쿠키 헤더의 원문 범위와 값 목록을 해석한다. 속성·값의 민감도는 판정하지 않는다. */
public final class CookieFacts {
    public static final class Header {
        public final int start,end;public final boolean response;
        Header(int start,int end,boolean response){this.start=start;this.end=end;this.response=response;}
    }
    public List<Header> scan(SourceText input,WorkLimit work){
        String s=input.view();List<Header> out=new ArrayList<Header>();
        for(int from=0;from<s.length();){
            int end=from;while(end<s.length()&&s.charAt(end)!='\r'&&s.charAt(end)!='\n'){work.spend(1);end++;}
            int a=from;while(a<end&&(s.charAt(a)==' '||s.charAt(a)=='\t')){work.spend(1);a++;}
            boolean response=starts(s,a,end,"Set-Cookie");int keyLen=response?10:starts(s,a,end,"Cookie")?6:0;
            if(keyLen>0){int p=a+keyLen;while(p<end&&Character.isWhitespace(s.charAt(p))){work.spend(1);p++;}
                if(p<end&&s.charAt(p)==':'){p++;while(p<end&&Character.isWhitespace(s.charAt(p))){work.spend(1);p++;}int b=end;while(b>p&&Character.isWhitespace(s.charAt(b-1)))b--;if(b>p){int listEnd=CookieValueFacts.end(s,p,work);
                    // 인용 부호로 감싼 단일 쌍: 부호 안쪽만 값이며 뒤따르는 로그 필드는 포함하지 않는다.
                    char q=s.charAt(p);int close=(q=='"'||q=='\'')&&listEnd<0?QuoteBoundary.end(s,p+1,b,q,work):-1;
                    if(close>p+1&&QuoteBoundary.closed(s,close,b,q)){out.add(new Header(p+1,close,response));from=end+1;continue;}
                    if(listEnd>p&&listEnd<=b)b=listEnd;out.add(new Header(p,b,response));}}}
            from=end+1;
        }
        return Collections.unmodifiableList(out);
    }
    private static boolean starts(String s,int a,int b,String key){return a+key.length()<=b&&s.regionMatches(true,a,key,0,key.length());}
}
