package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** SQL과 일반 로그의 원본 뷰 경계. 값이나 보호 정책을 판정하지 않는다. */
final class SqlRegions {
    static final class Region {
        final int start,end;
        /**
         * 구역 안 일반 텍스트 구간 [시작,끝) 쌍: SQL 주석(대시 두 개 행 주석·블록 주석)과 작은따옴표 문자열 리터럴 내부.
         * 이 구간의 문장·key=value는 SQL 구문이 아닌 데이터이므로 일반 텍스트 탐지와 독립 감사가 그대로 읽는다.
         */
        final int[] comments;
        Region(int start,int end,int[] comments){this.start=start;this.end=end;this.comments=comments;}
        boolean comment(int at){return textEnd(at)>=0;}
        /** at을 포함하는 텍스트 구간의 끝(없으면 -1) */
        int textEnd(int at){for(int i=0;i+1<comments.length;i+=2)if(comments[i]<=at&&at<comments[i+1])return comments[i+1];return -1;}
    }
    private static final String[] VERBS={"SELECT","INSERT","UPDATE","DELETE","WITH","MERGE","CREATE","ALTER"};
    private static final String[] CONT={"SELECT","FROM","WHERE","JOIN","LEFT","RIGHT","INNER","OUTER","FULL","CROSS","ON","AND","OR","SET","VALUES","WHEN","THEN","ELSE","END","GROUP","ORDER","HAVING","LIMIT","OFFSET","RETURNING","UNION","INTERSECT","EXCEPT","INTO","AS"};
    private SqlRegions(){}
    static List<Region> scan(String s,WorkLimit work){
        List<Region> out=new ArrayList<Region>();
        for(int i=0;i<s.length();){
            work.spend(1);char ch=s.charAt(i);
            if(ch=='\''||ch=='"'||ch=='`'){
                // 일반 로그 인용값의 내부에 있는 SQL 키워드로 구역을 시작하지 않는다.
                if(ch=='\''&&SyntaxChars.word(SyntaxChars.at(s,i-1))){i++;continue;}
                int q=i+1;while(q<s.length()&&s.charAt(q)!='\r'&&s.charAt(q)!='\n'){work.spend(1);char x=s.charAt(q++);if(x=='\\'&&q<s.length()&&!SyntaxChars.space(s.charAt(q))){q++;continue;}if(x==ch)break;}i=q;continue;
            }
            if(!verb(s,i)||!anchor(s,i,work)){i++;continue;}
            int end=end(s,i,work);if(end<=i)throw new IllegalArgumentException("SQL_REGION_EMPTY");
            out.add(new Region(i,end,comments(s,i,end,work)));i=end;
        }
        return Collections.unmodifiableList(out);
    }
    private static boolean word(String s,int i,String w){return i>=0&&s.regionMatches(true,i,w,0,w.length())&&!SyntaxChars.word(SyntaxChars.at(s,i-1))&&!SyntaxChars.word(SyntaxChars.at(s,i+w.length()));}
    private static boolean verb(String s,int i){for(String v:VERBS)if(word(s,i,v))return true;return false;}
    private static boolean anchor(String s,int at,WorkLimit work){
        int p=at;while(p>0&&(s.charAt(p-1)==' '||s.charAt(p-1)=='\t')){work.spend(1);p--;}
        if(p==0||s.charAt(p-1)=='\n'||s.charAt(p-1)=='\r'||s.charAt(p-1)==';')return true;
        // 명시 SQL/JDBC 로거 구분자만 중간 시작점으로 허용한다.
        int q=p;if(s.charAt(q-1)==':'||s.charAt(q-1)=='='||s.charAt(q-1)=='>')q--;
        // 로그 접두어(이벤트 ID 등) 뒤의 SQL: 일반 문장과 구별하도록 SQL 구문 구조가 확인될 때만 행 중간 시작을 허용한다.
        else return structured(s,at,work);
        while(q>0&&(s.charAt(q-1)==' '||s.charAt(q-1)=='\t')){work.spend(1);q--;}
        if(q>=2&&s.substring(q-2,q).equals("=="))return true;
        for(String label:new String[]{"sql","query","statement","preparing","hibernate","jdbc"})if(q>=label.length()&&word(s,q-label.length(),label))return true;
        return false;
    }
    /**
     * 행 중간 동사의 SQL 구조 확인: INSERT INTO 식별자, UPDATE 식별자 SET, DELETE FROM 식별자, MERGE INTO 식별자,
     * WITH 식별자 AS (, 같은 행의 SELECT … FROM 식별자. 자연어 문장("update the password")은 구조가 맞지 않아 제외된다.
     */
    private static boolean structured(String s,int at,WorkLimit work){
        int i=at;
        if(word(s,i,"INSERT")||word(s,i,"MERGE")){i=skip(s,i+(word(s,i,"INSERT")?6:5),work);if(!word(s,i,"INTO"))return false;return ident(s,skip(s,i+4,work),work)>0;}
        if(word(s,i,"DELETE")){i=skip(s,i+6,work);if(!word(s,i,"FROM"))return false;return ident(s,skip(s,i+4,work),work)>0;}
        if(word(s,i,"UPDATE")){int e=ident(s,skip(s,i+6,work),work);if(e<0)return false;return word(s,skip(s,e,work),"SET");}
        if(word(s,i,"WITH")){int e=ident(s,skip(s,i+4,work),work);if(e<0)return false;e=skip(s,e,work);if(!word(s,e,"AS"))return false;return SyntaxChars.at(s,skip(s,e+2,work))=='(';}
        if(word(s,i,"SELECT")){for(int j=i+6;j<s.length()&&s.charAt(j)!='\n'&&s.charAt(j)!='\r';j++){work.spend(1);if(word(s,j,"FROM"))return ident(s,skip(s,j+4,work),work)>0||SyntaxChars.at(s,skip(s,j+4,work))=='(';}return false;}
        return false;
    }
    /** 행 안의 공백 건너뛰기 */
    private static int skip(String s,int i,WorkLimit work){while(i<s.length()&&(s.charAt(i)==' '||s.charAt(i)=='\t')){work.spend(1);i++;}return i;}
    /** SQL 식별자(점 구분, 인용·대괄호·역따옴표 허용) 끝 위치. 식별자가 아니면 -1 */
    private static int ident(String s,int i,WorkLimit work){
        int start=i;
        while(i<s.length()){
            work.spend(1);char c=s.charAt(i);
            // 인용 식별자는 같은 행 안에서 닫혀야 한다(행을 넘는 검색 없음, 검사 위치 계상).
            if(c=='"'||c=='`'||c=='['){char close=c=='['?']':c;int j=i+1;while(j<s.length()&&s.charAt(j)!=close&&s.charAt(j)!='\n'){work.spend(1);j++;}if(j>=s.length()||s.charAt(j)!=close)return -1;i=j+1;}
            else if(SyntaxChars.word(c)){while(i<s.length()&&SyntaxChars.word(s.charAt(i))){work.spend(1);i++;}}
            else break;
            if(i<s.length()&&s.charAt(i)=='.'){i++;continue;}
            break;
        }
        return i>start?i:-1;
    }
    private static int end(String s,int at,WorkLimit work){
        int depth=0,last=at;boolean comment=false;
        for(int i=at;i<s.length();){
            work.spend(1);char c=s.charAt(i);
            if(c=='\r'||c=='\n'){
                int n=i;while(n<s.length()&&SyntaxChars.space(s.charAt(n))){work.spend(1);n++;}
                // 주석만 있는 행(-- ...)은 연속 판정에서 건너뛰고 그 다음 실제 SQL 행으로 판정한다.
                int next=n;
                while(next<s.length()&&s.startsWith("--",next)){
                    while(next<s.length()&&s.charAt(next)!='\r'&&s.charAt(next)!='\n'){work.spend(1);next++;}
                    while(next<s.length()&&SyntaxChars.space(s.charAt(next))){work.spend(1);next++;}
                }
                if(next==s.length())return i;
                if(!continues(s,next,last,depth))return i;
                comment=false;i=n;continue;
            }
            if(comment){i++;continue;}
            if(s.startsWith("--",i)){comment=true;i+=2;continue;}
            if(s.startsWith("/*",i)){int j=i+2;while(j+1<s.length()&&!s.startsWith("*/",j)){work.spend(1);j++;}if(j+1>=s.length())throw new IllegalArgumentException("SQL_COMMENT_UNCLOSED");i=j+2;continue;}
            if(c=='\''||c=='"'||c=='`'||c=='['){int j=SqlValueFacts.quoteEnd(s,i,s.length(),work);if(j<0)throw new IllegalArgumentException("SQL_QUOTE_UNCLOSED");last=j;i=j+1;continue;}
            if(c=='$'){int w=SqlValueFacts.dollarDelimiter(s,i,s.length(),work);if(w>0){int j=SqlValueFacts.dollarEnd(s,i,s.length(),w,work);if(j<0)throw new IllegalArgumentException("SQL_DOLLAR_QUOTE_UNCLOSED");last=j-1;i=j;continue;}}
            if(c==';'&&depth==0)return i+1;
            if(c=='|'&&depth==0&&SyntaxChars.at(s,i+1)!='|'&&SyntaxChars.at(s,i-1)!='|')return i;
            if(c=='('){if(++depth>64)throw new IllegalArgumentException("SQL_REGION_DEPTH");}else if(c==')'&&depth>0)depth--;
            if(!SyntaxChars.space(c))last=i;i++;
        }
        return s.length();
    }
    private static boolean continues(String s,int n,int last,int depth){
        // 명시 절, 할당 연속 또는 괄호 내부. 타임스탬프/로그 태그로 시작하는 새 이벤트는 분리한다.
        if(SyntaxChars.digit(SyntaxChars.at(s,n))&&SyntaxChars.digit(SyntaxChars.at(s,n+1))&&SyntaxChars.digit(SyntaxChars.at(s,n+2))&&SyntaxChars.digit(SyntaxChars.at(s,n+3))&&SyntaxChars.at(s,n+4)=='-')return false;
        if(SyntaxChars.at(s,n)=='['||word(s,n,"INFO")||word(s,n,"WARN")||word(s,n,"ERROR")||word(s,n,"DEBUG")||word(s,n,"TRACE"))return false;
        for(String v:CONT)if(word(s,n,v))return true;
        if(verb(s,n))return false;
        // 인증 역할 키로 바로 시작하는 로그 필드 행("password=Secret!")은 앞 행이 연산자·쉼표로 끝나거나 괄호가 열려 있어도
        // SQL 연속으로 삼키지 않는다. 값이 인용·바인딩·함수 호출(SQL 표현식)이면 SQL 연속이다.
        if(credentialField(s,n))return false;
        // 앞 행이 절 키워드(VALUES·INTO·FROM·WHERE 등)로 끝나면 다음 행은 같은 문장의 연속이다.
        for(String v:CONT)if(endsWord(s,last,v))return true;
        char p=SyntaxChars.at(s,last);return depth>0||p==','||p=='='||p=='('||p=='+'||p=='|'||endsWord(s,last,"AND")||endsWord(s,last,"OR")||endsWord(s,last,"SET");
    }
    /** n에서 공백 없이 key= 또는 key: 가 시작하고 key가 인증 역할인지 */
    private static boolean credentialField(String s,int n){
        int e=n;while(e<s.length()&&e-n<64&&(SyntaxChars.word(s.charAt(e))||s.charAt(e)=='.'||s.charAt(e)=='-')){e++;}
        if(e==n||e>=s.length()||(s.charAt(e)!='='&&s.charAt(e)!=':'))return false;
        int v=e+1;char first=SyntaxChars.at(s,v);if(first==0||"'\"`?:@$([ \t".indexOf(first)>=0)return false;
        for(int i=v;i<s.length()&&!SyntaxChars.space(s.charAt(i))&&i-v<256;i++)if(s.charAt(i)=='(')return false;
        for(io.javaprivacykit.classification.PrivacyType t:RoleDictionary.known(s.substring(n,e)))if(MandatoryProtection.authentication(t))return true;
        return false;
    }
    private static boolean endsWord(String s,int last,String w){return word(s,last-w.length()+1,w);}
    /** 구역 [a,b) 안의 텍스트 구간(인용 밖 SQL 주석, 작은따옴표 문자열 리터럴 내부)을 찾는다. */
    private static int[] comments(String s,int a,int b,WorkLimit work){
        List<Integer> spans=new ArrayList<Integer>();
        for(int i=a;i<b;i++){work.spend(1);char c=s.charAt(i);
            // 작은따옴표 문자열 리터럴 내부(연속 작은따옴표 두 개는 리터럴 안의 문자)는 텍스트 구간이다.
            if(c=='\''){int e=i+1;while(e<b){work.spend(1);if(s.charAt(e)=='\''){if(e+1<b&&s.charAt(e+1)=='\''){e+=2;continue;}break;}e++;}if(e>i+1){spans.add(i+1);spans.add(Math.min(e,b));}i=e;continue;}
            // 큰따옴표·백틱·대괄호 식별자: 줄바꿈을 넘는 묶음은 식별자가 아니라 데이터 텍스트로 본다(그 안의 key=value를 숨기지 않음).
            if(c=='"'||c=='`'||c=='['){char close=c=='['?']':c;int e=i+1;boolean multiline=false;while(e<b&&s.charAt(e)!=close){work.spend(1);multiline|=s.charAt(e)=='\n'||s.charAt(e)=='\r';e++;}if(multiline){spans.add(i+1);spans.add(Math.min(e,b));}i=e;continue;}
            if(c=='-'&&i+1<b&&s.charAt(i+1)=='-'){int e=i+2;while(e<b&&s.charAt(e)!='\n'&&s.charAt(e)!='\r'){work.spend(1);e++;}spans.add(i+2);spans.add(e);i=e;continue;}
            // 블록 주석 끝은 SQL 구역 [i,b) 안에서만 찾는다(검사 위치 계상).
            if(c=='/'&&i+1<b&&s.charAt(i+1)=='*'){int e=SyntaxChars.find(s,"*/",i+2,b,work);int stop=e<0?b:e;spans.add(i+2);spans.add(stop);i=e<0?b:e+1;}
        }
        int[] out=new int[spans.size()];for(int i=0;i<out.length;i++)out[i]=spans.get(i);return out;
    }
    /** at이 SQL 구역의 코드(주석·문자열 리터럴 내부 제외) 위치인지 */
    /** SQL 코드 위치인지(이진 검색 단계마다 공통 작업량을 계상한다, M42) */
    static boolean code(List<Region> regions,int at,WorkLimit work){int lo=0,hi=regions.size();while(lo<hi){work.spend(1);int m=(lo+hi)>>>1;Region r=regions.get(m);if(at<r.start)hi=m;else if(at>=r.end)lo=m+1;else return !r.comment(at);}return false;}
    static boolean contains(List<Region> regions,int at){int lo=0,hi=regions.size();while(lo<hi){int m=(lo+hi)>>>1;Region r=regions.get(m);if(at<r.start)hi=m;else if(at>=r.end)lo=m+1;else return true;}return false;}
}
