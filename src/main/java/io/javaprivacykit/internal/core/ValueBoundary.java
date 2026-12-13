package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;


/** 비인용 한 줄 값의 중립 경계(괄호 묶음·자격증명 값 경계). 필드 의미는 판정하지 않는다. Neutral value boundaries. */
final class ValueBoundary {
    private ValueBoundary(){}

    /** 부호 있는 두 수의 원문 끝. SQL 구간과 행 경계를 넘지 않고 문장 끝 마침표를 남긴다. */
    static int pairEnd(String s,int start,int end,WorkLimit work){
        int p=start;
        for(int part=0;part<2;part++){
            if(part!=0){
                while(p<end&&horizontalSpace(s.charAt(p))){work.spend(1);p++;}
                if(p>=end||s.charAt(p)!=','){
                    if(p+1<end&&s.charAt(p)=='.'&&Character.isDigit(s.charAt(p+1)))
                        throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_PAIR");
                    return -1;
                }
                // 쉼표 뒤가 새 필드이면 기존 단일 값 경계를 유지한다.
                if(FieldStructure.nextField(s,p+1,work))return -1;
                p++;
                while(p<end&&horizontalSpace(s.charAt(p))){work.spend(1);p++;}
            }
            if(p<end&&(s.charAt(p)=='+'||s.charAt(p)=='-'))p++;
            int digits=0;
            boolean fraction=false;
            while(p<end){
                work.spend(1);
                char ch=s.charAt(p);
                if(Character.isDigit(ch)||ProtectionMarks.mask(ch))digits++;
                else if(!fraction&&ch=='.'&&p+1<end&&(Character.isDigit(s.charAt(p+1))||ProtectionMarks.mask(s.charAt(p+1))))fraction=true;
                else break;
                p++;
            }
            if(digits==0){
                if(part==0)return -1;
                throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_PAIR");
            }
        }
        // 잘린 두 번째 수의 일부만 보호하고 성공으로 판정하지 않는다.
        if(p<end&&(Character.isLetterOrDigit(s.charAt(p))||s.charAt(p)=='.'&&p+1<end&&Character.isDigit(s.charAt(p+1))))
            throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_PAIR");
        return p;
    }
    private static boolean horizontalSpace(char c){return c==' '||c=='\t';}
    /**
     * 자격증명 필드(password=, client_secret: …)의 원문 값 구간 [start,end]. 탐지와 독립 감사가 같은 경계를 쓴다.
     * <ul>
     *   <li>값은 행 끝까지 이어질 수 있고 괄호·중괄호·내부 쉼표·공백도 값에 포함된다("}) Synthetic", "abc QAZ-Secret").</li>
     *   <li>끝: 공백·;·,·&·| 뒤에 다음 필드(키=, 키:)가 오거나, ;·,·) 뒤가 행 끝·공백 뒤 다음 필드일 때.</li>
     *   <li>인용 시작 값이 닫히고 바로 경계가 오면 인용 안쪽만 값이다. 닫힌 뒤 문자가 이어지면 전체가 값이다.
     *       닫히지 않은 인용은 행 끝까지 안쪽이 값이다.</li>
     *   <li>키가 인용 문자열 안에 있으면(enclosing) 그 닫는 부호에서 끝난다.</li>
     *   <li>문법 구분자만 있는 값(")")과 같은 가림 문자의 반복("***")은 값이 아니다(null 반환). 그 밖의 기호 값("!@#")은 값이다.</li>
     * </ul>
     */
    /** credential 결과의 세 번째 원소: 입력 끝까지 닫히지 않은 인용 값(값 끝 불확정, M35) */
    static final int UNCLOSED=1;
    /** 닫히지 않은 인용 인증 값 후보의 증거: 엔진은 이 후보가 있으면 결과를 INPUT_STRUCTURE_INCOMPLETE 부분 완료로 알린다(M35). */
    static final String UNCLOSED_EVIDENCE="UNCLOSED_CREDENTIAL_QUOTE";
    static int[] credential(String s,int a,char enclosing,WorkLimit work){return credential(new LineScan(s),a,enclosing,work);}
    /** 같은 요청의 여러 키에 쓰는 형태: 행 끝·감싼 인용 부호 위치를 증분 행 커서로 재사용한다(키마다 행 전체 재검색 없음, FQA-05). */
    static int[] credential(LineScan lines,int a,char enclosing,WorkLimit work){
        String s=lines.text();
        int line=lines.lineEnd(a,work);
        // 감싼 인용 부호는 같은 행 안에서만 찾는다(행 밖 검색 없음).
        boolean damaged=false;
        if(enclosing!=0){
            int e=lines.next(enclosing,a,line,work);
            // 선행 따옴표가 손상돼도 명시 키의 여는 따옴표를 바깥 값의 끝으로 쓰지 않는다.
            if(e==a&&e+1<line&&lines.next(enclosing,a+1,line,work)>a+1){enclosing=0;damaged=true;}
            else if(e>=0)line=e;
        }
        if(a>=line)return null;
        char q=s.charAt(a);
        // YAML block scalar("password: |", ">-"): 값은 다음 행부터 키보다 깊게 들여쓴 본문 전체다(구조 형식이 아닌 TEXT에서도 같은 경계, FQA-10).
        if((q=='|'||q=='>')&&enclosing==0){int[] block=blockScalar(s,a,line,work);if(block!=null)return block;}
        if(q=='"'||q=='\''){
            // 유효한 PEM 묶음의 실제·이스케이프 개행은 동일하게 취급한다.
            int pem=PemFacts.quotedEnd(s,a+1,enclosing==0?s.length():line,q,work);
            if(pem>=0)return new int[]{a+1,pem};
            int e=a+1;while(e<line&&s.charAt(e)!=q){work.spend(1);if(s.charAt(e)=='\\'&&e+1<line)e++;e++;}
            if(e>=line){
                // 같은 행에서 닫히지 않은 인용 인증 값(M35): 다음 행으로 이어진 값일 수 있으므로 4,096자 안에서 닫는 인용을 찾아 그 범위 전체를 값으로 본다.
                // 닫히지 않은 채 뒤에 내용이 남으면 값의 끝을 확정할 수 없으므로 검사 불완전으로 알린다(행 끝까지만 가리고 완료로 보고하지 않음).
                if(enclosing==0&&line<s.length()){
                    // 다음 행이 다른 필드("key=", "key:", "\"key\":")로 시작하면 값이 그 행으로 이어지지 않는다. 그 필드의 여는 인용을 이 값의
                    // 닫는 인용으로 오인하면 다음 필드의 키까지 값이 되므로, 이 행 끝까지를 닫히지 않은 값(UNCLOSED, 부분 완료)으로 보고 다음 필드를 보존한다(M35).
                    int next=line;while(next<s.length()&&(s.charAt(next)=='\r'||s.charAt(next)=='\n')){work.spend(1);next++;}
                    if(next<s.length()&&nextKey(s,next,lines.lineEnd(next,work),work)){
                        int end=line;while(end>a+1&&(s.charAt(end-1)==' '||s.charAt(end-1)=='\t'))end--;
                        return end>a+1?new int[]{a+1,end,UNCLOSED}:null;
                    }
                    int close=lines.next(q,line,Math.min(s.length(),a+4096),work);
                    if(close>line)return new int[]{a+1,close};
                    for(int r=line;r<s.length();r++){work.spend(1);if(!Character.isWhitespace(s.charAt(r)))throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_UNCLOSED_CREDENTIAL");}
                }
                if(enclosing!=0)return e>a+1?new int[]{a+1,line}:null;
                // 입력 끝까지 닫히지 않은 인용 인증 값(M35): 값 끝을 확정할 수 없으므로 같은 행의 다음 필드(공백 뒤 "key=" 또는 "key:") 앞까지를
                // 값으로 보고 정상 필드는 보존한다. 세 번째 원소(UNCLOSED)로 구문 불완전을 알려 결과를 완료로 보고하지 않게 한다.
                int end=line;for(int p=a+1;p<line;p++){work.spend(1);char c=s.charAt(p);if((c==' '||c=='\t')&&nextKey(s,p+1,line,work)){end=p;break;}}
                while(end>a+1&&(s.charAt(end-1)==' '||s.charAt(end-1)=='\t'))end--;
                return end>a+1?new int[]{a+1,end,UNCLOSED}:null;
            }
            int after=e+1;
            if(after>=line||(".!?。！？".indexOf(s.charAt(after))>=0&&(after+1==line||Character.isWhitespace(s.charAt(after+1))))||boundaryAt(s,after,line,work))return e>a+1?(damaged?new int[]{a+1,e,UNCLOSED}:new int[]{a+1,e}):null;
        }
        int b=a;
        while(b<line){work.spend(1);char c=s.charAt(b);
            // ${...} 자리표시자는 같은 행·256자 창 안에서만 닫는 괄호를 찾는다(창 밖 검색 없음, 검사 위치마다 작업량 계상).
            if(c=='$'&&SyntaxChars.at(s,b+1)=='{'){int brace=lines.placeholderClose(b,line,work);if(brace>0){b=brace+1;continue;}}
            if((c==' '||c=='\t'||c=='&'||c=='|')&&nextKey(s,b+1,line,work))break;
            // 값 안 문자 참조(&#55; 등)를 닫는 ';'는 값 끝이 아니다(인코딩 값의 마지막 문자).
            if((c==';'&&!FieldStructure.referenceEnd(s,a,b)||c==',')&&(nextKey(s,b+1,line,work)||restBlank(s,b+1,line)))break;
            if(c==')'&&b>a&&restBlank(s,b+1,line))break;
            b++;
        }
        int e=b;while(e>a&&(s.charAt(e-1)==' '||s.charAt(e-1)=='\t'))e--;
        if(e<=a)return null;
        return symbolicNonValue(s,a,e)?null:new int[]{a,e};
    }
    /**
     * YAML block scalar 값 범위(FQA-10). a의 '|' 또는 '>' 뒤에는 chomping·들여쓰기 표시(최대 2자), 공백, 주석만 올 수 있다.
     * 본문은 다음 행부터 키 열(목록 표시 "- " 뒤의 키 시작 열)보다 깊게 들여쓴 행들이며, 빈 행은 본문 안에서만 이어진다.
     * 범위는 첫 본문 행의 첫 내용 문자부터 마지막 내용 행의 끝까지다. 본문이 없으면 null(값 없음). 작업량은 본문 길이에 비례한다.
     */
    static int[] blockScalar(String s,int a,int line,WorkLimit work){
        int p=a+1,n=0;while(p<line&&n<2&&(SyntaxChars.digit(s.charAt(p))||s.charAt(p)=='+'||s.charAt(p)=='-')){work.spend(1);p++;n++;}
        while(p<line&&(s.charAt(p)==' '||s.charAt(p)=='\t')){work.spend(1);p++;}
        // 표시 뒤에는 행 끝 또는 공백 뒤 주석만 허용한다("a|b" 같은 일반 값은 block이 아니다).
        if(p<line&&!(s.charAt(p)=='#'&&(s.charAt(p-1)==' '||s.charAt(p-1)=='\t')))return null;
        // 키 열: 행 시작부터 공백과 목록 표시("- ")를 건넌 위치(같은 행 안의 역방향 검색만, 한 행에 block 표시는 하나).
        int ls=a;while(ls>0&&s.charAt(ls-1)!='\n'&&s.charAt(ls-1)!='\r'){work.spend(1);ls--;}
        int k=ls;while(k<a&&(s.charAt(k)==' '||s.charAt(k)=='-'&&k+1<a&&s.charAt(k+1)==' ')){work.spend(1);k++;}
        int keyColumn=k-ls,first=-1,last=-1;
        for(int q=line;q<s.length();){
            // 다음 행으로 넘어간다(\r\n은 한 줄바꿈).
            if(s.charAt(q)=='\r'&&q+1<s.length()&&s.charAt(q+1)=='\n')q+=2;else q++;
            int start=q,indent=0;while(q<s.length()&&s.charAt(q)==' '){work.spend(1);q++;indent++;}
            int text=q;while(q<s.length()&&s.charAt(q)!='\n'&&s.charAt(q)!='\r'){work.spend(1);q++;}
            int end=q;while(end>text&&(s.charAt(end-1)==' '||s.charAt(end-1)=='\t'))end--;
            if(end==text){if(q>=s.length())break;continue;}
            if(indent<=keyColumn)break;
            if(first<0)first=text;
            last=end;
            if(start>=s.length())break;
        }
        return first<0?null:new int[]{first,last};
    }
    /**
     * 기호로만 된 자격증명 값 중 값이 아닌 것: 문법 구분자(괄호·인용·구분 기호)만 있거나 같은 가림 문자의 반복(***, ####)이다.
     * 그 밖의 기호 값(!@#, !!, **@**, +, ...)은 기록된 실제 비밀값이다. 영숫자·물음표가 하나라도 있으면 값이다.
     */
    static boolean symbolicNonValue(String s,int a,int e){
        boolean syntax=true,maskRun=true;int first=s.codePointAt(a);
        for(int i=a;i<e;){int cp=s.codePointAt(i);i+=Character.charCount(cp);
            if(Character.isLetterOrDigit(cp)||cp=='?')return false;
            if(STRUCTURAL.indexOf(cp)<0&&!Character.isWhitespace(cp))syntax=false;
            if(cp!=first||!ProtectionMarks.mask(cp))maskRun=false;}
        return syntax||maskRun;
    }
    /** 값으로 보지 않는 문법 구분 기호 */
    private static final String STRUCTURAL="()[]{}<>\"'`|,;:/\\";
    /** p 이후가 공백·구분자 뒤 다음 필드이거나 행 끝인지 */
    private static boolean boundaryAt(String s,int p,int line,WorkLimit work){
        char c=s.charAt(p);
        if(c==' '||c=='\t')return true;
        if(c==';'||c==','||c=='&'||c=='|'||c==')')return nextKey(s,p+1,line,work)||restBlank(s,p+1,line);
        // 인용 값 바로 뒤의 구조 닫힘(JSON·배열 조각의 } ])도 값의 끝이다(M49: 뒤 필드 훼손 방지).
        return c=='}'||c==']';
    }
    private static boolean restBlank(String s,int p,int line){for(int i=p;i<line;i++)if(s.charAt(i)!=' '&&s.charAt(i)!='\t')return false;return true;}
    /** 공백 뒤 키(영숫자·_·-·.) 다음 = 또는 : 인지 */
    static boolean nextKey(String s,int p,int line,WorkLimit work){
        while(p<line&&(s.charAt(p)==' '||s.charAt(p)=='\t')){work.spend(1);p++;}
        // 인용된 다음 키("tail": / 'tail'=)도 다음 필드다(JSON 형식 로그 조각, M49).
        char quote=p<line&&(s.charAt(p)=='"'||s.charAt(p)=='\'')?s.charAt(p):0;if(quote!=0)p++;
        int k=p;while(p<line&&(Character.isLetterOrDigit(s.charAt(p))||s.charAt(p)=='_'||s.charAt(p)=='-'||s.charAt(p)=='.')){work.spend(1);p++;}
        if(p==k)return false;
        if(quote!=0){if(p>=line||s.charAt(p)!=quote)return false;p++;}
        while(p<line&&(s.charAt(p)==' '||s.charAt(p)=='\t'))p++;
        return p<line&&(s.charAt(p)=='='||s.charAt(p)==':');
    }
    static int leadingBracketEnd(String s,int start,WorkLimit work){
        char first=SyntaxChars.at(s,start);if(first!='['&&first!='{')return start;
        char[] stack=new char[64];int n=0;char quote=0;
        for(int i=start;i<s.length();i++){
            work.spend(1);char c=s.charAt(i);if(c=='\r'||c=='\n')break;
            if(quote!=0){if(c=='\\'&&i+1<s.length()&&s.charAt(i+1)!='\r'&&s.charAt(i+1)!='\n'){i++;continue;}if(c==quote)quote=0;continue;}
            if(c=='\''||c=='"'){quote=c;continue;}
            if(c=='['||c=='{'){if(n==stack.length)throw new IllegalArgumentException("VALUE_DEPTH");stack[n++]=c=='['?']':'}';}
            else if(c==']'||c=='}'){if(n==0||stack[n-1]!=c)return start;if(--n==0)return i+1;}
        }return start;
    }
    /**
     * 인증 스킴 뒤 auth-param 목록("Digest username = \"u\", realm = \"r\", response=\"x\"")의 끝. 스킴 단어 다음에
     * key=value(인용 또는 토큰) 쌍이 쉼표로 둘 이상 이어질 때만 목록이며, 아니면 -1. 스킴을 포함한 전체가 자격증명이다.
     */
    static int authParamsEnd(String s,int a,WorkLimit work){
        int n=s.length(),p=a;while(p<n&&Character.isLetter(s.charAt(p))){work.spend(1);p++;}
        if(p==a||p>=n||s.charAt(p)!=' ')return -1;
        int q=p,end=-1,pairs=0;
        for(int k=0;k<64;k++){
            while(q<n&&horizontal(s.charAt(q))){work.spend(1);q++;}
            int key=q;while(q<n&&(Character.isLetterOrDigit(s.charAt(q))||s.charAt(q)=='-'||s.charAt(q)=='_')){work.spend(1);q++;}
            if(q==key)break;
            while(q<n&&horizontal(s.charAt(q)))q++;
            if(q>=n||s.charAt(q)!='=')break;q++;
            while(q<n&&horizontal(s.charAt(q)))q++;
            if(q<n&&s.charAt(q)=='"'){int c=q+1;while(c<n&&s.charAt(c)!='"'&&!line(s.charAt(c))){work.spend(1);if(s.charAt(c)=='\\')c++;c++;}if(c>=n||s.charAt(c)!='"')break;q=c+1;}
            else{int v=q;while(q<n&&!horizontal(s.charAt(q))&&!line(s.charAt(q))&&s.charAt(q)!=','){work.spend(1);q++;}if(q==v)break;}
            end=q;pairs++;
            int r=q;while(r<n&&horizontal(s.charAt(r)))r++;
            if(r<n&&s.charAt(r)==','){q=r+1;continue;}
            break;
        }
        return pairs>=2?end:-1;
    }
    private static final String REJECTED="rejected value [";
    /**
     * Spring 바인딩 오류 값("on field 'x': rejected value [V]")의 대괄호 안쪽 [start,end]. 값 구간 [a,b) 안에서 닫는 대괄호를 찾고,
     * 형식이 아니면 null. 탐지와 독립 감사가 같은 경계를 쓴다.
     */
    static int[] rejectedValue(String s,int a,int b){
        if(!s.startsWith(REJECTED,a))return null;
        int start=a+REJECTED.length(),close=start;while(close<=b&&close<s.length()&&s.charAt(close)!=']')close++;
        // 닫는 대괄호는 값 구간 [a,b) 안에서만 찾는다(구간 밖 검색 없음).
        return close<=b&&close<s.length()?new int[]{start,close}:null;
    }
    /** 단독 구분 기호(" :: ", " | ", " -- ", " -> ")는 로그 열 경계다. */
    private static final java.util.Set<String> SEPARATORS=new java.util.HashSet<String>(java.util.Arrays.asList("::","|","||","--","->","=>","—"));
    /** 문장 끝 마침표로 보지 않는 약어(영문 이니셜 외) */
    private static final java.util.Set<String> ABBREVIATIONS=new java.util.HashSet<String>(java.util.Arrays.asList("mr","mrs","ms","dr","st","jr","sr","prof","co","inc","ltd","no","vs","etc"));
    private static boolean horizontal(char c){return c==' '||c=='\t';}
    private static boolean line(char c){return c=='\r'||c=='\n';}
    /**
     * 비자격증명 텍스트 필드 값 [a,…)이 p에서 끝나는지(탐지·감사 공통 중립 경계).
     * 두 칸 이상 공백(열 구분), 공백으로 둘러싼 구분 기호, 문장 끝 부호(. ! ? 뒤 공백·행 끝·입력 끝, 이니셜·약어 제외)와 。에서 끝난다.
     */
    static boolean textValueStop(String s,int a,int p){
        if(p<=a)return false;char c=s.charAt(p);
        if(horizontal(c)){
            if(p+1<s.length()&&horizontal(s.charAt(p+1)))return true;
            int q=p+1,r=q;while(r<s.length()&&r-q<3&&":|->=—".indexOf(s.charAt(r))>=0)r++;
            return r>q&&(r==s.length()||horizontal(s.charAt(r))||line(s.charAt(r)))&&SEPARATORS.contains(s.substring(q,r));
        }
        if(c=='。')return true;
        if((c=='.'||c=='!'||c=='?')&&(p+1==s.length()||horizontal(s.charAt(p+1))||line(s.charAt(p+1)))){
            if(c!='.')return true;
            // 이니셜("John F. Kennedy")·호칭 약어("Dr. Kim")의 마침표는 값 안에 있다.
            int w=p;while(w>a&&Character.isLetter(s.charAt(w-1)))w--;
            String word=s.substring(w,p);
            boolean initial=word.length()==1&&Character.isUpperCase(word.charAt(0));
            return !initial&&!ABBREVIATIONS.contains(word.toLowerCase(java.util.Locale.ROOT));
        }
        return false;
    }
    /** 숫자 값만 후보·의무로 보는 점수·금액 유형(탐지·감사 공통) */
    static final java.util.Set<String> NUMERIC_FIELDS=new java.util.HashSet<String>(java.util.Arrays.asList("CREDIT_SCORE","CREDIT_GRADE","INCOME","SALARY","LOAN_AMOUNT","LOAN_BALANCE","BALANCE","DELINQUENCY","PAYMENT","DEPOSIT","WITHDRAWAL","REPAYMENT","REMITTANCE","DEBT"));
    /** 값 앞부분의 숫자(통화 기호·자릿수 쉼표·소수점 포함) 끝. 숫자로 시작하지 않으면 a */
    static int numericEnd(String s,int a,int b){
        int i=a;if(i<b&&"₩$£€¥".indexOf(s.charAt(i))>=0)i++;
        // 이미 가린 숫자(***)도 같은 숫자 값 구간으로 본다(보호 결과 재검사에서 단위·서술을 값으로 보지 않음).
        int d=i;while(i<b&&(SyntaxChars.digit(s.charAt(i))||ProtectionMarks.mask(s.charAt(i))||(s.charAt(i)==','||s.charAt(i)=='.')&&i+1<b&&SyntaxChars.digit(s.charAt(i+1))))i++;
        // 숫자 뒤가 공백·한글(단위·서술)일 때만 숫자에서 자른다. 지수 표기(1.23e5) 등 숫자 리터럴의 일부는 자르지 않는다.
        if(i==d||i<b&&!Character.isWhitespace(s.charAt(i))&&!SyntaxChars.hangul(s.charAt(i)))return a;
        return i;
    }
}
