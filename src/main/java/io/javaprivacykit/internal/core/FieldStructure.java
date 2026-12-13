package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.AddressFacts;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.*;

/** 명시 키/값 구조를 해석한다. 역할·보호 정책은 포함하지 않는다. */
public final class FieldStructure {
    public static final class Field {
        public final int keyStart,keyEnd,valueStart,valueEnd;
        public final boolean quoted,closed;
        Field(int ks,int ke,int vs,int ve,boolean q,boolean c){keyStart=ks;keyEnd=ke;valueStart=vs;valueEnd=ve;quoted=q;closed=c;}
    }
    public static List<int[]> fieldSpans(String text,String key){WorkLimit work=new WorkLimit(Math.max(1024L,text.length()*256L));SourceText input=new SourceText(text,Math.max(1,text.length()),work);List<int[]> out=new ArrayList<int[]>();if(StructuredFields.format(input)!=io.javaprivacykit.protection.InputFormat.TEXT){for(StructuredFields.Value v:StructuredFields.read(input,work))if(key.equalsIgnoreCase(v.key))out.add(new int[]{v.start,v.end});}else for(Field f:new FieldStructure().scan(input,work))if(key.equalsIgnoreCase(input.view().substring(f.keyStart,f.keyEnd)))out.add(new int[]{input.start(f.valueStart),input.end(f.valueEnd)});return out;}
    /** 키 문자. 요청 대상 query의 퍼센트 인코딩 키(pass%77ord)도 하나의 키로 읽는다. */
    /** 인용 내부의 대입 구분자 직후 만난 부호는 다음 값의 시작일 수 있다. */
    private static boolean ambiguousClose(String s,int close,WorkLimit limit){
        if(close+1>=s.length()||line(s.charAt(close+1)))return false;
        int before=close-1;
        while(before>=0&&horizontal(s.charAt(before))){limit.spend(1);before--;}
        return before>=0&&(s.charAt(before)=='='||s.charAt(before)==':');
    }
    private static boolean keyChar(char c){return Character.isLetterOrDigit(c)||c=='_'||c=='-'||c=='.'||c=='%';}
    private static boolean horizontal(char c){return c==' '||c=='\t';}
    private static boolean line(char c){return c=='\r'||c=='\n';}
    public List<Field> scan(SourceText text,WorkLimit limit){
        return scan(text,limit,Collections.<SqlRegions.Region>emptyList());
    }
    List<Field> scan(SourceText text,WorkLimit limit,List<SqlRegions.Region> sql){
        String s=text.view(); List<Field> out=new ArrayList<Field>();
        // 자리표시자 닫는 괄호·행 끝 검색은 요청 단위 증분 행 커서로 재사용한다(같은 구간 재검색 없음, FQA-05).
        LineScan lines=new LineScan(s);
        int region=0;
        for(int i=0;i<s.length();){
            while(region<sql.size()&&sql.get(region).end<=i)region++;
            // SQL 코드는 건너뛰고, 주석·문자열 리터럴 내부의 key=value는 일반 필드로 읽는다.
            if(region<sql.size()&&i>=sql.get(region).start&&!sql.get(region).comment(i)){i++;continue;}
            limit.spend(1); int ks=i,ke=i,p=i; char ch=s.charAt(i);
            // 이스케이프된 인용 키(\"rrn\":)는 문자열 안의 JSON 본문이며 디코딩 경로가 원문 좌표로 처리한다(독립 감사와 같은 규칙).
            if((ch=='"'||ch=='\'')&&i>0&&s.charAt(i-1)=='\\'){i++;continue;}
            if(ch=='"'||ch=='\''||ch=='['){char closing=ch=='['?']':ch;ks=++p;while(p<s.length()&&p-ks<=128&&s.charAt(p)!=closing&&!line(s.charAt(p))){limit.spend(1);p++;}if(p==s.length()||s.charAt(p)!=closing){i++;continue;}ke=p++;}
            else if(keyChar(ch)&&(i==0||!keyChar(s.charAt(i-1)))){while(p<s.length()&&keyChar(s.charAt(p))){limit.spend(1);p++;}ke=p;}
            else{i++;continue;}
            while(p<s.length()&&horizontal(s.charAt(p))){limit.spend(1);p++;}
            // 키가 아닌 대괄호 묶음("ValidationError[field=…]")은 내부 필드를 다시 읽도록 한 글자만 넘긴다.
            // 인용 묶음은 문자열 값이며(이스케이프된 JSON 본문 포함) 디코딩 경로가 원문 좌표로 처리하므로 건너뛴다.
            if(ke==ks||p>=s.length()||(s.charAt(p)!='='&&s.charAt(p)!=':')){// 대입 구분자와 맞닿은 손상 인용문은 내부 키를 다시 읽는다.
                i=ch=='['||ks>i&&ambiguousClose(s,ke,limit)?i+1:Math.max(i+1,ke);continue;}
            char separator=s.charAt(p);int afterSeparator=++p;while(p<s.length()&&horizontal(s.charAt(p))){limit.spend(1);p++;}
            if(p==s.length()||line(s.charAt(p))){i=p;continue;}
            // "라벨: " 뒤 값이 다른 key=value로 시작하면("경고: demoSecret=…") 라벨은 필드가 아니며 안쪽 키부터 다시 읽는다.
            // key=value=… 형태(값 안의 등호)와 쿠키 목록은 해당하지 않는다.
            if(separator==':'&&p>afterSeparator&&innerField(s,p,limit)){i=p;continue;}
            if(region<sql.size()&&p>=sql.get(region).start&&p<sql.get(region).end&&!sql.get(region).comment(p)){i=p;continue;}
            // SQL 텍스트 구간 안의 필드 값은 그 구간(리터럴·주석) 끝을 넘지 않는다.
            int cap=region<sql.size()&&ks>=sql.get(region).start&&ks<sql.get(region).end?sql.get(region).textEnd(ks):-1;
            String key=RoleDictionary.normalize(s.substring(ks,ke));
            // 쿠키의 세미콜론은 필드 구분자가 아니라 값 목록에 속할 수 있다.
            if(key.equals("cookie")||key.equals("setcookie")){
                int cookieEnd=CookieValueFacts.end(s,p,limit);
                if(cookieEnd>p){out.add(new Field(ks,ke,p,cookieEnd,false,true));i=cookieEnd;continue;}
            }
            int componentEnd=HttpRequestFacts.requestComponentEnd(s,ks,p,limit);
            if(componentEnd>p){out.add(new Field(ks,ke,p,componentEnd,false,true));i=componentEnd;continue;}
            // 주소의 상세 구간에 포함되는 쉼표는 일반 필드 구분자로 자르지 않는다.
            boolean addressKey=key.equals("address")||key.equals("주소")||key.equals("roadaddress")||key.equals("jibunaddress")||key.equals("도로명주소")||key.equals("지번주소")||key.equals("internationaladdress");
            if(addressKey){
                AddressFacts.Span address=AddressFacts.at(s,p,true,limit);
                if(address!=null){out.add(new Field(ks,ke,p,address.end,false,true));i=address.end;continue;}
            }
            // 주소 값("42 Example Street, Testville")의 쉼표는 다음 필드가 이어질 때만 경계다.
            int vs=p,ve=p; boolean q=s.charAt(p)=='"'||s.charAt(p)=='\'',closed=true;
            int limitEnd=cap>p?cap:s.length();
            // 인용 밖에서는 등록된 좌표 역할에 한해 수치 쌍의 내부 쉼표를 소비한다.
            if(!q&&RoleDictionary.coordinateKey(key)){
                int pair=ValueBoundary.pairEnd(s,p,limitEnd,limit);
                if(pair>p){out.add(new Field(ks,ke,p,pair,false,true));i=pair;continue;}
            }
            if(q){char quote=s.charAt(p++);vs=p;
                // 일반 필드와 인증 필드는 동일한 다중 행 PEM 경계를 쓴다.
                int pem=PemFacts.quotedEnd(s,p,limitEnd,quote,limit);
                if(pem>=0)p=pem;
                while(p<limitEnd&&!line(s.charAt(p))){limit.spend(1);char c=s.charAt(p);if(c=='\\'&&p+1<s.length()&&!line(s.charAt(p+1))){p+=2;continue;}if(c==quote)break;p++;}ve=p;closed=p<s.length()&&s.charAt(p)==quote;if(closed)p++;}
            else{int bracketEnd=ValueBoundary.leadingBracketEnd(s,p,limit);if(bracketEnd>p&&bracketEnd<=limitEnd)p=bracketEnd;while(p<limitEnd&&!line(s.charAt(p))&&(s.charAt(p)!=','||addressKey&&!nextField(s,p+1,limit))&&(s.charAt(p)!=';'||referenceEnd(s,vs,p)&&!encodedDelimiter(s,s.lastIndexOf('&',p)))&&(p==vs||s.charAt(p)!='}'&&s.charAt(p)!=']')){
                limit.spend(1);char c=s.charAt(p);
                // ${ENV} 자리표시자는 하나의 단위이며 뒤에 붙은 문자도 같은 값이다(값 시작의 닫는 괄호도 값에 포함).
                // 닫는 괄호는 같은 행·256자 창 안에서만 찾는다(창 밖 검색 없음, 검사 위치마다 작업량 계상).
                if(c=='$'&&SyntaxChars.at(s,p+1)=='{'){int brace=lines.placeholderClose(p,limitEnd,limit);if(brace>0){p=brace+1;continue;}}
                // 질의 구분자 뒤 다음 키(&key=)는 새 필드다.
                if(c=='&'&&(nextField(s,p+1,limit)||encodedDelimiter(s,p)))break;
                if(horizontal(c)&&nextField(s,p,limit))break;
                // 두 칸 공백·구분 기호·문장 끝에서 일반 값이 끝난다(자격증명 값 경계는 탐지기가 따로 다시 정한다).
                if(ValueBoundary.textValueStop(s,vs,p))break;p++;}ve=p;while(ve>vs&&horizontal(s.charAt(ve-1)))ve--;}
            // 빈 인용 값("")도 필드로 남긴다: 자격증명 경계는 인용 뒤에 이어진 문자까지 값으로 다시 판정한다.
            if(ve>vs||q)out.add(new Field(ks,ke,vs,ve,q,closed));
            i=q&&closed&&ambiguousClose(s,p-1,limit)?vs:Math.max(i+1,p);
        }return Collections.unmodifiableList(out);
    }
    /**
     * 여러 단어 키의 시작 위치: 키 앞 단일 공백으로 이어진 글자 단어(최대 3개)를 붙여 known 키가 되는 가장 긴 시작을 돌려준다.
     * 없으면 keyStart. 탐지와 독립 감사가 같은 중립 규칙을 쓴다("duplication information=", "주민 등록 번호=").
     */
    static int compoundStart(String s,int keyStart,int keyEnd,java.util.function.Predicate<String> known,WorkLimit work){
        int best=keyStart,p=keyStart;
        for(int words=0;words<3;words++){
            if(p<2||s.charAt(p-1)!=' '||!Character.isLetter(s.charAt(p-2)))break;
            int w=p-1;while(w>0&&p-1-w<32&&Character.isLetter(s.charAt(w-1))){work.spend(1);w--;}
            if(w>0&&keyChar(s.charAt(w-1)))break;
            p=w;if(known.test(s.substring(p,keyEnd)))best=p;
        }
        return best;
    }
    /**
     * p(공백)에서 시작하는 여러 단어 키("휴대 전화 번호=")가 known 키인지. 둘 이상의 글자 단어(최대 4개)가 단일 공백으로 이어지고
     * 마지막 단어 뒤에 =·:가 와야 한다. 앞 값의 끝을 정할 때 탐지와 독립 감사가 같이 쓴다.
     */
    static boolean compoundKeyAhead(String s,int p,java.util.function.Predicate<String> known,WorkLimit work){
        if(p>=s.length()||s.charAt(p)!=' ')return false;int a=p+1,q=a;
        for(int words=0;words<4;words++){
            int w=q;while(q<s.length()&&q-w<32&&Character.isLetter(s.charAt(q))){work.spend(1);q++;}
            if(q==w)return false;
            int r=q;while(r<s.length()&&horizontal(s.charAt(r)))r++;
            if(r<s.length()&&(s.charAt(r)=='='||s.charAt(r)==':'))return words>0&&known.test(s.substring(a,q));
            if(q>=s.length()||s.charAt(q)!=' ')return false;q++;
        }
        return false;
    }
    /** p에서 바로 key=value(또는 "key: " 뒤 공백)가 시작하는지. URL 스킴("http://")과 "=="는 제외한다. */
    private static boolean innerField(String s,int p,WorkLimit l){
        if(p>=s.length()||!Character.isLetter(s.charAt(p)))return false;
        int q=p;while(q<s.length()&&keyChar(s.charAt(q))){l.spend(1);q++;}
        if(q>=s.length())return false;char c=s.charAt(q);
        if(c=='=')return q+1<s.length()&&s.charAt(q+1)!='='&&!horizontal(s.charAt(q+1))&&!line(s.charAt(q+1));
        return c==':'&&q+1<s.length()&&horizontal(s.charAt(q+1));
    }
    static boolean nextField(String s,int p,WorkLimit l){while(p<s.length()&&horizontal(s.charAt(p))){l.spend(1);p++;}
        // 대괄호 키("[계좌번호] =")도 다음 필드다.
        boolean bracket=p<s.length()&&s.charAt(p)=='[';if(bracket)p++;
        int a=p;while(p<s.length()&&keyChar(s.charAt(p))){l.spend(1);p++;}if(p==a)return false;if(bracket){if(p>=s.length()||s.charAt(p)!=']')return false;p++;}while(p<s.length()&&horizontal(s.charAt(p))){l.spend(1);p++;}return p<s.length()&&(s.charAt(p)=='='||s.charAt(p)==':');}
    /** p의 문자 참조가 값 구분자(& ; ,)를 나타내는지(&#x26; &amp; 등): 디코딩한 의미로는 다음 필드 경계다. */
    static boolean encodedDelimiter(String s,int p){int[] used=new int[1];String d=EncodedView.decodeAt(s,p,used);return d!=null&&used[0]>1&&(d.equals("&")||d.equals(";")||d.equals(","));}
    /** p의 ';'가 값 안에서 시작한 문자 참조(&#NN; &#xHH; &amp; 등)를 닫는지: 참조의 ';'는 값 구분자가 아니다. */
    static boolean referenceEnd(String s,int vs,int p){
        // 참조 시작 '&'는 값 시작(vs)과 10자 창 안에서만 거꾸로 찾는다(창 밖 검색 없음).
        int floor=Math.max(vs,p-10),amp=p;while(amp>=floor&&s.charAt(amp)!='&')amp--;if(amp<floor)return false;
        int[] used=new int[1];return EncodedView.decodeAt(s,amp,used)!=null&&amp+used[0]==p+1;
    }
}
