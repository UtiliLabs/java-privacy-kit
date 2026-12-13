package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 자연어 자격증명 절 모델(DET-06/E04). 문장을 공백·인용 단위 청크로 나누고, 자격증명 명사(password·passphrase·passcode·
 * 비밀번호·암호·패스워드)와 술어의 관계로 값 구간을 확정한다. 키워드 목록이 아니라 문장 구조 규칙을 공통으로 적용한다.
 * <ul>
 *   <li>전이: "the password was rotated from X to Y", "비밀번호를 X에서 Y로 변경" — 두 값 모두(부정·정책 명사 제외)</li>
 *   <li>서술: "password [for/of/allocated to …] is/was/equals X", "비밀번호는 X 입니다", "비밀번호가 "X"로 재설정"</li>
 *   <li>지정: "set/chose [one's] password to X", "chose "X" as the password", ""X"을 로그인 비밀번호로 지정"</li>
 *   <li>입력: "entered the current password X"(보호 표식 뒤 원문 접미값 포함)</li>
 * </ul>
 * 모든 좌표는 정규화 뷰 기준이며 호출자가 원문 좌표로 사상한다. SQL 구역은 SQL 모델이 담당하므로 제외한다.
 * 탐지(RelationEvidence)와 독립 감사(AuditSecretRelations)는 이 중립 문장 모델만 공유하고 서로의 후보를 참조하지 않는다.
 */
final class CredentialClauses {
    private CredentialClauses(){}
    private static final Set<String> NOUNS=set("password","passphrase","passcode","passwd");
    private static final Set<String> SECRET_ROLES=set("login","authentication","access","account","sign-in");
    private static final Set<String> KO_NOUNS=set("비밀번호","암호","패스워드","비번");
    /** 자격증명 명사 뒤에 오면 그 명사가 수식어(정책·규칙 등)임을 나타내는 명사 */
    private static final Set<String> POLICY=set("policy","policies","requirement","requirements","rule","rules","complexity","length","strength",
            "field","fields","hint","hints","manager","history","expiry","expiration","prompt","page","form","reset","change","changes","update",
            "updates","strategy","format","criteria","setting","settings","option","options","screen","dialog","link","email","flow");
    private static final Set<String> TRANSITION=set("rotated","changed","reset","updated","switched","modified","replaced","moved","rotate","change","update","switch","migrated","replace");
    private static final Set<String> COPULA=set("is","was","were","equals","equaled","holds","held","contains");
    /** 계사와 값 사이 부사 */
    static boolean adverb(String word){return ADVERBS.contains(word);}
    private static final Set<String> ADVERBS=set("now","currently","still","temporarily","actually","simply","just","really","also","presently");
    private static final Set<String> QUALIFIER=set("for","of","allocated","assigned","chosen","set","provided","given","issued","generated","created","used","configured","selected","supplied","entered","typed","sent","received","shared","restored","applied");
    private static final Set<String> SET_VERBS=set("set","sets","change","changed","reset","chose","choose","chooses","update","updated","assign","assigned");
    private static final Set<String> ADOPT=set("chose","chosen","picked","selected","used","set","assigned","adopted","use","uses","using","configured","entered");
    /** 횟수·기간 명사(값 뒤에 오면 앞 숫자는 횟수다): "password 1234 attempts" */
    private static final Set<String> COUNTS=set("times","time","attempts","attempt","tries","try","failures","failed","retries","days","day","hours","hour","minutes","minute","seconds","ago","more","left","remaining");
    private static final Set<String> ENTRY=set("entered","typed","provided","supplied","submitted","input","inputted");
    private static final Set<String> NEGATION=set("not","never","no","didn't","wasn't","hasn't","haven't","cannot","won't","isn't","weren't","doesn't");
    private static final Set<String> PARTICIPLES=set("assigned","allocated","set","changed","reset","updated","provided","given","chosen","supplied","issued","generated","created");
    private static final Set<String> UNITS=set("characters","character","chars","char","digits","digit","letters","letter","symbols","long","minimum","maximum","bytes");
    /** 자격증명 명사 앞 수식어(역방향 문형에서 건너뛴다) */
    private static final Set<String> MODIFIERS=set("temporary","temp","new","old","current","initial","default","login","account","admin","master","one-time","shared","database","service","user");
    private static final Set<String> ARTICLES=set("the","a","an","our","their","his","her","my","your","its","this","that");
    private static final Set<String> STOP;
    static{Set<String> s=new HashSet<String>(RelationEvidence.STATES);
        s.addAll(Arrays.asList("a","an","the","to","from","for","of","and","or","but","now","then","this","that","it","its","their","our","your",
            "my","his","her","same","different","as","by","with","in","on","at","be","is","was","were","incorrectly","correctly","again","twice",
            "required","here","there","below","above","null","none","empty","blank","unchanged","hidden","masked","redacted"));
        STOP=Collections.unmodifiableSet(s);}
    /** 자격증명의 속성·상태를 나타내는 한국어 명사(값이 아님): "비밀번호는 정책 입니다", "비밀번호는 변경 대상입니다" */
    private static final Set<String> KO_ATTRIBUTES=set("정책","대상","필수","변경","만료","설정","필요","규칙","조건","복잡도","길이","형식","오류",
            "불일치","일치","초기화","재설정","잠금","사용","미사용","없음","공백","마스킹","암호화","보호","입력","확인","갱신","분실","유출");
    /** 한글로만 된 값이 자격증명 속성 명사인지(탐지·감사 공통 판정) */
    static boolean koreanAttribute(String value){return KO_ATTRIBUTES.contains(value.trim());}
    private static final String[] KO_PARTICLES={"에서","으로","로","을","를","이","가","은","는"};
    private static final Set<String> KO_TRANSITION_VERBS=set("변경","바꾸","바꿨","바꾼","교체","재설정","수정","갱신");
    private static final Set<String> KO_ASSIGN_VERBS=set("지정","설정","변경","사용","등록","재설정");
    private static final Set<String> KO_USE_VERBS=set("사용","입력","설정","지정","등록");
    private static final Set<String> KO_COPULA=set("입니다","이다","이었다","였다","이었습니다","였습니다","임","입니다.","이에요","예요");

    /** 계사 뒤 수동태 분사(값이 아닌 서술 동사)인지: 지정·입력·전환·채택 동사형 */
    private static boolean passive(String word){return QUALIFIER.contains(word)||ADOPT.contains(word)||ENTRY.contains(word)||TRANSITION.contains(word)||PARTICIPLES.contains(word);}
    /** 공백·인용 단위 청크. qa..qb는 인용 내부(없으면 -1), core는 앞뒤 문장 부호를 뺀 소문자 단어 */
    private static final class Chunk {
        final int start,end,qa,qb;final String core,raw;
        Chunk(int start,int end,int qa,int qb,String raw,String core){this.start=start;this.end=end;this.qa=qa;this.qb=qb;this.raw=raw;this.core=core;}
        boolean quoted(){return qa>=0;}
    }

    /** 원문 뷰에서 자격증명 값 구간(뷰 좌표)을 열거한다. */
    static List<int[]> scan(SourceText input,WorkLimit work){
        String s=input.view();List<SqlRegions.Region> sql=input.sqlRegions(work);List<int[]> out=new ArrayList<int[]>();
        List<Chunk> sentence=new ArrayList<Chunk>();
        // 질의·응답 연결: 직전 문장이 자격증명을 묻는 질문이면 다음 문장의 "It was X" 값을 연결한다.
        boolean[] question={false};
        for(int i=0;i<s.length();){
            work.spend(1);char c=s.charAt(i);
            if(c=='\n'||c=='\r'){flush(s,sentence,out,work,question);i++;continue;}
            if(Character.isWhitespace(c)){i++;continue;}
            if(!sql.isEmpty()&&SqlRegions.code(sql,i,work)){flush(s,sentence,out,work,question);i++;continue;}
            Chunk ch=chunk(s,i,work);sentence.add(ch);i=ch.end;
            char last=s.charAt(ch.end-1);
            // 문장 경계: 인용 밖 청크가 마침표·느낌표·물음표·세미콜론으로 끝날 때
            if((last=='.'||last=='!'||last=='?'||last==';')&&(ch.qb<0||ch.qb<ch.end-1)
                    &&!valuePunctuation(s,i,ch,last,work))flush(s,sentence,out,work,question);
        }
        flush(s,sentence,out,work,question);
        return Collections.unmodifiableList(out);
    }
    /** 값 끝 기호 뒤에 연결어나 계사가 이어지면 문장을 나누지 않는다(M48). */
    private static boolean valuePunctuation(String s,int next,Chunk value,char punctuation,WorkLimit work){
        if((punctuation!='!'&&punctuation!='?')||value.quoted()||!appositive(value.raw))return false;
        while(next<s.length()&&(s.charAt(next)==' '||s.charAt(next)=='\t')){work.spend(1);next++;}
        int end=next;
        while(end<s.length()&&Character.isLetter(s.charAt(end))&&end-next<16){work.spend(1);end++;}
        String link=s.substring(next,end).toLowerCase(Locale.ROOT);
        return COPULA.contains(link)||"to".equals(link)||"as".equals(link)||"for".equals(link)||"에서".equals(link)||"으로".equals(link);
    }
    private static Chunk chunk(String s,int a,WorkLimit work){
        int i=a,qa=-1,qb=-1;char close=QuoteBoundary.closing(s.charAt(a));
        if(close!=0){
            int e=QuoteBoundary.end(s,a+1,s.length(),close,work);
            if(e>a+1&&QuoteBoundary.closed(s,e,s.length(),close)){qa=a+1;qb=e;i=e+1;}
        }
        while(i<s.length()&&!Character.isWhitespace(s.charAt(i))){work.spend(1);i++;}
        String raw=s.substring(a,i);
        String core=qa>=0?s.substring(qa,qb):strip(raw);
        return new Chunk(a,i,qa,qb,raw,core.toLowerCase(Locale.ROOT));
    }
    /** 앞뒤의 문장 부호·괄호를 제외한 단어 */
    private static String strip(String raw){
        int a=0,b=raw.length();
        while(a<b&&!Character.isLetterOrDigit(raw.charAt(a))&&raw.charAt(a)!='['&&raw.charAt(a)!='$')a++;
        while(b>a&&".,;:!?)]}\"'”’".indexOf(raw.charAt(b-1))>=0)b--;
        String w=raw.substring(a,b);
        if(w.endsWith("'s")||w.endsWith("’s"))w=w.substring(0,w.length()-2);
        return w;
    }
    private static void flush(String s,List<Chunk> c,List<int[]> out,WorkLimit work,boolean[] question){
        if(c.isEmpty())return;
        try{
            // 응답 문장("It was "X"."): 직전 질문이 자격증명 명사를 물었을 때만 값으로 본다.
            if(question[0]&&c.size()>=3&&(c.get(0).core.equals("it")||c.get(0).core.equals("that"))&&COPULA.contains(c.get(1).core)&&(c.get(2).quoted()||symbolic(c.get(2).raw)))add(s,c.get(2),out,false);
            Chunk last=c.get(c.size()-1);boolean asked=false;
            if(last.raw.endsWith("?"))for(Chunk x:c)asked|=NOUNS.contains(x.core);
            question[0]=asked;
            english(s,c,out,work);korean(s,c,out,work);
        }finally{c.clear();}
    }

    // ---- 영어 ----
    private static void english(String s,List<Chunk> c,List<int[]> out,WorkLimit work){
        int n=c.size();boolean negated=false;
        for(int i=0;i<n;i++){work.spend(1);
            String w=c.get(i).core;if(NEGATION.contains(w))negated=true;
            if(!c.get(i).quoted()&&noun(c,i)){
                // 전이: 명사 이후 "from X to Y" + 전이 동사(문장 내), 부정 없음
                int from=index(c,i+1,"from");
                if(from>0&&!negated&&transitionVerb(c,0,from)&&!negatedBefore(c,from)){
                    int to=index(c,from+2,"to");
                    if(to==from+2&&to+1<n){add(s,c.get(from+1),out,false);add(s,c.get(to+1),out,false);continue;}
                }
                // 교체: replaced/changed/updated the password with X
                if(i+2<n&&c.get(i+1).core.equals("with")&&transitionVerb(c,0,i)&&!negated&&(c.get(i+2).quoted()||symbolic(c.get(i+2).raw))){add(s,c.get(i+2),out,false);continue;}
                // 동격 인용 값: 명사 바로 뒤 인용 값("with the temporary password “X”")은 그 자격증명 값이다.
                if(i+1<n&&c.get(i+1).quoted()&&!negated){add(s,c.get(i+1),out,false);continue;}
                // 동격 기호 값(M48): 명사 바로 뒤 숫자·특수 기호가 섞인 값("and password Qa7x9!.", "The new password Qa7x9 was issued").
                // 횟수·길이 설명("password 1234 attempts", "8 characters")·날짜·한글 섞인 값은 값이 아니다.
                if(i+1<n&&!negated&&!advice(c)&&!c.get(i+1).quoted()&&appositive(strip(c.get(i+1).raw))&&(i+2>=n||!UNITS.contains(c.get(i+2).core)&&!COUNTS.contains(c.get(i+2).core))){add(s,c.get(i+1),out,false);continue;}
                // 관계절 뒤 서술: "password which/that was supplied for the account was 'X'" — 관계절 뒤 계사 다음 인용·기호 값
                if(i+1<n&&(c.get(i+1).core.equals("which")||c.get(i+1).core.equals("that"))&&!negated){
                    for(int j=i+3;j+1<n&&j<=i+12;j++){work.spend(1);
                        if(c.get(j).quoted())break;
                        if(COPULA.contains(c.get(j).core)&&(c.get(j+1).quoted()||symbolic(c.get(j+1).raw))&&!negatedBefore(c,j+1)){add(s,c.get(j+1),out,false);break;}}
                }
                // 서술: 명사 [수식구] 계사 값(입력 동사 문형 "entered password is today"에서는 계사로 보지 않음)
                boolean entry=false;for(int k=Math.max(0,i-4);k<i;k++)entry|=ENTRY.contains(c.get(k).core);
                for(int j=i+1;j<n&&j<=i+8&&!entry;j++){work.spend(1);
                    String x=c.get(j).core;
                    if(c.get(j).quoted())break;
                    if(COPULA.contains(x)){
                        int copula=j;
                        // 계사 뒤 시간·정도 부사("password is now X")는 건너뛴다(M48).
                        while(j+2<n&&ADVERBS.contains(c.get(j+1).core)&&!c.get(j+1).quoted())j++;
                        // "password is 8 characters long"처럼 길이·구성 설명은 값이 아니다.
                        boolean measure=j+2<n&&UNITS.contains(c.get(j+2).core);
                        if((copula==i+1||QUALIFIER.contains(c.get(i+1).core))&&!measure&&!negatedBefore(c,j+1)&&j+1<n){
                            // 계사 + 분사 + 값("password was assigned "X"", "was changed to X")
                            // 평문 값은 문장 끝 값(또는 for 앞)이고 조언·안내 문형이 아닐 때만 값이다("was changed to violet.").
                            if(PARTICIPLES.contains(c.get(j+1).core)){int v=j+2;if(v<n&&c.get(v).core.equals("to"))v++;if(v<n&&(c.get(v).quoted()||symbolic(c.get(v).raw)||v>j+2&&plainEnglish(c.get(v))&&valueEnd(c,v)&&!advice(c)))add(s,c.get(v),out,false);}
                            // 수동태 서술("passphrase was used to open …")의 동사 분사는 값이 아니다(인용·기호 값만 예외).
                            else if(c.get(j+1).quoted()||symbolic(c.get(j+1).raw)||!passive(c.get(j+1).core))add(s,c.get(j+1),out,false);}
                        break;
                    }
                    if(j==i+1&&!QUALIFIER.contains(x))break;
                }
                // 지정: set/chose [수식어] 명사 to 값
                if(i+2<n&&c.get(i+1).core.equals("to")&&!negated){
                    // 지정 값은 인용 값이거나 숫자·기호가 있는 값이어야 한다("Set your password to continue."의 동사는 값이 아님).
                    // 평문 값은 서술문(명령·안내 문형 아님)에서 문장 끝 값일 때만 값이다("The operator reset the password to forest.").
                    for(int k=Math.max(0,i-4);k<i;k++)if(SET_VERBS.contains(c.get(k).core)){Chunk v=c.get(i+2);if(v.quoted()||symbolic(v.raw)||plainEnglish(v)&&valueEnd(c,i+2)&&!imperative(c,k)&&!advice(c))add(s,v,out,false);break;}
                }
                // 입력: entered [수식어] 명사 값(값에 숫자·기호가 있거나 보호 표식 뒤 원문 접미값)
                if(i+1<n&&!negated){
                    for(int k=Math.max(0,i-4);k<i;k++)if(ENTRY.contains(c.get(k).core)){Chunk v=c.get(i+1);
                        // 입력 동사 + 비밀번호 명사 바로 뒤 청크는 문자 그대로 입력한 값이다("entered password is" → "is").
                        // 관사는 뒤에 명사가 와야 관사다. 문장 끝에 놓인 관사형 낱말("entered password a.")은 입력한 문자 그대로의 값이다.
                        if(!v.quoted()&&ARTICLES.contains(v.core)&&i+2<n)break;
                        addLiteral(s,v,out);break;}
                }
            }
            // 역방향: chose "X" as the password
            // 값 주어 서술: "X is the initial password for QA" (값이 문장 앞, 관사·수식어 뒤 자격증명 명사)
            if(i+2<n&&(c.get(i).quoted()||symbolic(c.get(i).raw))&&COPULA.contains(c.get(i+1).core)&&!negated){
                for(int k=i+2;k<n&&k<=i+7;k++){String word=c.get(k).core;if(noun(c,k)){add(s,c.get(i),out,false);break;}if(c.get(k).quoted()||!MODIFIERS.contains(word)&&!ARTICLES.contains(word)&&!ADVERBS.contains(word)&&!SECRET_ROLES.contains(word))break;}
            }
            // 채택 동사 + 자격증명 명사 + 값: "use passphrase X to login", "entered password X"(M48). 평문 낱말은 문형이 모호하므로 인용·기호 값만.
            if(i>=2&&!negated&&!advice(c)&&(c.get(i).quoted()||symbolic(c.get(i).raw))&&noun(c,i-1)&&(ADOPT.contains(c.get(i-2).core)||ENTRY.contains(c.get(i-2).core)))add(s,c.get(i),out,false);
            // 역방향: chose "X" as the [temporary] password / use "X" for the login password (관사·수식어 최대 3단어)
            // 인용·기호가 없는 평문 값도 채택 동사 + as/for + 명사구 끝의 자격증명 명사 관계가 명시되면 값이다("used apple as the password").
            boolean literal=c.get(i).quoted()||symbolic(c.get(i).raw);
            // "to"는 지정 동사(assigned/set X to the password)에서만 평문 값을 허용한다(사용 동사 + to 부정사 구분).
            if(i>0&&i+2<n&&ADOPT.contains(c.get(i-1).core)&&(c.get(i+1).core.equals("as")||c.get(i+1).core.equals("for")||c.get(i+1).core.equals("to"))&&!negated&&!advice(c)&&(literal||(!c.get(i+1).core.equals("to")||DESIGNATE_TO.contains(c.get(i-1).core))&&plainEnglish(c.get(i)))){
                for(int k=i+2;k<n&&k<=i+5;k++){String word=c.get(k).core;if(NOUNS.contains(word)){if(literal||phraseEnd(c,k))add(s,c.get(i),out,false);break;}if(c.get(k).quoted()||!MODIFIERS.contains(word)&&!ARTICLES.contains(word))break;}
            }
        }
    }
    /** 자격증명 명사이며 정책·규칙 등을 수식하지 않는 중심 명사인지 */
    private static boolean noun(List<Chunk> c,int i){
        String name=c.get(i).core;
        if(!NOUNS.contains(name)&&!("secret".equals(name)&&i>0&&SECRET_ROLES.contains(c.get(i-1).core)))return false;
        return i+1>=c.size()||!POLICY.contains(c.get(i+1).core);
    }
    private static boolean transitionVerb(List<Chunk> c,int a,int b){for(int i=a;i<b;i++)if(TRANSITION.contains(c.get(i).core))return true;return false;}
    private static boolean negatedBefore(List<Chunk> c,int b){for(int i=0;i<b&&i<c.size();i++)if(NEGATION.contains(c.get(i).core))return true;return false;}
    private static int index(List<Chunk> c,int from,String word){for(int i=from;i<c.size();i++)if(!c.get(i).quoted()&&c.get(i).core.equals(word))return i;return -1;}
    /**
     * 자격증명 명사 바로 뒤에 놓인 동격 값 후보(M48): 4~128자, 한글 없음, 숫자 또는 특수 기호(!@#$%^&*+=~?)를 포함하고 날짜 형태가 아니다.
     * 일반 낱말·하이픈 복합어("reset-link")는 값으로 보지 않는다.
     */
    static boolean appositive(String v){
        if(v.length()<4||v.length()>128||v.startsWith("["))return false;
        boolean digit=false,strong=false;
        for(int i=0;i<v.length();i++){char ch=v.charAt(i);if(SyntaxChars.hangul(ch))return false;if(SyntaxChars.digit(ch))digit=true;else if("!@#$%^&*+=~?".indexOf(ch)>=0)strong=true;}
        return (digit||strong)&&!LiteralSyntax.dateLike(v);
    }
    /** 숫자·기호를 포함하거나 보호 표식으로 시작하는 원문 값 */
    private static boolean symbolic(String raw){for(int i=0;i<raw.length();i++){char ch=raw.charAt(i);if(SyntaxChars.digit(ch)||!Character.isLetter(ch)&&ch!='.'&&ch!=',')return true;}return false;}

    // ---- 한국어 ----
    private static void korean(String s,List<Chunk> c,List<int[]> out,WorkLimit work){
        int n=c.size();boolean negated=false;
        for(Chunk x:c)if(x.raw.contains("않")||x.raw.contains("못 ")||x.raw.startsWith("안")||x.raw.contains("마세요")||x.raw.contains("말고")||x.raw.contains("마십시오"))negated=true;
        for(int i=0;i<n;i++){work.spend(1);
            Chunk ch=c.get(i);String[] np=split(ch.raw);
            // 한국어 조사가 붙은 영어 명사("password를")도 같은 자격증명 명사로 본다.
            if(np!=null&&(KO_NOUNS.contains(np[0])||NOUNS.contains(np[0].toLowerCase(Locale.ROOT)))&&!ch.quoted()){
                String p=np[1];
                // 전이: 비밀번호를 X에서 Y로 변경
                if((p.equals("를")||p.equals("을")||p.equals("가")||p.equals("는")||p.equals("이")||p.equals("은"))&&i+3<n&&!negated){
                    Chunk a=c.get(i+1),b=c.get(i+2);
                    if(ends(a,"에서")&&(ends(b,"로")||ends(b,"으로"))&&startsAny(c.get(i+3).raw,KO_TRANSITION_VERBS)){
                        add(s,a,out,true);add(s,b,out,true);continue;
                    }
                }
                // 목적어 지정: 비밀번호를 "X"로 지정·설정·변경
                if((p.equals("를")||p.equals("을"))&&i+2<n&&!negated){Chunk v=c.get(i+1);
                    if((ends(v,"로")||ends(v,"으로"))&&(v.quoted()||symbolic(strip(v,true))||plainKorean(strip(v,true),c))&&(startsAny(c.get(i+2).raw,KO_ASSIGN_VERBS)||startsAny(c.get(i+2).raw,KO_TRANSITION_VERBS))){add(s,v,out,true);continue;}}
                // 서술형 지정: 비밀번호가 "X"로 재설정
                if((p.equals("가")||p.equals("는")||p.equals("이")||p.equals("은"))&&i+2<n&&!negated){
                    Chunk v=c.get(i+1);
                    if((ends(v,"로")||ends(v,"으로"))&&(v.quoted()||symbolic(strip(v,true))||plainKorean(strip(v,true),c))&&startsAny(c.get(i+2).raw,KO_ASSIGN_VERBS)){add(s,v,out,true);continue;}
                }
                // 동격 기호 값(M48): 조사 없는 명사 바로 뒤 숫자·특수 기호가 섞인 값("임시 비밀번호 Qa7x9 를 안내", "패스워드 Qa7x9 입력").
                // 단위·횟수가 붙은 값("8자리", "5회")과 날짜는 한글 포함·날짜 판정으로 제외한다.
                if(p.isEmpty()&&i+1<n&&!negated&&!advice(c)&&!c.get(i+1).quoted()&&appositive(strip(c.get(i+1),true))){add(s,c.get(i+1),out,true);continue;}
                // "암호 값은 "X"입니다": 명사 + 값(은/는/이/가) + 인용·기호 값
                if(p.isEmpty()&&i+2<n&&!negated){String[] q=split(c.get(i+1).raw);
                    if(q!=null&&q[0].equals("값")&&!q[1].isEmpty()){Chunk v=c.get(i+2);if(v.quoted()||symbolic(strip(v,false)))add(s,v,out,false);}}
                // 제시형: 비밀번호는 다음과(아래와) 같습니다: X — 콜론 뒤 첫 낱말이 값이다(M48).
                if((p.equals("는")||p.equals("은"))&&i+3<n&&!negated&&(c.get(i+1).raw.equals("다음과")||c.get(i+1).raw.equals("아래와"))
                        &&c.get(i+2).raw.startsWith("같")&&c.get(i+2).raw.endsWith(":")){Chunk v=c.get(i+3);if(v.quoted()||symbolic(v.raw)||plainKorean(strip(v,false),c))add(s,v,out,false);}
                // 주제 서술: 비밀번호는 X 입니다
                if((p.equals("는")||p.equals("은"))&&i+2<n&&!negated){
                    Chunk v=c.get(i+1);
                    // 평문 값은 명사 바로 뒤 한 낱말이고 계사로 문장이 끝날 때만 값이다(여러 낱말 설명·속성·단위 제외).
                    if(startsAny(c.get(i+2).raw,KO_COPULA)&&(v.quoted()||symbolic(v.raw)||i+3==n&&plainKorean(strip(v,false),c)))add(s,v,out,false);
                }
                // 주제 서술(계사 붙음): 비밀번호는 X입니다 — 명사 바로 뒤 마지막 낱말에 계사가 붙은 경우 계사 앞이 값이다.
                if((p.equals("는")||p.equals("은")||p.equals("가")||p.equals("이"))&&i+2==n&&!negated){
                    Chunk v=c.get(i+1);int stem=copulaStem(v);
                    if(stem>0&&!v.quoted()){String value=v.raw.substring(0,stem);if(symbolic(value)||plainKorean(value,c))addSpan(s,v.start,v.start+stem,out);}
                }
                // 수단 서술: 비밀번호로 X을 사용·입력·설정("고객은 비밀번호로 한글암호123!을 사용합니다")
                if((p.equals("로")||p.equals("으로"))&&i+2<n&&!negated){
                    Chunk v=c.get(i+1);
                    if((ends(v,"을")||ends(v,"를"))&&startsAny(c.get(i+2).raw,KO_USE_VERBS)&&(v.quoted()||symbolic(strip(v,true))||plainKorean(strip(v,true),c)))add(s,v,out,true);
                }
            }
            // 인증 입력 문형(명사 없음): "SampleOnly!2026을 입력하여 … 인증에 실패" — 인증·로그인·접속 문장에서
            // 문자·숫자·기호가 섞인 값을 입력했다고 서술하면 그 값은 비밀번호다(실패 서술은 값의 성격을 바꾸지 않는다).
            if((ends(ch,"을")||ends(ch,"를"))&&!ch.quoted()&&i+1<n&&c.get(i+1).raw.startsWith("입력")&&authSentence(c)&&enteredSecret(strip(ch,true)))add(s,ch,out,true);
            // 값 주어 서술(한국어): "X"이라는 값이 [수식어] 암호입니다 — 인용 값 + (이)라는 + 자격증명 명사 + 계사
            if(ch.quoted()&&(ends(ch,"이라는")||ends(ch,"라는"))&&!negated){
                for(int k=i+1;k<n&&k<=i+5;k++){work.spend(1);String r=c.get(k).raw;boolean done=false;
                    for(String noun:KO_NOUNS)if(r.startsWith(noun)){String rest=r.substring(noun.length());
                        if(startsAny(rest,KO_COPULA)||rest.isEmpty()&&k+1<n&&startsAny(c.get(k+1).raw,KO_COPULA)){add(s,ch,out,false);done=true;}break;}
                    if(done)break;}
            }
            // 수단 변경: "X"로 비밀번호를 바꾸었다/변경했다/설정했다
            if((ends(ch,"로")||ends(ch,"으로"))&&!negated&&i+2<n&&(ch.quoted()||symbolic(strip(ch,true)))){
                String[] q=split(c.get(i+1).raw);
                if(q!=null&&KO_NOUNS.contains(q[0])&&(q[1].equals("을")||q[1].equals("를"))&&(startsAny(c.get(i+2).raw,KO_TRANSITION_VERBS)||startsAny(c.get(i+2).raw,KO_ASSIGN_VERBS)))add(s,ch,out,true);
            }
            // 역방향 지정: "X"을 [수식어] 비밀번호로 지정
            if((ends(ch,"을")||ends(ch,"를"))&&!negated){
                for(int k=i+1;k<n&&k<=i+3;k++){
                    String[] q=split(c.get(k).raw);
                    if(q!=null&&KO_NOUNS.contains(q[0])&&(q[1].equals("로")||q[1].equals("으로"))){
                        if(k+1<n&&startsAny(c.get(k+1).raw,KO_ASSIGN_VERBS)&&(ch.quoted()||symbolic(strip(ch,true))||plainKorean(strip(ch,true),c)))add(s,ch,out,true);
                        break;
                    }
                    if(q!=null&&!q[1].isEmpty())break;
                }
            }
        }
    }
    /** 값이 아니라 값의 범주·설명을 나타내는 명사(평문 값 판정에서 제외): "생일을 비밀번호로 사용", "same value as the password" */
    private static final Set<String> CATEGORY=set("birthday","name","username","email","phone","number","something","anything","nothing","everything",
            "one","value","string","word","text","it","this","that","them","same","default","blank","empty","생일","이름","아이디","전화번호","휴대폰번호",
            "번호","값","문자열","문자","숫자","영문","특수문자","조합","이것","그것","저것","동일","같은","기존","임시","초기","새","이상","이하","미만","초과","이내");
    /** 문장이 일반 안내·조언·가정 문형인지(평문 값 판정 제외): should/must/never/avoid, 것은·경우·권장·위험·금지 */
    private static boolean advice(List<Chunk> c){for(Chunk x:c){String w=x.core;if(w.equals("should")||w.equals("must")||w.equals("avoid")||w.equals("never")||w.equals("don't")||w.equals("if"))return true;
        String r=x.raw;if(r.startsWith("것")||r.contains("경우")||r.contains("권장")||r.contains("위험")||r.contains("금지")||r.contains("예시")||r.contains("예를"))return true;}return false;}
    /** 평문 영어 값: 글자로만 된 낱말이고 상태어·관사·대명사·범주 명사·자격증명 명사가 아니다. */
    private static boolean plainEnglish(Chunk v){String w=v.core;if(v.quoted()||w.isEmpty()||w.length()>64)return false;for(int i=0;i<w.length();i++)if(!Character.isLetter(w.charAt(i)))return false;
        return !STOP.contains(w)&&!CATEGORY.contains(w)&&!NOUNS.contains(w)&&!MODIFIERS.contains(w)&&!passive(w);}
    /** 평문 한국어(또는 글자) 값: 조언·안내 문형이 아니고 속성·범주·단위 표현이 아니다(복합어의 앞·뒤 속성 명사 포함). */
    private static boolean plainKorean(String value,List<Chunk> c){
        String v=value.trim();if(v.isEmpty()||v.length()>64||advice(c))return false;
        for(int i=0;i<v.length();i++)if(!Character.isLetter(v.charAt(i)))return false;
        if(koreanAttribute(v)||CATEGORY.contains(v)||CATEGORY.contains(v.toLowerCase(Locale.ROOT))||KO_NOUNS.contains(v)||NOUNS.contains(v.toLowerCase(Locale.ROOT)))return false;
        for(String a:KO_ATTRIBUTES)if(v.length()>a.length()&&(v.startsWith(a)||v.endsWith(a)))return false;
        return true;
    }
    /** 대상을 자격증명으로 지정하는 동사(assigned X to the password): 사용·입력 동사와 달리 "to"가 부정사가 아니라 대상 전치사다. */
    private static final Set<String> DESIGNATE_TO=set("assigned","assign","assigns","set","sets","gave","give","gives","applied","apply");
    /** 평문 값 청크(j)가 문장 끝 값인지: 마지막 청크이거나 뒤가 수혜·시간 부사구(for/on/at/today 등)다. */
    private static boolean valueEnd(List<Chunk> c,int j){return j+1>=c.size()||set("for","on","at","today","yesterday","again","earlier").contains(c.get(j+1).core);}
    /** 지정 동사(k)가 명령·안내 문형인지: 문장 첫 낱말이거나 please·to·조동사 뒤(Set your password to continue.) */
    private static boolean imperative(List<Chunk> c,int k){return k==0||set("please","to","can","may","could","will","would","should","must","then","now").contains(c.get(k-1).core);}
    /** 자격증명 명사(k)가 명사구 끝인지: 문장 끝이거나 뒤가 전치사·접속사(다른 명사를 수식하지 않음) */
    private static boolean phraseEnd(List<Chunk> c,int k){if(k+1>=c.size()||".!?;:,".indexOf(c.get(k).raw.charAt(c.get(k).raw.length()-1))>=0)return true;
        return set("for","of","on","in","at","to","with","and","but","because","when","while","since","so","then","again","today","yesterday","now","until").contains(c.get(k+1).core);}
    /** 낱말 끝에 붙은 계사(입니다·이다 등)의 시작 위치. 없거나 계사뿐이면 -1 */
    private static int copulaStem(Chunk v){String w=v.raw;while(!w.isEmpty()&&".,;:!?".indexOf(w.charAt(w.length()-1))>=0)w=w.substring(0,w.length()-1);
        for(String cop:new String[]{"이었습니다","였습니다","이었다","입니다","이에요","예요","이다","였다"})if(w.endsWith(cop)&&w.length()>cop.length())return w.length()-cop.length();return -1;}
    /** 원문 뷰 구간 [a,b)를 값으로 추가한다(상태어·자리표시자 제외). */
    private static void addSpan(String s,int a,int b,List<int[]> out){if(b<=a||b-a>512)return;String value=s.substring(a,b);if(STOP.contains(value.toLowerCase(Locale.ROOT))||LiteralSyntax.placeholder(value))return;for(int[] x:out)if(x[0]==a&&x[1]==b)return;out.add(new int[]{a,b});}
    private static final String[] KO_AUTH_CONTEXT={"인증","로그인","접속","비밀번호","암호"};
    /** 문장에 인증 문맥어(인증·로그인·접속·비밀번호·암호)가 있는지 */
    private static boolean authSentence(List<Chunk> c){for(Chunk x:c)for(String w:KO_AUTH_CONTEXT)if(x.raw.contains(w))return true;return false;}
    /** 명사 없이 입력된 비밀 값: 6자 이상, 영문자·숫자·기호를 모두 포함하고 주소·경로 문자(@ / :)가 없다. */
    private static boolean enteredSecret(String v){
        if(v.length()<6||v.indexOf('@')>=0||v.indexOf('/')>=0||v.indexOf(':')>=0)return false;
        boolean letter=false,digit=false,symbol=false;
        for(int i=0;i<v.length();i++){char ch=v.charAt(i);if(SyntaxChars.digit(ch))digit=true;else if(Character.isLetter(ch))letter=true;else if(ch!='.'&&ch!=','&&ch!='-')symbol=true;}
        return letter&&digit&&symbol;
    }
    /** 한글 청크를 명사와 조사로 나눈다(조사 없으면 빈 문자열). 한글로 끝나지 않으면 null */
    private static String[] split(String raw){
        String w=raw;while(!w.isEmpty()&&".,;:!?".indexOf(w.charAt(w.length()-1))>=0)w=w.substring(0,w.length()-1);
        if(w.isEmpty()||!SyntaxChars.hangul(w.charAt(w.length()-1)))return null;
        for(String p:KO_PARTICLES)if(w.endsWith(p)&&w.length()>p.length())return new String[]{w.substring(0,w.length()-p.length()),p};
        return new String[]{w,""};
    }
    private static boolean ends(Chunk c,String particle){
        String w=c.raw;while(!w.isEmpty()&&".,;:!?".indexOf(w.charAt(w.length()-1))>=0)w=w.substring(0,w.length()-1);
        // 인용 값: 닫는 부호 바로 뒤에 붙은 조사만 본다("X"로).
        if(c.quoted())return w.length()>=c.qb-c.start+1&&w.substring(c.qb-c.start+1).equals(particle);
        return w.endsWith(particle)&&w.length()>particle.length();
    }
    private static boolean startsAny(String raw,Set<String> words){for(String w:words)if(raw.startsWith(w))return true;return false;}
    /** 한국어 값 청크에서 붙은 조사를 뺀 값 문자열 */
    private static String strip(Chunk c,boolean particle){
        String w=c.raw;while(!w.isEmpty()&&".,;:!?".indexOf(w.charAt(w.length()-1))>=0)w=w.substring(0,w.length()-1);
        if(particle)for(String p:KO_PARTICLES)if(w.endsWith(p)&&w.length()>p.length()){w=w.substring(0,w.length()-p.length());break;}
        return w;
    }

    /** 청크의 값 구간을 추가한다. 인용이면 내부, 아니면 끝의 문장 부호(·조사)를 뺀다. 상태어·관사·자리표시자는 값이 아니다. */
    /** 입력 동사 문형의 문자 그대로 값: 상태어 판정 없이 인용 내부·끝 문장 부호 제외 구간을 값으로 한다(보호 표식·자리표시자는 제외). */
    private static void addLiteral(String s,Chunk c,List<int[]> out){
        int a=c.quoted()?c.qa:c.start,b=c.quoted()?c.qb:c.end;
        if(!c.quoted())while(b>a&&".,;:".indexOf(s.charAt(b-1))>=0)b--;
        if(b<=a||b-a>512)return;String value=s.substring(a,b);
        if(value.equals(MaskPlan.REDACTED)||LiteralSyntax.placeholder(value))return;
        for(int[] x:out)if(x[0]==a&&x[1]==b)return;
        out.add(new int[]{a,b});
    }
    private static void add(String s,Chunk c,List<int[]> out,boolean particle){
        int a,b;
        if(c.quoted()){a=c.qa;b=c.qb;}
        else{
            a=c.start;String v=particle?strip(c,true):c.raw;
            b=a+v.length();
            while(b>a&&".,;:".indexOf(s.charAt(b-1))>=0)b--;
            // 값 뒤에 붙은 짝 없는 닫는 괄호·인용 부호는 값이 아니다.
            while(b>a&&unpaired(s.substring(a,b-1),s.charAt(b-1)))b--;
        }
        if(b<=a||b-a>512)return;
        String value=s.substring(a,b);String lower=value.toLowerCase(Locale.ROOT);
        if(STOP.contains(lower)||NOUNS.contains(lower)||value.equals(MaskPlan.REDACTED)||LiteralSyntax.placeholder(value))return;
        for(int[] x:out)if(x[0]==a&&x[1]==b)return;
        out.add(new int[]{a,b});
    }
    /** 닫는 괄호·인용 부호가 앞 값 안에 짝이 없는지 */
    private static boolean unpaired(String before,char closer){
        switch(closer){
            case ')':return before.indexOf('(')<0;
            case ']':return before.indexOf('[')<0;
            case '}':return before.indexOf('{')<0;
            case '"':case '\'':{int n=0;for(int i=0;i<before.length();i++)if(before.charAt(i)==closer)n++;return n%2==0;}
            case '”':return before.indexOf('“')<0;
            case '’':return before.indexOf('‘')<0;
            default:return false;
        }
    }
    private static Set<String> set(String... v){return Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(v)));}
}
