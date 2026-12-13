package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.*;

/** 인증값(비밀번호·OTP·PIN·CVV) 자연어 관계 탐지: 공유 앵커 색인과 제한된 절 문법(내장 정규식 실행 없음). */
public final class RelationEvidence implements Detector {
    private enum Kind { SECRET, NAME, NUMBER }
    private static final class Role {
        final String phrase;final PrivacyType type;final Kind kind;final boolean korean;final int min,max;
        Role(String p,PrivacyType t,Kind k,boolean ko,int min,int max){phrase=p;type=t;kind=k;korean=ko;this.min=min;this.max=max;}
    }
    private final Map<Character,List<Role>> index;
    public RelationEvidence(){
        Map<Character,List<Role>> m=new HashMap<Character,List<Role>>();
        add(m,PrivacyType.PASSWORD,Kind.SECRET,false,1,512,"password","passcode","passphrase");
        add(m,PrivacyType.PASSWORD,Kind.SECRET,true,1,512,"비밀번호","암호");
        add(m,PrivacyType.CLIENT_SECRET,Kind.SECRET,false,1,512,"client secret");add(m,PrivacyType.API_KEY,Kind.SECRET,false,1,512,"api key");
        add(m,PrivacyType.NAME_INTL,Kind.NAME,false,2,40,"my name","his name","her name","customer's name");
        add(m,PrivacyType.NAME_KR,Kind.NAME,true,2,5,"성명","이름");
        add(m,PrivacyType.OTP,Kind.NUMBER,false,4,8,"verification code","one-time code","one-time password","authentication code","otp");
        add(m,PrivacyType.OTP,Kind.NUMBER,true,4,8,"인증번호","인증 코드","일회용 비밀번호");
        // 개인 PIN 서술(M48): "PIN code is 8392", "PIN number: 8392", "PIN 8392"(숫자 4~8자리만, 짧은 번호·핀 번호 단위 표현 제외)
        add(m,PrivacyType.PIN,Kind.NUMBER,false,4,8,"card pin","personal identification number","pin code","pin number","pin");
        add(m,PrivacyType.PIN,Kind.NUMBER,true,4,8,"카드 비밀번호","카드 PIN","핀 번호");
        add(m,PrivacyType.CVV,Kind.NUMBER,false,3,4,"card security code","card cvv","card cvc");
        add(m,PrivacyType.CVV,Kind.NUMBER,true,3,4,"카드 보안코드","카드 보안 코드","카드 CVC","카드 CVV");
        for(List<Role> roles:m.values())roles.sort(Comparator.comparingInt((Role r)->-r.phrase.length()));
        index=Collections.unmodifiableMap(m);
    }
    private static void add(Map<Character,List<Role>> m,PrivacyType t,Kind k,boolean ko,int min,int max,String... anchors){
        for(String anchor:anchors)m.computeIfAbsent(SyntaxChars.lower(anchor.charAt(0)),x->new ArrayList<Role>()).add(new Role(anchor,t,k,ko,min,max));
    }
    /** "password was renewed"처럼 자격증명의 상태를 서술하는 비인용 단어(값이 아님). 독립 감사와 별도로 관리한다. */
    static final Set<String> STATES=new HashSet<String>(Arrays.asList("required","optional","enabled","disabled","unknown","invalid",
        "missing","expired","incorrect","correct","wrong","weak","strong","renewed","changed","updated","reset","rotated","revoked",
        "issued","created","generated","sent","saved","stored","accepted","rejected","locked","unlocked","verified","set","too","also",
        "not","still","being","been","successful","successfully","ok","valid","active","inactive","pending","applied","removed","deleted","a","an","the","assigned","allocated","provided","given","chosen","supplied","entered","typed","sent","shared","restored",
        // 수동태 서술 분사("passphrase was used to open …")
        "used","configured","selected","encrypted","hashed","masked","validated","replaced","modified","migrated","copied","displayed","logged","printed","shown","hidden","received"));
    /** 비밀 명사 바로 앞(관사·수식어 최대 2단어 건너뜀)에 입력 동사가 있는지 */
    static boolean entryBefore(String s,int a,WorkLimit w){
        int p=a;
        for(int k=0;k<4;k++){
            while(p>0&&BuiltinFormats.horizontal(c(s,p-1))){w.spend(1);p--;}
            int q=p;while(q>0&&SyntaxChars.letter(c(s,q-1))){w.spend(1);q--;}
            if(q==p)return false;String x=s.substring(q,p).toLowerCase(Locale.ROOT);
            if(ENTRY_VERBS.contains(x))return true;
            if(!x.equals("the")&&!x.equals("a")&&!x.equals("his")&&!x.equals("her")&&!x.equals("their")&&!x.equals("my")&&!x.equals("your")&&!x.equals("current")&&!x.equals("new")&&!x.equals("old")&&!x.equals("temporary"))return false;
            p=q;
        }
        return false;
    }
    static final Set<String> ENTRY_VERBS=new HashSet<String>(Arrays.asList("entered","typed","provided","supplied","submitted","input","inputted"));
    private static boolean word(char c){return SyntaxChars.word(c);}
    private static char c(String s,int i){return SyntaxChars.at(s,i);}
    private static int gap(String s,int p,WorkLimit w){return BuiltinFormats.run(s,p,s.length()-p,BuiltinFormats::horizontal,w);}
    private static int literal(String s,int p,String phrase,WorkLimit w){w.spend(phrase.length());return p>=0&&s.regionMatches(true,p,phrase,0,phrase.length())?p+phrase.length():-1;}
    private static int one(String s,int p,WorkLimit w,String... values){for(String v:values){int e=literal(s,p,v,w);if(e>=0&&(!word(v.charAt(v.length()-1))||!word(c(s,e))))return e;}return -1;}
    private static int spaced(String s,int p,WorkLimit w,String... values){int a=gap(s,p,w);return a==p?-1:one(s,a,w,values);}
    private static boolean negative(String s,int start,WorkLimit work){
        int p=start;while(p>0&&BuiltinFormats.horizontal(c(s,p-1))){work.spend(1);p--;}
        int q=p;while(q>0&&(word(c(s,q-1))||c(s,q-1)=='\'')){work.spend(1);q--;}
        String prev=s.substring(q,p).toLowerCase(Locale.ROOT);
        return Arrays.asList("not","never","no","without","didn't","doesn't","wasn't").contains(prev);
    }
    private static int number(String s,int a,Role r,WorkLimit w){
        int b=BuiltinFormats.run(s,a,r.max,BuiltinFormats::digit,w);
        if(b-a<r.min||BuiltinFormats.alnum(c(s,b)))return -1;
        if(".,-".indexOf(c(s,b))>=0&&BuiltinFormats.digit(c(s,b+1)))return -1;
        return b;
    }
    private static void emit(SourceText in,CandidateSink sink,Role r,int a,int b){if(b>a&&!LiteralSyntax.placeholder(in.view().substring(a,b)))sink.add(new Candidate(in.start(a),in.end(b),r.type,r.type.id()+".relation",Candidate.Origin.RELATION,88,0,ValidatorResult.NOT_APPLICABLE,null,null));}
    public void collect(SourceText in,LexicalIndex lex,CandidateSink sink,WorkLimit w){
        String s=in.view();List<SqlRegions.Region> sql=in.sqlRegions(w);
        for(LexicalIndex.Token token:lex.tokens()){
            if(token.kind!=LexicalIndex.Kind.WORD)continue;
            // SQL 구역의 컬럼명(password IS DISTINCT FROM ...)은 자연어 역할이 아니다. SQL 값은 SqlEvidence가 판정한다.
            if(!sql.isEmpty()&&SqlRegions.code(sql,token.start,w))continue;
            for(int a=token.start;a<token.end;a+=Character.charCount(s.codePointAt(a))){
                w.spend(1);List<Role> roles=index.get(SyntaxChars.lower(c(s,a)));if(roles==null)continue;
                // 단어 내부는 역할의 시작이 될 수 없다. 긴 인코딩 본문에서 불가능한 접두어 비교를 반복하지 않는다.
                for(Role r:roles){
                    w.spend(1);
                    if(r.korean?SyntaxChars.hangul(c(s,a-1)):word(c(s,a-1)))continue;
                    int p=literal(s,a,r.phrase,w);if(p<0)continue;
                    if(r.korean){korean(in,sink,r,p,w);}
                    else {if(word(c(s,p))||negative(s,a,w))continue;
                        // 입력 동사 문형("entered password is today")은 문자 그대로 값이므로 계사 관계로 해석하지 않는다(절 모델이 처리).
                        if(r.kind==Kind.SECRET&&entryBefore(s,a,w))continue;
                        // 입력 동사 + 숫자 인증값 명사 + 값("entered the OTP 482913"): 계사 없이 바로 뒤 숫자가 값이다.
                        if(r.kind==Kind.NUMBER&&entryBefore(s,a,w)){int x=gap(s,p,w);if(x>p){emit(in,sink,r,x,number(s,x,r,w));continue;}}
                        english(in,sink,r,p,w);}
                }
            }
        }
        // 자연어 자격증명 절 모델(전이·서술·지정·입력 문장): 문장 구조로 값 구간을 확정한다.
        // 구조화 입력(CSV·JSON 등)에서는 키·머리글이 아닌 스칼라 값 안의 문장만 절 모델을 적용한다.
        java.util.List<StructuredFields.Value> scalars=StructuredFields.format(in)==io.javaprivacykit.protection.InputFormat.TEXT?null:in.structuredValues(w);
        for(int[] v:CredentialClauses.scan(in,w))if(scalars==null||withinScalar(scalars,in.start(v[0]),in.end(v[1]),w))sink.add(new Candidate(in.start(v[0]),in.end(v[1]),PrivacyType.PASSWORD,"PASSWORD.relation",
                Candidate.Origin.RELATION,88,0,ValidatorResult.NOT_APPLICABLE,null,null).evidence("CREDENTIAL_CLAUSE"));
        // 개인 연계 민감정보 자연어 관계(M73): 개인 주체와 민감 표현·술어 단서가 같은 문장에 있을 때만 민감 표현을 후보로 낸다.
        for(SensitiveClauses.Span v:SensitiveClauses.scan(in.view(),w)){int a=in.start(v.start),b=in.end(v.end);
            if(scalars==null||withinScalar(scalars,a,b,w))sink.add(new Candidate(a,b,v.type,v.type.id()+".relation",Candidate.Origin.RELATION,85,0,ValidatorResult.NOT_APPLICABLE,null,null).evidence("SENSITIVE_CLAUSE"));}
    }
    /** 원문 구간 [a,b)가 구조화 스칼라 값 하나 안에 있는지 */
    private static boolean withinScalar(java.util.List<StructuredFields.Value> values,int a,int b,WorkLimit w){for(StructuredFields.Value v:values){w.spend(1);if(v.start<=a&&b<=v.end)return true;}return false;}
    private static void english(SourceText in,CandidateSink sink,Role r,int p,WorkLimit w){
        String s=in.view();int connector;
        if(r.kind==Kind.NUMBER){
            int verb=spaced(s,p,w,"changed","updated","reset","rotated");
            if(verb>=0){int from=spaced(s,verb,w,"from");if(from<0)return;int a=gap(s,from,w);if(a==from)return;int b=number(s,a,r,w);if(b<0)return;int to=spaced(s,b,w,"to");if(to<0)return;int x=gap(s,to,w);if(x==to)return;int y=number(s,x,r,w);if(y<0)return;emit(in,sink,r,a,b);emit(in,sink,r,x,y);return;}
            connector=one(s,gap(s,p,w),w,"is","was","equals","of","at",":","=");if(connector<0)return;int a=gap(s,connector,w);emit(in,sink,r,a,number(s,a,r,w));return;
        }
        if(r.kind==Kind.SECRET){
            int forEnd=spaced(s,p,w,"for");if(forEnd>=0){int article=spaced(s,forEnd,w,"the","this","my","your");int subject=spaced(s,article>=0?article:forEnd,w,"account","user","login");if(subject<0)return;p=subject;}
        }
        connector=spaced(s,p,w,r.kind==Kind.NAME?new String[]{"is"}:new String[]{"is","was"});if(connector<0)return;
        int a=gap(s,connector,w);if(a==connector)return;
        if(r.kind==Kind.SECRET){int b=secret(s,a,r.max,w);if(b>a){if(QuoteBoundary.closing(c(s,a))==0){if(c(s,b-1)=='.')b--;String value=s.substring(a,b).toLowerCase(Locale.ROOT);if(STATES.contains(value)||CredentialClauses.adverb(value)&&gap(s,b,w)<s.length())return;}emitSecret(in,sink,r,a,b);}return;}
        int b=nameWord(s,a,r.max,w);if(b<0)return;int x=gap(s,b,w);if(x==b)return;int y=nameWord(s,x,r.max,w);if(y<0)return;emit(in,sink,r,a,y);
    }
    private static void emitSecret(SourceText in,CandidateSink sink,Role r,int a,int b){
        String s=in.view();char quote=QuoteBoundary.closing(c(s,a));
        if(r.kind==Kind.SECRET&&quote!=0&&b>a+1&&c(s,b-1)==quote){a++;b--;}
        emit(in,sink,r,a,b);
    }
    private static int nameWord(String s,int a,int max,WorkLimit w){int b=BuiltinFormats.run(s,a,max+1,BuiltinFormats::alpha,w);return b-a>=2&&b-a<=max+1&&!BuiltinFormats.alpha(c(s,b))?b:-1;}
    private static int secret(String s,int a,int max,WorkLimit w){
        char quote=QuoteBoundary.closing(c(s,a));if(quote!=0){int b=a+1;while(b<s.length()&&b-a<=max+1&&c(s,b)!='\n'&&c(s,b)!='\r'){w.spend(1);if(c(s,b)==quote)return b+1;if(c(s,b)=='\\'&&b+1<s.length())b++;b++;}throw new IllegalArgumentException("UNCLOSED_RELATION_SECRET");}
        int b=BuiltinFormats.run(s,a,max,x->!Character.isWhitespace(x)&&x!=','&&x!=';',w);return b-a==max&&c(s,b)!=0&&!Character.isWhitespace(c(s,b))&&c(s,b)!=','&&c(s,b)!=';'?-1:b;
    }
    private static void korean(SourceText in,CandidateSink sink,Role r,int p,WorkLimit w){
        String s=in.view();char marker=c(s,p);
        // 숫자 인증값은 공백만으로도 연결된다("인증번호 482913이").
        if((r.kind==Kind.NUMBER?"은는이가을를:= ":"은는이가").indexOf(marker)<0)return;
        int a=gap(s,p+1,w);if(r.kind==Kind.NUMBER){emit(in,sink,r,a,number(s,a,r,w));return;}
        int b=r.kind==Kind.NAME?BuiltinFormats.run(s,a,r.max+5,x->SyntaxChars.hangul((char)x),w):secret(s,a,r.max,w);
        if(b<a)return;
        // 자격증명 속성 명사("정책", "대상" 등)는 비밀 값이 아니다.
        if(r.kind==Kind.SECRET&&CredentialClauses.koreanAttribute(s.substring(a,b)))return;
        String[] endings=r.kind==Kind.NAME?new String[]{"입니다","이다"}:new String[]{"이었습니다","이었다","입니다","이다"};
        // Copulas may be attached to the value, or separated by horizontal space.
        for(String end:endings){int e=b-end.length();if(e-a>=r.min&&e-a<=r.max&&s.startsWith(end,e)&&!SyntaxChars.hangul(c(s,b))){emitSecret(in,sink,r,a,e);return;}}
        int q=gap(s,b,w);for(String end:endings){int e=literal(s,q,end,w);if(e>=0&&!SyntaxChars.hangul(c(s,e))&&b-a>=r.min&&b-a<=r.max){emitSecret(in,sink,r,a,b);return;}}
    }
}
