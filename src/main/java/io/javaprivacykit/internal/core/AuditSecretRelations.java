package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import java.util.Locale;

/** 값 시작점에서 왼쪽 인증 역할과 술어를 확인한다. 최초 자연어 후보와 규칙은 참조하지 않는다. */
final class AuditSecretRelations {
    private AuditSecretRelations() {}
    static void collect(SourceText source,CandidateSink sink,WorkLimit work){
        String text=source.view();String lower=text.toLowerCase(Locale.ROOT);
        // 소문자 변환으로 길이가 달라질 수 있으므로 실제 좌표는 원문에서 확인한다.
        if(lower.length()!=text.length())lower=text;
        // SQL 구역의 값은 SqlTupleAudit가 원문 위치로 독립 감사한다. 자연어 술어(password IS ...)를 SQL 연산자에 적용하지 않는다.
        java.util.List<SqlRegions.Region> sql=source.sqlRegions(work);
        for(int i=0;i<text.length();){work.spend(1);char c=text.charAt(i);if(Character.isWhitespace(c)||c==','||c==';'){i++;continue;}
            if(!sql.isEmpty()&&SqlRegions.code(sql,i,work)){i++;continue;}
            int a=i,b=i;char close=QuoteBoundary.closing(c);
            if(close!=0){a=i+1;b=QuoteBoundary.end(text,a,text.length(),close,work);if(b<0)throw new IllegalArgumentException("AUDIT_QUOTE_LIMIT");}
            else{while(b<text.length()&&!Character.isWhitespace(text.charAt(b))&&text.charAt(b)!=','&&text.charAt(b)!=';'){work.spend(1);b++;}}
            if(b<=a){i++;continue;}int left=a-(close!=0?1:0),end=left;while(end>0&&horizontal(text.charAt(end-1))){work.spend(1);end--;}
            int after=close!=0&&QuoteBoundary.closed(text,b,text.length(),close)?b+1:b;
            // 값 중심 독립 관계: 왼쪽 지칭·부사 삽입·수식 구문 또는 오른쪽 역할 서술(1차 의미 후보와 독립).
            PrivacyType relation=close!=0?quotedRelation(lower,left,after,work):null;
            if(relation!=null){if(!QuoteBoundary.closed(text,b,text.length(),close))throw new IllegalArgumentException("AUDIT_UNCLOSED_CREDENTIAL");
                String value=text.substring(a,b);if(!LiteralSyntax.placeholder(value))IndependentAudit.addObligation(source,sink,a,b,relation);i=after;continue;}
            if(!predicateBefore(lower,end)){i=after;continue;}
            int start=end;while(start>0&&end-start<128&&text.charAt(start-1)!='\n'&&text.charAt(start-1)!='\r'&&text.charAt(start-1)!=';'&&text.charAt(start-1)!=','){work.spend(1);start--;}
            String prefix=lower.substring(start,end).toLowerCase(Locale.ROOT);PrivacyType role=null;
            if(prefix.endsWith("bearer")&&wordBoundary(prefix,prefix.length()-6))role=PrivacyType.BEARER_TOKEN;
            else if(prefix.endsWith("basic")&&wordBoundary(prefix,prefix.length()-5)&&base64(text,a,b))role=PrivacyType.BASIC_AUTH;
            else if((prefix.endsWith(" is")||prefix.endsWith(" was"))&&passwordRole(prefix))role=PrivacyType.PASSWORD;
            else if(prefix.endsWith("client secret is")||prefix.endsWith("client secret was"))role=PrivacyType.CLIENT_SECRET;
            else if(prefix.endsWith("api key is")||prefix.endsWith("api key was"))role=PrivacyType.API_KEY;
            boolean koreanTopic=false;
            if(role==null&&(prefix.endsWith("비밀번호는")||prefix.endsWith("비밀번호가")||prefix.endsWith("비밀번호은")||prefix.endsWith("암호는")||prefix.endsWith("암호가"))){role=PrivacyType.PASSWORD;koreanTopic=true;}
            // 감사 측 제시형(M48): "비밀번호는 다음과 같습니다: X" — 콜론으로 끝나는 제시 서술 뒤 값
            if(role==null&&(prefix.endsWith("다음과 같습니다:")||prefix.endsWith("아래와 같습니다:")||prefix.endsWith("다음과 같다:"))&&(prefix.contains("비밀번호")||prefix.contains("암호")||prefix.contains("패스워드")))role=PrivacyType.PASSWORD;
            if(role!=null){if(close!=0&&!QuoteBoundary.closed(text,b,text.length(),close))throw new IllegalArgumentException("AUDIT_UNCLOSED_CREDENTIAL");
                // 인용 필드 내부 스킴 뒤 값의 닫는 부호와 문장 부호는 값이 아니다.
                if(close==0&&b>a&&text.charAt(b-1)=='.')b--;
                if(close==0&&b>a&&(role.equals(PrivacyType.BEARER_TOKEN)||role.equals(PrivacyType.BASIC_AUTH))){
                    int scheme=end-(role.equals(PrivacyType.BEARER_TOKEN)?6:5);
                    if(scheme>0&&QuoteBoundary.closing(text.charAt(scheme-1))==text.charAt(b-1))b--;
                }
                // 전이 문형의 첫 값 뒤 조사는 AuditCredentialRoles의 독립 전이 검사와 일치시킨다.
                if(koreanTopic&&b>a+2&&text.startsWith("에서",b-2)&&b<text.length()&&horizontal(text.charAt(b)))b-=2;
                // 한국어 주제 서술에서 값 끝에 붙은 계사("X입니다")는 값이 아니다.
                if(koreanTopic&&close==0)for(String cop:new String[]{"이었습니다","였습니다","이었다","입니다","이에요","예요","이다","였다"})if(text.startsWith(cop,b-cop.length())&&b-cop.length()>a){b-=cop.length();break;}
                String value=text.substring(a,b);
                // 한국어 주제 서술의 비인용 한글 낱말("비밀번호는 변경 대상입니다")은 값이 아니다. 기호·숫자가 있거나 바로 서술격 조사가 이어질 때만 값이다.
                boolean nounPhrase=close==0&&koreanTopic&&!koreanValue(text,a,b);
                if(!LiteralSyntax.placeholder(value)&&!nounPhrase&&!(close==0&&(STATE_WORDS.contains(value.toLowerCase(Locale.ROOT))||adverbBeforeQuote(text,a,b))))IndependentAudit.addObligation(source,sink,a,b,role);}
            i=close!=0&&QuoteBoundary.closed(text,b,text.length(),close)?b+1:b;
        }
        // 자연어 자격증명 값 관계(전이·서술·지정·입력·채택): 탐지의 절 모델·값 구간을 쓰지 않는 감사 전용 값 중심 판정(S06).
        AuditCredentialRoles.collect(source,sink,work);
    }

    /** 감사 전용 상태 서술어(비인용 값이 아님, 1차 탐지 목록과 별도 관리) */
    private static final java.util.Set<String> STATE_WORDS=new java.util.HashSet<String>(java.util.Arrays.asList("required","optional","now","currently","still","temporarily","presently",
        "enabled","disabled","unknown","invalid","missing","expired","incorrect","correct","wrong","weak","strong","renewed","changed",
        "updated","reset","rotated","revoked","issued","created","generated","sent","saved","stored","accepted","rejected","locked",
        "unlocked","verified","set","too","also","not","still","being","been","successful","successfully","ok","valid","active",
        "inactive","pending","applied","removed","deleted","a","an","the","assigned","allocated","provided","given","chosen","supplied","entered","typed","sent","shared","restored",
        // 수동태 서술 분사("passphrase was used to open …")
        "used","configured","selected","encrypted","hashed","masked","validated","replaced","modified","migrated","copied","displayed","logged","printed","shown","hidden","received"));
    /** 한국어 주제 서술 값: 한글 외 문자(숫자·기호·영문)가 있거나, 값 바로 뒤(붙거나 공백 뒤)에 서술격 조사가 온다. */
    private static boolean koreanValue(String text,int a,int b){
        for(int i=a;i<b;i++)if(!SyntaxChars.hangul(text.charAt(i)))return true;
        // 속성·범주·단위 명사와 그 복합어("변경대상")는 값이 아니다(감사 전용 어휘).
        if(!AuditCredentialRoles.koValue(text.substring(a,b)))return false;
        int q=b;while(q<text.length()&&(text.charAt(q)==' '||text.charAt(q)=='\t'))q++;
        for(String copula:new String[]{"입니다","이다","이었다","이었습니다","였다","였습니다"})if(text.startsWith(copula,q))return true;
        return false;
    }
    /** 감사 전용 자격증명 명사(1차 탐지 사전과 독립) */
    private static final String[] NOUNS={"password","passphrase","passcode","비밀번호","암호","패스워드","비번"};
    /** 인용 값 주변의 독립 관계 판정. left는 여는 인용부호 위치, after는 닫는 인용부호 다음 위치 */
    private static PrivacyType quotedRelation(String lower,int left,int after,WorkLimit work){
        int sentence=left;while(sentence>0&&left-sentence<256){work.spend(1);char c=lower.charAt(sentence-1);if(c=='\n'||c=='\r'||c=='.'&&(sentence<2||!Character.isDigit(lower.charAt(sentence-2))))break;sentence--;}
        String before=lower.substring(sentence,left).trim();
        int clauseAt=Math.max(before.lastIndexOf(';'),before.lastIndexOf(','));String clause=before.substring(clauseAt+1).trim();String earlier=clauseAt<0?"":before.substring(0,clauseAt);
        // 1) 앞 절의 자격증명을 받는 지칭: "...password was renewed; its successor is '값'"
        if(clauseAt>=0&&containsNoun(earlier)&&endsWithAny(clause,"its successor is","its successor was","its replacement is","its replacement was","the new value is","its new value is","the new one is","the new password is","the new passphrase is"))return PrivacyType.PASSWORD;
        // 2) 한국어 부사 삽입: "비밀번호는 다름 아닌 '값'"
        for(String n:new String[]{"비밀번호는","암호는","비밀번호가","암호가"})for(String adv:new String[]{"다름 아닌","바로","곧","즉"})if(clause.endsWith(n+" "+adv))return PrivacyType.PASSWORD;
        // 3) 수식 구문: "password로 채택된 값은 '값'"
        for(String n:NOUNS)for(String p:new String[]{"로","으로"})for(String v:new String[]{"채택된","설정된","지정된","사용되는","사용하는","사용된"})for(String o:new String[]{"값은","값이","문자열은","문자열이"})if(clause.endsWith(n+p+" "+v+" "+o))return PrivacyType.PASSWORD;
        String right=lower.substring(after,Math.min(lower.length(),after+96));int stop=sentenceEnd(right);if(stop>=0)right=right.substring(0,stop);right=right.trim();work.spend(right.length());
        // 4) 오른쪽 역할 서술: "'값' functions as the password"
        for(String v:new String[]{"functions as","serves as","acts as","is used as","works as"})if(right.startsWith(v)&&nounAfterArticle(right.substring(v.length())))return PrivacyType.PASSWORD;
        // 5) 채택 동사 + "for/as the passphrase": "We adopted '값' for the passphrase" (거부 동사는 해당 없음)
        if(endsWithAny(clause,"adopted","chose","selected","assigned","set","use","used","picked")&&(right.startsWith("for")&&nounAfterArticle(right.substring(3))||right.startsWith("as")&&nounAfterArticle(right.substring(2))))return PrivacyType.PASSWORD;
        // 6) 한국어 역할 서술: "'값'이라는 문자열이 접속 암호에 해당한다"
        if(right.startsWith("이라는")||right.startsWith("라는")){for(String n:new String[]{"암호에 해당","비밀번호에 해당","암호로 쓰","비밀번호로 쓰","암호로 사용","비밀번호로 사용"})if(right.contains(n))return PrivacyType.PASSWORD;}
        return null;
    }
    /** "비밀번호는 다름 아닌 '값'"처럼 뒤에 인용 값이 이어지는 한국어 부사·관형 표현은 값이 아니다. */
    private static boolean adverbBeforeQuote(String text,int a,int b){
        String w=text.substring(a,b);if(!java.util.Arrays.asList("다름","바로","곧","즉","현재","새로운","기존","실제","최종").contains(w))return false;
        int i=b;while(i<text.length()&&i-b<16&&text.charAt(i)!='\n'&&text.charAt(i)!='\''&&text.charAt(i)!='"')i++;return i<text.length()&&(text.charAt(i)=='\''||text.charAt(i)=='"');}
    private static boolean containsNoun(String s){for(String n:NOUNS){int at=s.indexOf(n);if(at>=0&&(at==0||!SyntaxChars.word(s.charAt(at-1))||SyntaxChars.hangul(s.charAt(at))))return true;}return false;}
    private static boolean endsWithAny(String s,String... v){for(String x:v)if(s.endsWith(x)&&(s.length()==x.length()||!SyntaxChars.word(s.charAt(s.length()-x.length()-1))))return true;return false;}
    private static boolean nounAfterArticle(String rest){String r=rest.trim();for(String art:new String[]{"the ","a ","an ","our ","my ","your ",""})if(r.startsWith(art)){String n=r.substring(art.length());for(String x:new String[]{"password","passphrase","passcode"})if(n.startsWith(x)&&(n.length()==x.length()||!SyntaxChars.word(n.charAt(x.length()))))return true;}return false;}
    private static int sentenceEnd(String s){for(int i=0;i<s.length();i++){char c=s.charAt(i);if(c=='\n'||c=='\r'||c==';'||(c=='.'||c=='!'||c=='?')&&(i+1==s.length()||Character.isWhitespace(s.charAt(i+1))))return i;}return -1;}
    private static boolean predicateBefore(String s,int end){String[] endings={"bearer","basic"," is"," was","비밀번호는","비밀번호가","비밀번호은","암호는","암호가","다음과 같습니다:","아래와 같습니다:","다음과 같다:"};for(String suffix:endings)if(end>=suffix.length()&&s.regionMatches(true,end-suffix.length(),suffix,0,suffix.length()))return true;return false;}
    /** "password is/was"의 명사 앞에 입력 동사가 있으면(입력한 값 문형) 계사 관계가 아니다. */
    private static boolean passwordRole(String p){int at=Math.max(Math.max(p.lastIndexOf("password"),p.lastIndexOf("passcode")),p.lastIndexOf("passphrase"));
        if(at>0){String before=p.substring(0,at).trim();int sp=before.lastIndexOf(' ');String last=sp<0?before:before.substring(sp+1);
            if(RelationEvidence.ENTRY_VERBS.contains(last))return false;}
        return passwordRoleCore(p);}
    private static boolean passwordRoleCore(String p){int at=Math.max(Math.max(p.lastIndexOf("password"),p.lastIndexOf("passcode")),p.lastIndexOf("passphrase"));if(at<0||!wordBoundary(p,at))return false;String tail=p.substring(at+(p.startsWith("passphrase",at)?10:8)).trim();return tail.equals("is")||tail.equals("was")||tail.startsWith("for ")&&(tail.endsWith("account is")||tail.endsWith("user is")||tail.endsWith("login is")||tail.endsWith("account was")||tail.endsWith("user was")||tail.endsWith("login was"));}
    private static boolean wordBoundary(String v,int a){return a==0||!SyntaxChars.word(v.charAt(a-1));}
    private static boolean horizontal(char c){return c==' '||c=='\t';}
    private static boolean base64(String s,int a,int b){if(b-a<4||(b-a)%4!=0)return false;for(int i=a;i<b;i++){char c=s.charAt(i);if(!SyntaxChars.alnum(c)&&c!='+'&&c!='/'&&!(c=='='&&i>=b-2))return false;}return true;}
}
