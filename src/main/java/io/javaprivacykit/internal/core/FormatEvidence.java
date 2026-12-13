package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.RuleMetadata;
import io.javaprivacykit.internal.text.AddressFacts;
import io.javaprivacykit.internal.text.PhoneFacts;
import io.javaprivacykit.internal.text.PlateFacts;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.*;


/** 형식 기반 규칙 등록소. 내장 규칙은 코드 기반 형식 스캐너를 사용한다. */
public final class FormatEvidence implements Detector {
    private static final class Rule {
        final PrivacyType type; final String id; final boolean required; final int score;
        Rule(String id,PrivacyType type,boolean required,int score){this.id=id;this.type=type;this.required=required;this.score=score;}
    }
    private final List<List<Rule>> byStart;
    public FormatEvidence(){
        List<Rule> r=new ArrayList<Rule>();
        add(r,"RRN_KR",true,92);
        add(r,"FOREIGN_REG_KR",true,92);
        add(r,"BUSINESS_REG_KR",true,88);
        add(r,"CORPORATE_REG_KR",true,85);
        add(r,"CARD_PAN",true,88);
        add(r,"PHONE_MOBILE",false,95);
        add(r,"PHONE_LANDLINE",false,85);
        add(r,"PHONE_INTL",false,82);
        add(r,"EMAIL",true,95);
        add(r,"IPV4",true,90);
        add(r,"IPV6",true,88);
        add(r,"MAC",false,92);
        add(r,"IBAN",true,92);
        add(r,"VIN",true,90);
        add(r,"DRIVER_LICENSE",false,90);
        add(r,"JWT",false,95);
        add(r,"JDBC_URL",false,94);
        add(r,"FILE_PATH",false,70);
        r.add(new Rule("BEARER_TOKEN.scheme",PrivacyType.BEARER_TOKEN,false,98));
        r.add(new Rule("BASIC_AUTH.scheme",PrivacyType.BASIC_AUTH,false,98));
        r.add(new Rule("URI_USERINFO.structure",PrivacyType.URI_USERINFO,false,98));
        List<List<Rule>> buckets=new ArrayList<List<Rule>>(128);
        for(int c=0;c<128;c++){
            List<Rule> eligible=new ArrayList<Rule>();
            for(Rule rule:r)if(firstChar(rule.type.id(),(char)c))eligible.add(rule);
            buckets.add(Collections.unmodifiableList(eligible));
        }
        byStart=Collections.unmodifiableList(buckets);
    }
    private static void add(List<Rule> r,String id,boolean required,int score){r.add(new Rule(RuleMetadata.formatId(id),PrivacyType.of(id),required,score));}
    /** 공통 문자 구간을 한 번 순회하며 해당 시작 문자에 맞는 규칙만 실행한다. */
    public void collect(SourceText input, LexicalIndex index, CandidateSink sink, WorkLimit limit) {
        String s = input.view();
        List<Base64Payloads.Value> payloads=input.payloads(limit);
        PhoneLists lists=null;

        // 형식 스캐너는 모두 반복형이다(재귀 없음). JVM 스택 오류를 작업 한도 초과로 바꾸지 않는다.
        {
            for (LexicalIndex.Token token : index.tokens()) {
                // 업무 식별 키(주문·거래·송장·상품)의 숫자 값은 카드·전화 등으로 분할하지 않는다(1차 탐지 전용 판정).
                if(token.kind==LexicalIndex.Kind.NUMBER&&BusinessKeys.before(s,token.start,limit))continue;
                if(token.kind==LexicalIndex.Kind.NUMBER)NumericPartitions.collect(input,token,sink,limit);
                if (token.kind == LexicalIndex.Kind.SPACE || token.kind == LexicalIndex.Kind.LINE_BREAK) continue;
                for (int at = token.start; at < token.end; at += Character.charCount(s.codePointAt(at))) {
                    limit.spend(1);
                    if(SyntaxChars.hangul(s.charAt(at))&&(at==0||!Character.isLetterOrDigit(s.charAt(at-1)))){
                        AddressFacts.Span address=AddressFacts.at(s,at,false,limit);
                        if(address!=null)sink.add(new Candidate(input.start(address.start),input.end(address.end),address.type,RuleMetadata.formatId(address.type.id()),Candidate.Origin.FORMAT,92,0,ValidatorResult.NOT_APPLICABLE,null,null));
                    }
                    PlateFacts.Span plate=PlateFacts.at(s,at);
                    if(plate!=null)sink.add(new Candidate(input.start(plate.start),input.end(plate.end),PrivacyType.VEHICLE_PLATE,"VEHICLE_PLATE.general",Candidate.Origin.FORMAT,85,0,ValidatorResult.NOT_APPLICABLE,null,null));
                    if (s.charAt(at) > 127) continue;
                    // 내부망 URL(사설 IPv4·내부 도메인 호스트)과 내부 호스트명
                    int internalUrl=InternalHosts.urlEnd(s,at,limit);
                    if(internalUrl>at)sink.add(new Candidate(input.start(at),input.end(internalUrl),PrivacyType.INTERNAL_URL,"INTERNAL_URL.host",Candidate.Origin.FORMAT,90,0,ValidatorResult.NOT_APPLICABLE,null,null));
                    int internalHost=internalUrl>at?-1:InternalHosts.hostEnd(s,at,limit);
                    if(internalHost>at)sink.add(new Candidate(input.start(at),input.end(internalHost),PrivacyType.INTERNAL_HOST,"INTERNAL_HOST.suffix",Candidate.Origin.FORMAT,85,0,ValidatorResult.NOT_APPLICABLE,null,null));
                    int serviceEnd=ServiceTokenFacts.end(s,at,limit);
                    if(serviceEnd>at)sink.add(new Candidate(input.start(at),input.end(serviceEnd),PrivacyType.SERVICE_TOKEN,"SERVICE_TOKEN.prefix",Candidate.Origin.FORMAT,96,0,ValidatorResult.NOT_APPLICABLE,null,null));
                    for (Rule r : byStart.get(s.charAt(at))) {
                        limit.spend(1);
                        if (!startPossible(r.type.id(), s, at)) continue;
                        BuiltinFormats.Span m = BuiltinFormats.at(r.type.id(),s,at,limit);
                        if (m == null) continue;
                        int a = m.start, b = m.end;
                        if (a < 0 || b <= a) continue;
                        limit.spend(b - a);
                        String value = s.substring(a, b);
                        ValidatorResult v = r.type.equals(PrivacyType.IPV6)&&value.indexOf('*')>=0?partialIpv6(value):Validators.forType(r.type, value);
                        if (r.required && v != ValidatorResult.PASSED) continue;
                        if(r.type.equals(PrivacyType.PHONE_MOBILE)||r.type.equals(PrivacyType.PHONE_LANDLINE)){
                            PhoneFacts.Span phone=PhoneFacts.parse(value);if(phone==null||!phone.type.equals(r.type))continue;
                            // 구분자 없는 9자리 유선번호("020001234")는 다른 숫자와 구별되지 않으므로 형식만으로 확정하지 않는다(필드 문맥은 FieldEvidence).
                            if(r.type.equals(PrivacyType.PHONE_LANDLINE)&&LiteralSyntax.digits(value)&&value.length()<10)continue;
                        }
                        if(r.type.equals(PrivacyType.FILE_PATH)&&(HttpRequestFacts.httpRequestTarget(s,a)||Base64Payloads.inside(payloads,input.start(a),input.end(b),limit)))continue;
                        if (r.type.equals(PrivacyType.IPV6) && value.equals("::")) continue;
                        // 버전 표기("version 1.2.3.4", "버전: 1.2.3.4")의 점 네 구간 숫자는 IP 주소가 아니다.
                        if(r.type.equals(PrivacyType.IPV4)&&versionKey(s,a,limit))continue;
                        // 업무 식별 키(주문·거래·송장·상품)의 값인 Luhn 번호는 카드가 아니다(1차 탐지 전용 판정, 독립 감사와 별도).
                        if(r.type.equals(PrivacyType.CARD_PAN)&&BusinessKeys.before(s,a,limit))continue;
                        // 구분자 없는 13자리는 식별번호 문맥(명시 키·주민번호 명사·이름 뒤 괄호)이 있을 때만 주민·외국인등록번호다(독립 감사와 같은 규칙).
                        if((r.type.equals(PrivacyType.RRN_KR)||r.type.equals(PrivacyType.FOREIGN_REG_KR))&&LiteralSyntax.digits(value)&&!IdentityContext.unseparated(s,a,b,limit))continue;
                        PrivacyType actual=r.type;String ruleId=r.id;
                        if(r.type.equals(PrivacyType.PHONE_INTL)){PhoneFacts.Span phone=PhoneFacts.parse(value);
                            // 국가번호 +82 번호 뒤에 다른 숫자 묶음이 이어지면("+82 10 0000 1234 17") 뒤 묶음을 떼어 유효한 국내 번호 경계를 찾는다.
                            if(phone==null&&value.startsWith("+82")){String shorter=value;
                                while(phone==null){int cut=Math.max(shorter.lastIndexOf(' '),shorter.lastIndexOf('-'));if(cut<=3)break;limit.spend(1);shorter=shorter.substring(0,cut);phone=PhoneFacts.parse(shorter);}
                                if(phone!=null){b=a+shorter.length();}}
                            if(phone!=null){actual=phone.type;ruleId=RuleMetadata.formatId(actual.id());}}
                        Candidate found=new Candidate(input.start(a), input.end(b), actual, ruleId,
                                Candidate.Origin.FORMAT, r.score, 0, v, null, null);
                        // 형식이 확정된 전화번호와 같은 쉼표 목록에 있는 번호는 나열 관계 근거를 함께 보존한다.
                        if(actual.equals(PrivacyType.PHONE_MOBILE)||actual.equals(PrivacyType.PHONE_LANDLINE)){if(lists==null)lists=new PhoneLists(s,limit);if(lists.supports(a))found=found.evidence(PhoneLists.EVIDENCE);}
                        sink.add(found);
                    }
                }
            }
        }
    }
    private static final Set<String> VERSION_KEYS=new HashSet<String>(Arrays.asList("version","ver","release","build","firmware","버전","릴리스","빌드","펌웨어"));
    /** 값 바로 앞 단어(구분자 =·: 허용)가 버전 표기 키인지 */
    private static boolean versionKey(String s,int a,WorkLimit work){
        // 키와 값 사이 구분자·정렬 공백("OS Version:               6.18…")은 같은 행 안에서 64자까지 건너뛴다.
        int i=a;while(i>0&&(s.charAt(i-1)==' '||s.charAt(i-1)=='\t'||s.charAt(i-1)=='='||s.charAt(i-1)==':')&&a-i<64){work.spend(1);i--;}
        if(i==a)return false;
        // 여러 단어 키("Server version number:")는 같은 행의 앞 단어 3개 안에 버전 표기 키가 있으면 버전이다.
        for(int words=0;words<3&&i>0;words++){
            int end=i;while(i>0&&end-i<32&&Character.isLetter(s.charAt(i-1))){work.spend(1);i--;}
            if(end==i)return false;
            if(VERSION_KEYS.contains(s.substring(i,end).toLowerCase(Locale.ROOT)))return true;
            if(i==0||s.charAt(i-1)!=' ')return false;i--;
        }
        return false;
    }
    /**
     * 부분 마스킹 IPv6: 가림 문자를 0으로 바꾼 주소가 유효하고 원문 16진 숫자가 남아 있을 때만 통과한다.
     * 전부 가려진 값은 이미 보호된 값이므로 후보가 아니다.
     */
    private static ValidatorResult partialIpv6(String value){
        boolean raw=false;for(int i=0;i<value.length();i++)if(BuiltinFormats.hex(value.charAt(i)))raw=true;
        if(!raw)return ValidatorResult.FAILED;
        return Validators.forType(PrivacyType.IPV6,value.replace('*','0'));
    }
    private static boolean firstChar(String id,char c){
        switch(id){
            case "PHONE_LANDLINE":return digit(c)||c=='(';
            case "RRN_KR":case "FOREIGN_REG_KR":case "BUSINESS_REG_KR":case "CORPORATE_REG_KR":case "CARD_PAN":case "PHONE_MOBILE":case "DRIVER_LICENSE":case "IPV4":return digit(c);
            case "PHONE_INTL":return c=='+';
            case "IPV6":return hex(c)||c==':'||c=='*';
            case "MAC":return hex(c);
            case "IBAN":case "URI_USERINFO":return alpha(c);
            case "VIN":return alnum(c);
            case "EMAIL":return emailChar(c);
            case "JWT":return c=='e';
            case "JDBC_URL":return c=='j'||c=='J';
            case "BEARER_TOKEN":case "BASIC_AUTH":return c=='b'||c=='B';
            case "FILE_PATH":return alpha(c)||c=='/'||c=='\\';
            default:return false;
        }
    }
    private static boolean startPossible(String id, String text, int at) {
        char c = text.charAt(at), prev = at == 0 ? 0 : text.charAt(at - 1);
        switch (id) {
            case "RRN_KR": case "FOREIGN_REG_KR": case "BUSINESS_REG_KR": case "CORPORATE_REG_KR":
            case "PHONE_LANDLINE": return (digit(c) || c == '(') && !digit(prev);
            case "CARD_PAN": case "PHONE_MOBILE": case "DRIVER_LICENSE":
            case "VEHICLE_PLATE": return digit(c) && !digit(prev);
            case "PHONE_INTL": return c == '+' && !digit(prev);
            case "IPV4": return digit(c) && !digit(prev) && prev != '.';
            case "IPV6": return (hex(c) || c == ':' || c == '*') && !alnum(prev) && prev != ':' && prev != '*';
            case "MAC": return hex(c) && !hex(prev);
            case "IBAN": return alpha(c) && !alnum(prev);
            case "VIN": return alnum(c) && !alnum(prev);
            case "EMAIL": return emailChar(c) && !emailChar(prev);
            case "JWT": return c == 'e' && text.startsWith("eyJ", at);
            case "JDBC_URL": return (c == 'j' || c == 'J') && text.regionMatches(true, at, "jdbc:", 0, 5);
            case "BEARER_TOKEN": return (c == 'b' || c == 'B') && text.regionMatches(true, at, "Bearer", 0, 6);
            case "BASIC_AUTH": return (c == 'b' || c == 'B') && text.regionMatches(true, at, "Basic", 0, 5);
            // URL 안의 경로("https://host/a/b")·이중 슬래시 뒤·압축 항목 표기("app.jar!/a/b") 뒤는 파일 경로 시작이 아니다. UNC 경로는 "\\서버\공유"로 시작한다.
            case "FILE_PATH": return (alpha(c) || c == '/' || c == '\\' && text.startsWith("\\\\", at) && prev != '\\') && !alnum(prev) && prev != '/' && prev != '!';
            case "URI_USERINFO": return alpha(c) && !alpha(prev);
            default: return true;
        }
    }
    private static boolean digit(char c) { return c >= '0' && c <= '9'; }
    private static boolean alpha(char c) { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'; }
    private static boolean alnum(char c) { return alpha(c) || digit(c); }
    private static boolean hex(char c) { return digit(c) || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f'; }
    private static boolean emailChar(char c) { return alnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'; }
}
