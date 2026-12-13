package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.text.AddressFacts;
import io.javaprivacykit.internal.text.PhoneFacts;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.*;
import java.util.*;

/** 명시 필드 별칭의 불변 색인. 모호한 별칭은 자동 확정하지 않는다. */
public final class RoleDictionary {
    private final Map<String, Set<PrivacyType>> roles;
    public RoleDictionary(Map<String, PrivacyType> extra) {
        Map<String, Set<PrivacyType>> m=new HashMap<String,Set<PrivacyType>>();
        for(TypeInfo t:TypeCatalog.builtIn().all()) {
            if(t.detectionMethod()==DetectionMethod.EXPLICIT) continue;
            put(m,t.type().id(),t.type()); put(m,t.nameKo(),t.type()); put(m,t.nameEn(),t.type());
        }
        aliases(m,PrivacyType.PASSWORD,"password","passwd","pwd","passphrase","passcode","비밀번호","암호",
            "newPassword","oldPassword","currentPassword","confirmPassword","tempPassword","temporaryPassword","initialPassword","userPassword","loginPassword","accountPassword","adminPassword","새비밀번호","기존비밀번호","임시비밀번호",
            // 명시 한글 인증 역할(M43): 외래어·약어·업무 수식 형태
            "패스워드","비번","로그인비밀번호","접속비밀번호","계정비밀번호","사용자비밀번호","관리자비밀번호","초기비밀번호","변경비밀번호","현재비밀번호","비밀번호확인","로그인암호","접속암호");
        aliases(m,PrivacyType.OTP,"인증번호","일회용비밀번호","otp코드");aliases(m,PrivacyType.PIN,"카드비밀번호","핀번호");aliases(m,PrivacyType.CVV,"보안코드","카드보안코드");
        aliases(m,PrivacyType.API_KEY,"api키","에이피아이키");aliases(m,PrivacyType.SERVICE_TOKEN,"액세스토큰","접근토큰","액세스키","시크릿키","비밀키","토큰",
            // 명시 서비스 토큰 키(M38): 접두어 없는 역사적 형식(구 GitHub 40자 16진 등)은 명시 키 문맥으로만 보호한다.
            "token","authToken","apiToken","githubToken","gitlabToken","slackToken","npmToken","personalAccessToken","privateToken");aliases(m,PrivacyType.REFRESH_TOKEN,"리프레시토큰","갱신토큰");aliases(m,PrivacyType.SESSION_ID,"세션아이디","세션id");aliases(m,PrivacyType.CLIENT_SECRET,"클라이언트시크릿","클라이언트비밀");
        aliases(m,PrivacyType.CI,"ci","connectingInfo","connectingInformation","연계정보");aliases(m,PrivacyType.DI,"di","duplicationInfo","duplicationInformation","중복가입확인정보");
        // 일반 이름·주소·전화·IP 키는 가상 역할이며 값 형식으로 실제 유형을 정한다(resolve).
        aliases(m,PHONE,"phone","tel","telephone","전화번호");
        aliases(m,PrivacyType.PHONE_MOBILE,"mobile","휴대폰","휴대전화");
        aliases(m,PrivacyType.EMAIL,"email","emailAddress","메일","이메일");
        aliases(m,NAME,"name","fullName","customerName","recipient","sender","성명","이름","고객명","수신자","보낸이","받는이");
        aliases(m,ADDRESS,"address","주소");
        aliases(m,PrivacyType.ADDRESS_ROAD,"도로명주소","roadAddress");
        aliases(m,PrivacyType.ADDRESS_LOT,"지번주소","jibunAddress","lotAddress");
        aliases(m,PrivacyType.ADDRESS_INTL,"internationalAddress");
        aliases(m,PrivacyType.DISEASE,"diagnosis","질환","질병");
        aliases(m,PrivacyType.DIAGNOSIS_CODE,"diagnosisCode","진단코드");
        aliases(m,PrivacyType.DOB,"birthDate","dateOfBirth","생년월일");
        aliases(m,PrivacyType.RRN_KR,"rrn","ssnKr","주민번호","주민등록번호");
        aliases(m,PrivacyType.BANK_ACCOUNT,"accountNumber","accountNo","계좌","계좌번호","bankAccount","fromAccount","toAccount","sourceAccount","targetAccount","depositAccount","withdrawalAccount","출금계좌","입금계좌","환불계좌","settlementAccount","payoutAccount","refundAccount","정산계좌");
        aliases(m,PrivacyType.BUSINESS_REG_KR,"businessNo","businessNumber","businessRegNo","businessRegistrationNumber","bizNo","사업자번호","사업자등록번호");
        aliases(m,PrivacyType.CORPORATE_REG_KR,"corporateNo","corporateNumber","corporateRegNo","법인번호","법인등록번호");
        aliases(m,PrivacyType.CARD_PAN,"cardNumber","cardNo","pan","카드번호");
        aliases(m,PrivacyType.AUTH_HEADER,"authorization","proxyAuthorization");
        aliases(m,PrivacyType.COOKIE,"cookie","setCookie");
        aliases(m,PrivacyType.DB_CREDENTIAL,"dbPassword","spring.datasource.password","jdbc.password","database.password","dbCredential","dbCredentials","database.credentials","databaseCredential","dbPass","dbPwd","datasource.password");
        aliases(m,PrivacyType.API_KEY,"apiKey","x-api-key"); aliases(m,PrivacyType.CLIENT_SECRET,"clientSecret");
        aliases(m,PrivacyType.SESSION_ID,"sessionId","JSESSIONID");aliases(m,PrivacyType.REFRESH_TOKEN,"refreshToken");
        aliases(m,PrivacyType.RESET_TOKEN,"resetToken","passwordResetToken");aliases(m,PrivacyType.SERVICE_TOKEN,"accessToken","accessKey","secretAccessKey","serviceToken");
        aliases(m,PrivacyType.JWT,"jwt","jwtToken");aliases(m,PrivacyType.PEM_PRIVATE_KEY,"privateKey","개인키");
        aliases(m,PrivacyType.PASSPORT,"passportNo","passportNumber","여권번호");
        // 카드 인증값·유효기간·일회용 인증값(독립 감사 역할 목록과 같은 키 포함)
        aliases(m,PrivacyType.CVV,"cvv","cvc","cvv2","cvc2","securityCode","cardSecurityCode");aliases(m,PrivacyType.PIN,"pin","cardPin");
        aliases(m,PrivacyType.CARD_EXPIRY,"expiry","expiryDate","expirationDate","cardExpiry","expDate","유효기간","만료일");
        aliases(m,PrivacyType.OTP,"otp","oneTimePassword","일회용비밀번호");
        // 회원·고객 식별자
        aliases(m,PrivacyType.MEMBER_ID,"userId","loginId","memberId","memberNo","회원번호","회원아이디");
        aliases(m,PrivacyType.CUSTOMER_ID,"customerId","customerNo","고객번호");
        aliases(m,PrivacyType.BEARER_TOKEN,"bearerToken");aliases(m,PrivacyType.BASIC_AUTH,"basicAuth");
        aliases(m,PrivacyType.of("DISABILITY"),"장애등급","장애정도","장애유형","disabilityGrade","disabilityLevel","disabilityType");
        // 개인 금융·신용 필드(구조화 로그·JSON 키)
        aliases(m,PrivacyType.INCOME,"income","annualIncome","monthlyIncome","yearlyIncome","연소득","월소득","소득");
        aliases(m,PrivacyType.SALARY,"salary","annualSalary","monthlySalary","baseSalary","연봉","급여","월급");
        aliases(m,PrivacyType.CREDIT_SCORE,"creditScore","신용점수");
        aliases(m,PrivacyType.LOAN_AMOUNT,"loanAmount","대출금액","대출액");
        aliases(m,PrivacyType.DELINQUENCY,"overdueAmount","delinquentAmount","delinquencyAmount","연체금액","연체액");
        aliases(m,PrivacyType.DEBT,"debtAmount","totalDebt","debt","부채","부채금액","채무액");
        aliases(m,PrivacyType.BALANCE,"balance","accountBalance","availableBalance","잔액","잔고","예금잔액","계좌잔액","통장잔액","depositBalance","savingsBalance");
        // 국내 업무 관계·직무·민감 가입 필드(M72): 카탈로그 표시명(가족·배우자·부양가족 정보 등)과 다른 실제 업무 키
        aliases(m,PrivacyType.FAMILY_INFO,"가족관계","가족사항","가족정보","부양가족","배우자","familyRelation","familyRelationship","familyInfo","spouse","dependents");
        aliases(m,PrivacyType.LEGAL_GUARDIAN,"법정대리인","법정대리인명","후견인","legalGuardian","legalRepresentative","guardian");
        aliases(m,PrivacyType.JOB_POSITION,"직급","직위","직책","jobTitle","jobPosition","jobGrade");
        aliases(m,PrivacyType.BELIEF,"신념","사상","belief","beliefs");
        aliases(m,PrivacyType.PARTY_MEMBERSHIP,"정당","소속정당","정당가입","정당가입여부","당적","partyMembership","politicalParty");
        aliases(m,PrivacyType.UNION_MEMBERSHIP,"노조","노조가입","노조가입여부","노동조합","노동조합가입","노동조합가입여부","조합원여부","unionMembership","laborUnion","tradeUnion");
        aliases(m,ACCOUNT,"account");
        aliases(m,IP,"ip","ipAddress","clientIp","remoteIp","remoteAddr","sourceIp","srcIp");
        aliases(m,PrivacyType.VEHICLE_PLATE,"plateNumber","licensePlate","차량번호","차번");
        // 위치 좌표·국제 금융 기관 코드의 업무 표기(카탈로그 ID와 다른 일반 명칭)
        aliases(m,PrivacyType.GPS,"coordinates","coordinate","coords","latLng","latLon","geoCoordinates","gpsCoordinates","좌표","위치좌표");
        aliases(m,PrivacyType.SWIFT_BIC,"swift","swiftCode","bic","bicCode","swiftBicCode");
        for(Map.Entry<String,PrivacyType> e:extra.entrySet()) put(m,e.getKey(),e.getValue());
        Map<String,Set<PrivacyType>> copy=new HashMap<String,Set<PrivacyType>>();
        for(Map.Entry<String,Set<PrivacyType>> e:m.entrySet()) copy.put(e.getKey(),Collections.unmodifiableSet(new LinkedHashSet<PrivacyType>(e.getValue())));
        roles=Collections.unmodifiableMap(copy);
    }
    /** 가상 역할: 일반 이름·주소·전화·IP 키. 공개 유형이 아니며 값 형식으로 실제 유형을 정한다. */
    public static final PrivacyType NAME=PrivacyType.of("NAME"),ADDRESS=PrivacyType.of("ADDRESS"),PHONE=PrivacyType.of("PHONE"),IP=PrivacyType.of("IP"),ACCOUNT=PrivacyType.of("ACCOUNT");
    private static final Map<PrivacyType,Set<PrivacyType>> VIRTUAL;
    static{Map<PrivacyType,Set<PrivacyType>> v=new HashMap<PrivacyType,Set<PrivacyType>>();
        v.put(NAME,set(PrivacyType.NAME_KR,PrivacyType.NAME_INTL));v.put(ADDRESS,set(PrivacyType.ADDRESS_ROAD,PrivacyType.ADDRESS_LOT,PrivacyType.ADDRESS_INTL));
        v.put(PHONE,set(PrivacyType.PHONE_MOBILE,PrivacyType.PHONE_LANDLINE,PrivacyType.PHONE_INTL));v.put(IP,set(PrivacyType.IPV4,PrivacyType.IPV6));v.put(ACCOUNT,set(PrivacyType.BANK_ACCOUNT));
        VIRTUAL=Collections.unmodifiableMap(v);}
    private static Set<PrivacyType> set(PrivacyType... t){return Collections.unmodifiableSet(new LinkedHashSet<PrivacyType>(Arrays.asList(t)));}
    /** 가상 역할을 가능한 실제 유형으로 펼친 집합(설명·추천용) */
    public static Set<PrivacyType> concrete(Set<PrivacyType> types){Set<PrivacyType> out=new LinkedHashSet<PrivacyType>();for(PrivacyType t:types){Set<PrivacyType> v=VIRTUAL.get(t);if(v==null)out.add(t);else out.addAll(v);}return out;}
    /**
     * 선언 역할과 값으로 실제 유형을 정한다. 이름: 한글 포함 여부, 주소: 국내 주소 문법(없으면 국제), 전화: 번호 형식(해석 불가면 휴대전화),
     * IP: 콜론 포함 여부, 계좌: 숫자 값만(아니면 null). 그 밖의 유형은 그대로다.
     */
    static PrivacyType resolve(PrivacyType declared,String value,WorkLimit work){
        if(declared.equals(NAME)){for(int i=0;i<value.length();i++){work.spend(1);if(SyntaxChars.hangul(value.charAt(i)))return PrivacyType.NAME_KR;}return PrivacyType.NAME_INTL;}
        if(declared.equals(ADDRESS)){
            // 검증된 네트워크 주소는 독립 IP 탐지기에 맡겨 우편 주소 정책과 경쟁하지 않는다.
            String token=value.trim();
            if(token.endsWith("."))token=token.substring(0,token.length()-1);
            if(Validators.ipv4(token)||Validators.ipv6(token))return null;
            AddressFacts.Span a=AddressFacts.entire(value,work);
            if(a!=null)return a.type;
            // 우편 주소 구문이 없고 첫 값이 검증된 전자 주소라면 독립 탐지기의 정확한 범위를 유지한다.
            int end=0;
            while(end<token.length()&&!Character.isWhitespace(token.charAt(end))&&token.charAt(end)!=','){work.spend(1);end++;}
            String first=token.substring(0,end);
            boolean email=first.indexOf('@')>0;
            if(email&&end<=255||!email&&end<=48){
                // 부분 마스킹 후 재검사에서도 같은 형식 경계를 사용한다.
                StringBuilder shape=new StringBuilder(first);
                for(int i=0;i<end;i++)if(io.javaprivacykit.internal.rule.ProtectionMarks.mask(shape.charAt(i)))shape.setCharAt(i,email?'x':'1');
                String candidate=shape.toString();
                if(!email){
                    if(Validators.ipv4(candidate)||Validators.ipv6(candidate))return null;
                }else{
                    BuiltinFormats.Span mail=BuiltinFormats.at("EMAIL",candidate,0,work);
                    if(mail!=null&&mail.end==end&&Validators.forType(PrivacyType.EMAIL,candidate)==io.javaprivacykit.validation.ValidatorResult.PASSED)return null;
                }
            }
            return PrivacyType.ADDRESS_INTL;}
        if(declared.equals(PHONE)||declared.equals(PrivacyType.PHONE_MOBILE)||declared.equals(PrivacyType.PHONE_LANDLINE)){PhoneFacts.Span p=PhoneFacts.parse(value);if(p!=null&&(declared.equals(PHONE)||!p.type.equals(PrivacyType.PHONE_INTL)))return p.type;return declared.equals(PHONE)?PrivacyType.PHONE_MOBILE:declared;}
        if(declared.equals(IP))return value.indexOf(':')>=0?PrivacyType.IPV6:PrivacyType.IPV4;
        // 일반 account 키는 숫자(하이픈 허용) 8~16자리 값일 때만 계좌번호다("account=admin"은 대상 아님 → null).
        if(declared.equals(ACCOUNT)){int digits=0;for(int i=0;i<value.length();i++){work.spend(1);char c=value.charAt(i);if(SyntaxChars.digit(c))digits++;else if(c!='-')return null;}return digits>=8&&digits<=16?PrivacyType.BANK_ACCOUNT:null;}
        return declared;
    }
    private static final class Shared {static final RoleDictionary INSTANCE=new RoleDictionary(Collections.<String,PrivacyType>emptyMap());}
    // 필드 파서가 이미 정규화한 키를 다시 분해하거나 정규화하지 않는다.
    static boolean coordinateKey(String normalized){
        Set<PrivacyType> types=Shared.INSTANCE.roles.get(normalized);
        return types!=null&&types.contains(PrivacyType.GPS);
    }
    public static Set<PrivacyType> known(String key){return Shared.INSTANCE.lookup(key);}
    /** 내장 키 사전에 정확히 등록된 키인지(한정어 변형 추론 제외): 사용자 fieldKey 규칙의 적용 제외 판정에 쓴다. */
    public static boolean builtInKey(String key){return Shared.INSTANCE.roles.containsKey(normalize(key));}
    public static Map<String,Set<PrivacyType>> builtInAliases(){return Shared.INSTANCE.roles;}
    private static void aliases(Map<String,Set<PrivacyType>> m,PrivacyType t,String... keys){for(String k:keys)put(m,k,t);}
    private static void put(Map<String,Set<PrivacyType>> m,String k,PrivacyType t){
        String key=normalize(k); if(key.isEmpty() || key.equals("id") || key.equals("code") || key.equals("key"))return;
        Set<PrivacyType> values=m.get(key); if(values==null){values=new LinkedHashSet<PrivacyType>();m.put(key,values);} values.add(t);
    }
    /** 역할 키 정규화: 전각 영숫자를 ASCII로 바꾸고 영숫자만 소문자로 남긴다(구분자·공백·밑줄 무시). */
    public static String normalize(String key){if(!java.text.Normalizer.isNormalized(key,java.text.Normalizer.Form.NFC))key=java.text.Normalizer.normalize(key,java.text.Normalizer.Form.NFC);/* 분해형 한글 키(M34)도 같은 역할 키로 본다 */StringBuilder b=new StringBuilder();for(int i=0;i<key.length();){int cp=key.codePointAt(i);i+=Character.charCount(cp);if(cp>=0xFF01&&cp<=0xFF5E)cp-=0xFEE0;if(Character.isLetterOrDigit(cp))b.appendCodePoint(Character.toLowerCase(cp));}return b.toString();}
    public Set<PrivacyType> lookup(String key){
        Set<PrivacyType> found=roles.get(normalize(key));if(found!=null)return found;
        found=qualified(key);if(!found.isEmpty())return found;
        found=koreanCredential(key);if(!found.isEmpty())return found;
        int split=key.lastIndexOf('.');if(split<0)return Collections.emptySet();
        String path=normalize(key.substring(0,split)),leaf=normalize(key.substring(split+1));
        if ((leaf.equals("password")||leaf.equals("passwd")||leaf.equals("pwd")) && (path.contains("datasource")||path.contains("database")||path.contains("jdbc")||path.endsWith("db"))) return Collections.singleton(PrivacyType.DB_CREDENTIAL);
        if (leaf.equals("password")||leaf.equals("passwd")||leaf.equals("pwd")||leaf.equals("apikey")||leaf.equals("clientsecret")) { found=roles.get(leaf);if(found!=null)return found; }
        // 네임스페이스 아래 인증 역할: 마지막 두 구간("database.credentials") 또는 인증 유형만 가리키는 마지막 구간("app.dbcredential")
        int prev=key.lastIndexOf('.',split-1);
        found=roles.get(normalize(key.substring(prev+1)));if(found!=null)return found;
        // 범용 낱말 "token"만인 마지막 구간("parser.token")은 구문 토큰 등 업무 용어와 겹치므로 일반화하지 않는다.
        // 정확한 "token" 키와 "auth.token"·"api.token" 같은 인증 한정 복합 키는 앞 단계에서 이미 인증 역할로 정해진다.
        found=leaf.equals("token")?null:roles.get(leaf);
        if(found!=null){boolean auth=true;for(PrivacyType t:found)auth&=MandatoryProtection.authentication(t);if(auth)return found;}
        return Collections.emptySet();
    }
    /** 한국어 인증 역할 접미 명사(M43): 업무 수식어 + 비밀번호·패스워드·비번·암호 복합 키("계정암호", "인증서비밀번호") */
    private static final String[] KO_CREDENTIAL_SUFFIXES={"비밀번호","패스워드","비번","암호"};
    /**
     * 한글 복합 키가 인증 역할 명사로 끝나면 그 인증 역할이다(M43). 정확히 등록된 복합 키(카드비밀번호 → PIN 등)는 앞 단계에서 먼저 정해지므로
     * 여기서는 등록되지 않은 업무 수식어 형태만 다룬다. 수식어도 한글이어야 하며("계정암호"), 접미가 다른 낱말의 일부인 경우("암호화")는 끝 일치가 아니다.
     */
    private Set<PrivacyType> koreanCredential(String key){
        String k=normalize(key);
        for(int i=0;i<k.length();i++)if(!SyntaxChars.hangul(k.charAt(i)))return Collections.emptySet();
        for(String suffix:KO_CREDENTIAL_SUFFIXES)if(k.length()>suffix.length()&&k.endsWith(suffix)){Set<PrivacyType> f=roles.get(suffix);if(f!=null)return f;}
        return Collections.emptySet();
    }
    /** 인증 값 한정어(M36): 인증 역할 명사 뒤 "Value/Data/String/Text" 등은 같은 비밀 값을 가리킨다(password_value, tokenValue). */
    private static final Set<String> SECRET_QUALIFIERS=new HashSet<String>(Arrays.asList("value","val","data","info","string","str","text","plain","plaintext","raw","input"));
    /** 식별자 표기 한정어: 역할 명사 뒤 "No/Number/Code"는 같은 식별값을 가리킨다(pinCode, medicalRecordNo). */
    private static final Set<String> ID_QUALIFIERS=new HashSet<String>(Arrays.asList("no","num","number","nbr","code","cd"));
    /** 금액 한정어: 금액·점수 역할 명사 뒤 "Amount/Value"는 같은 금액 값이다(depositAmount, paymentAmount). */
    private static final Set<String> AMOUNT_QUALIFIERS=new HashSet<String>(Arrays.asList("amount","amt","value","val","sum","total"));
    /** 내용 한정어: 민감 정보 명사 뒤 "Info/Data/Detail"은 같은 정보 내용이다(defaultInfo). */
    private static final Set<String> INFO_QUALIFIERS=new HashSet<String>(Arrays.asList("info","information","data","detail","details","record","records"));
    /**
     * 업무 별칭의 한정어 변형(구조 규칙): 키를 낱말(camelCase·_·-·공백)로 나눠 마지막 낱말이 한정어이면 앞 명사구의 역할을 쓴다.
     * 한정어 종류와 역할 종류가 맞을 때만 인정한다(식별자 한정어는 금액 역할 제외, 금액 한정어는 금액·점수 역할만, 내용 한정어는 금액 역할 제외).
     * 한정어 없이 식별자 접미("Id")만 생략한 필수 보호 역할("biometric" → biometricId)도 인정한다. 모호한 일반 명사는 확정하지 않는다.
     */
    private Set<PrivacyType> qualified(String key){
        int end=key.length();while(end>0&&!Character.isLetterOrDigit(key.charAt(end-1)))end--;
        if(end==0)return Collections.emptySet();
        // 마지막 낱말의 시작: 영문자가 아닌 구분자 또는 camelCase 경계(소문자 뒤 대문자)
        int start=end-1;while(start>0&&Character.isLetter(key.charAt(start-1))&&!(Character.isUpperCase(key.charAt(start))&&Character.isLowerCase(key.charAt(start-1))))start--;
        // 한정어도 전각 영문(ｖａｌｕｅ)을 ASCII 소문자로 정규화해 비교한다(M36).
        String last=normalize(key.substring(start,end)),stem=normalize(key.substring(0,start));
        Set<PrivacyType> out=new LinkedHashSet<PrivacyType>();
        if(start>0&&stem.length()>=2){
            boolean id=ID_QUALIFIERS.contains(last),amount=AMOUNT_QUALIFIERS.contains(last),info=INFO_QUALIFIERS.contains(last);
            // 인증 역할 + 값 한정어: 역할이 모두 인증 유형일 때만 인정한다(금액·식별자 역할과 섞이지 않음).
            if(SECRET_QUALIFIERS.contains(last)){Set<PrivacyType> f=roles.get(stem);if(f!=null){boolean auth=true;for(PrivacyType t:f)auth&=MandatoryProtection.authentication(t);if(auth)return f;}}
            if(id||amount||info){
                for(String candidate:id?new String[]{stem,stem+"id",stem+"number",stem+"no"}:new String[]{stem}){
                    Set<PrivacyType> f=roles.get(candidate);if(f==null)continue;
                    for(PrivacyType t:f){boolean money=ValueBoundary.NUMERIC_FIELDS.contains(t.id());if(amount?money:!money)out.add(t);}
                    if(!out.isEmpty())break;
                }
            }
        }
        if(out.isEmpty()&&start==0){Set<PrivacyType> f=roles.get(normalize(key)+"id");if(f!=null)for(PrivacyType t:f)if(MandatoryProtection.appliesTo(t))out.add(t);}
        return out.isEmpty()?Collections.<PrivacyType>emptySet():Collections.unmodifiableSet(out);
    }

    private static final java.util.Set<String> SYSTEM_QUALIFIERS = new java.util.HashSet<String>(java.util.Arrays.asList(
            "server", "version", "os", "host", "hostname", "machine", "node", "cluster", "service", "app", "application",
            "product", "vendor", "vm", "jvm", "java", "runtime", "file", "path", "class", "method", "thread", "logger",
            "package", "module", "bean", "database", "db", "schema", "table", "column", "index", "queue", "topic",
            "bucket", "region", "zone", "device", "model", "browser", "platform", "kernel", "distribution", "image",
            "container", "pod", "namespace", "project", "build", "branch", "artifact", "component", "plugin", "driver",
            "protocol", "codec", "cipher", "algorithm", "encoding", "charset", "locale", "timezone", "domain", "realm",
            "role", "engine", "connector", "instance", "process", "program", "library", "system"));

    /** 일반 name 키 바로 앞 단어가 시스템 진단 한정어인지("OS Name", "Server version name") */
    static boolean systemName(String s, int keyStart, String normalizedKey) {
        if (!"name".equals(normalizedKey)) {
            return false;
        }
        int e = keyStart;
        if (e == 0 || s.charAt(e - 1) != ' ') {
            return false;
        }
        e--;
        int b = e;
        while (b > 0 && Character.isLetter(s.charAt(b - 1)) && e - b < 32) {
            b--;
        }
        return b < e && SYSTEM_QUALIFIERS.contains(s.substring(b, e).toLowerCase(java.util.Locale.ROOT));
    }

}
