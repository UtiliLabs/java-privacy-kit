package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.KeyVault;
import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.*;

/** 최초 후보를 참조하지 않는 원문 값 중심 감사. 현재 명시 비밀 필드와 보호 좌표를 확인한다. */
public final class IndependentAudit {
    private static final Map<String,PrivacyType> SECRETS;
    static {Map<String,PrivacyType> s=new HashMap<String,PrivacyType>();
        add(s,PrivacyType.PASSWORD,"password","passwd","pwd","passphrase","passcode","비밀번호","암호","newpassword","oldpassword","currentpassword","confirmpassword","temppassword","temporarypassword","initialpassword","userpassword","loginpassword","accountpassword","adminpassword","새비밀번호","기존비밀번호","임시비밀번호","패스워드","비번","로그인비밀번호","접속비밀번호","계정비밀번호","사용자비밀번호","관리자비밀번호","초기비밀번호","변경비밀번호","현재비밀번호","비밀번호확인","로그인암호","접속암호");add(s,PrivacyType.CLIENT_SECRET,"clientsecret","클라이언트시크릿","클라이언트비밀");
        // 감사 전용 한글 인증 키(M43, 탐지 사전과 독립 목록)
        add(s,PrivacyType.OTP,"인증번호","otp코드");add(s,PrivacyType.PIN,"카드비밀번호","핀번호");add(s,PrivacyType.CVV,"보안코드","카드보안코드");add(s,PrivacyType.API_KEY,"api키","에이피아이키");
        add(s,PrivacyType.SERVICE_TOKEN,"액세스토큰","접근토큰","액세스키","시크릿키","비밀키","토큰","token","authtoken","apitoken","githubtoken","gitlabtoken","slacktoken","npmtoken","personalaccesstoken","privatetoken");add(s,PrivacyType.REFRESH_TOKEN,"리프레시토큰");add(s,PrivacyType.SESSION_ID,"세션아이디");
        add(s,PrivacyType.API_KEY,"apikey","xapikey");add(s,PrivacyType.DB_CREDENTIAL,"dbpassword","springdatasourcepassword","jdbcpassword","databasepassword","dbcredential","dbcredentials","databasecredential","databasecredentials","dbpass","dbpwd","datasourcepassword");
        add(s,PrivacyType.AUTH_HEADER,"authorization","proxyauthorization");add(s,PrivacyType.COOKIE,"cookie","setcookie");add(s,PrivacyType.OTP,"otp","일회용비밀번호");
        add(s,PrivacyType.CVV,"cvv","cvc","cvv2","cvc2","securitycode","cardsecuritycode");add(s,PrivacyType.PIN,"pin","cardpin");add(s,PrivacyType.OTP,"onetimepassword");
        add(s,PrivacyType.SESSION_ID,"sessionid","jsessionid","세션id");add(s,PrivacyType.REFRESH_TOKEN,"refreshtoken","갱신토큰");
        add(s,PrivacyType.RESET_TOKEN,"resettoken","passwordresettoken");add(s,PrivacyType.SERVICE_TOKEN,"servicetoken","accesstoken","accesskey","secretaccesskey");
        add(s,PrivacyType.JWT,"jwt","jwttoken");add(s,PrivacyType.BEARER_TOKEN,"bearertoken");add(s,PrivacyType.BASIC_AUTH,"basicauth");
        add(s,PrivacyType.PEM_PRIVATE_KEY,"privatekey","pemprivatekey","개인키");add(s,PrivacyType.SSH_PRIVATE_KEY,"sshprivatekey");
        add(s,PrivacyType.CARD_PAN,"cardnumber","cardno","pan","카드번호");
        add(s,PrivacyType.BANK_ACCOUNT,"accountno","accountnumber","bankaccount","계좌번호","계좌");
        add(s,PrivacyType.CI,"ci","connectinginfo","연계정보");add(s,PrivacyType.DI,"di","duplicationinfo","중복가입확인정보");
        add(s,PrivacyType.PASSPORT,"passport","passportno","passportnumber","여권번호");add(s,PrivacyType.RRN_KR,"rrn","주민번호","주민등록번호");
        add(s,PrivacyType.FOREIGN_REG_KR,"foreignregkr","외국인등록번호");add(s,PrivacyType.DRIVER_LICENSE,"driverlicense","운전면허번호");
        SECRETS=Collections.unmodifiableMap(s);}
    private static void add(Map<String,PrivacyType> m,PrivacyType type,String... keys){for(String k:keys)m.put(k,type);}
    public List<Candidate> obligations(SourceText input,WorkLimit limit,int maxCandidates){
        CandidateSink sink=new CandidateSink(input,limit,maxCandidates);
        rawObligations(input,sink,limit);
        // 별도 원문 감사도 지원 인코딩을 열어 최초 탐지의 누락을 확인한다.
        DecodedAudit.collect(input,sink,limit,maxCandidates,this);
        return sink.snapshot();
    }
    void rawObligations(SourceText input,CandidateSink sink,WorkLimit limit){
        String s=input.view();
        // 같은 행의 행 끝·인용 상태를 키마다 다시 훑지 않도록 요청 단위 증분 행 커서를 쓴다(FQA-05).
        LineScan lines=new LineScan(s);
        RawIdentityAudit.collect(input,sink,limit);
        RawIdentityAudit.formats(input,sink,limit);
        // URI 사용자 정보(scheme://user:secret@host): 내장 URI 문법으로 원문 위치를 다시 열거한다.
        for(int i=0;i<s.length();i++){limit.spend(1);if(!SyntaxChars.letter(s.charAt(i))||i>0&&SyntaxChars.alnum(s.charAt(i-1)))continue;
            BuiltinFormats.Span u=BuiltinFormats.at("URI_USERINFO",s,i,limit);if(u!=null&&u.end>u.start){addObligation(input,sink,u.start,u.end,PrivacyType.URI_USERINFO);i=u.end;}}
        RawCardAudit.collect(input,sink,limit);
        // 개인 연계 민감정보 자연어 관계(M73): 중립 문장 모델만 공유하고 탐지 후보는 참조하지 않는다. 구조화 입력은 스칼라 값 안의 문장만 본다.
        java.util.List<StructuredFields.Value> sensitiveScalars=StructuredFields.format(input)==io.javaprivacykit.protection.InputFormat.TEXT?null:StructuredFields.read(input,limit);
        for(SensitiveClauses.Span v:SensitiveClauses.scan(s,limit)){
            if(sensitiveScalars!=null){boolean inside=false;int a=input.start(v.start),b=input.end(v.end);for(StructuredFields.Value f:sensitiveScalars){limit.spend(1);if(f.start<=a&&b<=f.end){inside=true;break;}}if(!inside)continue;}
            addObligation(input,sink,v.start,v.end,v.type);}
        for(int i=0;i<s.length();i++){
            limit.spend(1);if(!SyntaxChars.letter(s.charAt(i)))continue;
            int end=ServiceTokenFacts.end(s,i,limit);if(end>i){addObligation(input,sink,i,end,PrivacyType.SERVICE_TOKEN);i=end-1;}
        }
        if (StructuredFields.format(input)!=io.javaprivacykit.protection.InputFormat.TEXT) {
            java.util.List<StructuredFields.Value> structured=StructuredFields.read(input,limit);
            // 공개 인증서뿐인 값(YAML block 본문 행 묶음 포함)은 보호 의무가 아니다(탐지와 같은 중립 사실, M46).
            java.util.Set<StructuredFields.Value> publicCertificates=PemFacts.publicCertificates(input.original(),structured,limit);
            for (StructuredFields.Value v:structured) {
                limit.spend(1);
                // 머리글·키의 퍼센트 인코딩(pass%77ord)도 역할 판정 전에 푼다(탐지와 같은 규칙).
                PrivacyType type=role(HttpRequestFacts.decodeKey(v.key));
                if(type==null||!requiresFull(type)||type.equals(PrivacyType.CERTIFICATE)&&publicCertificates.contains(v))continue;
                int start=type.equals(PrivacyType.AUTH_HEADER)?schemeEnd(input.original(),v.start,v.end):v.start;
                String value=input.original().substring(start,v.end);
                // 따옴표 없는 null은 JSON·YAML에서만 null 값이다(탐지와 같은 규칙).
                boolean typedNull=StructuredFields.format(input)==io.javaprivacykit.protection.InputFormat.JSON||StructuredFields.format(input)==io.javaprivacykit.protection.InputFormat.YAML;
                if(value.trim().isEmpty()||(!v.quoted&&typedNull&&value.equalsIgnoreCase("null"))||LiteralSyntax.placeholder(value))continue;
                if(alreadyMarked(type,value))continue;
                sink.add(new Candidate(start,v.end,type,type.id()+".field",Candidate.Origin.AUDIT,100,0,ValidatorResult.NOT_APPLICABLE,null,null));
            }
            return;
        }
        List<SqlRegions.Region> sql=input.sqlRegions(limit);
        // 텍스트 안의 JSON·XML 조각은 구조 모델로 말단 값마다 자신·조상 키의 역할 의무를 만든다(중첩 객체 전체를 값으로 보지 않음).
        List<int[]> fragments=new ArrayList<int[]>();
        // 조각의 스칼라 값(요소 본문·문자열) 구간: 그 안의 로그형 key=value도 값 구간을 넘지 않게 일반 텍스트로 감사한다.
        List<int[]> scalars=new ArrayList<int[]>();
        for(EmbeddedStructures.Value v:EmbeddedStructures.scan(s,limit,key->{PrivacyType t=role(key);return t!=null&&requiresFull(t);},fragments,true)){
            scalars.add(new int[]{v.start,v.end});
            PrivacyType type=role(v.key);if(type==null||!requiresFull(type))continue;
            String value=s.substring(v.start,v.end);if(value.trim().isEmpty()||LiteralSyntax.placeholder(value))continue;
            addObligation(input,sink,v.start,v.end,type);
        }
        // 이진 검색(inside·textCap)을 위해 스칼라 구간을 시작 위치 순으로 정렬한다(같은 키의 값이 문서 순서와 다르게 모일 수 있음, M42).
        limit.spend((long)scalars.size()*(1+Integer.SIZE-Integer.numberOfLeadingZeros(Math.max(1,scalars.size()))));
        scalars.sort((x,y)->Integer.compare(x[0],y[0]));
        // Cookie 헤더 값 안의 쌍(sessionId=…)은 쿠키 목록 전체 의무(structural)에 포함되므로 별도 필드로 보지 않는다.
        List<int[]> cookies=new ArrayList<int[]>();for(CookieFacts.Header h:new CookieFacts().scan(input,limit))cookies.add(new int[]{h.start,h.end});
        for(int delimiter=0;delimiter<s.length();delimiter++){
            // SQL 코드의 등호는 SQL 값 감사(SqlTupleAudit)가 다룬다. 주석·문자열 리터럴 내부의 key=value는 일반 텍스트로 감사한다.
            // 대입 문자(=·:)가 아닌 위치는 구간 조회 없이 넘긴다(문자마다 구간 목록을 다시 검색하지 않음, M42).
            limit.spend(1);char d=s.charAt(delimiter);if(d!='='&&d!=':')continue;
            if(SqlRegions.code(sql,delimiter,limit)||inside(fragments,delimiter,limit)&&!inside(scalars,delimiter,limit)||inside(cookies,delimiter,limit))continue;
            // 조각 스칼라·SQL 문자열 리터럴 안의 필드 값은 그 구간 끝을 넘지 않는다.
            int cap=textCap(scalars,sql,delimiter,limit);
            int end=delimiter;while(end>0&&horizontal(s.charAt(end-1))){limit.spend(1);end--;}
            char close=end>0?s.charAt(end-1):0;int start=end;
            // 이스케이프된 인용 키(\"password\":)는 인코딩된 JSON 조각이며 디코딩 감사(DecodedAudit)가 원문 좌표로 처리한다.
            if(close=='"'&&end>=2&&s.charAt(end-2)=='\\')continue;
            if(close=='"'||close=='\''||close==']'){char open=close==']'?'[':close;end--;start=end;while(start>0&&end-start<=128&&s.charAt(start-1)!=open&&!line(s.charAt(start-1))){limit.spend(1);start--;}if(start==0||s.charAt(start-1)!=open)continue;}
            else{while(start>0&&end-start<=128&&key(s.charAt(start-1))){limit.spend(1);start--;}}
            if(start==end)continue;
            // 여러 단어 키("duplication information=")는 탐지와 같은 중립 규칙으로 가장 긴 역할 키를 쓴다.
            if(close!='"'&&close!='\''&&close!=']'){int compound=FieldStructure.compoundStart(s,start,end,k->{PrivacyType t=role(k);return t!=null&&requiresFull(t);},limit);if(compound<start)start=compound;}
            PrivacyType type=role(HttpRequestFacts.decodeKey(s.substring(start,end)));if(type==null||!requiresFull(type))continue;
            int a=delimiter+1;while(a<s.length()&&horizontal(s.charAt(a))){limit.spend(1);a++;}if(a==s.length()||line(s.charAt(a)))continue;
            int b=a;char first=s.charAt(a);boolean quoted=first=='"'||first=='\'';
            int httpEnd=HttpRequestFacts.requestComponentEnd(s,delimiter,a,limit),cookieEnd=-1;
            // 자격증명 필드: 탐지와 같은 자격증명 값 경계(괄호·공백 포함 값, 다음 필드·행 끝까지)를 쓴다.
            boolean credential=httpEnd<a&&MandatoryProtection.authentication(type)&&!type.equals(PrivacyType.COOKIE);
            // 인증 헤더의 auth-param 목록(Digest username=…, response=…)은 스킴을 포함한 전체가 의무다(탐지와 같은 중립 경계).
            int params=credential&&type.equals(PrivacyType.AUTH_HEADER)&&!quoted?ValueBoundary.authParamsEnd(s,a,limit):-1;
            if(params>0){b=params;}
            else if(credential){
                // 구분자가 없는 단일 값은 원문에서 독립 열거한다. 복합 인용·블록의 구문 좌표만 공유한다.
                char enclosing=lines.enclosingQuote(start,limit);
                int endToken=enclosing==0?simpleCredential(s,a,limit):-1;
                if(endToken>a)b=endToken;
                else{
                    int[] v=ValueBoundary.credential(lines,a,enclosing,limit);
                    if(v==null)continue;
                    a=v[0];b=v[1];
                }
            }
            else if(httpEnd>=a){b=httpEnd;}
            // 쿠키 목록은 전체 목록이 의무다. 인용 부호로 감싼 단일 쌍은 일반 인용 값(부호 안쪽)으로 처리한다.
            else if(type.equals(PrivacyType.COOKIE)&&(cookieEnd=CookieValueFacts.end(s,a,limit))>a){b=cookieEnd;}
            else if(quoted){a++;b=a;while(b<s.length()&&!line(s.charAt(b))&&s.charAt(b)!=first){limit.spend(1);if(s.charAt(b)=='\\'&&b+1<s.length()&&!line(s.charAt(b+1)))b+=2;else b++;}if(b==s.length()||s.charAt(b)!=first)throw new IllegalArgumentException("AUDIT_UNCLOSED_VALUE");}
            else{char enclosing=lines.enclosingQuote(start,limit);int bracketEnd=ValueBoundary.leadingBracketEnd(s,b,limit);if(bracketEnd>b)b=bracketEnd;
                while(b<s.length()&&!line(s.charAt(b))&&(b==a||s.charAt(b)!='}')&&s.charAt(b)!=','){limit.spend(1);
                    if(s.charAt(b)=='&'&&followingKey(s,b+1,limit))break;
                    // 값 안의 ${...} 플레이스홀더는 하나의 단위이며 뒤따르는 문자도 같은 값이다.
                    // 행 안·256자 창 안에서만 닫는 괄호를 찾는다(창 밖 검색 없음, 검사 위치마다 작업량 계상).
                    if(s.charAt(b)=='$'&&SyntaxChars.at(s,b+1)=='{'){int brace=lines.placeholderClose(b,s.length(),limit);if(brace>0){b=brace+1;continue;}}
                    // 키가 인용 문자열 안에 있으면(예: connectionString="...;Password=값") 그 인용의 닫는 부호에서 값이 끝난다.
                    if(enclosing!=0&&s.charAt(b)==enclosing)break;
                    if(s.charAt(b)==';'&&!type.equals(PrivacyType.COOKIE))break;if(horizontal(s.charAt(b))&&followingKey(s,b,limit)&&!type.equals(PrivacyType.COOKIE))break;
                    // 두 칸 공백·구분 기호·문장 끝에서 일반 값이 끝난다(탐지와 같은 중립 경계).
                    if(!type.equals(PrivacyType.COOKIE)&&ValueBoundary.textValueStop(s,a,b))break;
                    // 값 뒤에 여러 단어 역할 키("… 휴대 전화 번호=")가 이어지면 그 앞에서 값이 끝난다.
                    if(s.charAt(b)==' '&&FieldStructure.compoundKeyAhead(s,b,k->!RoleDictionary.known(k).isEmpty(),limit))break;b++;}
                while(b>a&&horizontal(s.charAt(b-1)))b--;}
            if(cap>=0&&b>cap)b=cap;if(b<=a)continue;
            // Spring 바인딩 오류 값("rejected value [V]")은 대괄호 안쪽이 의무다(탐지와 같은 중립 경계).
            if(!credential){int[] rejected=ValueBoundary.rejectedValue(s,a,b);if(rejected!=null){a=rejected[0];b=rejected[1];}}
            if(b<=a)continue;if(type.equals(PrivacyType.AUTH_HEADER)&&params<0)a=schemeEnd(s,a,b);
            // 인증서 필드의 값이 공개 인증서(PEM CERTIFICATE)뿐이면 개인키 묶음 의무가 아니다(공개 인증서는 탐지 전용, M46).
            if(type.equals(PrivacyType.CERTIFICATE)&&PemFacts.publicOnly(s.substring(a,b)))continue;
            // 점수·금액 필드는 탐지와 같게 숫자 값만 의무로 본다("785점 확인" → 785).
            if(ValueBoundary.NUMERIC_FIELDS.contains(type.id())){int n=ValueBoundary.numericEnd(s,a,b);if(n>a)b=n;}
            String value=s.substring(a,b);
            // 로그 텍스트의 자격증명 값 "null"은 JSON null이 아니라 기록된 문자 값이다.
            if(!credential&&value.equalsIgnoreCase("null")||LiteralSyntax.placeholder(value))continue;
            if(alreadyMarked(type,value))continue;
            sink.add(new Candidate(input.start(a),input.end(b),type,type.id()+".field",Candidate.Origin.AUDIT,100,0,ValidatorResult.NOT_APPLICABLE,null,null));
        }
        structural(input,sink,limit);
        AuditSecretRelations.collect(input,sink,limit);
        // 자연어 계좌 역할(명시 계좌 명사 + 계좌번호 형식 값): 감사 전용 어휘로 탐지 관계 규칙과 독립 판정한다.
        AuditAccountRoles.collect(input,sink,limit);
        RawNumericCredentialAudit.collect(input,sink,limit);
    }
    private static void structural(SourceText input,CandidateSink sink,WorkLimit work){String s=input.view();
        for(SqlRegions.Region r:input.sqlRegions(work)){work.spend(r.end-r.start);if(!SqlTupleAudit.covered(s.substring(r.start,r.end),work,(t,a,b)->{addObligation(input,sink,r.start+a,r.start+b,t);return true;}))throw new IllegalArgumentException("AUDIT_SQL_UNRESOLVED");}
        for(CookieFacts.Header h:new CookieFacts().scan(input,work))addObligation(input,sink,h.start,h.end,PrivacyType.COOKIE);
        for(ConnectionFacts.Run run:ConnectionFacts.scan(s,work)){boolean pwd=false,endpoint=false;for(ConnectionFacts.Pair p:run.pairs){work.spend(1);pwd|=p.valueEnd>p.valueStart&&(p.key.equals("pwd")||p.key.equals("password")||p.key.equals("passwd"));endpoint|=ConnectionFacts.target(p.key);}if(pwd&&endpoint)addObligation(input,sink,run.start,run.end,PrivacyType.CONNECTION_STRING);}
        // 공백으로만 이어진 PEM 연속 구간: 개인키와 인증서가 함께 있으면 묶음 전체(CERTIFICATE), 개인키만 있으면 블록별 개인키 의무.
        List<PemFacts.Block> blocks=new PemFacts().scan(input,work);for(int i=0;i<blocks.size();){int end=i+1;boolean privateKey=blocks.get(i).privateKey(),certificate=blocks.get(i).certificate();while(end<blocks.size()&&PemFacts.whitespace(s,blocks.get(end-1).end,blocks.get(end).start,work)){privateKey|=blocks.get(end).privateKey();certificate|=blocks.get(end).certificate();end++;}
            if(privateKey&&certificate)addObligation(input,sink,blocks.get(i).start,blocks.get(end-1).end,PrivacyType.CERTIFICATE);
            else if(privateKey)for(int k=i;k<end;k++){PemFacts.Block b=blocks.get(k);if(b.privateKey())addObligation(input,sink,b.start,b.end,b.label.equals("OPENSSH PRIVATE KEY")?PrivacyType.SSH_PRIVATE_KEY:PrivacyType.PEM_PRIVATE_KEY);}
            i=end;}
    }
    /** 필드 역할: 감사 고정 목록(인증·식별번호) 우선, 없으면 카탈로그 필드 별칭 중 필수 보호층 유형(민감정보 등, KR-09). */
    private static PrivacyType role(String raw){PrivacyType t=secretRole(raw);if(t!=null)return t;for(PrivacyType k:RoleDictionary.known(raw))if(MandatoryProtection.appliesTo(k))return k;return null;}
    private static PrivacyType secretRole(String raw){String key=RoleDictionary.normalize(raw);PrivacyType t=SECRETS.get(key);if(t!=null)return t;int dot=raw.lastIndexOf('.');if(dot>=0){String parent=RoleDictionary.normalize(raw.substring(0,dot));String leaf=RoleDictionary.normalize(raw.substring(dot+1));if((leaf.equals("password")||leaf.equals("pwd")||leaf.equals("passwd"))&&(parent.contains("database")||parent.contains("datasource")||parent.contains("jdbc")||parent.endsWith("db")))return PrivacyType.DB_CREDENTIAL;/* 범용 마지막 구간 "token"("parser.token")은 인증 역할로 일반화하지 않는다(정확한 키·인증 한정 복합 키만) */t=leaf.equals("token")?null:SECRETS.get(leaf);if(t!=null)return t;int prev=raw.lastIndexOf('.',dot-1);return SECRETS.get(RoleDictionary.normalize(raw.substring(prev+1)));}return null;}
    private static boolean alreadyMarked(PrivacyType t,String value){return value.equals(MaskPlan.REDACTED)||value.equals(MaskPlan.ENCODED_REDACTED)||KeyVault.isEnvelopeToken(value)||!MandatoryProtection.authentication(t)&&ProtectionMarks.classify(value)==io.javaprivacykit.classification.ProtectionState.FULLY_MASKED;}
    static PrivacyType sqlRole(String key){PrivacyType t=role(key);return t!=null&&requiresFull(t)?t:null;}
    /** 독립 감사 대상: 인증·식별번호·금융 고정 목록과 카탈로그 필수 보호층 전체 */
    private static boolean requiresFull(PrivacyType type){return MandatoryProtection.appliesTo(type)||MandatoryProtection.authentication(type)||type.equals(PrivacyType.RRN_KR)||type.equals(PrivacyType.FOREIGN_REG_KR)||type.equals(PrivacyType.PASSPORT)||type.equals(PrivacyType.DRIVER_LICENSE)||type.equals(PrivacyType.CARD_PAN)||type.equals(PrivacyType.BANK_ACCOUNT)||type.equals(PrivacyType.CI)||type.equals(PrivacyType.DI);}
    static void addObligation(SourceText input,CandidateSink sink,int a,int b,PrivacyType t){if(b<=a)return;int start=input.start(a),end=input.end(b);String v=input.original().substring(start,end);if(alreadyMarked(t,v))return;/* 공개 인증서뿐인 인증서 값은 보호 의무가 아니다(탐지 전용, M46) */if(t.equals(PrivacyType.CERTIFICATE)&&PemFacts.publicOnly(v))return;sink.add(new Candidate(start,end,t,"AUDIT."+t.id(),Candidate.Origin.AUDIT,100,0,ValidatorResult.NOT_APPLICABLE,null,null));}
    public List<Candidate> uncovered(List<Candidate> obligations,SourceText input,EditPlan.Output output,WorkLimit work){
        BitSet removed=output.removedView();List<Candidate> residual=new ArrayList<Candidate>();String raw=input.original();
        for(Candidate c:obligations){for(int i=c.start;i<c.end;){work.spend(1);int cp=raw.codePointAt(i);int end=i+Character.charCount(cp);if(!ProtectionMarks.mask(cp)&&!Character.isWhitespace(cp)&&!( !MandatoryProtection.authentication(c.type)&&ProtectionMarks.separator(cp))&&removed.nextClearBit(i)<end){residual.add(c);break;}i=end;}}
        return Collections.unmodifiableList(residual);
    }
    List<Candidate> uncovered(List<Candidate> obligations,SourceText input,EditPlan.Output output,CandidateResolver.Decisions policy,WorkLimit work){
        List<Candidate> residual=new ArrayList<Candidate>();
        for(Candidate c:obligations){
            work.spend(1);if(!policy.auditEnabled(c,work))continue;
            EditPlan.Edit e=output.enclosing(c.start,c.end,work);
            // 인코딩 컨테이너 편집 안의 의무는 독립 디코딩한 논리값과 논리 편집 증거로 판정한다(원본 바이트 단위 판정 금지, S09).
            if(e!=null&&e.logical()!=null){if(!logicallyCovered(c,e,input,policy,work))residual.add(c);continue;}
            boolean strict=financial(c.type)||MandatoryProtection.authentication(c.type);
            {
                // 금융·인증 의무: 같은 구간을 다른 유형으로 마스킹한 편집은 위치가 우연히 가려져도 이 의무의 증거가 아니다(편집 출처 확인).
                // 더 넓은 구간의 다른 유형 편집과 완전 제거([REDACTED])는 실제 보호이므로 인정한다.
                if(strict&&e!=null&&e.start==c.start&&e.end==c.end&&!e.from(c.type)&&!MaskPlan.REDACTED.equals(e.replacement())){residual.add(c);continue;}
                // 같은 구간 편집은 모든 유형에서 정책 포맷이 요구하는 위치를 실제 결과가 가렸는지로 판정한다(부분 마스크 유형 포함).
                if(e!=null&&e.start==c.start&&e.end==c.end&&c.encodingDepth==0){
                    String raw=input.original().substring(c.start,c.end), actual=e.replacement();
                    io.javaprivacykit.policy.ProtectionAction a=policy.action(c);
                    if(a==io.javaprivacykit.policy.ProtectionAction.MASK){
                        // 정책 필수 포맷과 규칙 포맷이 요구하는 위치를 실제 결과가 모두 가렸는지(위치 증거)
                        if(MaskPlan.compile(policy.requiredFormat(c),c.type).covers(c.type,raw,actual,work)&&MaskPlan.compile(policy.format(c),c.type).covers(c.type,raw,actual,work))continue;
                    }else if(a==io.javaprivacykit.policy.ProtectionAction.REDACT||a==io.javaprivacykit.policy.ProtectionAction.REPLACE){
                        MaskPlan plan=MaskPlan.compile(policy.format(c),c.type);String expected=a==io.javaprivacykit.policy.ProtectionAction.REPLACE?ValueProtection.replacement(c.type,policy.format(c),raw,work):plan.redacting()?plan.apply(c.type,raw,work):MaskPlan.REDACTED;
                        // HTTP 요청 대상 안의 대체값은 URL 문법에 맞게 퍼센트 인코딩되어 출력된다(StructuredEdits와 같은 규칙).
                        if(!actual.equals(expected)&&HttpRequestFacts.insideRequestTarget(input.original(),c.start,work))expected=StructuredEdits.percent(expected,work);
                        // XML 텍스트·속성 값의 대체값은 문자 참조로 출력된다(CDATA는 그대로, StructuredEdits와 같은 규칙, M78).
                        if(!actual.equals(expected)&&StructuredFields.format(input)==io.javaprivacykit.protection.InputFormat.XML&&actual.equals(StructuredEdits.xmlText(expected)))expected=actual;
                        // YAML 일반 스칼라 전체 대체는 작은따옴표 스칼라로 출력된다(StructuredEdits와 같은 규칙).
                        if(!actual.equals(expected)&&StructuredFields.format(input)==io.javaprivacykit.protection.InputFormat.YAML&&actual.equals("'"+expected.replace("'","''")+"'"))expected=actual;
                        // 고정폭 필드는 기대 대체값도 레이아웃 폭 맞춤(fit) 결과다(폭을 넘는 [REDACTED]는 padding만 남음). 원래 padding·공백뿐인 빈 필드는 내용이 없다.
                        if(c.recordWidth>0){expected=RecordLayouts.fit(c,expected);if(actual.equals(expected)&&RecordLayouts.blank(c,raw)||actual.equals(raw)&&RecordLayouts.alreadyProtected(c,raw))continue;}
                        if(actual.equals(expected)&&!actual.equals(raw)&&!actual.contains(raw))continue;
                        // 행 경계를 보존한 여러 행 대체(YAML literal block, M45): 대체값 뒤가 줄바꿈·들여쓰기뿐이면 같은 완전 제거다.
                        if(actual.startsWith(expected)&&actual.length()>expected.length()&&lineGaps(actual.substring(expected.length()))&&!actual.contains(raw))continue;
                        residual.add(c);continue;
                    }
                }
            }
            if(!uncovered(Collections.singletonList(c),input,output,work).isEmpty())residual.add(c);
        }
        return Collections.unmodifiableList(residual);
    }
    /**
     * 인코딩 컨테이너 편집 e 안의 의무 c: 원본 구간을 독립 디코딩하고, 기록된 논리 편집 증거가 실제 출력의 디코딩과 일치하는지 확인한 뒤
     * 의무를 논리 좌표로 옮겨 같은 판정(정책 포맷 위치·대체값·제거 위치)을 적용한다. 디코딩·증거 불일치·좌표 불명은 미보호다.
     */
    private boolean logicallyCovered(Candidate c,EditPlan.Edit e,SourceText input,CandidateResolver.Decisions policy,WorkLimit work){
        String before=input.original().substring(e.start,e.end);
        EncodedSpan span=EncodedSpan.of(before,e.depth(),work);
        if(span==null||!e.logicalConsistent(before,work))return false;
        int a,b,depth;
        if(e.depth()==EncodedSpan.BASE64){
            // 원문 단계 의무(Base64 문자 자체)는 논리 좌표가 없으므로 재인코딩으로 원문 표기가 사라졌을 때만 충족한다.
            if(c.encodingDepth!=EncodedSpan.BASE64)return !e.replacement().contains(input.original().substring(c.start,c.end));
            if(c.start!=e.start||c.end!=e.end)return false;
            a=c.innerStart;b=c.innerEnd;depth=c.innerDepth;
        }else{a=span.logicalStart(c.start-e.start);b=span.logicalEnd(c.end-e.start);depth=EncodedSpan.relative(c.encodingDepth,e.depth());}
        if(a<0||b<=a||b>span.logical().length())return false;
        // Base64 payload 논리값은 문서 하나(구조 자동 인식), 그 밖의 인코딩 값은 문자열 하나다.
        SourceText logical=new SourceText(span.logical(),span.logical().length()+1,work,e.depth()==EncodedSpan.BASE64?io.javaprivacykit.protection.InputFormat.AUTO:io.javaprivacykit.protection.InputFormat.TEXT);
        EditPlan.Output out=new EditPlan(e.logical()).apply(logical,work);
        Candidate moved=c.remap(a,b,depth);
        return uncovered(Collections.singletonList(moved),logical,out,policy,work).isEmpty();
    }
    /** at을 포함하는 조각 스칼라 또는 SQL 텍스트 구간(주석·문자열 리터럴)의 끝. 없으면 -1 */
    private static int textCap(List<int[]> scalars,List<SqlRegions.Region> sql,int at,WorkLimit work){
        // 시작 순 정렬·비중첩 구간의 이진 검색: 조회 단계마다 공통 작업량을 계상한다(M42).
        int lo=0,hi=scalars.size();while(lo<hi){work.spend(1);int m=(lo+hi)>>>1;if(scalars.get(m)[0]<=at)lo=m+1;else hi=m;}
        if(lo>0&&at<scalars.get(lo-1)[1])return scalars.get(lo-1)[1];
        lo=0;hi=sql.size();while(lo<hi){work.spend(1);int m=(lo+hi)>>>1;if(sql.get(m).start<=at)lo=m+1;else hi=m;}
        if(lo>0){SqlRegions.Region r=sql.get(lo-1);if(at<r.end){int e=r.textEnd(at);if(e>=0)return e;}}
        return -1;
    }
    static boolean safeOutput(Candidate c,SourceText input,CandidateResolver.Decisions policy,WorkLimit work){
        if(!policy.auditEnabled(c,work))return true;
        // 인코딩 의무는 디코딩 논리값(Base64는 내부 구간)으로 판정한다.
        String raw=EncodedSpan.value(input.original(),c,work);
        io.javaprivacykit.policy.ProtectionAction action=policy.action(c);
        // 출력 문맥의 표기(XML 문자 참조·URL %XX)로 쓰인 설정 치환값은 디코딩한 논리값으로 판정한다(M78·M79). 원문 단계 값만 디코딩한다.
        if((action==io.javaprivacykit.policy.ProtectionAction.REPLACE||action==io.javaprivacykit.policy.ProtectionAction.REDACT)&&(c.encodingDepth==EncodedSpan.BASE64?c.innerDepth:c.encodingDepth)==0){
            EncodedSpan decoded=EncodedSpan.of(raw,EncodedSpan.DECODED,work);
            if(decoded!=null&&!decoded.logical().equals(raw)&&MaskPlan.compile(policy.format(c),c.type).replacementOf(decoded.logical()))return true;}
        // 출력 값이 설정 치환값·REDACT 라벨 자체면 정책 결과다(인증정보 REPLACE 값이 자기 자신을 노출로 판정되어 항상 실패하던 문제).
        if(action==io.javaprivacykit.policy.ProtectionAction.REPLACE){MaskPlan plan=MaskPlan.compile(policy.format(c),c.type);return plan.replacementOf(raw)||ValueProtection.replacement(c.type,policy.format(c),raw,work).equals(raw);}
        if(action==io.javaprivacykit.policy.ProtectionAction.REDACT){MaskPlan plan=MaskPlan.compile(policy.format(c),c.type);return plan.replacementOf(raw)||plan.replacing()&&plan.apply(c.type,raw,work).equals(raw);}
        // 인증값은 부분 마스크를 안전 출력으로 인정하지 않는다. 그 밖의 유형은 정책 포맷을 이미 충족한 부분 마스크만 인정한다.
        if(MandatoryProtection.authentication(c.type))return false;
        if(ProtectionMarks.classify(raw)!=io.javaprivacykit.classification.ProtectionState.PARTIALLY_MASKED)return false;
        if(policy.action(c)!=io.javaprivacykit.policy.ProtectionAction.MASK)return false;
        return MaskPlan.compile(policy.requiredFormat(c),c.type).apply(c.type,raw,work).equals(raw)
            &&MaskPlan.compile(policy.format(c),c.type).apply(c.type,raw,work).equals(raw);
    }
    /** 위치가 내장 구조 조각 범위(시작 오름차순) 안인지 */
    /** at이 구간 목록 안인지(이진 검색 단계마다 공통 작업량을 계상한다, M42) */
    static boolean inside(List<int[]> fragments,int at,WorkLimit work){int lo=0,hi=fragments.size();while(lo<hi){work.spend(1);int m=(lo+hi)>>>1;int[] f=fragments.get(m);if(at<f[0])hi=m;else if(at>=f[1])lo=m+1;else return true;}return false;}
    /** 인증 헤더 값의 스킴(Bearer·Basic·Digest·Token 등) 뒤 자격증명 시작. 스킴이 없으면 a. */
    static int schemeEnd(String s,int a,int b){
        int i=a;while(i<b&&SyntaxChars.letter(s.charAt(i)))i++;
        if(i==a||i-a>16||i>=b||s.charAt(i)!=' ')return a;
        String scheme=s.substring(a,i).toLowerCase(java.util.Locale.ROOT);
        if(!java.util.Arrays.asList("bearer","basic","digest","token","negotiate","ntlm","hoba","mutual","apikey","dpop").contains(scheme))return a;
        int j=i;while(j<b&&s.charAt(j)==' ')j++;return j<b?j:a;
    }
    /** 줄바꿈을 하나 이상 포함하고 줄바꿈·공백·탭만으로 된 문자열인지 */
    private static boolean lineGaps(String s){boolean line=false;for(int i=0;i<s.length();i++){char c=s.charAt(i);if(c=='\n'||c=='\r')line=true;else if(c!=' '&&c!='\t')return false;}return line;}
    private static boolean financial(PrivacyType t){return t.equals(PrivacyType.CARD_PAN)||t.equals(PrivacyType.BANK_ACCOUNT);}
    /** 키 문자(요청 대상 query의 퍼센트 인코딩 키 포함) */
    private static boolean key(char c){return Character.isLetterOrDigit(c)||c=='_'||c=='-'||c=='.'||c=='%';}
    private static boolean line(char c){return c=='\r'||c=='\n';}
    private static boolean horizontal(char c){return c==' '||c=='\t';}
    private static int simpleCredential(String s,int start,WorkLimit work){
        int p=start;
        while(p<s.length()&&p-start<256){
            work.spend(1);
            char ch=s.charAt(p);
            if(!Character.isLetterOrDigit(ch)&&"-_.".indexOf(ch)<0)break;
            p++;
        }
        if(p==start||!Character.isLetterOrDigit(s.charAt(start)))return -1;
        if(p==s.length()||line(s.charAt(p)))return p;
        return -1;
    }
    private static boolean followingKey(String s,int i,WorkLimit work){while(i<s.length()&&horizontal(s.charAt(i))){work.spend(1);i++;}
        // 대괄호 키("[계좌번호] =")도 다음 필드다.
        boolean bracket=i<s.length()&&s.charAt(i)=='[';if(bracket)i++;
        int start=i;while(i<s.length()&&key(s.charAt(i))){work.spend(1);i++;}if(start==i)return false;if(bracket){if(i>=s.length()||s.charAt(i)!=']')return false;i++;}while(i<s.length()&&horizontal(s.charAt(i))){work.spend(1);i++;}return i<s.length()&&(s.charAt(i)=='='||s.charAt(i)==':');}
}
