package io.javaprivacykit.internal.core;

import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeGroup;
import io.javaprivacykit.classification.TypeInfo;

import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 비인증 자연어 관계 탐지(DET-06): 소득·급여·대출·잔액·연체·결제·입출금·송금·계좌·신용·생년월일·카드 만료·이름·주소.
 * 인증값(비밀번호·OTP·PIN·CVV)은 {@link RelationEvidence}와 독립 감사가 담당한다.
 * <p>앵커(관계 명사·동사)는 첫 글자 색인으로 찾고, 값 형식과 연결 문법은 분리된 안전 정규식 VM({@link RulePattern})으로
 * 같은 절/행 안에서만 검증한다. 거리 한도(96자)는 탐색 한도이며 의미 근거가 아니다. 업무 금액·소유 관계는 별도 근거(가드)로
 * 확인하고, 조직·시스템 주체와 부정 표현은 제외한다. 모든 작업량은 요청 공통 예산으로 계상한다.</p>
 */
public final class ContextRelations implements Detector {
    static final int WINDOW=96;
    enum Guard { NONE, DB_ACCOUNT, TRANSFER_SENDER, BUSINESS_REP, CARD_AMOUNT, TRANSFER_AMOUNT, ACCOUNT_AMOUNT, PERSONAL_BALANCE, PERSONAL_FINANCE }
    private static final String MONEY="[0-9]{1,9}억[ \t]*[0-9]{1,4}천만|[0-9]{1,9}억[ \t]*[0-9]{1,4}만|[0-9]{1,9}(?:억|천만|백만|만)|(?:[₩$£€][ \t]*)?[0-9]{1,3}(?:,[0-9]{3}){1,5}(?:\\.[0-9]{1,2})?|(?:[₩$£€][ \t]*)?[0-9]{1,18}(?:\\.[0-9]{1,2})?";
    private static final String ACCOUNT="[0-9]{2,16}(?:[- ][0-9]{1,10}){0,4}";
    /** 한영 혼합에서도 공유하는 조사·계사·전치사 연결 */
    // 값 변화 동사("dropped to", "improved from")는 이어지는 값 전이(to Y)와 함께 같은 관계를 유지한다.
    private static final String LINK="[ \t]*(?:(?:은|는|이|가|을|를|의|:)[ \t]*)?(?:(?:is|was|of|at|equals|reached|stands at|amounts to)[ \t]+)?"
            +"(?:(?:dropped|fell|rose|increased|decreased|improved|declined|changed|went up|went down|jumped|grew|moved)[ \t]+(?:(?:from|to)[ \t]+)?)?[ \t]*";
    private static final String SCORE="[0-9]{1,4}";
    private static final String DATE="[0-9]{4}[-/][0-9]{1,2}[-/][0-9]{1,2}|[0-9]{4}년[ \t]*[0-9]{1,2}월[ \t]*[0-9]{1,2}일";
    private static final String WON="[ \t]*(?:만|억)?원(?:을|를|이|가|씩)?[ \t]*";
    private static final String FIELD_GAP="[\"']?[ \t]*[:=][ \t]*[\"']?";
    private static final String SURNAMES="김이박최정강조윤장임한오서신권황안송류전홍고문양손배백허유남심노하곽성차주우구민진지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제모탁국어은편용예봉경사부엽피탄";

    static final class Rule {
        final String anchor;final PrivacyType type;final boolean before,english,numeric,money;final RulePattern value,link;final Guard guard;
        Rule(String anchor,PrivacyType type,boolean before,boolean english,RulePattern value,RulePattern link,Guard guard,boolean money){
            this.money=money;
            this.anchor=anchor;this.type=type;this.before=before;this.english=english;this.value=value;this.link=link;this.guard=guard;
            numeric=!type.equals(PrivacyType.NAME_INTL)&&!type.equals(PrivacyType.NAME_KR)&&!type.equals(PrivacyType.DOB)&&!type.equals(PrivacyType.ADDRESS_INTL)&&!type.equals(PrivacyType.PASSPORT)&&!type.equals(PrivacyType.CI)&&!type.equals(PrivacyType.DI);
        }
    }
    /** 같은 문법 문자열은 한 번만 컴파일해 모든 앵커가 공유한다(불변). */
    private static final Map<String,RulePattern> COMPILED=new HashMap<String,RulePattern>();
    private static final Map<Character,List<Rule>> INDEX=index();
    private static RulePattern grammar(String source,boolean insensitive){
        String key=(insensitive?"i:":"s:")+source;RulePattern p=COMPILED.get(key);
        if(p==null){p=RulePattern.compile(source,insensitive);COMPILED.put(key,p);}return p;
    }
    private static void add(List<Rule> r,boolean en,PrivacyType t,boolean before,String value,String gap,Guard guard,String... anchors){
        RulePattern v=grammar(value,false),l=grammar(gap,true);for(String a:anchors)r.add(new Rule(a,t,before,en,v,l,guard,MONEY.equals(value)));
    }
    private static Map<Character,List<Rule>> index(){
        List<Rule> r=new ArrayList<Rule>();String g=LINK;Guard n=Guard.NONE;
        // 한국어 관계
        add(r,false,PrivacyType.CREDIT_SCORE,false,SCORE,g,n,"신용점수","신용 점수");
        // 역방향: "785점의 신용점수로"
        add(r,false,PrivacyType.CREDIT_SCORE,true,SCORE,"점의[ \t]*",n,"신용점수","신용 점수");
        add(r,false,PrivacyType.CREDIT_GRADE,false,"[0-9]{1,2}",g,n,"신용등급","신용 등급");
        add(r,false,PrivacyType.INCOME,true,MONEY,"[ \t]*(?:만|억)?[ \t]*",n,"원을 벌","원 벌");
        add(r,false,PrivacyType.INCOME,false,MONEY,g,n,"연간 소득","연 소득","연간 수입","월 소득","월간 소득","개인 소득","세전 소득","월평균 소득");
        add(r,false,PrivacyType.SALARY,false,MONEY,g,n,"연봉","월급","연간 급여","월 급여");
        // 단독 업무 명사(급여·예금잔액)는 개인 소유 근거(개인 주어·식별자·성명)가 있을 때만 개인 금융값이다(M63).
        // 소유자·수치·단위 및 기업 제외 판정을 모든 개인 금융 명사에 공통 적용한다.
        add(r,false,PrivacyType.DEBT,false,MONEY,g,Guard.PERSONAL_FINANCE,"부채","채무","부채액");
        add(r,false,PrivacyType.LOAN_BALANCE,false,MONEY,g,Guard.PERSONAL_FINANCE,"대출잔액","대출 잔액");
        add(r,false,PrivacyType.BALANCE,false,MONEY,g,Guard.PERSONAL_FINANCE,"잔액");
        add(r,false,PrivacyType.INCOME,false,MONEY,g,Guard.PERSONAL_FINANCE,"소득","소득액");
        add(r,false,PrivacyType.ASSET,false,MONEY,g,Guard.PERSONAL_FINANCE,"자산","자산액");
        add(r,false,PrivacyType.INTEREST_RATE,false,MONEY,g,Guard.PERSONAL_FINANCE,"금리","이자율");
        add(r,false,PrivacyType.DEPOSIT,false,MONEY,g,Guard.PERSONAL_FINANCE,"입금액");
        add(r,false,PrivacyType.WITHDRAWAL,false,MONEY,g,Guard.PERSONAL_FINANCE,"출금액");
        add(r,false,PrivacyType.REMITTANCE,false,MONEY,g,Guard.PERSONAL_FINANCE,"송금액");
        add(r,false,PrivacyType.CREDIT_LIMIT,false,MONEY,g,Guard.PERSONAL_FINANCE,"신용한도","신용 한도");
        add(r,false,PrivacyType.PAYMENT,false,MONEY,g,Guard.PERSONAL_FINANCE,"결제액");
        add(r,false,PrivacyType.REPAYMENT,false,MONEY,g,Guard.PERSONAL_FINANCE,"상환액");
        add(r,false,PrivacyType.SALARY,false,MONEY,g,Guard.PERSONAL_FINANCE,"급여","급여액");
        add(r,false,PrivacyType.BALANCE,false,MONEY,g,Guard.PERSONAL_FINANCE,"예금잔액","예금 잔액","계좌잔액","계좌 잔액","통장 잔액","통장잔액");
        add(r,false,PrivacyType.LOAN_AMOUNT,true,MONEY,"[ \t]*(?:만|억)?[ \t]*",n,"원을 빌렸","원을 빌린");
        add(r,false,PrivacyType.LOAN_AMOUNT,false,MONEY,g,n,"빌린 금액","빌린 돈","차입 금액","대출받은 금액");
        add(r,false,PrivacyType.LOAN_AMOUNT,false,MONEY,g,Guard.PERSONAL_FINANCE,"대출금액","대출 금액","대출액");
        add(r,false,PrivacyType.DELINQUENCY,true,MONEY,"[ \t]*(?:만|억)?[ \t]*",n,"원을 연체","원을 갚지 못","원을 미납");
        add(r,false,PrivacyType.DELINQUENCY,true,MONEY,"[ \t]*(?:만|억)?원(?:을|를)?[ \t]+[0-9]{1,4}일째[ \t]+",n,"갚지 못","연체하고");
        add(r,false,PrivacyType.BANK_ACCOUNT,true,ACCOUNT,"[ \t]*(?:에서|으로|로)[ \t]*(?:자동[ \t]*)?(?:[0-9,]{1,24}원(?:을|를)?[ \t]*)?",n,"출금","입금","자동출금");
        add(r,false,PrivacyType.BANK_ACCOUNT,true,ACCOUNT,"[ \t]*(?:에서|으로|로)[ \t]*[0-9,]{1,24}원(?:씩|을|를)?[ \t]*",n,"납부","상환");
        // 계좌 명사 뒤 계좌번호("입금 계좌 123-456-789012"): 8~16자리 검증
        add(r,false,PrivacyType.BANK_ACCOUNT,false,ACCOUNT,g,n,"계좌번호","입금 계좌","출금 계좌","환불 계좌","계좌");
        add(r,false,PrivacyType.PAYMENT,true,MONEY,WON,Guard.CARD_AMOUNT,"결제","카드 결제","지불");
        add(r,false,PrivacyType.DEPOSIT,false,MONEY,"(?:된|한|한 금액은|액은)?[ \t]+",Guard.ACCOUNT_AMOUNT,"입금");
        add(r,false,PrivacyType.DEPOSIT,true,MONEY,WON,Guard.ACCOUNT_AMOUNT,"입금","예금");
        add(r,false,PrivacyType.WITHDRAWAL,true,MONEY,WON,Guard.ACCOUNT_AMOUNT,"출금","인출");
        add(r,false,PrivacyType.REPAYMENT,true,MONEY,WON,Guard.ACCOUNT_AMOUNT,"납부","상환","변제");
        add(r,false,PrivacyType.BALANCE,true,MONEY,"[ \t]*(?:만|억)?원",Guard.PERSONAL_BALANCE,"뿐이어서","만 남아","밖에 없어");
        add(r,false,PrivacyType.REMITTANCE,true,MONEY,WON,Guard.TRANSFER_AMOUNT,"송금","이체");
        add(r,false,PrivacyType.CARD_EXPIRY,true,"(?:0[1-9]|1[0-2])/[0-9]{2}","[ \t]*",n,"만료일","유효기간");
        add(r,false,PrivacyType.DOB,true,DATE,"[ \t]*",n,"생입니다","생인","출생");
        add(r,false,PrivacyType.DOB,false,DATE,g,n,"생년월일","생일");
        add(r,false,PrivacyType.PASSPORT,true,"[A-Z][0-9]{8}","(?:로|으로)[ \t]*",n,"확인된 신청자");
        // 여권번호: 한국 여권 형식(영문 1자 + 숫자 8자, 또는 영문·숫자3·영문/숫자·숫자4). 소문자는 역할어가 있을 때만 허용된다.
        add(r,false,PrivacyType.PASSPORT,false,"[A-Za-z][0-9]{3}[A-Za-z0-9][0-9]{4}","(?:는|은|가|이|:|=)?[ \t]*",n,"여권번호");
        // 본인확인 연계정보·중복가입확인정보: Base64 값("연계정보는 +Q…== 입니다")
        add(r,false,PrivacyType.CI,false,"[A-Za-z0-9+/]{40,128}={0,2}",g,n,"연계정보");
        add(r,false,PrivacyType.DI,false,"[A-Za-z0-9+/_-]{20,128}={0,2}",g,n,"중복가입확인정보","중복가입 확인정보");
        // 영어 관계
        add(r,true,PrivacyType.CREDIT_SCORE,false,SCORE,g,n,"credit score");
        add(r,true,PrivacyType.PASSPORT,false,"[A-Za-z][0-9]{3}[A-Za-z0-9][0-9]{4}","[ \t]+(?:(?:number|no\\.?)[ \t]+)?(?:(?:is|was)[ \t]+)?",n,"passport");
        add(r,true,PrivacyType.CREDIT_GRADE,false,"[0-9]{1,2}",g,n,"credit grade");
        add(r,true,PrivacyType.INCOME,false,MONEY,"[ \t]+",n,"earned","earns","was paid","received in salary");
        add(r,true,PrivacyType.INCOME,false,MONEY,g,n,"annual income","monthly income","personal income","gross income","yearly income","net income");
        add(r,true,PrivacyType.SALARY,false,MONEY,g,n,"annual salary","monthly salary","base salary","yearly salary");
        add(r,true,PrivacyType.SALARY,false,MONEY,g,Guard.PERSONAL_FINANCE,"salary");
        add(r,true,PrivacyType.BALANCE,false,MONEY,g,Guard.PERSONAL_FINANCE,"deposit balance","savings balance");
        add(r,true,PrivacyType.LOAN_AMOUNT,false,MONEY,"[ \t]+",n,"borrowed","borrows","took out a loan of");
        add(r,true,PrivacyType.LOAN_AMOUNT,true,MONEY,"[ \t]+(?:was|were)[ \t]+",n,"borrowed");
        add(r,true,PrivacyType.LOAN_AMOUNT,false,MONEY,g,Guard.PERSONAL_FINANCE,"loan amount","loan of","outstanding loan");
        add(r,true,PrivacyType.BALANCE,false,MONEY,g,n,"outstanding balance","account balance");
        add(r,true,PrivacyType.LOAN_BALANCE,false,MONEY,g,n,"outstanding loan balance","loan balance");
        add(r,true,PrivacyType.DELINQUENCY,false,MONEY,g,n,"overdue amount","past due amount");
        add(r,true,PrivacyType.DELINQUENCY,true,MONEY,"[ \t]+(?:is|was|remains)[ \t]+",n,"overdue","past due");
        add(r,true,PrivacyType.BANK_ACCOUNT,false,ACCOUNT,"[ \t]+(?:account[ \t]+)?",n,"withdrawn from","debited from","deposited into");
        // 계좌 명사 서술: "bank account [number] is/was/: 값" — 번호 명사·계사·콜론 연결
        add(r,true,PrivacyType.BANK_ACCOUNT,false,ACCOUNT,"[ \t]*(?:(?:number|no\\.?)[ \t]*)?(?:(?:is|was|of|equals|:)[ \t]*)?",n,"bank account");
        add(r,true,PrivacyType.BANK_ACCOUNT,false,ACCOUNT,"[ \t]+'",Guard.DB_ACCOUNT,"duplicate entry");
        add(r,true,PrivacyType.DOB,false,DATE+"|(?:January|February|March|April|May|June|July|August|September|October|November|December)[ \t]+[0-9]{1,2},[ \t]+[0-9]{4}","[ \t]+(?:on[ \t]+)?",n,"born","date of birth");
        add(r,true,PrivacyType.CARD_EXPIRY,false,"(?:0[1-9]|1[0-2])/[0-9]{2}",g,n,"card expiry","card expires");
        add(r,true,PrivacyType.NAME_INTL,false,"[A-Z][a-z]{1,24}(?:[ '-][A-Z][a-z]{1,24}){1,2}","[ \t]+",n,"customer named","patient named","customer name is");
        add(r,true,PrivacyType.PAYMENT,false,MONEY,FIELD_GAP,Guard.CARD_AMOUNT,"amount");
        add(r,true,PrivacyType.REMITTANCE,false,MONEY,FIELD_GAP,Guard.TRANSFER_AMOUNT,"amount");
        add(r,true,PrivacyType.PAYMENT,false,MONEY,"[ \t]+",Guard.CARD_AMOUNT,"paid","charged");
        add(r,true,PrivacyType.PAYMENT,true,MONEY,"[ \t]+(?:was|were)[ \t]+",Guard.CARD_AMOUNT,"charged","paid");
        add(r,true,PrivacyType.DEPOSIT,true,MONEY,"[ \t]+(?:was|were)[ \t]+",Guard.ACCOUNT_AMOUNT,"deposited");
        add(r,true,PrivacyType.WITHDRAWAL,true,MONEY,"[ \t]+(?:was|were)[ \t]+",Guard.ACCOUNT_AMOUNT,"withdrawn");
        add(r,true,PrivacyType.DEPOSIT,false,MONEY,"[ \t]+",Guard.ACCOUNT_AMOUNT,"deposited");
        add(r,true,PrivacyType.WITHDRAWAL,false,MONEY,"[ \t]+",Guard.ACCOUNT_AMOUNT,"withdrew");
        add(r,true,PrivacyType.REPAYMENT,false,MONEY,"[ \t]+",Guard.ACCOUNT_AMOUNT,"repaid");
        add(r,true,PrivacyType.REMITTANCE,false,MONEY,"[ \t]+",Guard.TRANSFER_AMOUNT,"remitted","transferred");
        add(r,true,PrivacyType.NAME_KR,false,"[가-힣]{2,5}",FIELD_GAP,Guard.TRANSFER_SENDER,"sender");
        add(r,true,PrivacyType.NAME_KR,false,"[가-힣]{2,5}",FIELD_GAP,Guard.BUSINESS_REP,"representative");
        add(r,true,PrivacyType.ADDRESS_INTL,false,"[0-9]{1,6}[ \t]+(?:[A-Za-z][A-Za-z0-9.-]{0,23}[ \t]+){1,4}(?:Street|St\\.|Road|Rd\\.|Avenue|Ave\\.|Lane|Ln\\.|Drive|Dr\\.)(?:[ \t]+(?:Apt|Apartment|Unit|Suite)[ \t]+[A-Za-z0-9-]{1,12})?","[ \t]+",n,"lives at","resides at","home address is");
        // 금액형 항목은 카탈로그 양쪽 명칭을 같은 개인 소유·금액 문법으로 연결한다.
        RulePattern commonLink=grammar(g,true);
        for(TypeInfo info:TypeCatalog.builtIn().all()){
            if(info.group()!=TypeGroup.CREDIT)continue;
            String id=info.type().id();
            if(!(ValueBoundary.NUMERIC_FIELDS.contains(id)||java.util.Arrays.asList("ASSET","INTEREST_RATE","CREDIT_LIMIT","INSURANCE_PREMIUM","INSURANCE_BENEFIT","INSURANCE_CLAIM","GUARANTEE","PAYROLL").contains(id)))continue;
            // 가운데점으로 병기한 한글 역할도 개인 귀속 조건으로 처리한다.
            List<String> names=new ArrayList<String>();
            names.add(info.nameEn());
            names.add(info.nameKo());
            int divider=info.nameKo().indexOf('·');
            if(divider>=0){
                String tail=info.nameKo().substring(divider+1);
                int space=tail.indexOf(' ');
                names.add(tail);
                names.add(info.nameKo().substring(0,divider)+(space<0?"":tail.substring(space)));
            }
            for(String name:names){
                String anchor=name.toLowerCase(Locale.ROOT);
                if(r.stream().noneMatch(rule->!rule.before&&rule.anchor.equals(anchor)&&rule.link==commonLink))
                    add(r,name.equals(info.nameEn()),info.type(),false,id.startsWith("CREDIT_")&&!id.equals("CREDIT_LIMIT")?SCORE:MONEY,g,Guard.PERSONAL_FINANCE,anchor);
            }
        }
        Map<Character,List<Rule>> m=new HashMap<Character,List<Rule>>();
        for(Rule rule:r)m.computeIfAbsent(SyntaxChars.lower(rule.anchor.charAt(0)),k->new ArrayList<Rule>()).add(rule);
        // 긴 앵커 우선: "outstanding loan balance"가 "outstanding loan"보다 먼저 평가된다.
        for(List<Rule> rules:m.values())rules.sort(Comparator.comparingInt((Rule x)->-x.anchor.length()));
        for(Map.Entry<Character,List<Rule>> e:m.entrySet())e.setValue(Collections.unmodifiableList(e.getValue()));
        return Collections.unmodifiableMap(m);
    }

    @Override public void collect(SourceText in,LexicalIndex lex,CandidateSink sink,WorkLimit work){
        String s=in.view();String lower=s.toLowerCase(Locale.ROOT);
        // 소문자 변환으로 길이가 바뀌는 입력은 원문을 그대로 비교한다(좌표 보존).
        if(lower.length()!=s.length())lower=s;
        OwnerEvidence owners=null;
        for(int i=0;i<s.length();i++){
            work.spend(1);List<Rule> rules=INDEX.get(SyntaxChars.lower(s.charAt(i)));if(rules==null)continue;
            String matchedAnchor=null;
            for(Rule r:rules){work.spend(1);
                int hs=i,he=i+r.anchor.length();
                if(he>s.length()||!lower.regionMatches(true,hs,r.anchor,0,r.anchor.length()))continue;
                // 영어 앵커는 단어 경계가 필요하다. 더 긴 앵커가 이미 같은 위치에서 일치했으면 그 접두 앵커는 건너뛴다.
                if(r.english&&(SyntaxChars.word(SyntaxChars.at(s,hs-1))||SyntaxChars.word(SyntaxChars.at(s,he))))continue;
                if(matchedAnchor!=null&&matchedAnchor.length()>r.anchor.length()&&!matchedAnchor.equals(r.anchor)&&matchedAnchor.startsWith(r.anchor))continue;
                int[] region=region(s,hs,he,work);int lo=region[0],hi=region[1];
                int[] span=connect(s,r,lo,hi,hs,he,work);if(span==null)continue;
                // 값 전이의 두 번째 값은 첫 값과 같은 관계 판정을 공유해 함께 후보로 낸다.
                for(int k=0;k+1<span.length;k+=2){
                int a=span[k],b=span[k+1];
                if(a==b||!validBoundary(s,a,b,r.type,r.money))continue;
                if(negative(s,lo,hs,r,work))continue;
                if(r.guard==Guard.PERSONAL_FINANCE){if(owners==null)owners=new OwnerEvidence(s,work);if(!personalOwner(s,lo,hs,owners,work)&&!ownerAfter(s,b,hi,owners,work))continue;}
                if(!guard(s,r,lo,hi,hs,he,a,b,work))continue;
                ValidatorResult v=validate(s,a,b,r.type);if(v==ValidatorResult.FAILED)continue;
                matchedAnchor=r.anchor;
                Candidate c=new Candidate(in.start(a),in.end(b),r.type,r.type.id()+".relation",Candidate.Origin.RELATION,
                        score(r,v),0,v,null,null).evidence(r.english?"RELATION_EN":"RELATION_KO").evidence("VALUE_BOUNDARY");
                if(r.guard!=Guard.NONE)c=c.evidence("CORROBORATED_ROLE");
                // 계좌 역할을 직접 이름 붙인 관계("bank account 값", 계좌 제약조건)는 명시 역할 근거로 형식만 맞는 다른 유형과 경쟁한다.
                if(r.type.equals(PrivacyType.BANK_ACCOUNT)&&(r.anchor.equals("bank account")||r.guard==Guard.DB_ACCOUNT))c=c.evidence("DIRECT_ACCOUNT_ROLE").evidence(Candidate.FIELD_NAME);
                sink.add(c);
                }
            }
        }
    }
    /** 근거별 신뢰도: 관계 기본 80, 업무 역할 보강 +5, 형식 검증 +10 */
    private static int score(Rule r,ValidatorResult v){int s=80;if(r.guard!=Guard.NONE)s+=5;if(v==ValidatorResult.PASSED)s+=10;return Math.min(100,s);}
    /** 행·문장 경계와 탐색 창(96자) 안의 관계 영역 */
    private static int[] region(String s,int hs,int he,WorkLimit work){
        int lo=hs;while(lo>0&&hs-lo<WINDOW&&!clauseBreak(s,lo-1)){work.spend(1);lo--;}
        int hi=he;while(hi<s.length()&&hi-he<WINDOW&&!clauseBreak(s,hi)){work.spend(1);hi++;}
        return new int[]{lo,hi};
    }
    /** 강한 절 경계: 개행·세미콜론·파이프, 공백이 뒤따르는 문장 부호 */
    private static boolean clauseBreak(String s,int i){
        char c=s.charAt(i);if(c=='\n'||c=='\r'||c==';'||c=='|')return true;
        return (c=='.'||c=='!'||c=='?')&&(i+1>=s.length()||Character.isWhitespace(s.charAt(i+1)));
    }
    private static int[] connect(String s,Rule r,int lo,int hi,int hs,int he,WorkLimit work){
        if(!r.before){
            RulePattern.Match gap=r.link.prefix(s,he,hi,work);if(gap==null)return null;
            int start=gap.end();
            // 금액 앞 부사와 통화 코드는 숫자 보호 구간에 넣지 않는다.
            if(r.money){
                for(String modifier:new String[]{"currently","now","approximately","about","현재","약"}){
                    int end=start+modifier.length();
                    if(end<hi&&s.regionMatches(true,start,modifier,0,modifier.length())&&SyntaxChars.space(s.charAt(end))){
                        start=end;
                        while(start<hi&&SyntaxChars.space(s.charAt(start))){work.spend(1);start++;}
                        break;
                    }
                }
                if(currency(s,start)&&start+3<hi){
                    start+=3;
                    while(start<hi&&SyntaxChars.space(s.charAt(start))){work.spend(1);start++;}
                }
            }
            // 인용 값("$57,400", ‘713’): 여는 부호 안쪽이 값이며 값 바로 뒤에 짝이 맞는 닫는 부호가 있어야 한다.
            char close=start<hi?QuoteBoundary.closing(s.charAt(start)):0;
            // 대괄호·괄호로 감싼 값("입금 계좌 [123-456-789012] 확인")도 같은 규칙이다(닫는 괄호가 값 바로 뒤에 있어야 함).
            if(close==0&&start<hi&&(s.charAt(start)=='['||s.charAt(start)=='('))close=s.charAt(start)=='['?']':')';
            if(close!=0)start++;
            // 부호·음수 수식어는 원문에 남기고 실제 숫자에서 보호 구간을 시작한다.
            if(r.money){
                for(String sign:new String[]{"negative","positive","minus","plus","마이너스","플러스","-","−","+"}){
                    int after=start+sign.length();
                    if(after<hi&&s.regionMatches(true,start,sign,0,sign.length())
                            &&(sign.length()==1||SyntaxChars.space(s.charAt(after)))){
                        start=after;
                        while(start<hi&&SyntaxChars.space(s.charAt(start))){work.spend(1);start++;}
                        break;
                    }
                }
            }
            if(start>=hi||!valueStart(s,start,r.numeric))return null;
            RulePattern.Match value=r.value.prefix(s,start,hi,work);
            if(value==null||value.end()<=start)return null;
            if(close!=0&&SyntaxChars.at(s,value.end())!=close)return null;
            int end=value.end();int[] next=transition(s,r,close!=0?end+1:end,hi,work);
            return next==null?new int[]{start,end}:new int[]{start,end,next[0],next[1]};
        }
        // 앞쪽 값: 같은 절 안의 값 시작 후보만 확인하고 연결 문법이 앵커까지의 간격 전체와 일치해야 한다.
        for(int p=lo;p<hs;p++){work.spend(1);
            if(!valueStart(s,p,r.numeric)||SyntaxChars.word(SyntaxChars.at(s,p-1))&&!SyntaxChars.hangul(SyntaxChars.at(s,p)))continue;
            if(SyntaxChars.digit(SyntaxChars.at(s,p))&&",.-".indexOf(SyntaxChars.at(s,p-1))>=0&&SyntaxChars.digit(SyntaxChars.at(s,p-2)))continue;
            RulePattern.Match value=r.value.prefix(s,p,hs,work);if(value==null||value.end()<=p)continue;
            if(r.link.full(s,value.end(),hs,work))return new int[]{p,value.end()};
        }
        return null;
    }
    /** 단위 표기(점·원·만원 등)는 값 뒤에 붙을 수 있으나 값 구간에는 넣지 않는다. */
    private static final String[] UNITS={"만원","억원","천원","달러","점","원"};
    /** 숫자 또는 가림 값 바로 뒤 단위를 찾는다. 단위 뒤 한국어 어미의 탐지를 분리할 때도 같은 집합을 쓴다. */
    static int unitLength(String text){for(String unit:UNITS)if(text.startsWith(unit))return unit.length();return 0;}
    /**
     * 값 전이의 두 번째 값: "X to Y"(영어), "X[단위]에서 Y[단위](으)로"(한국어). 같은 값 문법으로 읽으며 없으면 null.
     * 첫 값과 같은 관계(유형·주체)를 공유한다(예: "신용점수가 785점에서 810점으로", "improved from 650 to 780").
     */
    private static int[] transition(String s,Rule r,int p,int hi,WorkLimit work){
        int q=p;
        if(r.english){
            if(!s.regionMatches(true,q," to ",0,4))return null;q+=4;
        }else{
            for(String u:UNITS)if(s.startsWith(u,q)){q+=u.length();break;}
            if(!s.startsWith("에서",q))return null;q+=2;while(q<hi&&(s.charAt(q)==' '||s.charAt(q)=='\t'))q++;
        }
        if(q>=hi||!valueStart(s,q,r.numeric))return null;
        work.spend(1);RulePattern.Match v=r.value.prefix(s,q,hi,work);if(v==null||v.end()<=q)return null;
        int e=v.end();
        if(!r.english){int u=e;for(String unit:UNITS)if(s.startsWith(unit,u)){u+=unit.length();break;}if(!s.startsWith("으로",u)&&!s.startsWith("로",u))return null;}
        return new int[]{q,e};
    }
    private static boolean valueStart(String s,int a,boolean numeric){
        if(a>=s.length())return false;char c=s.charAt(a);
        if(numeric)return SyntaxChars.digit(c)||"₩$£€".indexOf(c)>=0;
        // Base64 연계정보 값은 +·/로 시작할 수 있다.
        return Character.isLetterOrDigit(c)||c=='+'||c=='/';
    }
    private static final String[] CURRENCIES={"KRW","USD","EUR","JPY","GBP","CNY","CAD","AUD","CHF","HKD","SGD"};
    private static boolean currency(String s,int p){
        if(p<0||p+3>s.length())return false;
        for(String code:CURRENCIES)if(s.regionMatches(true,p,code,0,3))return true;
        return false;
    }
    private static boolean validBoundary(String s,int a,int b,PrivacyType t,boolean money){
        char left=SyntaxChars.at(s,a-1),right=SyntaxChars.at(s,b);
        if(SyntaxChars.alnum(left)&&!(money&&currency(s,a-3)&&!SyntaxChars.word(SyntaxChars.at(s,a-4))))return false;
        if(SyntaxChars.alnum(right)&&!(money&&currency(s,b)&&!SyntaxChars.word(SyntaxChars.at(s,b+3))))return false;
        if(SyntaxChars.digit(SyntaxChars.at(s,a))&&(left==','||left=='.'||left=='-')&&SyntaxChars.digit(SyntaxChars.at(s,a-2)))return false;
        if(SyntaxChars.digit(SyntaxChars.at(s,b-1))&&(right==','||right=='.'||right=='-')&&SyntaxChars.digit(SyntaxChars.at(s,b+1)))return false;
        if(t.equals(PrivacyType.NAME_INTL)){for(String w:s.substring(a,b).split("[ '-]"))if(w.isEmpty()||!Character.isUpperCase(w.charAt(0)))return false;}
        return true;
    }
    private static ValidatorResult validate(String s,int a,int b,PrivacyType t){
        if(t.equals(PrivacyType.BANK_ACCOUNT)){int n=0;for(int i=a;i<b;i++)if(SyntaxChars.digit(s.charAt(i)))n++;return n>=8&&n<=16?ValidatorResult.PASSED:ValidatorResult.FAILED;}
        if(t.equals(PrivacyType.CREDIT_SCORE)){int n=0;for(int i=a;i<b;i++)n=n*10+s.charAt(i)-'0';return n<=1000?ValidatorResult.PASSED:ValidatorResult.FAILED;}
        if(t.equals(PrivacyType.DOB)){try{
            if(SyntaxChars.letter(SyntaxChars.at(s,a))){java.time.LocalDate.parse(s.substring(a,b),new java.time.format.DateTimeFormatterBuilder().parseCaseInsensitive().appendPattern("MMMM d, uuuu").toFormatter(Locale.ENGLISH).withResolverStyle(java.time.format.ResolverStyle.STRICT));return ValidatorResult.PASSED;}
            String[] p=s.substring(a,b).replace('년','-').replace('월','-').replace("일","").replace('/','-').replace(" ","").split("-");
            java.time.LocalDate.of(Integer.parseInt(p[0]),Integer.parseInt(p[1]),Integer.parseInt(p[2]));return ValidatorResult.PASSED;
        }catch(RuntimeException e){return ValidatorResult.FAILED;}}
        return ValidatorResult.NOT_APPLICABLE;
    }
    /** 개인 금융 관계 유형(조직·시스템 주체이면 개인정보가 아니다) */
    private static boolean personalFinance(PrivacyType t){
        return t.equals(PrivacyType.INCOME)||t.equals(PrivacyType.SALARY)||t.equals(PrivacyType.LOAN_AMOUNT)||t.equals(PrivacyType.LOAN_BALANCE)
            ||t.equals(PrivacyType.BALANCE)||t.equals(PrivacyType.DELINQUENCY)||t.equals(PrivacyType.ADDRESS_INTL)
            // 신용점수·등급도 조직 주체(기업·기관)의 값이면 개인신용정보가 아니다(M63).
            ||t.equals(PrivacyType.CREDIT_SCORE)||t.equals(PrivacyType.CREDIT_GRADE);
    }
    /** 집계 수식어(평균·합계 등): 앵커 바로 앞에 오면 개인 값이 아니라 통계 값이다(M63). */
    private static final String[] AGGREGATES={"평균","합계","총","전체","통계","중위","중앙값","average","avg","mean","median","total","overall","aggregate"};
    /** 앵커 바로 앞 낱말(최대 2개)이 집계 수식어인지 */
    private static boolean aggregate(String s,int start,int anchor,WorkLimit work){
        List<int[]> words=words(s,start,anchor,work);
        for(int k=words.size()-1,seen=0;k>=0&&seen<2;k--,seen++){String x=s.substring(words.get(k)[0],words.get(k)[1]).toLowerCase(Locale.ROOT);
            for(String a:AGGREGATES)if(x.equals(a))return true;}
        // 한글 붙임 표기("평균신용점수")는 앵커 바로 앞 글자열로 본다.
        for(String a:AGGREGATES)if(anchor-a.length()>=start&&s.regionMatches(true,anchor-a.length(),a,0,a.length())&&SyntaxChars.hangul(a.charAt(0)))return true;
        return false;
    }
    /**
     * 값 바로 뒤 괄호 안의 개인 소유자(M63): "예금잔액: 12,345,678원 (고객 홍길동)", "(qa@example.invalid)". 괄호 안은 선택적 개인 역할 명사
     * 뒤의 검증된 개인 식별자 또는 성명 형태여야 한다.
     */
    private static boolean ownerAfter(String s,int b,int hi,OwnerEvidence owners,WorkLimit work){
        int p=b;
        for(String unit:new String[]{"만원","원","점"})if(s.startsWith(unit,p)){p+=unit.length();break;}
        while(p<hi&&SyntaxChars.space(s.charAt(p)))p++;
        if(p>=hi||SyntaxChars.at(s,p)!='(')return false;
        int open=p;
        int close=s.indexOf(')',open);if(close<0||close-open>48)return false;
        int a=open+1;while(a<close&&SyntaxChars.space(s.charAt(a)))a++;
        for(String role:PERSON_KO)if(s.startsWith(role,a)&&a+role.length()<close&&SyntaxChars.space(s.charAt(a+role.length()))){a+=role.length();while(a<close&&SyntaxChars.space(s.charAt(a)))a++;break;}
        int e=close;while(e>a&&SyntaxChars.space(s.charAt(e-1)))e--;
        work.spend(e-a+1L);
        if(e>a&&owners.identifierAt(a,e,true)==e)return true;
        String w=s.substring(a,e);if(w.endsWith("님")||w.endsWith("씨"))w=w.substring(0,w.length()-1);
        return KoreanNames.bareName(w);
    }
    private static boolean negative(String s,int lo,int anchor,Rule r,WorkLimit work){
        int start=lo;for(int i=anchor-1;i>=lo;i--){work.spend(1);if(s.charAt(i)==','&&!SyntaxChars.digit(SyntaxChars.at(s,i-1))){start=i+1;break;}}
        if((personalFinance(r.type)||r.guard==Guard.PERSONAL_FINANCE)&&(subject(s,start,anchor,work)==2||aggregate(s,start,anchor,work)))return true;
        if(!r.english)return false;
        // 영어 부정: 앵커 앞 4단어 안의 not/never/no/cannot(보조 동사·부사는 건너뜀)
        List<int[]> words=words(s,start,anchor,work);
        for(int k=words.size()-1,seen=0;k>=0&&seen<4;k--,seen++){int[] w=words.get(k);String x=s.substring(w[0],w[1]).toLowerCase(Locale.ROOT);
            if(x.equals("not")||x.equals("never")||x.equals("no")||x.equals("cannot")||x.equals("didn't")||x.equals("doesn't")||x.equals("wasn't"))return true;
            if(!java.util.Arrays.asList("really","actually","reportedly","recently","ever","have","has","had","was","were","did","does","do").contains(x))break;}
        return false;
    }
    private static List<int[]> words(String s,int a,int b,WorkLimit work){
        List<int[]> out=new ArrayList<int[]>();
        for(int i=a;i<b;){work.spend(1);if(!SyntaxChars.alnum(s.charAt(i))&&s.charAt(i)!='\''){i++;continue;}int j=i;while(j<b&&(SyntaxChars.alnum(s.charAt(j))||s.charAt(j)=='\''||s.charAt(j)=='’')){work.spend(1);j++;}out.add(new int[]{i,j});i=j;}
        return out;
    }
    private static final String[] PERSON_EN={"customer","employee","patient","applicant","individual","person","he","she","they","i","user","borrower"};
    private static final String[] ORG_EN={"company","corporation","corporate","treasury","business","server","enterprise","organization","firm","service","process","device"};
    // 개인 역할의 어휘만 공유한다. 소유 관계와 민감 술어는 각 문맥에서 별도로 검증한다.
    static final List<String> PERSON_KO=java.util.Collections.unmodifiableList(java.util.Arrays.asList(
            "고객","고객님","사용자","직원","회원","사원","학생","본인","신청자","가입자","환자",
            "피보험자","근로자","당사자","개인","그녀","그","사람","차주","대출자"));
    private static final String[] ORG_KO={"회사","기업","법인","기관","서버","시스템","서비스"};
    /**
     * 가장 가까운 문법 주어: 0 없음, 1 개인, 2 조직·시스템. 상위 비트는 주어 끝 위치.
     * 전치사 뒤 조직 명사(at the company)는 소속 수식어이므로 주어로 보지 않는다.
     */
    private static long subjectEvidence(String s,int lo,int anchor,WorkLimit work){
        List<int[]> words=words(s,lo,anchor,work);int subject=-1,end=0;boolean org=false;
        for(int k=words.size()-1;k>=0;k--){int[] w=words.get(k);String x=s.substring(w[0],w[1]).toLowerCase(Locale.ROOT);
            // 소유격 주어("customer's")는 명사와 소유 연결('s)로 나눈다: 주어 끝은 아포스트로피 앞이다.
            int wordEnd=w[1];if(x.endsWith("'s")||x.endsWith("’s")){x=x.substring(0,x.length()-2);wordEnd-=2;}
            if(java.util.Arrays.asList(PERSON_EN).contains(x)){subject=w[0];end=wordEnd;org=false;break;}
            if(java.util.Arrays.asList(ORG_EN).contains(x)){int j=k-1;
                while(j>=0&&java.util.Arrays.asList("the","a","an","this","that","their","his","her","our","its").contains(s.substring(words.get(j)[0],words.get(j)[1]).toLowerCase(Locale.ROOT)))j--;
                if(j>=0&&java.util.Arrays.asList("at","for","of","from","in","by").contains(s.substring(words.get(j)[0],words.get(j)[1]).toLowerCase(Locale.ROOT)))continue;
                subject=w[0];end=w[1];org=true;break;}
        }
        // 한국어 명사 주어(조사 있음/없음). 영어 주어보다 뒤에 있는 것만 본다.
        for(int i=anchor;i>Math.max(lo,subject);){
            int b=i;while(b>lo&&!SyntaxChars.hangul(s.charAt(b-1)))b--;int a=b;while(a>lo&&SyntaxChars.hangul(s.charAt(a-1))){work.spend(1);a--;}
            if(a==b)break;i=a;
            String run=s.substring(a,b);String noun="은는이가의".indexOf(run.charAt(run.length()-1))>=0?run.substring(0,run.length()-1):run;
            if(java.util.Arrays.asList(ORG_KO).contains(noun)||java.util.Arrays.asList(ORG_KO).contains(run)){subject=a;end=b;org=true;break;}
            if(PERSON_KO.contains(noun)||PERSON_KO.contains(run)){subject=a;end=a+noun.length();org=false;break;}
        }
        return subject<0?0:((long)end<<2)|(org?2:1);
    }
    private static int subject(String s,int lo,int anchor,WorkLimit work){return (int)(subjectEvidence(s,lo,anchor,work)&3);}
    /**
     * 개인 금융 명사의 소유 관계: 개인 주어 뒤의 검증된 식별자·이름과 소유격/직접 서술, 또는 주어 없이
     * 검증된 개인 식별자 바로 뒤의 소유격. 이전 탐지 후보는 사용하지 않는다.
     */
    static boolean personalOwner(String s,int lo,int anchor,OwnerEvidence owners,WorkLimit work){
        // 소유격과 항목 사이의 한정 수식어만 건너뛴다. 다른 주체나 절을 넘지 않는다.
        for(int n=0;n<3;n++){
            int b=anchor;
            while(b>lo&&SyntaxChars.space(s.charAt(b-1))){work.spend(1);b--;}
            int a=b;
            while(a>lo&&Character.isLetter(s.charAt(a-1))&&b-a<20){work.spend(1);a--;}
            if(!MODIFIERS.contains(s.substring(a,b).toLowerCase(Locale.ROOT)))break;
            anchor=a;
        }
        long evidence=subjectEvidence(s,lo,anchor,work);int kind=(int)(evidence&3);
        if(kind==2)return false;
        if(kind==1&&ownerBridge(s,(int)(evidence>>>2),anchor,owners,work))return true;
        // 주어 없는 소유격: "qa@example.invalid's loan amount", "010-1234-5678의 대출금액"
        int e=anchor;while(e>lo&&SyntaxChars.space(s.charAt(e-1)))e--;
        // 앵커 바로 앞 성명 소유격은 개인 주어 뒤에서도 같다("고객 김민수의 예금잔액"). 기관 주어(kind=2)는 위에서 이미 제외했다.
        if(bareOwner(s,lo,e,work))return true;
        for(String bridge:new String[]{"'s","’s","님의","의"}){
            int b=e-bridge.length();if(b<=lo||!s.regionMatches(true,b,bridge,0,bridge.length()))continue;
            int idEnd=b;if(SyntaxChars.at(s,idEnd-1)==')')idEnd--;
            if(owners.endingAt(idEnd,Math.max(lo,idEnd-64)))return true;
        }
        return false;
    }
    /**
     * 앵커 바로 앞 성명 형태(M63): "홍길동 급여", "홍길동의 예금잔액", "홍길동님 급여". 이름 앞은 절 시작이거나 공백·문장 부호다.
     */
    private static boolean bareOwner(String s,int lo,int e,WorkLimit work){
        int b=e;
        for(String bridge:new String[]{"님의","씨의","의","님","씨"})if(b-bridge.length()>lo&&s.startsWith(bridge,b-bridge.length())){b-=bridge.length();break;}
        int a=b;while(a>lo&&SyntaxChars.hangul(s.charAt(a-1))&&b-a<5){work.spend(1);a--;}
        if(a==b||a>lo&&SyntaxChars.hangul(s.charAt(a-1)))return false;
        if(a>lo&&!SyntaxChars.space(s.charAt(a-1))&&"([\"'“‘:,".indexOf(s.charAt(a-1))<0)return false;
        return KoreanNames.bareName(s.substring(a,b));
    }
    private static final List<String> MODIFIERS=java.util.Arrays.asList("current","available","outstanding","remaining","previous","monthly","annual","net","unpaid","현재","기존","잔여","이전","미상환","최종","월","연");
    private static final String[] OWNER_BRIDGES={"의","'s","’s","은","는","이","가","has a","has an","has","holds a","holds an","holds","reported a","reported an","owes a","owes an","obtained a","obtained an","took out a"};
    private static boolean ownerBridge(String s,int a,int end,OwnerEvidence owners,WorkLimit work){
        if(a<0||a>=end||end-a>WINDOW)return false;
        while(a<end&&SyntaxChars.space(s.charAt(a)))a++;
        if(SyntaxChars.at(s,a)=='('){
            // 괄호 안 식별자는 검증된 개인 식별자여야 한다.
            int close=s.indexOf(')',a);if(close<0||close>=end||close-a>48)return false;
            if(owners.identifierAt(a+1,close,true)!=close)return false;
            a=close+1;
        }else{
            int id=owners.identifierAt(a,end,true);
            if(id>a)a=id;
            else{int name=personName(s,a,end,work);if(name>a)a=name;}
        }
        while(a<end&&SyntaxChars.space(s.charAt(a)))a++;
        int b=end;while(b>a&&SyntaxChars.space(s.charAt(b-1)))b--;
        if(a==b)return true; // 개인 역할 명사 바로 뒤의 관계 명사: "customer loan amount"
        work.spend(b-a+1L);
        for(String bridge:OWNER_BRIDGES)if(bridgeMatches(s,a,b,bridge))return true;
        return false;
    }
    /**
     * 주어 뒤 이름: "named Alice Example"(대문자 단어 1~3개) 또는 한국어 성+이름 2~4음절 뒤 존칭(님·씨).
     * 반환값은 이름 끝(존칭 포함). 이름이 아니면 -1.
     */
    private static int personName(String s,int a,int end,WorkLimit work){
        if(s.regionMatches(true,a,"named",0,5)&&SyntaxChars.space(SyntaxChars.at(s,a+5))){
            int p=a+5,words=0,last=-1;
            while(p<end&&words<3){while(p<end&&SyntaxChars.space(s.charAt(p)))p++;if(p>=end||!Character.isUpperCase(s.charAt(p)))break;
                int q=p+1;while(q<end&&(s.charAt(q)>='a'&&s.charAt(q)<='z')){work.spend(1);q++;}if(q-p<2)break;words++;last=q;p=q;}
            return words>0?last:-1;
        }
        if(SURNAMES.indexOf(SyntaxChars.at(s,a))>=0){
            int q=a;while(q<end&&SyntaxChars.hangul(s.charAt(q))&&q-a<6){work.spend(1);q++;}
            for(int n=Math.min(q,a+4);n>=a+2;n--){char h=SyntaxChars.at(s,n);if(h=='님'||h=='씨')return n+1;}
        }
        return -1;
    }
    private static boolean bridgeMatches(String s,int a,int b,String bridge){
        for(int i=0;i<bridge.length();i++){char ch=bridge.charAt(i);
            if(ch==' '){if(a>=b||(s.charAt(a)!=' '&&s.charAt(a)!='\t'))return false;while(a<b&&(s.charAt(a)==' '||s.charAt(a)=='\t'))a++;}
            else if(a>=b||Character.toLowerCase(s.charAt(a++))!=ch)return false;}
        return a==b;
    }
    /** 업무 역할 가드: 같은 행·절의 카드/계좌/이체 근거, 계좌 제약조건, 이름 형식 */
    private static boolean guard(String s,Rule r,int lo,int hi,int hs,int he,int a,int b,WorkLimit work){
        switch(r.guard){
            case DB_ACCOUNT:return accountConstraint(s,b,hi);
            case CARD_AMOUNT:case TRANSFER_AMOUNT:case ACCOUNT_AMOUNT:case PERSONAL_BALANCE:{
                work.spend(hi-lo+1L);String near=s.substring(lo,hi).toLowerCase(Locale.ROOT);
                boolean card=near.contains("cardnumber")||near.contains("cardno")||near.contains("card number")||near.contains("카드")||word(near,"card")||priorNumber(s,lo,a,true,work);
                boolean account=word(near,"account")||near.contains("accountno")||near.contains("accountnumber")||near.contains("fromaccount")||near.contains("toaccount")||near.contains("계좌")||priorNumber(s,lo,a,false,work);
                switch(r.guard){
                    case CARD_AMOUNT:return card;
                    case TRANSFER_AMOUNT:return account&&(near.contains("이체")||near.contains("송금")||near.contains("transfer")||near.contains("remit"));
                    case ACCOUNT_AMOUNT:return account;
                    default:return account&&(near.contains("출금")||near.contains("잔액")||near.contains("납부"));
                }
            }
            case TRANSFER_SENDER:case BUSINESS_REP:{
                if(SURNAMES.indexOf(s.charAt(a))<0||SyntaxChars.hangul(SyntaxChars.at(s,b)))return false;
                work.spend(hi-lo+1L);String near=s.substring(lo,hi).toLowerCase(Locale.ROOT);
                return r.guard==Guard.TRANSFER_SENDER?(near.contains("fromaccount")||near.contains("toaccount")||near.contains("이체"))
                        :(near.contains("businessno")||near.contains("corporateno")||near.contains("사업자등록번호"));
            }
            default:return true;
        }
    }
    private static boolean word(String s,String key){for(int i=s.indexOf(key);i>=0;i=s.indexOf(key,i+1))if(!SyntaxChars.word(SyntaxChars.at(s,i-1))&&!SyntaxChars.word(SyntaxChars.at(s,i+key.length())))return true;return false;}
    /** 값 앞의 카드번호(Luhn) 또는 계좌번호(8~16자리 + 에서/으로/로) 근거 */
    private static boolean priorNumber(String s,int lo,int end,boolean card,WorkLimit work){
        for(int i=lo;i<end;){work.spend(1);
            if(!SyntaxChars.digit(s.charAt(i))||SyntaxChars.word(SyntaxChars.at(s,i-1))||SyntaxChars.at(s,i-1)==','||SyntaxChars.at(s,i-1)=='.'){i++;continue;}
            int j=i;StringBuilder d=new StringBuilder();
            while(j<end&&(SyntaxChars.digit(s.charAt(j))||s.charAt(j)=='-'&&SyntaxChars.digit(SyntaxChars.at(s,j+1)))){work.spend(1);if(SyntaxChars.digit(s.charAt(j)))d.append(s.charAt(j));j++;}
            int n=d.length();
            if(!SyntaxChars.word(SyntaxChars.at(s,j))&&SyntaxChars.at(s,j)!=','){
                if(card&&n>=13&&n<=19&&Validators.forType(PrivacyType.CARD_PAN,d.toString())==ValidatorResult.PASSED)return true;
                if(!card&&n>=8&&n<=16&&(s.startsWith("에서",j)||s.startsWith("으로",j)||s.startsWith("로",j)))return true;
            }
            i=Math.max(j,i+1);
        }
        return false;
    }
    /** DB 중복 오류의 값과 계좌 유일 제약조건 이름 연결(다른 UNIQUE 키 제외) */
    private static boolean accountConstraint(String s,int end,int hi){
        String tail=s.substring(end,hi).toLowerCase(Locale.ROOT);
        if(!tail.startsWith("' for key '"))return false;
        int close=tail.indexOf('\'',11);if(close<11)return false;
        String key=tail.substring(11,close);int dot=key.lastIndexOf('.');if(dot>=0)key=key.substring(dot+1);
        String normalized=RoleDictionary.normalize(key);
        for(String prefix:new String[]{"uk","uq","unique"})if(normalized.startsWith(prefix)){normalized=normalized.substring(prefix.length());break;}
        return RoleDictionary.known(normalized).contains(PrivacyType.BANK_ACCOUNT);
    }
}
