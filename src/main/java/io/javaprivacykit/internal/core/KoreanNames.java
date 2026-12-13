package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * 한국어 이름(NAME_KR) 문맥 탐지(TYPE-02, DET-06). 한글 어절에서 성씨로 시작하는 2~4자(복성 3~5자) 이름 후보를 분리하고,
 * 근거별 점수를 합산한다: 성씨 30, 호칭(님·씨·고객님 등, 괄호 식별번호 뒤 호칭 포함) 35, 직함 인접 35, 같은 문장의 이름 문맥어 40,
 * 이름 필드 키 50. 일반어·시도명·직함 명사와 "일반어+접미" 복합명사, 소유격 수식("고객님의 …")은 근거로 쓰지 않는다.
 * 점수 임계는 탐지 모드 정책이 적용한다. 어휘 목록은 실제 개인 명부가 아닌 일반어·성씨 통계 기반 사전이다.
 */
public final class KoreanNames implements Detector {
    private static final String SURNAMES="김이박최정강조윤장임한오서신권황안송류전홍고문양손배백허유남심노하곽성차주우구민진지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제모탁국어은편용예봉경사부엽피탄";
    private static final Set<String> COMPOUND=set("남궁","황보","제갈","선우","독고","사공","서문","동방");
    private static final String PARTICLES="은는이가을를의에께도와과";
    private static final String[] COPULAS={"입니다","이다","이며","이고","이었","였다","이라","이에요","예요","이요","에게","께서"};
    private static final String[] HONORIFICS={"고객님","회원님","선생님","귀하","님","씨"};
    private static final String[] TITLES={"본부장","이사장","부사장","변호사","간호사","사원","주임","대리","과장","차장","부장","팀장","실장","이사","상무","전무","사장","회장","대표","원장","교수","기자","의사","선임","책임","수석"};
    /** 호칭 앞이어도 사람 이름이 아닌 직함·관계·일반 명사 */
    private static final Set<String> HONORIFIC_STEMS=set("사원","주임","대리","과장","차장","부장","팀장","실장","본부장","이사","이사장","상무","전무","부사장","사장","회장","대표","원장","교수","기자","변호사","의사",
            "간호사","선임","책임","수석","박사","선생","회원","손님","소장","반장","신부","형님","고문","조교","강사","기장","감독","작가","시장","군수","도지사","구청장","총장","학장","교장","교감","목사","스님","부모",
            "선배","후배","사모","주인","기사","고객","관리자","담당자","사용자","판매자","구매자","신청자","작성자","수신자","발신자","여러분","의뢰인","아버","어머","할머","할아","주무관","위원","위원장","의원","국장",
            "지점장","점장","매니저","고객센터");
    /** 성씨로 시작하지만 이름이 아닌 흔한 일반어(이름 오탐 제외 목록) */
    private static final Set<String> NOT_NAMES=set("이벤트","이번","이후","이상","이하","이전","이용","이름","이유","이메일","정보","정상","정말","정도","정책","정리","정산","정기","정지","김치","최근","최대","최소","최종","최신",
            "최초","조회","조건","조치","조정","고객","고정","고유","고지","고객님","신청","신규","신고","신용","신분","신청인","오늘","오류","오전","오후","한번","한도","한국","한글","안내","안전","송금","송장","전화",
            "전체","전송","전자","전용","주소","주문","주민","주의","주말","문의","문자","문서","강제","유효","유형","유지","장애","장기","서비스","서명","성명","성별","성공","남자","남은","배송","백업","하나","하루","기본",
            "기간","기타","기록","계좌","변경","방법","방문","우편","원본","원문","권한","구분","구매","국가","공개","공통","공지","진행","진단","지급","지역","지점","차량","채무","천원","마스킹","허용","명의","반영","연락",
            "연체","예금","은행","인증","임시","육아","도로","소득","석사","선택","설정","길이","위치","표시","명세","왕복","금액","금리","옥션","용도","용량","경우","경로","사용","사용자","부서","부분","탁송","어제",
            "여권","추가","현재","함께","노출","하단","곽티슈","성인","민원","진료","지난","엄마","채널","원래","이며","이고","이다","이나","이면","이라","이지","이니","이어","이자","이제","이미","이것","이런",
            "이렇게","이와","이에","이를","이는","이가","이번에","전년","전월","전일","전국","전망","전기","기존","기업","기관","기준","기사","공시","공급","공사","공장","공무원","정부","정치","정당","경제","경기",
            "경찰","경영","사회","사건","사고","사업","사람","사장","주식","주가","주요","주민등록","국내","국외","국회","국제","한편","한때","강남","강서","강북","강원","강화","강조","안정","안건","유가","유통",
            "진출","진행중","지원","지난해","지수","증가","감소","황금","홍보","임금","임원","남부","남북","서울","서부","서명란","조사","조직","조합","최고","최저","장관","장소","양국","양측","오는","오후에","우리",
            "우선","신호","신제품","신상품","문서함","구조","구속","구청","구간","도시","도입","도움","소비","소비자","소송","모두","모든","나머지","마련","마감","반면","반대","방안","방송","변동","변화","배당","백신","허가","현장",
            "현지","현황","연구","연간","연말","연초","예정","예상","예산","원인","원유","위원회","위험","육지","선수","선거","설명","성장","성과","손실","송출","수익","수출","수입","시장","시민","심사","심의",
            "엄격","여름","여부","여행","염려","옥외","왕실","용역","인상","인하","인력","인구","제도","제품","제공","제외","제한","차원","차이","채용","천만","천억","추진","추세","탁월","편의","표준","하락",
            "하반기","함수","허위","혁신","홍수","황사","연락처","주소지","대출","대출금","신용점수","고객센터");
    /** 광역 시도명(정식·약칭)은 이름이 아니다. */
    private static final Set<String> SIDO=set("서울특별시","서울시","부산광역시","부산시","부산","대구광역시","대구시","대구","인천광역시","인천시","인천","광주광역시","광주시","광주","대전광역시","대전시","대전",
            "울산광역시","울산시","울산","세종특별자치시","세종시","세종","경기도","경기","강원특별자치도","강원도","충청북도","충북","충청남도","충남","전북특별자치도","전라북도","전북","전라남도","전남","경상북도","경북",
            "경상남도","경남","제주특별자치도","제주도","제주");
    /** 이름 문맥어(같은 문장 안에서만 근거). 소유격("고객님의 …") 수식은 제외한다. */
    private static final String[] CONTEXT={"고객","담당","수신","받는분","보내는분","성명","이름","작성자","신청인","신청자","회원명","예금주","수취인","송금인","보호자","환자명","성함","상담원","직원"};
    /** 이름 바로 앞에 올 때 근거가 되는 문맥어 어절(조사 없는 형태) */
    private static final Set<String> ADJACENT=set("고객","고객님","담당","담당자","수신자","성명","이름","작성자","신청인","신청자","회원명","예금주","수취인","송금인","보호자","환자명","성함","상담원","직원","받는분","보내는분");
    private static final int WINDOW_BEFORE=64,WINDOW_AFTER=16;
    /** 동사·형용사 서술 어미(이름 어절이 아님) */
    private static final String[] PREDICATE_ENDINGS={"했다","한다","합니다","했습니다","하였다","하였습니다","되었다","되었습니다","됩니다","된다","하다","해요","했어요","있다","없다","있습니다","없습니다"};

    @Override public void collect(SourceText input,LexicalIndex index,CandidateSink sink,WorkLimit work){
        String s=input.view();
        for(int a=0;a<s.length();){
            work.spend(1);
            if(!SyntaxChars.hangul(s.charAt(a))){a++;continue;}
            int b=a;while(b<s.length()&&SyntaxChars.hangul(s.charAt(b))){work.spend(1);b++;}
            int[] span=name(s,a,b,work);
            if(span!=null)sink.add(new Candidate(input.start(span[0]),input.end(span[1]),PrivacyType.NAME_KR,"NAME_KR.context",Candidate.Origin.RELATION,span[2],0,ValidatorResult.NOT_APPLICABLE,null,null).evidence("SURNAME"));
            a=b;
        }
    }
    /** 한글 어절 [a,b)에서 이름 구간과 점수를 찾는다. 없으면 null */
    private static int[] name(String s,int a,int b,WorkLimit work){
        // 이름은 독립 어절에서 시작한다: 숫자·영문에 붙은 한글("1234이며")은 조사·어미다.
        if(a>0&&SyntaxChars.alnum(s.charAt(a-1)))return null;
        int len=b-a;boolean compound=len>=3&&COMPOUND.contains(s.substring(a,a+2));
        if(!compound&&SURNAMES.indexOf(s.charAt(a))<0)return null;
        String run=s.substring(a,b);
        // 숫자를 가린 뒤에도 화폐 단위와 붙은 어미는 이름이 아니다. 재검사에서 새 이름 후보를 만들지 않는다(M63).
        if(a>0&&io.javaprivacykit.internal.rule.ProtectionMarks.mask(s.charAt(a-1))){
            int unit=ContextRelations.unitLength(run);
            if(unit>0){String rest=run.substring(unit);
                if(rest.isEmpty()||rest.length()==1&&PARTICLES.indexOf(rest.charAt(0))>=0||startsWithAny(rest,COPULAS))return null;}
        }
        // 서술어 어미로 끝나는 어절("지정했다", "변경합니다")은 이름이 아니다.
        for(String ending:PREDICATE_ENDINGS)if(run.length()>ending.length()&&run.endsWith(ending))return null;
        // 일반어 + 조사("이메일은", "정보를")는 이름이 아니다.
        for(int cut=0;cut<=2&&run.length()-cut>=2;cut++){
            String stem=run.substring(0,run.length()-cut);boolean particles=true;
            for(int i=stem.length();i<run.length();i++)particles&=PARTICLES.indexOf(run.charAt(i))>=0;
            if(particles&&common(stem))return null;
        }
        int min=compound?3:2,max=compound?5:4;
        for(int l=Math.min(max,len);l>=min;l--){
            work.spend(1);
            String cand=s.substring(a,a+l),rest=s.substring(a+l,b);
            boolean exact=rest.isEmpty();
            boolean honorificAttached=startsWithAny(rest,HONORIFICS);
            boolean particle=rest.length()<=2&&!rest.isEmpty()&&PARTICLES.indexOf(rest.charAt(0))>=0||startsWithAny(rest,COPULAS);
            boolean fullNameCue=l==(compound?4:3)&&(honorificAfter(s,b)||titleAfter(s,b)||identifierAfter(s,b));
            // 끝 글자가 조사인 어절은 "이름+조사"로 먼저 해석한다(명시 호칭·직함이 뒤따르는 보통 길이 이름은 예외).
            if(exact&&l-1>=min&&PARTICLES.indexOf(cand.charAt(l-1))>=0&&!fullNameCue)continue;
            // 호칭이 붙은 어절("안채원님")은 호칭을 뗀 이름부터 해석한다.
            if((exact||particle)&&endsWithHonorific(cand,min))continue;
            if(!(exact||honorificAttached||particle))continue;
            if(honorificAttached&&(HONORIFIC_STEMS.contains(cand)||cand.length()>=3&&HONORIFIC_STEMS.contains(cand.substring(1))))return null;
            if(common(cand))return null;
            int score=30;
            boolean honorific=honorificAttached||honorificAfter(s,b)||identifierAfter(s,b);
            if(honorific)score+=35;
            boolean title=titleAround(s,a,b);if(title)score+=35;
            boolean context=contextNear(s,a,a+l,work);if(context)score+=40;
            boolean adjacent=contextAdjacent(s,a,work);
            // 2음절 이름(성+외자)은 일반 단어와 구별이 어려우므로 호칭·바로 앞 문맥어·직함이 있을 때만 보고한다.
            if(!compound&&l==2&&!(honorific||adjacent||title))return null;
            // 일반어(2음절) + 접미 복합명사("안내문", "신청서")는 호칭·직함·바로 앞 문맥어가 있을 때만 이름이다.
            if(!compound&&l>=3&&NOT_NAMES.contains(cand.substring(0,2))&&!(honorific||title||adjacent))return null;
            // 필드 역할 명사("연계정보", "계좌번호")는 이름이 아니다.
            if(!RoleDictionary.known(s.substring(a,a+l)).isEmpty())return null;
            return new int[]{a,a+l,Math.min(100,score)};
        }
        return null;
    }
    private static boolean common(String w){return NOT_NAMES.contains(w)||SIDO.contains(w)||HONORIFIC_STEMS.contains(w);}
    /**
     * 문맥어 없이 놓인 한글 성명 형태인지(개인 금융 소유 판정용 중립 어휘 사실, M63): 단성 + 이름 2음절(3음절) 또는 복성 + 2음절(4음절).
     * 일반어·지명·직함·필드 역할 명사는 제외한다. 2음절은 일반 단어와 구별이 어려워 인정하지 않는다. 탐지 후보를 참조하지 않는다.
     */
    static boolean bareName(String w){
        for(int i=0;i<w.length();i++)if(!SyntaxChars.hangul(w.charAt(i)))return false;
        boolean shape=w.length()==4&&COMPOUND.contains(w.substring(0,2))||w.length()==3&&SURNAMES.indexOf(w.charAt(0))>=0;
        return shape&&!common(w)&&!common(w.substring(0,2))&&RoleDictionary.known(w).isEmpty();
    }
    private static boolean startsWithAny(String s,String[] prefixes){for(String p:prefixes)if(s.startsWith(p))return true;return false;}
    private static boolean endsWithHonorific(String cand,int min){for(String h:HONORIFICS)if(cand.endsWith(h)&&cand.length()-h.length()>=min)return true;return false;}
    /** 어절 뒤 공백 하나 다음 호칭("홍길동 고객님", "김민수 님의") */
    private static boolean honorificAfter(String s,int b){
        if(SyntaxChars.at(s,b)!=' ')return false;
        for(String h:HONORIFICS)if(s.startsWith(h,b+1)){int end=b+1+h.length();char next=SyntaxChars.at(s,end);
            if(!SyntaxChars.hangul(next)||PARTICLES.indexOf(next)>=0)return true;for(String c:COPULAS)if(s.startsWith(c,end))return true;}
        return false;
    }
    /** 어절 뒤 공백 하나 다음 직함("박영희 과장") */
    private static boolean titleAfter(String s,int b){
        if(SyntaxChars.at(s,b)!=' ')return false;
        for(String t:TITLES)if(s.startsWith(t,b+1)){char next=SyntaxChars.at(s,b+1+t.length());if(!SyntaxChars.hangul(next)||next=='님'||PARTICLES.indexOf(next)>=0)return true;}
        return false;
    }
    /** 어절 앞·뒤 한 칸의 직함("이사장 김철수", "박영희 과장") */
    private static boolean titleAround(String s,int a,int b){
        if(titleAfter(s,b))return true;
        for(String t:TITLES){int at=a-1-t.length();if(at>=0&&SyntaxChars.at(s,a-1)==' '&&s.startsWith(t,at)&&(at==0||!SyntaxChars.hangul(s.charAt(at-1))))return true;}
        return false;
    }
    /** 괄호 안 13자리 식별번호(생년월일 유효) 뒤 호칭·조사가 오는 이름 관계("김민준(900101-1234568)님에게") */
    private static boolean identifierAfter(String s,int b){
        if(SyntaxChars.at(s,b)!='(')return false;
        int e=b+1,n=0;StringBuilder d=new StringBuilder();
        while(e<s.length()&&e-b<=15&&(SyntaxChars.digit(s.charAt(e))||s.charAt(e)=='-')){if(SyntaxChars.digit(s.charAt(e))){n++;d.append(s.charAt(e));}e++;}
        if(n!=13||SyntaxChars.at(s,e)!=')')return false;
        int mm=Integer.parseInt(d.substring(2,4)),dd=Integer.parseInt(d.substring(4,6));if(mm<1||mm>12||dd<1||dd>31)return false;
        char ch=SyntaxChars.at(s,e+1);return ch=='님'||ch=='씨'||PARTICLES.indexOf(ch)>=0;
    }
    /** 같은 문장 안 이름 문맥어(앞 64자·뒤 16자). 소유격 수식어("고객님의", "고객의")와 후보 자신 안의 문맥어는 제외한다. */
    private static boolean contextNear(String s,int start,int end,WorkLimit work){
        int lo=start;while(lo>0&&start-lo<WINDOW_BEFORE&&!sentenceBreak(s.charAt(lo-1))){work.spend(1);lo--;}
        int hi=end;while(hi<s.length()&&hi-end<WINDOW_AFTER&&!sentenceBreak(s.charAt(hi))){work.spend(1);hi++;}
        for(String w:CONTEXT){
            // 문맥 창 [lo,start)·[end,hi) 안에서만 찾는다(창 밖 문자열 끝까지 검색하지 않음, 검사 위치 계상).
            for(int i=SyntaxChars.find(s,w,lo,start,work);i>=0;i=SyntaxChars.find(s,w,i+1,start,work))if(!possessive(s,i+w.length()))return true;
            if(SyntaxChars.find(s,w,end,hi,work)>=0)return true;
        }
        return false;
    }
    /** 바로 앞 어절(공백·콜론만 사이)이 이름 문맥어인지(소유격 제외) */
    private static boolean contextAdjacent(String s,int start,WorkLimit work){
        int p=start;while(p>0&&(s.charAt(p-1)==' '||s.charAt(p-1)==':'||s.charAt(p-1)=='：')){work.spend(1);p--;}
        if(p==start)return false;
        int q=p;while(q>0&&SyntaxChars.hangul(s.charAt(q-1))){work.spend(1);q--;}
        // 문맥어 자체(조사 없이)만 인접 근거다: "담당자 김구"는 근거, "담당자는 안내문을"은 근거가 아니다.
        return ADJACENT.contains(s.substring(q,p));
    }
    /** 문맥어가 속한 어절이 소유격(…의)으로 끝나는지 */
    private static boolean possessive(String s,int i){while(i<s.length()&&SyntaxChars.hangul(s.charAt(i)))i++;return i>0&&s.charAt(i-1)=='의';}
    private static boolean sentenceBreak(char c){return c=='.'||c=='!'||c=='?'||c=='\n'||c=='\r';}
    private static Set<String> set(String... v){return Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(v)));}
}
