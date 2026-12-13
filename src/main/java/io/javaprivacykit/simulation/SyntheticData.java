package io.javaprivacykit.simulation;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * seed 기반 합성 데이터 생성기(EXT-19, QA-01, KR-11). 탐지·마스킹 설정을 실제 개인정보 없이 확인하도록 정상·비정상·경계·
 * 오탐 유사 값과 문장·JSON 표본을 만든다. 같은 seed면 항상 같은 결과다. 실제 값과 겹치지 않도록 테스트 전용 범위
 * (IP: RFC 5737·3849 문서용 대역, 도메인: example.com, 주소: 가상 행정구역, 토큰: EXAMPLE 접미어)를 쓰며, 체크섬이 맞는 번호도
 * 실재·소유와 무관한 무작위 값이다. 생성 결과를 저장하지 않는다. 스레드 안전하지 않다(인스턴스별 사용).
 */
public final class SyntheticData {

    /** 생성 종류 */
    public enum Kind {
        /** 형식·검증기를 통과하는 값 */
        VALID,
        /** 체크섬·날짜·자릿수·문자 집합·구조 등이 틀린 값(VALID와 다른 값, 탐지되지 않아야 하는 경우 포함) */
        INVALID,
        /** 경계 형식(구분자 없음·전각 숫자·공백 변형) */
        BOUNDARY,
        /** 개인정보처럼 보이지만 아닌 값(주문번호·금액·버전·날짜 등) */
        NEGATIVE
    }

    /** 생성할 수 있는 유형 */
    private static final PrivacyType[] TYPES = {PrivacyType.RRN_KR, PrivacyType.FOREIGN_REG_KR, PrivacyType.PHONE_MOBILE,
        PrivacyType.PHONE_LANDLINE, PrivacyType.CARD_PAN, PrivacyType.BANK_ACCOUNT, PrivacyType.EMAIL, PrivacyType.NAME_KR,
        PrivacyType.ADDRESS_ROAD, PrivacyType.BUSINESS_REG_KR, PrivacyType.CORPORATE_REG_KR, PrivacyType.IPV4,
        PrivacyType.IPV6, PrivacyType.PASSPORT, PrivacyType.DRIVER_LICENSE, PrivacyType.VEHICLE_PLATE, PrivacyType.DOB,
        PrivacyType.MAC, PrivacyType.JWT, PrivacyType.SERVICE_TOKEN, PrivacyType.PASSWORD};

    private static final String SURNAMES = "김이박최정강조윤장임한오서신권황안송";
    private static final String SYLLABLES = "민서준지현우수아예도하윤건서진영호연은재";
    private static final String PLATE_USE = "가나다라마거너더러머버서어저고노도로모보소오조구누두루무부수우주";

    private final Random rnd;

    private SyntheticData(long seed) {
        this.rnd = new Random(seed);
    }

    /**
     * 고정 seed로 재현 가능한 합성 데이터 생성기를 만든다.
     *
     * @param seed 재현용 seed
     * @return 생성기
     */
    public static SyntheticData seed(long seed) {
        return new SyntheticData(seed);
    }

    /**
     * 표준 안전 정규식(Java 호환 부분집합)에 맞는 합성 값을 만든다. 각 값은 정규식 전체 일치(NEGATIVE는 전체 불일치)를 확인한 뒤에만
     * 받아들인다. 유형을 지정하면 정규식에서 추론하지 않고 주어진 보호 엔진의 유형 검증도 통과한 값만 쓴다. NEGATIVE는 이 정규식과
     * 일치하지 않는다는 뜻일 뿐 개인정보가 전혀 없다는 뜻이 아니다. 요청 수량을 채우지 못하면 일부만 검증된 목록을 돌려주지 않고 실패한다.
     *
     * @param pattern 안전 정규식(표준 Java 호환 부분집합)
     * @param count 생성 수(1~10000)
     * @param maxLength 값 하나의 최대 UTF-16 길이(1~4096)
     * @param kind VALID, BOUNDARY 또는 NEGATIVE(INVALID도 정규식 불일치 표본을 뜻한다)
     * @param validator 유형 검증에 쓸 보호 엔진(선택, type과 함께 지정)
     * @param type 의미 유형(선택)
     * @return 생성된 값의 불변 목록
     * @throws PrivacyKitException 잘못된 인자·생성 수량 미달(INVALID_ARGUMENT), 지원하지 않는 정규식(INVALID_CONFIG), 작업량 한도 초과(LIMIT_EXCEEDED)
     */
    public List<String> regex(String pattern,int count,int maxLength,Kind kind,io.javaprivacykit.PrivacyKit validator,PrivacyType type){
        check(count);
        if(maxLength<1||maxLength>4096||kind==null||(validator==null)!=(type==null)||(long)count*maxLength>8_388_608L)
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT,"invalid regex generation limits");
        io.javaprivacykit.internal.text.RulePattern re;
        try{re=io.javaprivacykit.internal.text.RulePattern.compile(pattern,0);}catch(io.javaprivacykit.internal.text.RulePattern.RegexRejected e){throw new PrivacyKitException(ErrorCode.INVALID_CONFIG,e.getMessage()+" - "+e.hint());}
        io.javaprivacykit.internal.text.WorkLimit budget=new io.javaprivacykit.internal.text.WorkLimit(100_000_000L);
        List<String> values=new ArrayList<String>(count);
        boolean negative=kind==Kind.NEGATIVE||kind==Kind.INVALID;
        for(int i=0;i<count;i++){
            String accepted=null;
            for(int attempt=0;attempt<128&&!budget.exceeded();attempt++){
                String v;
                if(type!=null&&!negative&&supportedTypes().contains(type)&&attempt%2==0)v=value(type,Kind.VALID);
                else v=re.syntheticCandidate(rnd,maxLength,kind==Kind.BOUNDARY&&attempt<2,(i&1)!=0,budget);
                if(negative){
                    if(v==null||v.length()==0||attempt%4==0)v="QA-"+Integer.toHexString(rnd.nextInt());
                    else if(attempt%2==0)v=v+"!";
                    else v=v.substring(0,v.offsetByCodePoints(0,v.codePointCount(0,v.length())-1));
                    if(v.length()>maxLength){int end=maxLength;if(Character.isHighSurrogate(v.charAt(end-1)))end--;v=v.substring(0,end);}
                }
                if(v==null||v.length()>maxLength||budget.exceeded())continue;
                try{if(re.matchesAll(v,Math.min(2_000_000L,budget.remaining()),budget)==negative)continue;}catch(io.javaprivacykit.internal.text.RulePattern.BudgetExceeded ex){break;}
                if(type!=null&&!negative){if(budget.remaining()<Math.max(1,v.length()))break;budget.spend(Math.max(1,v.length()));if(!validator.validate(type,v).valid())continue;}
                accepted=v;break;
            }
            if(accepted==null)throw new PrivacyKitException(budget.exceeded()?ErrorCode.LIMIT_EXCEEDED:ErrorCode.INVALID_ARGUMENT,"REGEX_GENERATION_INSUFFICIENT at sample "+i+"; check length, assertions and validator");
            values.add(accepted);
        }
        return Collections.unmodifiableList(values);
    }
    /**
     * 유형 검증 없이 안전 정규식에 맞는 합성 값을 만든다({@code regex(pattern, count, maxLength, kind, null, null)}와 같다).
     *
     * @param pattern 안전 정규식(표준 Java 호환 부분집합)
     * @param count 생성 수(1~10000)
     * @param maxLength 값 하나의 최대 UTF-16 길이(1~4096)
     * @param kind VALID, BOUNDARY 또는 NEGATIVE
     * @return 생성된 값의 불변 목록
     * @throws PrivacyKitException 잘못된 인자·생성 수량 미달(INVALID_ARGUMENT), 지원하지 않는 정규식(INVALID_CONFIG), 작업량 한도 초과(LIMIT_EXCEEDED)
     */
    public List<String> regex(String pattern,int count,int maxLength,Kind kind){return regex(pattern,count,maxLength,kind,null,null);}

    /**
     * 생성할 수 있는 유형 목록을 돌려준다.
     *
     * @return 생성할 수 있는 유형 목록
     */
    public static List<PrivacyType> supportedTypes() {
        List<PrivacyType> l = new ArrayList<PrivacyType>();
        Collections.addAll(l, TYPES);
        return Collections.unmodifiableList(l);
    }

    /**
     * 유형별 값 1개.
     *
     * @param type 유형({@link #supportedTypes()})
     * @param kind 종류
     * @return 합성 값
     * @throws PrivacyKitException 지원하지 않는 유형({@link ErrorCode#UNSUPPORTED_TYPE})
     */
    public String value(PrivacyType type, Kind kind) {
        if (kind == Kind.NEGATIVE) {
            return negative();
        }
        String v = base(type, kind == Kind.INVALID);
        return kind == Kind.BOUNDARY ? boundary(type, v) : v;
    }

    /**
     *  유형 문맥이 붙은 문장 1개(예: "고객 연락처: 010-..."). NEGATIVE는 오탐 유사 문장. 
     *
     * @param type 개인정보 유형
     * @param kind 종류
     * @return 결과 문자열
     */
    public String sentence(PrivacyType type, Kind kind) {
        String v = value(type, kind);
        if (kind == Kind.NEGATIVE) {
            String[] n = {"주문번호 " + v + " 처리 완료", "결제 금액 " + v + "원", "버전 " + v + " 배포", "배송 예정일 " + v};
            return n[rnd.nextInt(n.length)];
        }
        return label(type) + ": " + v;
    }

    /**
     * 여러 줄 텍스트 표본(유형·종류 무작위 혼합, 여러 값이 한 줄에 섞인 복합 줄 포함).
     *
     * @param lines 줄 수(1~10000)
     * @return 표본
     */
    public String text(int lines) {
        check(lines);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < lines; i++) {
            Kind k = Kind.values()[rnd.nextInt(Kind.values().length)];
            b.append(sentence(TYPES[rnd.nextInt(TYPES.length)], k));
            if (rnd.nextInt(4) == 0) {
                b.append(" / ").append(sentence(TYPES[rnd.nextInt(TYPES.length)], Kind.VALID)); // 복합 줄
            }
            b.append('\n');
        }
        return b.toString();
    }

    /**
     * JSON Lines 표본(구조화 입력 확인용, 한 줄에 객체 하나).
     *
     * @param records 레코드 수(1~10000)
     * @return 표본
     */
    public String jsonLines(int records) {
        check(records);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < records; i++) {
            Map<String, String> m = new LinkedHashMap<String, String>();
            m.put("name", base(PrivacyType.NAME_KR, false));
            m.put("phone", base(PrivacyType.PHONE_MOBILE, false));
            m.put("email", base(PrivacyType.EMAIL, false));
            m.put("rrn", base(PrivacyType.RRN_KR, rnd.nextInt(5) == 0));
            m.put("card", base(PrivacyType.CARD_PAN, false));
            m.put("orderNo", negative());
            b.append('{');
            boolean first = true;
            for (Map.Entry<String, String> e : m.entrySet()) {
                if (!first) {
                    b.append(',');
                }
                first = false;
                b.append('"').append(e.getKey()).append("\":\"").append(e.getValue()).append('"');
            }
            b.append("}\n");
        }
        return b.toString();
    }

    private static void check(int n) {
        if (n < 1 || n > 10000) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "count must be 1..10000");
        }
    }

    private static String label(PrivacyType t) {
        switch (t.id()) {
            case "RRN_KR": return "주민등록번호";
            case "FOREIGN_REG_KR": return "외국인등록번호";
            case "PHONE_MOBILE": return "휴대폰";
            case "PHONE_LANDLINE": return "전화번호";
            case "CARD_PAN": return "카드번호";
            case "BANK_ACCOUNT": return "입금 계좌";
            case "EMAIL": return "이메일";
            case "NAME_KR": return "성명";
            case "ADDRESS_ROAD": return "주소";
            case "BUSINESS_REG_KR": return "사업자등록번호";
            case "CORPORATE_REG_KR": return "법인등록번호";
            case "IPV4": case "IPV6": return "client ip";
            case "PASSPORT": return "여권번호";
            case "DRIVER_LICENSE": return "운전면허번호";
            case "VEHICLE_PLATE": return "차량번호";
            case "DOB": return "생년월일";
            case "MAC": return "mac";
            case "JWT": return "token";
            case "SERVICE_TOKEN": return "api key";
            default: return "password";
        }
    }

    // ---------------- 유형별 생성 ----------------

    private String base(PrivacyType t, boolean invalid) {
        switch (t.id()) {
            case "RRN_KR": return rrn(rnd.nextBoolean() ? '1' : '2', invalid);
            case "FOREIGN_REG_KR": return rrn(rnd.nextBoolean() ? '5' : '6', invalid);
            // INVALID는 같은 유형처럼 보이지만 형식 규칙(자릿수·문자 집합·구조)을 어긴 값이다(M55). VALID와 같은 값을 내지 않는다.
            case "PHONE_MOBILE": return invalid ? "010-" + digits(4) + "-" + digits(3) : "010-" + digits(4) + "-" + digits(4);
            case "PHONE_LANDLINE": return invalid ? "02-" + digits(2) + "-" + digits(4)
                    : "02-" + digits(3 + rnd.nextInt(2)) + "-" + digits(4);
            case "CARD_PAN": return card(invalid);
            case "BANK_ACCOUNT": return invalid ? digits(2) + "-" + digits(3) : digits(3) + "-" + digits(3) + "-" + digits(6);
            case "EMAIL": return invalid ? "user" + digits(3) + "@@example.com" : "user" + digits(3) + "@example.com";
            case "NAME_KR": return invalid ? name() + digits(2) : name();
            case "ADDRESS_ROAD": return invalid ? "가상구 테스트로 " + (1 + rnd.nextInt(300)) + "번지없음"
                    : "서울특별시 가상구 테스트로 " + (1 + rnd.nextInt(300)) + ", " + (101 + rnd.nextInt(9))
                    + "동 " + (101 + rnd.nextInt(1500)) + "호";
            case "BUSINESS_REG_KR": return brn(invalid);
            case "CORPORATE_REG_KR": return crn(invalid);
            case "IPV4": {
                String[] nets = {"192.0.2.", "198.51.100.", "203.0.113."}; // RFC 5737 문서용 대역
                return nets[rnd.nextInt(3)] + (invalid ? 256 + rnd.nextInt(700) : 1 + rnd.nextInt(254)); // 무효: 옥텟 255 초과
            }
            case "IPV6": return "2001:db8::" + Integer.toHexString(1 + rnd.nextInt(0xfffe)) // RFC 3849
                    + (invalid ? ":g" + digits(2) : ""); // 무효: 16진수가 아닌 그룹
            case "PASSPORT": return invalid ? "M" + digits(5) : "M" + digits(8);
            case "DRIVER_LICENSE": return invalid ? digits(2) + "-" + digits(2) + "-" + digits(3) + "-" + digits(2)
                    : digits(2) + "-" + digits(2) + "-" + digits(6) + "-" + digits(2);
            case "VEHICLE_PLATE": return digits(2) + (invalid ? (char) ('Q' + rnd.nextInt(3))
                    : PLATE_USE.charAt(rnd.nextInt(PLATE_USE.length()))) + digits(4);
            case "DOB": {
                int y = 1950 + rnd.nextInt(60);
                int m = 1 + rnd.nextInt(12);
                int d = invalid ? 30 + rnd.nextInt(2) : 1 + rnd.nextInt(28);
                return y + "-" + two(invalid && m != 2 ? 2 : m) + "-" + two(d);
            }
            case "MAC": {
                StringBuilder b = new StringBuilder("02"); // 로컬 관리 주소(실제 제조사 OUI 아님)
                for (int i = 0; i < 5; i++) {
                    b.append(':').append(String.format(java.util.Locale.ROOT, "%02X", rnd.nextInt(256)));
                }
                if (invalid) {
                    b.replace(b.length() - 2, b.length(), "G" + (char) ('H' + rnd.nextInt(10))); // 무효: 16진수가 아닌 옥텟
                }
                return b.toString();
            }
            case "JWT": {
                Base64.Encoder e = Base64.getUrlEncoder().withoutPadding();
                String token = e.encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8)) + "."
                        + e.encodeToString(("{\"sub\":\"synthetic-" + digits(4) + "\"}").getBytes(StandardCharsets.UTF_8));
                // 무효: 서명 구간이 없는 두 구간 토큰
                return invalid ? token : token + "." + e.encodeToString(("sig" + digits(8)).getBytes(StandardCharsets.UTF_8));
            }
            // 접두어 + 16자(공개 예시 형식). 무효: 접두어 뒤 길이가 모자란 값
            case "SERVICE_TOKEN": return invalid ? "AKIA" + upper(5) : "AKIA" + upper(9) + "EXAMPLE";
            // 무효: 비밀번호 값이 아닌 이미 가려진 자리 표시
            case "PASSWORD": return invalid ? repeat('*', 6 + rnd.nextInt(6)) : "Synthetic-" + digits(4) + "!";
            default:
                throw new PrivacyKitException(ErrorCode.UNSUPPORTED_TYPE, "no synthetic generator for this type");
        }
    }

    /** 경계 형식: 구분자 제거, 전각 숫자, 구분자 주변 공백 */
    private String boundary(PrivacyType t, String v) {
        switch (rnd.nextInt(3)) {
            case 0:
                return t == PrivacyType.EMAIL || t == PrivacyType.JWT || t == PrivacyType.SERVICE_TOKEN
                        || t == PrivacyType.PASSWORD ? v : v.replace("-", "");
            case 1: {
                StringBuilder b = new StringBuilder();
                for (char c : v.toCharArray()) {
                    b.append(c >= '0' && c <= '9' ? (char) (c - '0' + 0xFF10) : c); // 전각 숫자
                }
                return b.toString();
            }
            default:
                return v.replace("-", " - ");
        }
    }

    private String negative() {
        switch (rnd.nextInt(5)) {
            case 0: return "2026" + digits(9); // 주문번호(13자리, 무효 날짜 구조)
            case 1: return digits(1) + "," + digits(3) + "," + digits(3); // 금액
            case 2: return (1 + rnd.nextInt(9)) + "." + rnd.nextInt(10) + "." + rnd.nextInt(10); // 버전
            case 3: return "2026-" + two(1 + rnd.nextInt(12)) + "-" + two(1 + rnd.nextInt(28)); // 업무 날짜
            default: return "880" + digits(10); // 상품 바코드형
        }
    }

    private String rrn(char gender, boolean invalid) {
        int yy = 70 + rnd.nextInt(29);
        String body = two(yy) + two(1 + rnd.nextInt(12)) + two(invalid ? 32 + rnd.nextInt(60) : 1 + rnd.nextInt(28))
                + gender + digits(5);
        int[] w = {2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5};
        int s = 0;
        for (int i = 0; i < 12; i++) {
            s += (body.charAt(i) - '0') * w[i];
        }
        String d = body + (11 - (s % 11)) % 10;
        return d.substring(0, 6) + "-" + d.substring(6);
    }

    private String card(boolean invalid) {
        StringBuilder b = new StringBuilder("4"); // Visa 형식 IIN(테스트용 무작위 번호)
        for (int i = 0; i < 14; i++) {
            b.append(rnd.nextInt(10));
        }
        int sum = 0;
        for (int i = 0; i < 15; i++) {
            int dd = b.charAt(14 - i) - '0';
            if (i % 2 == 0) {
                dd *= 2;
                if (dd > 9) {
                    dd -= 9;
                }
            }
            sum += dd;
        }
        int chk = (10 - sum % 10) % 10;
        b.append(invalid ? (chk + 1) % 10 : chk);
        String s = b.toString();
        return s.substring(0, 4) + " " + s.substring(4, 8) + " " + s.substring(8, 12) + " " + s.substring(12);
    }

    private String brn(boolean invalid) {
        String body = digits(9);
        int[] w = {1, 3, 7, 1, 3, 7, 1, 3, 5};
        int s = 0;
        for (int i = 0; i < 9; i++) {
            s += (body.charAt(i) - '0') * w[i];
        }
        s += ((body.charAt(8) - '0') * 5) / 10;
        int c = (10 - (s % 10)) % 10;
        String d = body + (invalid ? (c + 1) % 10 : c);
        return d.substring(0, 3) + "-" + d.substring(3, 5) + "-" + d.substring(5);
    }

    private String crn(boolean invalid) {
        String body = "1101" + digits(8);
        int s = 0;
        for (int i = 0; i < 12; i++) {
            s += (body.charAt(i) - '0') * (i % 2 == 0 ? 1 : 2);
        }
        int c = (10 - (s % 10)) % 10;
        String d = body + (invalid ? (c + 1) % 10 : c);
        return d.substring(0, 6) + "-" + d.substring(6);
    }

    private String name() {
        StringBuilder b = new StringBuilder();
        b.append(SURNAMES.charAt(rnd.nextInt(SURNAMES.length())));
        int n = 1 + rnd.nextInt(2);
        for (int i = 0; i < n; i++) {
            b.append(SYLLABLES.charAt(rnd.nextInt(SYLLABLES.length())));
        }
        return b.toString();
    }

    private String digits(int n) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < n; i++) {
            b.append(rnd.nextInt(10));
        }
        return b.toString();
    }

    private String upper(int n) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < n; i++) {
            b.append((char) ('A' + rnd.nextInt(26)));
        }
        return b.toString();
    }

    private static String repeat(char c, int n) {
        char[] out = new char[n];
        java.util.Arrays.fill(out, c);
        return new String(out);
    }

    private static String two(int n) {
        return n < 10 ? "0" + n : String.valueOf(n);
    }
}
