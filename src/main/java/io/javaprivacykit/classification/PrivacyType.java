package io.javaprivacykit.classification;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 탐지 유형 식별자(API-05, TYPE-04). id 기반 불변 값 객체다.
 *
 * <p>내장 유형은 상수로 제공하고, 사용자 정의 유형은 {@link #of(String)}로 만든다.
 * 유형의 법적 분류·기본 정책 등 메타데이터는 {@link TypeCatalog}에서 조회한다.
 * 이 클래스는 개인정보 원문을 담지 않는다.</p>
 */
public final class PrivacyType implements Comparable<PrivacyType> {

    /** id 규칙: 영문 대문자로 시작, 대문자·숫자·밑줄, 전체 2~64자 */
    private static final Pattern ID = Pattern.compile("[A-Z][A-Z0-9_]{1,63}");
    /** 내장 유형 등록부(상수 초기화보다 먼저 선언해야 한다) */
    private static final Map<String, PrivacyType> BUILT_IN = new LinkedHashMap<String, PrivacyType>();

    // ---- 신원 ----
    /** 한국인 이름 */ public static final PrivacyType NAME_KR = builtIn("NAME_KR");
    /** 외국인·영문 이름 */ public static final PrivacyType NAME_INTL = builtIn("NAME_INTL");
    /** 주민등록번호 */ public static final PrivacyType RRN_KR = builtIn("RRN_KR");
    /** 외국인등록번호 */ public static final PrivacyType FOREIGN_REG_KR = builtIn("FOREIGN_REG_KR");
    /** 여권번호 */ public static final PrivacyType PASSPORT = builtIn("PASSPORT");
    /** 운전면허번호 */ public static final PrivacyType DRIVER_LICENSE = builtIn("DRIVER_LICENSE");
    /** 생년월일 */ public static final PrivacyType DOB = builtIn("DOB");
    /** 나이 */ public static final PrivacyType AGE = builtIn("AGE");
    /** 성별 */ public static final PrivacyType GENDER = builtIn("GENDER");
    /** 국적 */ public static final PrivacyType NATIONALITY = builtIn("NATIONALITY");
    /** 자동차 등록번호 */ public static final PrivacyType VEHICLE_PLATE = builtIn("VEHICLE_PLATE");
    /** 차대번호 */ public static final PrivacyType VIN = builtIn("VIN");
    // ---- 연락·위치 ----
    /** 휴대전화번호 */ public static final PrivacyType PHONE_MOBILE = builtIn("PHONE_MOBILE");
    /** 유선전화번호 */ public static final PrivacyType PHONE_LANDLINE = builtIn("PHONE_LANDLINE");
    /** 국제전화번호 */ public static final PrivacyType PHONE_INTL = builtIn("PHONE_INTL");
    /** 팩스번호 */ public static final PrivacyType FAX = builtIn("FAX");
    /** 이메일 주소 */ public static final PrivacyType EMAIL = builtIn("EMAIL");
    /** 도로명주소 */ public static final PrivacyType ADDRESS_ROAD = builtIn("ADDRESS_ROAD");
    /** 지번주소 */ public static final PrivacyType ADDRESS_LOT = builtIn("ADDRESS_LOT");
    /** 우편번호 */ public static final PrivacyType POSTAL_CODE = builtIn("POSTAL_CODE");
    /** 위치 좌표 */ public static final PrivacyType GPS = builtIn("GPS");
    /** 해외 주소 */ public static final PrivacyType ADDRESS_INTL = builtIn("ADDRESS_INTL");
    // ---- 금융 ----
    /** 계좌번호 */ public static final PrivacyType BANK_ACCOUNT = builtIn("BANK_ACCOUNT");
    /** 카드번호 */ public static final PrivacyType CARD_PAN = builtIn("CARD_PAN");
    /** 카드 유효기간 */ public static final PrivacyType CARD_EXPIRY = builtIn("CARD_EXPIRY");
    /** 카드 보안코드 */ public static final PrivacyType CVV = builtIn("CVV");
    /** 숫자 비밀번호(PIN) */ public static final PrivacyType PIN = builtIn("PIN");
    /** 국제은행계좌번호 */ public static final PrivacyType IBAN = builtIn("IBAN");
    /** 은행 식별코드 */ public static final PrivacyType SWIFT_BIC = builtIn("SWIFT_BIC");
    /** 결제 식별자 */ public static final PrivacyType PAYMENT_ID = builtIn("PAYMENT_ID");
    /** 가상계좌번호 */ public static final PrivacyType VIRTUAL_ACCOUNT = builtIn("VIRTUAL_ACCOUNT");
    /** 증권계좌번호 */ public static final PrivacyType SECURITIES_ACCOUNT = builtIn("SECURITIES_ACCOUNT");
    // ---- 조직·업무 ----
    /** 사업자등록번호 */ public static final PrivacyType BUSINESS_REG_KR = builtIn("BUSINESS_REG_KR");
    /** 법인등록번호 */ public static final PrivacyType CORPORATE_REG_KR = builtIn("CORPORATE_REG_KR");
    /** 사번 */ public static final PrivacyType EMPLOYEE_ID = builtIn("EMPLOYEE_ID");
    /** 고객번호 */ public static final PrivacyType CUSTOMER_ID = builtIn("CUSTOMER_ID");
    /** 회원번호 */ public static final PrivacyType MEMBER_ID = builtIn("MEMBER_ID");
    /** 계약번호 */ public static final PrivacyType CONTRACT_ID = builtIn("CONTRACT_ID");
    /** 보험 가입·증권번호 */ public static final PrivacyType INSURANCE_ID = builtIn("INSURANCE_ID");
    /** 거래번호(옵트인) */ public static final PrivacyType TRANSACTION_ID = builtIn("TRANSACTION_ID");
    /** 기업 내부 코드 */ public static final PrivacyType INTERNAL_CODE = builtIn("INTERNAL_CODE");
    // ---- 인증 ----
    /** 비밀번호 */ public static final PrivacyType PASSWORD = builtIn("PASSWORD");
    /** 일회용 비밀번호 */ public static final PrivacyType OTP = builtIn("OTP");
    /** 세션 ID */ public static final PrivacyType SESSION_ID = builtIn("SESSION_ID");
    /** 쿠키 */ public static final PrivacyType COOKIE = builtIn("COOKIE");
    /** 인증 헤더 */ public static final PrivacyType AUTH_HEADER = builtIn("AUTH_HEADER");
    /** Basic 인증 정보 */ public static final PrivacyType BASIC_AUTH = builtIn("BASIC_AUTH");
    /** Bearer 토큰 */ public static final PrivacyType BEARER_TOKEN = builtIn("BEARER_TOKEN");
    /** JWT */ public static final PrivacyType JWT = builtIn("JWT");
    /** 리프레시 토큰 */ public static final PrivacyType REFRESH_TOKEN = builtIn("REFRESH_TOKEN");
    /** 재설정 토큰 */ public static final PrivacyType RESET_TOKEN = builtIn("RESET_TOKEN");
    /** SSH 개인키 */ public static final PrivacyType SSH_PRIVATE_KEY = builtIn("SSH_PRIVATE_KEY");
    /** PEM 개인키 */ public static final PrivacyType PEM_PRIVATE_KEY = builtIn("PEM_PRIVATE_KEY");
    /** API 키 */ public static final PrivacyType API_KEY = builtIn("API_KEY");
    /** 클라이언트 시크릿 */ public static final PrivacyType CLIENT_SECRET = builtIn("CLIENT_SECRET");
    /** 인증서(개인키 동반 가능) */ public static final PrivacyType CERTIFICATE = builtIn("CERTIFICATE");
    /** 공개 인증서 */ public static final PrivacyType PUBLIC_CERTIFICATE = builtIn("PUBLIC_CERTIFICATE");
    // ---- 서비스 비밀 ----
    /** 서비스 접근 토큰 */ public static final PrivacyType SERVICE_TOKEN = builtIn("SERVICE_TOKEN");
    // ---- 시스템 ----
    /** IPv4 주소 */ public static final PrivacyType IPV4 = builtIn("IPV4");
    /** IPv6 주소 */ public static final PrivacyType IPV6 = builtIn("IPV6");
    /** MAC 주소 */ public static final PrivacyType MAC = builtIn("MAC");
    /** 내부 호스트명 */ public static final PrivacyType INTERNAL_HOST = builtIn("INTERNAL_HOST");
    /** 내부 URL */ public static final PrivacyType INTERNAL_URL = builtIn("INTERNAL_URL");
    /** JDBC URL */ public static final PrivacyType JDBC_URL = builtIn("JDBC_URL");
    /** DB 접속 자격증명 */ public static final PrivacyType DB_CREDENTIAL = builtIn("DB_CREDENTIAL");
    /** URI 사용자 정보 */ public static final PrivacyType URI_USERINFO = builtIn("URI_USERINFO");
    /** 연결 문자열 비밀 */ public static final PrivacyType CONNECTION_STRING = builtIn("CONNECTION_STRING");
    /** 파일 경로(옵트인) */ public static final PrivacyType FILE_PATH = builtIn("FILE_PATH");
    // ---- 민감정보 ----
    /** 종교 */ public static final PrivacyType RELIGION = builtIn("RELIGION");
    /** 사상·신념 */ public static final PrivacyType BELIEF = builtIn("BELIEF");
    /** 이념 */ public static final PrivacyType IDEOLOGY = builtIn("IDEOLOGY");
    /** 정치적 견해 */ public static final PrivacyType POLITICAL_OPINION = builtIn("POLITICAL_OPINION");
    /** 정당 가입·탈퇴 */ public static final PrivacyType PARTY_MEMBERSHIP = builtIn("PARTY_MEMBERSHIP");
    /** 노동조합 가입·탈퇴 */ public static final PrivacyType UNION_MEMBERSHIP = builtIn("UNION_MEMBERSHIP");
    /** 건강 정보 */ public static final PrivacyType HEALTH_INFO = builtIn("HEALTH_INFO");
    /** 질병 */ public static final PrivacyType DISEASE = builtIn("DISEASE");
    /** 부상 */ public static final PrivacyType INJURY = builtIn("INJURY");
    /** 장애 */ public static final PrivacyType DISABILITY = builtIn("DISABILITY");
    /** 정신건강 */ public static final PrivacyType MENTAL_HEALTH = builtIn("MENTAL_HEALTH");
    /** 복용 약물 */ public static final PrivacyType MEDICATION = builtIn("MEDICATION");
    /** 처방 */ public static final PrivacyType PRESCRIPTION = builtIn("PRESCRIPTION");
    /** 병력 */ public static final PrivacyType MEDICAL_HISTORY = builtIn("MEDICAL_HISTORY");
    /** 성생활 */ public static final PrivacyType SEX_LIFE = builtIn("SEX_LIFE");
    /** 성적 지향 */ public static final PrivacyType SEXUAL_ORIENTATION = builtIn("SEXUAL_ORIENTATION");
    /** 유전정보 */ public static final PrivacyType GENETIC_INFO = builtIn("GENETIC_INFO");
    /** 범죄경력 */ public static final PrivacyType CRIMINAL_HISTORY = builtIn("CRIMINAL_HISTORY");
    /** 생체인식 특징정보 */ public static final PrivacyType BIOMETRIC_ID = builtIn("BIOMETRIC_ID");
    /** 인종 */ public static final PrivacyType RACE = builtIn("RACE");
    /** 민족 */ public static final PrivacyType ETHNICITY = builtIn("ETHNICITY");
    /** 환자번호 */ public static final PrivacyType PATIENT_ID = builtIn("PATIENT_ID");
    /** 의무기록번호 */ public static final PrivacyType MEDICAL_RECORD_ID = builtIn("MEDICAL_RECORD_ID");
    /** 진단코드 */ public static final PrivacyType DIAGNOSIS_CODE = builtIn("DIAGNOSIS_CODE");
    // ---- 개인신용정보 ----
    /** 신용점수 */ public static final PrivacyType CREDIT_SCORE = builtIn("CREDIT_SCORE");
    /** 신용등급 */ public static final PrivacyType CREDIT_GRADE = builtIn("CREDIT_GRADE");
    /** 신용거래 이력 */ public static final PrivacyType CREDIT_HISTORY = builtIn("CREDIT_HISTORY");
    /** 연체 정보 */ public static final PrivacyType DELINQUENCY = builtIn("DELINQUENCY");
    /** 채무불이행 */ public static final PrivacyType DEFAULT = builtIn("DEFAULT");
    /** 채무 */ public static final PrivacyType DEBT = builtIn("DEBT");
    /** 대출 금액 */ public static final PrivacyType LOAN_AMOUNT = builtIn("LOAN_AMOUNT");
    /** 대출 잔액 */ public static final PrivacyType LOAN_BALANCE = builtIn("LOAN_BALANCE");
    /** 적용 금리 */ public static final PrivacyType INTEREST_RATE = builtIn("INTEREST_RATE");
    /** 상환 정보 */ public static final PrivacyType REPAYMENT = builtIn("REPAYMENT");
    /** 예금·입금 */ public static final PrivacyType DEPOSIT = builtIn("DEPOSIT");
    /** 출금 */ public static final PrivacyType WITHDRAWAL = builtIn("WITHDRAWAL");
    /** 송금 */ public static final PrivacyType REMITTANCE = builtIn("REMITTANCE");
    /** 결제 내역 */ public static final PrivacyType PAYMENT = builtIn("PAYMENT");
    /** 잔액 */ public static final PrivacyType BALANCE = builtIn("BALANCE");
    /** 거래 내역 */ public static final PrivacyType TRANSACTION_HISTORY = builtIn("TRANSACTION_HISTORY");
    /** 소득 */ public static final PrivacyType INCOME = builtIn("INCOME");
    /** 급여 */ public static final PrivacyType SALARY = builtIn("SALARY");
    /** 급여 명세 */ public static final PrivacyType PAYROLL = builtIn("PAYROLL");
    /** 자산 */ public static final PrivacyType ASSET = builtIn("ASSET");
    /** 세금·납세 정보 */ public static final PrivacyType TAX_INFO = builtIn("TAX_INFO");
    /** 보험 계약 */ public static final PrivacyType INSURANCE_POLICY = builtIn("INSURANCE_POLICY");
    /** 보험료 */ public static final PrivacyType INSURANCE_PREMIUM = builtIn("INSURANCE_PREMIUM");
    /** 보험금 청구 */ public static final PrivacyType INSURANCE_CLAIM = builtIn("INSURANCE_CLAIM");
    /** 보험금 지급 */ public static final PrivacyType INSURANCE_BENEFIT = builtIn("INSURANCE_BENEFIT");
    /** 보증 */ public static final PrivacyType GUARANTEE = builtIn("GUARANTEE");
    /** 담보 */ public static final PrivacyType COLLATERAL = builtIn("COLLATERAL");
    /** 신용·카드 한도 */ public static final PrivacyType CREDIT_LIMIT = builtIn("CREDIT_LIMIT");
    /** 신용조회 기록 */ public static final PrivacyType CREDIT_INQUIRY = builtIn("CREDIT_INQUIRY");
    // ---- 본인확인 ----
    /** 연계정보(CI) */ public static final PrivacyType CI = builtIn("CI");
    /** 중복가입확인정보(DI) */ public static final PrivacyType DI = builtIn("DI");
    /** 본인확인 식별값 */ public static final PrivacyType IDV_ID = builtIn("IDV_ID");
    // ---- 관계·직장·기기 ----
    /** 가족·배우자·부양가족 정보 */ public static final PrivacyType FAMILY_INFO = builtIn("FAMILY_INFO");
    /** 법정대리인 정보 */ public static final PrivacyType LEGAL_GUARDIAN = builtIn("LEGAL_GUARDIAN");
    /** 미성년자 정보 */ public static final PrivacyType MINOR_INFO = builtIn("MINOR_INFO");
    /** 직장 */ public static final PrivacyType WORKPLACE = builtIn("WORKPLACE");
    /** 직급·직위 */ public static final PrivacyType JOB_POSITION = builtIn("JOB_POSITION");
    /** 학력 */ public static final PrivacyType EDUCATION = builtIn("EDUCATION");
    /** 학교 */ public static final PrivacyType SCHOOL = builtIn("SCHOOL");
    /** 학번 */ public static final PrivacyType STUDENT_ID = builtIn("STUDENT_ID");
    /** 기기 식별자 */ public static final PrivacyType DEVICE_ID = builtIn("DEVICE_ID");
    /** 광고 식별자 */ public static final PrivacyType ADVERTISING_ID = builtIn("ADVERTISING_ID");
    /** 가명 ID */ public static final PrivacyType PSEUDONYM_ID = builtIn("PSEUDONYM_ID");
    /** 대체 고객 식별자 */ public static final PrivacyType ALT_CUSTOMER_ID = builtIn("ALT_CUSTOMER_ID");
    /** 이용 내역 */ public static final PrivacyType USAGE_HISTORY = builtIn("USAGE_HISTORY");

    /** 유형 id */
    private final String id;
    /** 내장 유형 여부 */
    private final boolean builtIn;

    private PrivacyType(String id, boolean builtIn) {
        this.id = id;
        this.builtIn = builtIn;
    }

    /** 내장 상수를 등록한다(클래스 초기화 시에만 호출). */
    private static PrivacyType builtIn(String id) {
        PrivacyType t = new PrivacyType(id, true);
        BUILT_IN.put(id, t);
        return t;
    }

    /**
     * id로 유형을 얻는다. 내장 유형이면 해당 상수를, 아니면 사용자 정의 유형을 돌려준다.
     *
     * @param id 유형 id(영문 대문자로 시작, 대문자·숫자·밑줄, 2~64자)
     * @return 유형
     * @throws PrivacyKitException id 형식이 잘못된 경우({@link ErrorCode#INVALID_ARGUMENT})
     */
    public static PrivacyType of(String id) {
        if (id == null || !ID.matcher(id).matches()) {
            // 잘못된 id 원문은 메시지에 넣지 않는다(사용자 입력일 수 있음)
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "invalid type id format");
        }
        PrivacyType t = BUILT_IN.get(id);
        return t != null ? t : new PrivacyType(id, false);
    }

    /**
     * 내장 유형 전체를 선언 순서대로 돌려준다.
     *
     * @return 변경 불가 맵(id → 유형)
     */
    public static Map<String, PrivacyType> builtIns() {
        return Collections.unmodifiableMap(BUILT_IN);
    }

    /**
     * 유형 id를 돌려준다.
     *
     * @return id
     */
    public String id() {
        return id;
    }

    /**
     * 내장 유형인지 돌려준다.
     *
     * @return 내장 유형이면 true
     */
    public boolean isBuiltIn() {
        return builtIn;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof PrivacyType && ((PrivacyType) o).id.equals(id);
    }

    @Override
    public int hashCode() {
        return id.hashCode();
    }

    @Override
    public int compareTo(PrivacyType o) {
        return id.compareTo(o.id);
    }

    /** id만 돌려준다(원문 정보 없음). */
    @Override
    public String toString() {
        return id;
    }
}
