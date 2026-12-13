package io.javaprivacykit.classification;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.metadata.Version;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 내장 유형 카탈로그 계약 검증(TYPE-04, KR-02~KR-13, API-05).
 * 국내 필수 유형 누락, 법적 분류·필수층·기본 포맷 규칙 위반, 상수와 카탈로그 불일치를 잡아낸다.
 */
class CatalogTest {
    @Test void rejectsInvalidCalendarDates() {
        // 시행일과 확인일 모두 윤년 규칙을 따른다.
        for(String column:new String[]{"effectiveDate","checkedDate"}){
            TypeCatalogLoader.checkDate("2024-02-29",1,column);
            assertThrows(PrivacyKitException.class,()->TypeCatalogLoader.checkDate("2025-02-29",1,column));
        }
    }

    private final TypeCatalog cat = TypeCatalog.builtIn();

    /** KR-04 민감정보 유형 전체 */
    private static final List<String> KR04 = Arrays.asList("RELIGION", "BELIEF", "IDEOLOGY", "POLITICAL_OPINION",
            "PARTY_MEMBERSHIP", "UNION_MEMBERSHIP", "HEALTH_INFO", "DISEASE", "INJURY", "DISABILITY", "MENTAL_HEALTH",
            "MEDICATION", "PRESCRIPTION", "MEDICAL_HISTORY", "SEX_LIFE", "SEXUAL_ORIENTATION", "GENETIC_INFO",
            "CRIMINAL_HISTORY", "BIOMETRIC_ID", "RACE", "ETHNICITY");
    /** KR-05 개인신용정보 유형 전체 */
    private static final List<String> KR05 = Arrays.asList("CREDIT_SCORE", "CREDIT_GRADE", "CREDIT_HISTORY",
            "DELINQUENCY", "DEFAULT", "DEBT", "LOAN_AMOUNT", "LOAN_BALANCE", "INTEREST_RATE", "REPAYMENT", "DEPOSIT",
            "WITHDRAWAL", "REMITTANCE", "PAYMENT", "BALANCE", "TRANSACTION_HISTORY", "INCOME", "SALARY", "ASSET",
            "TAX_INFO", "INSURANCE_POLICY", "INSURANCE_PREMIUM", "INSURANCE_CLAIM", "INSURANCE_BENEFIT", "GUARANTEE",
            "COLLATERAL", "CREDIT_LIMIT", "CREDIT_INQUIRY");
    /** JPK-TYPE 표의 기존 유형(신원·연락·금융·조직·인증·시스템·민감 업무) */
    private static final List<String> TYPE_TABLE = Arrays.asList("NAME_KR", "NAME_INTL", "RRN_KR", "FOREIGN_REG_KR",
            "PASSPORT", "DRIVER_LICENSE", "DOB", "AGE", "GENDER", "NATIONALITY", "VEHICLE_PLATE", "VIN",
            "PHONE_MOBILE", "PHONE_LANDLINE", "PHONE_INTL", "FAX", "EMAIL", "ADDRESS_ROAD", "ADDRESS_LOT",
            "POSTAL_CODE", "GPS", "ADDRESS_INTL", "BANK_ACCOUNT", "CARD_PAN", "CARD_EXPIRY", "CVV", "PIN", "IBAN",
            "SWIFT_BIC", "PAYMENT_ID", "VIRTUAL_ACCOUNT", "SECURITIES_ACCOUNT", "BUSINESS_REG_KR", "CORPORATE_REG_KR",
            "EMPLOYEE_ID", "CUSTOMER_ID", "MEMBER_ID", "CONTRACT_ID", "INSURANCE_ID", "TRANSACTION_ID",
            "INTERNAL_CODE", "PASSWORD", "OTP", "SESSION_ID", "COOKIE", "AUTH_HEADER", "BASIC_AUTH", "BEARER_TOKEN",
            "JWT", "REFRESH_TOKEN", "RESET_TOKEN", "SSH_PRIVATE_KEY", "PEM_PRIVATE_KEY", "API_KEY", "CLIENT_SECRET",
            "CERTIFICATE", "IPV4", "IPV6", "MAC", "INTERNAL_HOST", "INTERNAL_URL", "JDBC_URL", "DB_CREDENTIAL",
            "URI_USERINFO", "CONNECTION_STRING", "FILE_PATH", "PATIENT_ID", "MEDICAL_RECORD_ID", "DIAGNOSIS_CODE",
            "HEALTH_INFO", "PAYROLL", "SALARY", "RELIGION");
    /** KR-06 관계·직장·기기 유형 */
    private static final List<String> KR06 = Arrays.asList("FAMILY_INFO", "LEGAL_GUARDIAN", "MINOR_INFO",
            "WORKPLACE", "JOB_POSITION", "EDUCATION", "SCHOOL", "STUDENT_ID", "DEVICE_ID", "ADVERTISING_ID",
            "PSEUDONYM_ID", "ALT_CUSTOMER_ID", "USAGE_HISTORY", "EMPLOYEE_ID", "PASSPORT", "DRIVER_LICENSE",
            "VEHICLE_PLATE", "COOKIE");

    @Test
    void requiredDomesticTypesArePresent() {
        for (List<String> ids : Arrays.asList(KR04, KR05, TYPE_TABLE, KR06, Arrays.asList("CI", "DI", "IDV_ID"))) {
            for (String id : ids) {
                assertNotNull(cat.find(PrivacyType.of(id)), "missing type " + id);
            }
        }
    }

    @Test
    void constantsAndCatalogMatchExactly() {
        // 공개 상수 집합과 카탈로그 id 집합이 정확히 같아야 한다(한쪽만 추가하는 실수 방지).
        Set<String> constants = new HashSet<String>(PrivacyType.builtIns().keySet());
        Set<String> catalog = new HashSet<String>();
        for (TypeInfo i : cat.all()) {
            catalog.add(i.type().id());
            assertSame(PrivacyType.builtIns().get(i.type().id()), i.type(), "catalog must use the constant");
        }
        assertEquals(constants, catalog);
        assertEquals(137, catalog.size());
    }

    @Test
    void legalAndMandatoryRules() {
        for (TypeInfo i : cat.all()) {
            String id = i.type().id();
            // 민감정보·고유식별·연계정보·개인신용·인증정보는 필수 보호층(KR-09)
            switch (i.legalCategory()) {
                case SENSITIVE:
                case UNIQUE_IDENTIFIER:
                case CONNECTING_INFO:
                case PERSONAL_CREDIT:
                case AUTHENTICATION_INFO:
                    assertTrue(i.mandatory(), "mandatory expected: " + id);
                    assertTrue(i.enabledByDefault(), "enabled expected: " + id);
                    break;
                default:
                    break;
            }
            // 인증·비밀은 전체 REDACT(KR-08), 고유식별·CI/DI·민감정보는 전체 보호(FULL)
            if (i.legalCategory() == LegalCategory.AUTHENTICATION_INFO) {
                assertEquals("REDACT", i.defaultFormat(), id);
            }
            if (i.legalCategory() == LegalCategory.UNIQUE_IDENTIFIER || i.legalCategory() == LegalCategory.SENSITIVE
                    || i.legalCategory() == LegalCategory.CONNECTING_INFO) {
                assertEquals("ALL", i.defaultFormat(), id);
            }
            // 현재 상태는 목표 수준을 넘지 않는다(지원 과장 금지): 문맥 없는 탐지는 목표가 DETECTABLE인 유형만
            if (i.supportStatus() == SupportStatus.DETECTABLE) {
                assertEquals(SupportStatus.DETECTABLE, i.targetSupport(), "status above target: " + id);
            }
            assertFalse(i.supportStatus() == SupportStatus.UNSUPPORTED, "built-in type must not be unsupported: " + id);
            assertFalse(i.targetSupport() == SupportStatus.NOT_IMPLEMENTED, "target must be a real level: " + id);
            assertFalse(i.legalBasis().isEmpty(), id);
            for (String b : i.legalBasis()) {
                assertNotNull(cat.legalBasis(b), "basis reference " + b + " of " + id);
            }
        }
        for (String id : KR04) {
            assertEquals(LegalCategory.SENSITIVE, cat.get(PrivacyType.of(id)).legalCategory(), id);
        }
        for (String id : KR05) {
            assertEquals(LegalCategory.PERSONAL_CREDIT, cat.get(PrivacyType.of(id)).legalCategory(), id);
        }
        // CI·DI는 고유식별정보와 별도 분류(KR-13)
        assertEquals(LegalCategory.CONNECTING_INFO, cat.get(PrivacyType.CI).legalCategory());
        assertEquals(LegalCategory.CONNECTING_INFO, cat.get(PrivacyType.DI).legalCategory());
        // 카드·계좌는 마지막 최대 4자리 포맷(KR-08)
        assertEquals("KEEP:2,2", cat.get(PrivacyType.CARD_PAN).defaultFormat());
        assertEquals("KEEP:2,2", cat.get(PrivacyType.BANK_ACCOUNT).defaultFormat());
        // 옵트인 유형(요구사항 명시)은 기본 비활성
        assertFalse(cat.get(PrivacyType.TRANSACTION_ID).enabledByDefault());
        assertFalse(cat.get(PrivacyType.FILE_PATH).enabledByDefault());
    }

    @Test
    void legalBasisIsHonestAboutVerification() {
        for (LegalBasis b : cat.legalBases()) {
            // 공식 원문 대조 전에는 VERIFIED로 표시하지 않는다(KR-13). 대조하면 대조일을 함께 기록한다.
            if (b.status() == VerificationStatus.VERIFIED) {
                assertFalse("-".equals(b.checkedDate()), b.id());
            }
            if (b.status() != VerificationStatus.NOT_APPLICABLE) {
                assertTrue(b.sourceUrl().startsWith("https://"), b.id());
            }
        }
    }

    @Test
    void privacyTypeIdRules() {
        assertSame(PrivacyType.RRN_KR, PrivacyType.of("RRN_KR"));
        PrivacyType custom = PrivacyType.of("CUSTOM_MEMBER_CODE");
        assertFalse(custom.isBuiltIn());
        assertEquals(custom, PrivacyType.of("CUSTOM_MEMBER_CODE"));
        for (String bad : new String[] {null, "", "a", "lower_case", "1ABC", "A-B", "A B"}) {
            PrivacyKitException e = assertThrows(PrivacyKitException.class, () -> PrivacyType.of(bad));
            assertEquals(ErrorCode.INVALID_ARGUMENT, e.code());
        }
        assertEquals(ErrorCode.UNSUPPORTED_TYPE,
                assertThrows(PrivacyKitException.class, () -> cat.get(PrivacyType.of("NOT_IN_CATALOG"))).code());
    }

    @Test
    void versionIsResolved() {
        Version v = Version.current();
        assertFalse(v.product().contains("$"), "build must fill the product version");
        assertEquals(cat.version(), v.catalog());
    }
}
