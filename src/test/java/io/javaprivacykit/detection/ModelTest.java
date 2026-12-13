package io.javaprivacykit.detection;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.ProtectionState;
import io.javaprivacykit.classification.RiskLevel;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.validation.ValidatorResult;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 공개 모델 계약 검증(DET-09, API-03, API-05). 결과 객체가 원문을 담지 않고, 잘못된 값은 안전하게 거부되는지 확인한다.
 */
class ModelTest {

    private static Finding finding(int start, int end, int score) {
        return new Finding("KR_RRN_001", PrivacyType.RRN_KR, start, end, OffsetUnit.UTF16, ConfidenceBand.HIGH,
                score, Arrays.asList("FORMAT", "DATE_VALID"), ValidatorResult.PASSED, ProtectionState.RAW,
                ProtectionAction.MASK, 1L);
    }

    @Test
    void findingKeepsOnlySafeFields() {
        Finding f = finding(3, 17, 90);
        // toString에는 유형·규칙·위치·근거 코드만 있고 원문 필드는 존재하지 않는다.
        assertEquals("Finding[RRN_KR KR_RRN_001 [3,17) UTF16 HIGH score=90 PASSED RAW MASK rev=1]", f.toString());
        assertThrows(UnsupportedOperationException.class, () -> f.evidence().add("X"));
    }

    @Test
    void findingRejectsInvalidContract() {
        assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class, () -> finding(5, 4, 10)).code());
        assertThrows(PrivacyKitException.class, () -> finding(-1, 4, 10));
        assertThrows(PrivacyKitException.class, () -> finding(0, 4, 101));
        assertThrows(PrivacyKitException.class, () -> new Finding("", PrivacyType.EMAIL, 0, 1, OffsetUnit.UTF16,
                ConfidenceBand.LOW, 1, null, ValidatorResult.NOT_APPLICABLE, ProtectionState.RAW,
                ProtectionAction.DETECT, 0));
        // 빈 구간(start == end)은 허용(경계 사례)
        assertEquals(0, finding(4, 4, 0).score());
    }

    @Test
    void exceptionMessageCarriesCodeOnly() {
        PrivacyKitException e = new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "input too large");
        assertEquals("LIMIT_EXCEEDED: input too large", e.getMessage());
        assertEquals(ErrorCode.LIMIT_EXCEEDED, e.code());
    }

    @Test
    void jsonEscapingAndRejection() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("s", "a\"b\\c\n\u0001\u2028한글");
        m.put("n", 3);
        m.put("b", true);
        m.put("e", RiskLevel.HIGH);
        m.put("l", Arrays.asList(1L, null));
        assertEquals("{\"s\":\"a\\\"b\\\\c\\n\\u0001\\u2028한글\",\"n\":3,\"b\":true,\"e\":\"HIGH\",\"l\":[1,null]}",
                Json.write(m));
        // 지원하지 않는 객체(toString에 원문이 있을 수 있음)는 출력하지 않고 거부한다.
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> Json.write(new Object()));
        assertTrue(ex.getMessage().contains("unsupported"));
    }
}
