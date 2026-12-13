package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.ProtectOptions;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 보호 결과 무결성 회귀: 사용자 정의 보호 결과의 원문 잔존 차단, 배치 항목 장애 격리, 논리값별 실제 변경 여부(합성 데이터만 사용).
 */
class ProtectionOutcomeIntegrityTest {

    /** 사용자 보호 함수가 원문을 접두·접미어·복제·대소문자·인코딩 변형으로 남기면 재검사 설정과 무관하게 그 값만 안전 대체한다. */
    @Test
    void customResultsThatKeepTheOriginalAreReplacedEvenWithoutRecheck() throws Exception {
        String email = "user@example.com";
        String encoded = URLEncoder.encode(email, "UTF-8");
        String b64 = Base64.getEncoder().encodeToString(email.getBytes(StandardCharsets.UTF_8));
        java.util.List<io.javaprivacykit.spi.CustomProtector> unsafe = Arrays.<io.javaprivacykit.spi.CustomProtector>asList(
                (t, v) -> "prefix " + v, (t, v) -> v + " suffix", (t, v) -> v + v, (t, v) -> v.toUpperCase(java.util.Locale.ROOT),
                (t, v) -> encoded, (t, v) -> "id:" + b64);
        Policy p = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.CUSTOM).build();
        for (io.javaprivacykit.spi.CustomProtector fn : unsafe) {
            try (PrivacyKit k = PrivacyKit.builder().policy(p).customProtector(PrivacyType.EMAIL, fn).build()) {
                for (boolean recheck : new boolean[] {true, false}) {
                    ProtectionResult r = k.protect("email=" + email, ProtectOptions.defaults().recheck(recheck));
                    assertEquals("email=[REDACTED]", r.text());
                    assertEquals(Completeness.PARTIAL, r.completeness());
                    assertTrue(r.warnings().contains("CUSTOM_PROTECTOR_UNSAFE"), r.warnings().toString());
                    assertTrue(k.verify(r.text()).ok());
                }
            }
        }
        // 정상 사용자 보호 결과는 그대로 쓴다.
        try (PrivacyKit k = PrivacyKit.builder().policy(p).customProtector(PrivacyType.EMAIL, (t, v) -> "<mail>").build()) {
            ProtectionResult r = k.protect("메일 " + email);
            assertEquals("메일 <mail>", r.text());
            assertEquals(Completeness.COMPLETE, r.completeness());
            // 필드 역할 재검사가 대체값 자체를 잔여로 보고해도(원문 아님) 출력은 차단하지 않는다.
            ProtectionResult field = k.protect("email=" + email);
            assertEquals("email=<mail>", field.text());
            assertFalse(field.blocked());
        }
        // 인증값의 앞 두 글자 반환은 부분 노출이다.
        Policy pw = Policy.builder().action(PrivacyType.PASSWORD, ProtectionAction.CUSTOM).build();
        try (PrivacyKit k = PrivacyKit.builder().policy(pw).customProtector(PrivacyType.PASSWORD, (t, v) -> v.substring(0, 2)).build()) {
            ProtectionResult r = k.protect("password=QASynthetic123 status=OK");
            assertEquals("password=[REDACTED] status=OK", r.text());
            assertEquals(Completeness.PARTIAL, r.completeness());
        }
    }

    /** 배치 항목 하나의 입력 거부는 그 항목의 실패 결과(원문 없음)이며 순서와 다음 항목 처리를 유지한다. 요청 전체 오류는 그대로 예외다. */
    @Test
    void batchItemRejectionIsIsolated() {
        String yaml = "layouts:\n  - id: SAMPLE_LAYOUT\n    offsetUnit: BYTE\n    charset: UTF-8\n    recordLength: 9\n    selector:\n"
                + "      prefix: R\n    fields:\n      - id: VALUE\n        start: 3\n        length: 5\n        type: MEMBER_ID\n";
        List<String> values = Arrays.asList("normal", "R한글42", "password=Qa!Synthetic");
        PrivacyKit k = PrivacyKit.builder(JpkConfig.parse(yaml)).build();
        try {
            assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class, () -> k.protect("R한글42")).code());
            List<ProtectionResult> protectedItems = k.protectBatch(values);
            assertEquals(3, protectedItems.size());
            assertEquals("normal", protectedItems.get(0).text());
            assertEquals("[REDACTED]", protectedItems.get(1).text());
            assertEquals(Completeness.FAILED, protectedItems.get(1).completeness());
            assertEquals(Arrays.asList("ITEM_REJECTED", "LAYOUT_SPLIT_CHARACTER"), protectedItems.get(1).warnings());
            assertEquals("password=[REDACTED]", protectedItems.get(2).text());
            List<DetectionResult> detected = k.detectBatch(values);
            assertEquals(Completeness.FAILED, detected.get(1).completeness());
            assertTrue(detected.get(1).findings().isEmpty());
            assertEquals(PrivacyType.PASSWORD, detected.get(2).findings().get(0).type());
            assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class, () -> k.protectBatch(null)).code());
        } finally {
            k.close();
        }
        assertEquals(ErrorCode.CLOSED, assertThrows(PrivacyKitException.class, () -> k.protectBatch(values)).code());
    }

    /** 같은 인코딩 컨테이너 안에서도 실제로 바뀐 값만 changed=true다(보호 건수 일치). */
    @Test
    void changedReflectsTheLogicalEditOfEachValue() {
        String input = "payload=" + Base64.getEncoder().encodeToString("email=user@example.com phone=010-1234-5678 status=OK".getBytes(StandardCharsets.UTF_8));
        for (ProtectionAction a : new ProtectionAction[] {ProtectionAction.ALLOW, ProtectionAction.DETECT, ProtectionAction.WARN, ProtectionAction.NOTIFY}) {
            try (PrivacyKit k = PrivacyKit.builder().policy(Policy.builder().action(PrivacyType.EMAIL, a).build()).build()) {
                ProtectionResult r = k.protect(input);
                assertEquals("email=user@example.com phone=010-****-5678 status=OK",
                        new String(Base64.getDecoder().decode(r.text().substring(8)), StandardCharsets.UTF_8));
                for (ProtectionResult.Item item : r.items()) assertEquals(item.finding().type() == PrivacyType.PHONE_MOBILE, item.changed(), a + " " + item);
                assertEquals(1, r.changedCount());
            }
        }
    }
}
