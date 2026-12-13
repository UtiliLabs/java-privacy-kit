package io.javaprivacykit.protection;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.spi.ProtectionEvent;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.SimulationResult;
import io.javaprivacykit.ValidationResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.ProtectionState;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.validation.ValidatorResult;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 보호 정책·포맷·암호·시뮬레이션 표적 검증(PROT-01~10, POL-01~05, KR-08/09, D-10, SIM-01~05, EXT-03/04/06/07).
 * 키는 테스트 전용 합성 바이트이며 입력은 모두 합성 값이다(KR-11).
 */
class ProtectionTest {

    private static final String EMAIL = "user@example.com";
    private static final String PHONE = "010-0000-1234";
    private static final String CARD = "4111 1111 1111 1111";

    /** 테스트 전용 합성 키(실제 키 아님) */
    private static byte[] key(int seed) {
        byte[] k = new byte[32];
        Arrays.fill(k, (byte) seed);
        return k;
    }

    private static PrivacyKit kit(Policy p) {
        return PrivacyKit.builder().policy(p).build();
    }

    @Test
    void defaultProfilesMaskByType() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertEquals("연락처 010-****-1234 입니다", kit.protect("연락처 " + PHONE + " 입니다").text());
            assertEquals("메일 u***@example.com 끝", kit.protect("메일 " + EMAIL + " 끝").text());
            assertEquals("결제 카드 41** **** **** **11 승인", kit.protect("결제 카드 " + CARD + " 승인").text());
            assertEquals("{\"password\":\"[REDACTED]\"}", kit.protect("{\"password\":\"Synthetic-1!\"}").text());
            assertEquals("Authorization: Bearer [REDACTED]",
                    kit.protect("Authorization: Bearer abcdefgh12345678").text());
            // 원본 입력은 바뀌지 않는다(불변 String/CharSequence, PROT-10)
            StringBuilder in = new StringBuilder("연락처 " + PHONE);
            kit.protect(in);
            assertEquals("연락처 " + PHONE, in.toString());
        }
    }

    @Test
    void typedMaskProfiles() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertEquals("*", kit.mask(PrivacyType.NAME_KR, "홍"));
            assertEquals("홍*", kit.mask(PrivacyType.NAME_KR, "홍길"));
            assertEquals("홍*동", kit.mask(PrivacyType.NAME_KR, "홍길동"));
            assertEquals("남**동", kit.mask(PrivacyType.NAME_KR, "남궁길동"));
            assertEquals("J*** D**", kit.mask(PrivacyType.NAME_INTL, "John Doe"));
            assertEquals("010-****-1234", kit.mask(PrivacyType.PHONE_MOBILE, PHONE));
            assertEquals("010****1234", kit.mask(PrivacyType.PHONE_MOBILE, "01000001234"));
            assertEquals("+82-10-****-1234", kit.mask(PrivacyType.PHONE_MOBILE, "+82-10-0000-1234"));
            assertEquals("02-***-0000", kit.mask(PrivacyType.PHONE_LANDLINE, "02-000-0000"));
            assertEquals("41** **** **** **11", kit.mask(PrivacyType.CARD_PAN, CARD));
            assertEquals("u***@example.com", kit.mask(PrivacyType.EMAIL, EMAIL));
            assertEquals("서울특별시 가상구 테스트로 ***, **** *****",
                    kit.mask(PrivacyType.ADDRESS_ROAD, "서울특별시 가상구 테스트로 123, 101동 1203호"));
            assertEquals("00가****", kit.mask(PrivacyType.VEHICLE_PLATE, "00가0000"));
            assertEquals("서울 00바****", kit.mask(PrivacyType.VEHICLE_PLATE, "서울 00바0000"));
            assertEquals("******-*******", kit.mask(PrivacyType.RRN_KR, "000000-0000000"));
            assertEquals("[REDACTED]", kit.mask(PrivacyType.PASSWORD, "Synthetic-1!"));
            assertEquals("", kit.mask(PrivacyType.PASSWORD, ""));
        }
    }

    @Test
    void formatDirectivesAndRuntimeCaps() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertEquals("AB-1***", kit.mask(PrivacyType.CUSTOMER_ID, "AB-1234", "TEMPLATE:XX-N***"));
            // 템플릿 불일치 → 전체 가림으로 안전 대체(PROT-05)
            assertEquals("******", kit.mask(PrivacyType.CUSTOMER_ID, "AB1234", "TEMPLATE:XX-N***"));
            assertEquals("12####", kit.mask(PrivacyType.CUSTOMER_ID, "123456", "KEEP_FIRST:2;CHAR:#"));
            assertEquals("1***56", kit.mask(PrivacyType.MEMBER_ID, "123456", "RANGE:2,3"));
            // 범위가 노출 상한을 넘으면 실행 시 추가 가림(절반 이상 가림)
            assertEquals("***456", kit.mask(PrivacyType.MEMBER_ID, "123456", "RANGE:2,1"));
            assertEquals("*******", kit.mask(PrivacyType.CUSTOMER_ID, "AB-1234", "ALL;SEPARATORS:MASK"));
            assertEquals("****", kit.mask(PrivacyType.CUSTOMER_ID, "홍1", "ALL;BYTES:UTF-8"));
            assertEquals("[ID]", kit.mask(PrivacyType.CUSTOMER_ID, "123456", "REPLACE:[ID]"));
            // 실행 시 상한 강제: 일반 유형은 절반 이상 가림(앞쪽 노출부터 추가 가림)
            String m = kit.mask(PrivacyType.CUSTOMER_ID, "123456", "KEEP_FIRST:5");
            assertTrue(count(m, '*') >= 3, "at least half hidden");
            // 카드는 마지막 최대 4자, 짧은 값은 절반 이하만 노출
            assertEquals("****5678", kit.mask(PrivacyType.CARD_PAN, "12345678", "KEEP_LAST:4"));
            assertEquals("***456", kit.mask(PrivacyType.CARD_PAN, "123456", "keep_last:4"));
            // 이미 가려진 값을 다시 가려도 같은 결과(멱등, PROT-07)
            assertEquals("010-****-1234", kit.mask(PrivacyType.PHONE_MOBILE, "010-****-1234"));
            assertEquals("홍*동", kit.mask(PrivacyType.NAME_KR, "홍*동"));
            assertEquals("00가****", kit.mask(PrivacyType.VEHICLE_PLATE, "00가****"));
        }
    }

    @Test
    void shortValuesAndFinancialSuffixAndByteLength() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertEquals("**", kit.mask(PrivacyType.CUSTOMER_ID, "AB", "MASK_FIRST:5"));
            assertEquals("***", kit.mask(PrivacyType.CUSTOMER_ID, "ABC", "MASK_LAST:5"));
            assertEquals("*B", kit.mask(PrivacyType.CUSTOMER_ID, "AB", "KEEP_FIRST:5"));
            assertEquals("**C", kit.mask(PrivacyType.CUSTOMER_ID, "ABC", "KEEP_LAST:5"));
            assertEquals("*B", kit.mask(PrivacyType.CUSTOMER_ID, "AB", "KEEP:3,3"));
            assertEquals("A**", kit.mask(PrivacyType.CUSTOMER_ID, "ABC", "RANGE:2,5"));
            assertEquals("**C", kit.mask(PrivacyType.CUSTOMER_ID, "ABC", "RANGE:5,3"));
            assertEquals("*-*", kit.mask(PrivacyType.CUSTOMER_ID, "A-B", "MASK_FIRST:5"));
            assertEquals("", kit.mask(PrivacyType.CUSTOMER_ID, "", "MASK_FIRST:5"));
            assertEquals("**", kit.mask(PrivacyType.CUSTOMER_ID, "가나", "MASK_FIRST:5"));
            String unicode = "\uD801\uDC00\uD801\uDC01";
            assertEquals("**", kit.mask(PrivacyType.CUSTOMER_ID, unicode, "REGEX:.+"));
            assertEquals("**", kit.mask(PrivacyType.CUSTOMER_ID, unicode, "TEMPLATE:*"));
            assertEquals("********", kit.mask(PrivacyType.CUSTOMER_ID, unicode, "ALL;BYTES:UTF-8"));
            for (PrivacyType t : Arrays.asList(PrivacyType.CARD_PAN, PrivacyType.BANK_ACCOUNT,
                    PrivacyType.VIRTUAL_ACCOUNT, PrivacyType.SECURITIES_ACCOUNT, PrivacyType.IBAN)) {
                String v = "1234567890123456";
                assertEquals("1234************", kit.mask(t, v, "MASK_LAST:12"));
                assertEquals("1234************", kit.mask(t, v, "RANGE:5,12"));
                assertEquals("1234************", kit.mask(t, v, "TEMPLATE:NNNN************"));
                assertEquals("************3456", kit.mask(t, v, "KEEP_LAST:4"));
                assertEquals("1234************", kit.mask(t, v, "REGEX:(\\d{4})\\d{12};REPLACE_WITH:$1************"));
                assertEquals("************3456", kit.mask(t, v, "REGEX:\\d{12}(\\d{4});REPLACE_WITH:************$1"));
            }
            for (String charset : Arrays.asList("UTF-8", "UTF-16", "UTF-16BE", "UTF-16LE", "x-windows-949")) {
                String v = "홍1-김2";
                java.nio.charset.Charset cs = java.nio.charset.Charset.forName(charset);
                String result = kit.mask(PrivacyType.CUSTOMER_ID, v, "ALL;BYTES:" + charset);
                assertEquals(v.getBytes(cs).length, result.getBytes(cs).length);
                assertFalse(result.contains("홍") || result.contains("김") || result.contains("1") || result.contains("2"));
            }
            assertEquals("****************", kit.mask(PrivacyType.CARD_PAN, "1234567890123456", "ALL;BYTES:UTF-16"));
            assertEquals(ErrorCode.PROCESSING_FAILED, assertThrows(PrivacyKitException.class,
                    () -> kit.mask(PrivacyType.CUSTOMER_ID, "A", "ALL;BYTES:UTF-8;CHAR:●")).code());
        }
    }

    @Test
    void formatCapsRejectedAtParse() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String[][] bad = {
                {"RRN_KR", "KEEP_LAST:4"}, {"RRN_KR", "KEEP_FIRST:1"}, {"RRN_KR", "RANGE:1,3"},
                {"RRN_KR", "MASK_FIRST:6"}, {"RRN_KR", "NAME"}, {"CI", "TEMPLATE:XX**"},
                {"HEALTH_INFO", "KEEP_FIRST:1"}, {"CARD_PAN", "KEEP_LAST:6"}, {"CARD_PAN", "KEEP_FIRST:6"},
                {"CARD_PAN", "KEEP:1,4"}, {"PASSWORD", "ALL"}, {"API_KEY", "KEEP_LAST:4"},
                {"CUSTOMER_ID", "REPLACE:a\nb"}, {"CUSTOMER_ID", "REPLACE:<x>"}, {"CUSTOMER_ID", "UNKNOWN:1"},
                {"CUSTOMER_ID", "KEEP_FIRST:99"}, {"CUSTOMER_ID", "CHAR:A"}, {"CUSTOMER_ID", "TEMPLATE:NN;KEEP_FIRST:1"},
                // 모호한 이름·구 문법·충돌·중복·잘못된 위치(UX-02: 조용히 무시하지 않음)
                {"CUSTOMER_ID", "FIRST:3"}, {"CUSTOMER_ID", "LAST:4"}, {"CUSTOMER_ID", "FULL"},
                {"CUSTOMER_ID", "first:2,char:#"}, {"CUSTOMER_ID", "KEEP_FIRST:1;MASK_LAST:1"},
                {"CUSTOMER_ID", "CHAR:#;CHAR:*"}, {"CUSTOMER_ID", "ALL;KEEP_LAST:2"}, {"CUSTOMER_ID", "REDACT;CHAR:#"},
                {"CUSTOMER_ID", "CHAR:#;REDACT"}, {"CUSTOMER_ID", "RANGE:0,2"}, {"CUSTOMER_ID", "RANGE:2"},
                {"CUSTOMER_ID", "KEEP:2"}, {"CUSTOMER_ID", "KEEP:1,1;KEEP_FIRST:1"}, {"CUSTOMER_ID", "NAME;KEEP_FIRST:1"},
                {"CUSTOMER_ID", "ALL;"}, {"CUSTOMER_ID", "BYTES:NO-SUCH-CHARSET"}, {"CUSTOMER_ID", "SEPARATORS:DROP"}};
            for (String[] b : bad) {
                PrivacyKitException e = assertThrows(PrivacyKitException.class,
                        () -> kit.mask(PrivacyType.of(b[0]), "12345678", b[1]), b[0] + " " + b[1]);
                assertEquals(ErrorCode.INVALID_CONFIG, e.code());
            }
            assertEquals(ErrorCode.INVALID_CONFIG, assertThrows(PrivacyKitException.class,
                    () -> Policy.builder().format(PrivacyType.RRN_KR, "DETECT_ONLY")).code());
            // 모호한 FIRST는 올바른 대체 표현을 안내한다
            String hint = assertThrows(PrivacyKitException.class,
                    () -> kit.mask(PrivacyType.CUSTOMER_ID, "123456", "FIRST:2")).getMessage();
            assertTrue(hint.contains("MASK_FIRST") && hint.contains("KEEP_FIRST"), hint);
            assertTrue(assertThrows(PrivacyKitException.class,
                    () -> kit.mask(PrivacyType.CUSTOMER_ID, "123456", "KEEP_FRIST:2")).getMessage().contains("KEEP_FIRST"));
            assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                    () -> kit.mask(null, "x")).code());
        }
    }

    @Test
    void mandatoryFloorCannotBeBypassed() {
        Policy weak = Policy.builder().action(PrivacyType.CARD_PAN, ProtectionAction.ALLOW)
                .action(PrivacyType.PASSWORD, ProtectionAction.DETECT).build();
        try (PrivacyKit kit = kit(weak)) {
            ProtectionResult r = kit.protect("카드 " + CARD + " password=Synthetic-1!");
            assertEquals("카드 41** **** **** **11 password=[REDACTED]", r.text());
            for (ProtectionResult.Item i : r.items()) {
                assertTrue(i.reasons().contains("MANDATORY_FLOOR"), i.toString());
                assertTrue(i.changed());
            }
        }
        // 비필수 유형의 룰별 예외와 명시 정책
        Policy allow = Policy.builder().ruleExcludePatterns("EMAIL.pattern", "\\Q" + EMAIL + "\\E").action(PrivacyType.PHONE_MOBILE, ProtectionAction.DETECT)
                .build();
        try (PrivacyKit kit = kit(allow)) {
            ProtectionResult r = kit.protect("메일 " + EMAIL + " 연락처 " + PHONE);
            assertEquals("메일 " + EMAIL + " 연락처 " + PHONE, r.text());
            assertEquals(1, r.items().size());
            assertEquals(ProtectionAction.DETECT, r.items().get(0).action());
            assertEquals(0, r.changedCount());
            assertTrue(r.residual().isEmpty());
        }
        assertEquals(ErrorCode.INVALID_CONFIG, assertThrows(PrivacyKitException.class,
                () -> PrivacyKit.builder().disable(PrivacyType.CARD_PAN)).code());
    }

    @Test
    void excludedAutomaticRuleIsNotResidual() {
        String ruleId;
        try (PrivacyKit kit = PrivacyKit.create()) {
            ruleId = kit.detect("연락처 " + PHONE).findings().get(0).ruleId();
        }
        try (PrivacyKit kit = kit(Policy.builder().excludeRule(ruleId).build())) {
            ProtectionResult r = kit.protect("연락처 " + PHONE);
            assertEquals("연락처 " + PHONE, r.text());
            assertEquals("[RULE_EXCLUDED]", r.items().get(0).reasons().toString());
            assertTrue(r.residual().isEmpty());
            assertFalse(r.warnings().contains("RESIDUAL_DETECTED"));
        }
    }

    @Test
    void blockFailsBusinessCallsExplicitly() {
        try (PrivacyKit kit = kit(Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.BLOCK).build())) {
            ProtectionResult r = kit.protect("메일 " + EMAIL);
            assertTrue(r.blocked());
            assertEquals("[JPK:BLOCKED EMAIL]", r.text());
            assertEquals(ErrorCode.POLICY_BLOCKED, assertThrows(PrivacyKitException.class, r::requireNotBlocked)
                    .code());
            assertFalse(r.toString().contains(EMAIL));
        }
    }

    @Test
    void hmacPseudonymsAreDeterministicAndKeyed() {
        Policy p = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.HMAC).build();
        String a;
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).hmacKey("k1", key(7)).build()) {
            a = kit.protect("메일 " + EMAIL).text();
            assertTrue(a.matches("메일 PSN:k1:[A-Za-z0-9_-]{22}"), a);
            assertEquals(a, kit.protect("메일 " + EMAIL).text());
            assertEquals(ProtectionState.HASH_LIKE, kit.classify(a.substring(3)));
            // 이미 가명 처리된 값은 다시 처리하지 않음(PROT-07)
            assertEquals(a, kit.protect(a).text());
        }
        try (PrivacyKit other = PrivacyKit.builder().policy(p).hmacKey("k1", key(8)).build()) {
            assertNotEquals(a, other.protect("메일 " + EMAIL).text());
        }
        // 키가 없으면 원문 노출 없이 REDACT로 안전 대체
        try (PrivacyKit none = kit(p)) {
            ProtectionResult r = none.protect("메일 " + EMAIL);
            assertEquals("메일 [REDACTED]", r.text());
            assertTrue(r.warnings().contains("HMAC_KEY_MISSING"));
            assertTrue(r.items().get(0).reasons().contains("KEY_MISSING_REDACT"));
            // 요청한 HMAC을 수행하지 못했으므로 성공(COMPLETE)으로 표시하지 않는다(Q18, PROT-09)
            assertEquals(Completeness.PARTIAL, r.completeness());
        }
    }

    @Test
    void encryptionRoundTripAndTamperRejection() {
        Policy p = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.ENCRYPT).build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).encryptionKey("e1", key(9)).build()) {
            ProtectionResult r = kit.protect("메일 " + EMAIL + " 끝");
            String env = r.text().substring(3, r.text().length() - 2);
            assertTrue(env.startsWith("JPK1:e1:"), env);
            assertTrue(r.nondeterministic());
            assertEquals(EMAIL, kit.decrypt(env));
            assertNotEquals(env, kit.protect("메일 " + EMAIL + " 끝").text().substring(3));
            assertEquals(ProtectionState.ENCRYPTED_LIKE, kit.classify(env));
            assertTrue(r.residual().isEmpty(), "ciphertext must not be reported as residual: " + r.residual());
            // 봉투는 다시 보호해도 그대로(이중 처리 방지)
            assertEquals(r.text(), kit.protect(r.text()).text());
            // 암호문 중간 문자 변경(마지막 문자는 base64 패딩 비트만 바뀔 수 있어 사용하지 않음)
            int at = env.length() - 6;
            String tampered = env.substring(0, at) + (env.charAt(at) == 'A' ? 'B' : 'A') + env.substring(at + 1);
            assertEquals(ErrorCode.INTEGRITY_FAILED, assertThrows(PrivacyKitException.class,
                    () -> kit.decrypt(tampered)).code());
        }
        // 다른 키 ID로는 복호화 불가, 복호화 전용 키로 이전 봉투 복호화(키 교체)
        String env;
        try (PrivacyKit old = PrivacyKit.builder().policy(p).encryptionKey("e1", key(9)).build()) {
            env = old.protect(EMAIL).text();
        }
        try (PrivacyKit rotated = PrivacyKit.builder().policy(p).encryptionKey("e2", key(10))
                .decryptionKey("e1", key(9)).build()) {
            assertEquals(EMAIL, rotated.decrypt(env));
        }
        try (PrivacyKit stranger = PrivacyKit.builder().encryptionKey("e2", key(10)).build()) {
            assertThrows(PrivacyKitException.class, () -> stranger.decrypt(env));
        }
        try (PrivacyKit none = kit(p)) {
            ProtectionResult r = none.protect(EMAIL);
            assertEquals("[REDACTED]", r.text());
            assertTrue(r.warnings().contains("ENCRYPTION_KEY_MISSING"));
            assertEquals(Completeness.PARTIAL, r.completeness()); // 안전 대체 ≠ 요청 암호화 성공(Q18)
        }
        // 정상 키에서는 COMPLETE 유지(회귀)
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).encryptionKey("e1", key(9)).build()) {
            assertEquals(Completeness.COMPLETE, kit.protect(EMAIL).completeness());
        }
    }

    @Test
    void customProtectorAndFailureFallback() {
        Policy p = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.CUSTOM).build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).customProtector(PrivacyType.EMAIL, (t, v) -> "<mail>")
                .build()) {
            assertEquals("메일 <mail>", kit.protect("메일 " + EMAIL).text());
        }
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).customProtector(PrivacyType.EMAIL, (t, v) -> {
            throw new IllegalStateException("synthetic failure");
        }).build()) {
            ProtectionResult r = kit.protect("메일 " + EMAIL);
            assertEquals("메일 [REDACTED]", r.text());
            assertTrue(r.warnings().contains("CUSTOM_PROTECTOR_FAILED"));
            assertEquals(Completeness.PARTIAL, r.completeness());
        }
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).customProtector(PrivacyType.EMAIL, (t, v) -> "a\nb")
                .build()) {
            assertEquals("메일 [REDACTED]", kit.protect("메일 " + EMAIL).text()); // 줄바꿈 주입 차단
        }
        try (PrivacyKit kit = kit(p)) {
            assertEquals("메일 [REDACTED]", kit.protect("메일 " + EMAIL).text());
        }
    }

    @Test
    void hashActionWarnsLowEntropy() {
        try (PrivacyKit kit = kit(Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.HASH).build())) {
            ProtectionResult r = kit.protect(EMAIL);
            assertTrue(r.text().matches("SHA256:[0-9a-f]{64}"), r.text());
            assertEquals(Completeness.COMPLETE, r.completeness());
            assertTrue(r.warnings().contains("HASH_LOW_ENTROPY_RISK"));
            assertEquals(ProtectionState.HASH_LIKE, kit.classify(r.text()));
        }
    }

    @Test
    void notifyGoesToLocalListenerWithoutRawValue() {
        List<ProtectionEvent> events = new ArrayList<ProtectionEvent>();
        Policy p = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.NOTIFY).build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).listener(events::add)
                .listener(e -> {
                    throw new IllegalStateException("listener failure must not stop protection");
                }).build()) {
            ProtectionResult r = kit.protect("메일 " + EMAIL);
            assertEquals("메일 " + EMAIL, r.text()); // NOTIFY는 값을 바꾸지 않음
            assertEquals(1, r.notifications());
            assertEquals(1, events.size());
            assertEquals(PrivacyType.EMAIL, events.get(0).type());
            assertEquals(3, events.get(0).start());
            assertEquals(EMAIL.length(), events.get(0).length());
            assertFalse(events.get(0).toString().contains(EMAIL));
            assertTrue(r.warnings().contains("LISTENER_FAILED"));
        }
    }

    @Test
    void failClosedForUnscannedInput() {
        String in = "앞부분 정상 " + PHONE + " 뒤쪽 미검사 영역 " + EMAIL;
        try (PrivacyKit kit = PrivacyKit.builder().maxInputChars(20).build()) {
            ProtectionResult r = kit.protect(in);
            assertEquals(Completeness.PARTIAL, r.completeness());
            assertTrue(r.text().endsWith("[JPK:UNSCANNED]"), r.text());
            assertFalse(r.text().contains(EMAIL));
            assertTrue(r.warnings().contains("UNSCANNED_REPLACED"));
            ProtectionResult open = kit.protect(in, ProtectOptions.defaults().failClosed(false));
            assertTrue(open.text().endsWith(EMAIL));
            assertTrue(open.warnings().contains("UNSCANNED_PASSTHROUGH"));
        }
    }

    @Test
    void residualRecheckReportsNewlyExposedValues() {
        // 대체값 자체가 전화번호 형태인 잘못된 설정 → 보호 후 재검사에서 잔여로 보고(EXT-07)
        ForcedRule r = ForcedRule.builder("TAG").type(PrivacyType.INTERNAL_CODE).anchor("TAG:")
                .target(4, ForcedRule.CharClass.DIGIT).action(ProtectionAction.REPLACE).format("REPLACE:" + PHONE)
                .build();
        try (PrivacyKit kit = PrivacyKit.builder().rule(r).build()) {
            ProtectionResult res = kit.protect("TAG:1234");
            assertEquals("TAG:" + PHONE, res.text());
            assertFalse(res.residual().isEmpty());
            assertEquals(PrivacyType.PHONE_MOBILE, res.residual().get(0).type());
            assertTrue(res.warnings().contains("RESIDUAL_DETECTED"));
            assertTrue(kit.protect("TAG:1234", ProtectOptions.defaults().recheck(false)).residual().isEmpty());
        }
    }

    @Test
    void protectionIsIdempotent() {
        String in = "성명: 홍길동 연락처: " + PHONE + " 메일 " + EMAIL + " 카드 " + CARD + " password=Synthetic-1!";
        try (PrivacyKit kit = PrivacyKit.create()) {
            ProtectionResult once = kit.protect(in);
            assertTrue(once.residual().isEmpty(), once.residual().toString());
            String twice = kit.protect(once.text()).text();
            assertEquals(once.text(), twice);
        }
    }

    @Test
    void simulationHasNoSideEffectsAndComparesPolicies() {
        List<ProtectionEvent> events = new ArrayList<ProtectionEvent>();
        Policy cur = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.NOTIFY)
                .action(PrivacyType.PHONE_MOBILE, ProtectionAction.ENCRYPT).build();
        Policy cand = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.REDACT)
                .action(PrivacyType.PHONE_MOBILE, ProtectionAction.ENCRYPT).build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(cur).encryptionKey("e1", key(9)).listener(events::add)
                .build()) {
            String in = "메일 " + EMAIL + " 연락처 " + PHONE;
            SimulationResult s = kit.simulate(in, cand);
            assertTrue(events.isEmpty(), "simulation must not notify");
            assertEquals(2, s.detection().count());
            assertEquals("메일 " + EMAIL + " 연락처 [JPK:ENCRYPTED]", s.current().text());
            assertEquals("메일 [REDACTED] 연락처 [JPK:ENCRYPTED]", s.candidate().text());
            assertTrue(s.nondeterministic());
            assertEquals(1, s.changes().size());
            SimulationResult.Change c = s.changes().get(0);
            assertEquals(PrivacyType.EMAIL, c.type());
            assertEquals(ProtectionAction.NOTIFY, c.current());
            assertEquals(ProtectionAction.REDACT, c.candidate());
            assertEquals(1, c.count());
            assertNull(kit.simulate(in).candidate());
            assertFalse(s.toString().contains(EMAIL));
        }
    }

    @Test
    void closedInstanceRejectsCalls() {
        PrivacyKit kit = PrivacyKit.create();
        kit.close();
        kit.close();
        assertEquals(ErrorCode.CLOSED, assertThrows(PrivacyKitException.class, () -> kit.protect("x")).code());
        assertEquals(ErrorCode.CLOSED, assertThrows(PrivacyKitException.class,
                () -> kit.mask(PrivacyType.EMAIL, "x")).code());
        assertEquals(ErrorCode.CLOSED, assertThrows(PrivacyKitException.class, () -> kit.simulate("x")).code());
    }

    @Test
    void validateAndClassify() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            ValidationResult v = kit.validate(PrivacyType.CARD_PAN, "4111111111111111");
            assertTrue(v.valid());
            assertEquals(ValidatorResult.PASSED, v.validator());
            assertFalse(kit.validate(PrivacyType.CARD_PAN, "4111111111111112").valid());
            assertTrue(kit.validate(PrivacyType.EMAIL, EMAIL).valid());
            assertFalse(kit.validate(PrivacyType.EMAIL, "not-an-email").valid());
            assertEquals(ProtectionState.RAW, kit.classify(PHONE));
            assertEquals(ProtectionState.PARTIALLY_MASKED, kit.classify("010-****-1234"));
            assertEquals(ProtectionState.FULLY_MASKED, kit.classify("***-****"));
            assertEquals(ProtectionState.FULLY_MASKED, kit.classify("[REDACTED]"));
            assertEquals(ProtectionState.UNKNOWN, kit.classify(""));
        }
    }

    private static int count(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            n += s.charAt(i) == c ? 1 : 0;
        }
        return n;
    }

    @Test
    void encryptedOutputIsCompleteAndFakeTokensStayResidual() {
        // C07: 이번 호출이 만든 암호화 봉투 내부는 잔존 원문으로 오인하지 않는다. 입력에 있던 가짜 봉투나 다른 미보호 값은
        // 출처가 없으므로 계속 검사한다(R03 재발 방지). 여러 nonce·형식에서 복호화 왕복이 같아야 한다.
        Policy p = Policy.builder().action(PrivacyType.PHONE_MOBILE, ProtectionAction.ENCRYPT).build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).encryptionKey("qa", key(3)).build()) {
            for (int i = 0; i < 50; i++) {
                ProtectionResult r = kit.protect("phone=010-0000-" + String.format("%04d", 1000 + i));
                assertEquals(Completeness.COMPLETE, r.completeness(), r.warnings().toString());
                assertTrue(r.residual().isEmpty() && r.warnings().isEmpty(), r.warnings().toString());
                String envelope = r.text().substring("phone=".length());
                assertEquals("010-0000-" + String.format("%04d", 1000 + i), kit.decrypt(envelope));
            }
            ProtectionResult fake = kit.protect("token JPK1:qa:AAAA:BBBB:CCCC phone=010-0000-1234");
            assertFalse(fake.text().contains("010-0000-1234"));
            assertTrue(fake.text().contains("JPK1:qa:AAAA:BBBB:CCCC")); // 입력 원문은 보호 결과로 바꾸지 않는다
        }
    }

    @Test
    void encodedValuesAreEncryptedOnceAndDecryptToTheDecodedValue() {
        // C08·C07: 인코딩 표기 전화번호도 원본 구간 하나로 암호화되고, 봉투는 디코딩한 논리값으로 복호화된다.
        Policy p = Policy.builder().action(PrivacyType.PHONE_MOBILE, ProtectionAction.ENCRYPT).build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).encryptionKey("qa", key(5)).build()) {
            ProtectionResult r = kit.protect("{\"data\":\"\\u0030\\u0031\\u0030-0000-1234\"}");
            assertEquals(Completeness.COMPLETE, r.completeness(), r.warnings().toString());
            assertEquals(1, r.changedCount());
            String text = r.text();
            String envelope = text.substring(text.indexOf("JPK1:"), text.lastIndexOf('"'));
            assertEquals("010-0000-1234", kit.decrypt(envelope));
            ProtectionResult url = kit.protect("data=010%2D0000%2D1234");
            assertEquals(1, url.changedCount());
            assertFalse(url.text().contains("010%2D0000"));
        }
    }
}
