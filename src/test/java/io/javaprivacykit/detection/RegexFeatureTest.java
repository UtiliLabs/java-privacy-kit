package io.javaprivacykit.detection;

import io.javaprivacykit.DetectionResult;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.DetectionMode;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;

import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 정규식 기반 탐지·마스킹 표적 검증(RX-01~05): 정규식 마스킹 형식(그룹 보호·보존·치환·노출 상한·안전 대체), 강제 규칙
 * 그룹 대상, 사용자 탐지 패턴(추가·교체·검증기·문맥·부정·패턴별 보호·필수층), 내장 규칙 조회, 필드 키 정규식.
 * 모든 값은 합성 값이다(KR-11).
 */
class RegexFeatureTest {

    private static PrivacyKitException fails(Runnable r) {
        return assertThrows(PrivacyKitException.class, r::run);
    }

    @Test
    void regexMaskFormats() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertEquals("AB-******", kit.mask(PrivacyType.CUSTOMER_ID, "AB-123456", "REGEX:\\d+"));
            assertEquals("010-****-5678",
                    kit.mask(PrivacyType.PHONE_MOBILE, "010-1234-5678", "REGEX:(\\d{3})-(\\d{4})-(\\d{4});GROUPS:2"));
            assertEquals("***@example.com", kit.mask(PrivacyType.EMAIL, "kim@example.com",
                    "REGEX:(?<user>[^@]+)@(?<host>.+);GROUPS:user"));
            assertEquals("CUST-********78", kit.mask(PrivacyType.CUSTOMER_ID, "CUST-0012345678",
                    "REGEX:^(CUST)-\\d+(\\d{2})$;KEEP_GROUPS:1,2"));
            assertEquals("010-****-5678", kit.mask(PrivacyType.PHONE_MOBILE, "010-1234-5678",
                    "REGEX:(\\d{3})-\\d{4}-(\\d{4});REPLACE_WITH:$1-****-$2"));
            assertEquals("a;****", kit.mask(PrivacyType.CUSTOMER_ID, "a;1234", "REGEX:a\\;(\\d+);GROUPS:1"));
            assertEquals("##-######", kit.mask(PrivacyType.CUSTOMER_ID, "AB-123456", "REGEX:\\w+;CHAR:#"));
        }
    }

    @Test
    void regexMaskSafetyAndCaps() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            // 카드: 치환 그룹 노출은 마지막 4자리까지, 초과하면 전체 가림
            assertEquals("************1111", kit.mask(PrivacyType.CARD_PAN, "4111111111111111",
                    "REGEX:\\d{12}(\\d{4});REPLACE_WITH:************$1"));
            assertEquals("****************", kit.mask(PrivacyType.CARD_PAN, "4111111111111111",
                    "REGEX:\\d{8}(\\d{8});REPLACE_WITH:********$1"));
            // 노출 0 유형: 그룹 가림 설정이어도 실행 시 전체 가림, 그룹 참조 치환은 등록 거부
            assertEquals("******-*******", kit.mask(PrivacyType.RRN_KR, "000000-0000000",
                    "REGEX:(\\d{6})-(\\d{7});GROUPS:2"));
            fails(() -> kit.mask(PrivacyType.RRN_KR, "000000-0000000", "REGEX:(\\d{6})-\\d{7};REPLACE_WITH:$1-*******"));
            // 인증·비밀은 REDACT·REPLACE만
            fails(() -> kit.mask(PrivacyType.PASSWORD, "Synthetic-1!", "REGEX:\\w+"));
            // 일치 없음 → 전체 가림
            assertEquals("******", kit.mask(PrivacyType.CUSTOMER_ID, "ABCDEF", "REGEX:\\d+"));
            // 문법·조합 오류는 원인과 함께 거부
            PrivacyKitException e = fails(() -> kit.mask(PrivacyType.CUSTOMER_ID, "a", "REGEX:(a)\\1"));
            assertTrue(e.getMessage().contains("BACKREFERENCE_UNSUPPORTED"), e.getMessage());
            fails(() -> kit.mask(PrivacyType.CUSTOMER_ID, "a1", "REGEX:(\\d);GROUPS:2"));
            fails(() -> kit.mask(PrivacyType.CUSTOMER_ID, "a1", "GROUPS:1"));
            fails(() -> kit.mask(PrivacyType.CUSTOMER_ID, "a1", "REGEX:(\\d);GROUPS:1;REPLACE_WITH:x"));
            fails(() -> kit.mask(PrivacyType.CUSTOMER_ID, "a1", "REGEX:\\d;KEEP_FIRST:1"));
            fails(() -> kit.mask(PrivacyType.CUSTOMER_ID, "a1", "REGEX:(\\d);REPLACE_WITH:$9"));
            fails(() -> kit.mask(PrivacyType.CUSTOMER_ID, "a1", "REGEX:(\\d);REPLACE_WITH:<$1>"));
        }
    }

    @Test
    void forcedRuleTargetGroup() {
        ForcedRule r = ForcedRule.builder("CUST_NO").type(PrivacyType.CUSTOMER_ID).pattern("CUST(?<no>\\d{6})")
                .targetGroup("no").build();
        try (PrivacyKit kit = PrivacyKit.builder().automaticDetection(false).rule(r).build()) {
            assertEquals("id CUST12***6 x", kit.protect("id CUST123456 x").text());
        }
        assertEquals(ErrorCode.INVALID_CONFIG, fails(() -> ForcedRule.builder("BAD").type(PrivacyType.CUSTOMER_ID)
                .pattern("CUST(\\d+)").targetGroup("2").build()).code());
        ForcedRule anchored = ForcedRule.builder("ANC").type(PrivacyType.CUSTOMER_ID).anchor("ID=").pattern("\\d{2}|\\d{4}")
                .build();
        try (PrivacyKit kit = PrivacyKit.builder().automaticDetection(false).rule(anchored).build()) {
            assertEquals("ID=1*34 X=1234", kit.protect("ID=1234 X=1234").text()); // 선택 순서(leftmost-first) 그대로
        }
    }

    @Test
    void userDetectionPatternsForCustomTypes() {
        PrivacyType member = PrivacyType.of("MEMBER_NO");
        DetectionPattern p = DetectionPattern.builder("MEMBER_NO_RULE").type(member).pattern("M-\\d{8}")
                .contextKeywords("회원").negativeKeywords("주문").score(50).build();
        try (PrivacyKit kit = PrivacyKit.builder().pattern(p).build()) {
            assertEquals("회원 *-******** 확인", kit.protect("회원 M-12345678 확인").text());
            assertEquals("USER:MEMBER_NO_RULE", kit.detect("회원 M-12345678").findings().get(0).ruleId());
            assertEquals(0, kit.detect("코드 M-12345678").count()); // 50 < BALANCED 60
            assertEquals(1, kit.detect("코드 M-12345678", DetectOptions.defaults().mode(DetectionMode.PROTECTION))
                    .count());
            assertEquals(0, kit.detect("회원 주문 M-12345678").count()); // 부정 키워드 감점
        }
        try (PrivacyKit off = PrivacyKit.builder().pattern(p).automaticDetection(false).build()) {
            assertEquals(0, off.detect("회원 M-12345678").count()); // 자동 탐지 OFF면 사용자 패턴도 실행하지 않음
        }
        DetectionPattern req = DetectionPattern.builder("REQ").type(member).pattern("M-\\d{8}").contextKeywords("회원")
                .contextRequired(true).score(90).build();
        try (PrivacyKit kit = PrivacyKit.builder().pattern(req).build()) {
            assertEquals(0, kit.detect("코드 M-12345678").count());
        }
    }

    @Test
    void userPatternValidatorsActionsAndMandatoryFloor() {
        DetectionPattern card = DetectionPattern.builder("CARD16").type(PrivacyType.CARD_PAN).pattern("C\\d{16}")
                .group("0").validator(DetectionPattern.Validator.LUHN).build();
        DetectionPattern g = DetectionPattern.builder("CARD16G").type(PrivacyType.CARD_PAN).pattern("K(\\d{16})")
                .group("1").validator(DetectionPattern.Validator.LUHN).build();
        try (PrivacyKit kit = PrivacyKit.builder().pattern(g).automaticDetection(true).build()) {
            assertEquals(1, kit.detect("K4111111111111111").count());
            assertEquals(0, kit.detect("K4111111111111112").count()); // 검증기 실패 → 탐지 아님
        }
        assertNotNull(card);
        PrivacyType code = PrivacyType.of("ORDER_SECRET");
        DetectionPattern redact = DetectionPattern.builder("OS").type(code).pattern("OS-[A-Z]{6}")
                .action(ProtectionAction.REDACT).build();
        DetectionPattern fmt = DetectionPattern.builder("OK").type(PrivacyType.of("ORDER_KEY")).pattern("OK-\\d{6}")
                .format("KEEP_LAST:2").build();
        try (PrivacyKit kit = PrivacyKit.builder().pattern(redact).pattern(fmt).build()) {
            ProtectionResult r = kit.protect("a OS-ABCDEF b OK-123456");
            assertEquals("a [REDACTED] b **-****56", r.text());
            assertTrue(r.items().get(0).reasons().contains("USER_PATTERN"));
        }
        // 필수 보호층 유형에 탐지만(DETECT) 지정해도 보호
        DetectionPattern rrn = DetectionPattern.builder("RRN_X").type(PrivacyType.RRN_KR).pattern("R\\d{6}")
                .action(ProtectionAction.DETECT).score(90).build();
        try (PrivacyKit kit = PrivacyKit.builder().pattern(rrn).build()) {
            assertEquals("x *******", kit.protect("x R123456").text());
        }
        assertEquals(ErrorCode.INVALID_CONFIG, fails(() -> DetectionPattern.builder("BADRX").type(code).pattern("(a)\\1")
                .build()).code());
        assertEquals(ErrorCode.INVALID_ARGUMENT, fails(() -> PrivacyKit.builder().pattern(redact).pattern(redact)).code());
        assertFalse(DetectionPattern.Validator.LUHN.description(Locale.KOREAN).isEmpty());
    }

    @Test
    void replaceNonMandatoryBuiltInButNotMandatory() {
        String phoneRule = "PHONE_LANDLINE.pattern";
        assertNotNull(RuleCatalog.builtIn().find(phoneRule));
        assertFalse(RuleCatalog.builtIn().find(phoneRule).mandatory());
        DetectionPattern mine = DetectionPattern.builder("MY_LANDLINE").type(PrivacyType.PHONE_LANDLINE)
                .pattern("0\\d{1,2}-\\d{3,4}-\\d{4}").build();
        Policy pol = Policy.builder().excludeRule(phoneRule).build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(pol).pattern(mine).build()) {
            DetectionResult d = kit.detect("본사 02-000-0000");
            boolean user = false;
            for (Finding f : d.findings()) {
                user |= f.ruleId().equals("USER:MY_LANDLINE");
            }
            assertTrue(user, d.findings().toString());
            assertEquals("본사 02-***-0000", kit.protect("본사 02-000-0000").text());
        }
        // 필수 보호층 내장 규칙은 제외 설정으로 끌 수 없다
        assertTrue(RuleCatalog.builtIn().find("CARD_PAN.luhn").mandatory());
        try (PrivacyKit kit = PrivacyKit.builder().policy(Policy.builder().excludeRule("CARD_PAN.luhn").build()).build()) {
            assertEquals("카드 41** **** **** **11", kit.protect("카드 4111 1111 1111 1111").text());
        }
    }

    @Test
    void ruleCatalogCoversDetectorRuleIds() {
        assertEquals("luhn", RuleCatalog.builtIn().find("CARD_PAN.luhn").validator());
        assertFalse(RuleCatalog.builtIn().byType(PrivacyType.EMAIL).isEmpty());
        String[] samples = {"연락처 010-0000-1234 메일 user@example.com 카드 4111 1111 1111 1111",
            "{\"password\":\"Synthetic-1!\",\"religion\":\"합성\",\"salary\":\"5000\"}", "주소: 서울특별시 가상구 테스트로 123",
            "Authorization: Bearer abcdefgh12345678 key=AKIAIOSFODNN7EXAMPLE", "client 192.0.2.10 mac 00:1A:2B:3C:4D:5E",
            "url=postgres://app:s3cr3tpass@db.example.com/x jdbc:mysql://h/x", "차량 서울 00바0000 생년월일 1990-01-02",
            "Server=db01;Database=app;User Id=svc;Password=Synthetic-1;", "https://api.prod.internal/v1 host db01.corp"};
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String s : samples) {
                for (Finding f : kit.detect(s).findings()) {
                    assertNotNull(RuleCatalog.builtIn().find(f.ruleId()), "unregistered built-in rule " + f.ruleId());
                }
            }
        }
    }

    @Test
    void userFieldKeyPatterns() {
        try (PrivacyKit kit = PrivacyKit.builder().fieldKey("(?i)cust_?no", PrivacyType.CUSTOMER_ID).build()) {
            assertEquals("{\"custNo\":\"A1****6\"}", kit.protect("{\"custNo\":\"A123456\"}").text());
            assertEquals("<CUST_NO>A**3</CUST_NO>", kit.protect("<CUST_NO>A123</CUST_NO>").text());
            assertEquals("{\"other\":\"A123456\"}", kit.protect("{\"other\":\"A123456\"}").text());
        }
        assertEquals(ErrorCode.INVALID_CONFIG, fails(() -> PrivacyKit.builder().fieldKey("(?=a*)x", PrivacyType.CUSTOMER_ID))
                .code());
    }

    @Test
    void literalSelectionPreservesAlternativesCaseFoldingAndCaptureOffsets() {
        DetectionPattern alias = DetectionPattern.builder("QA_ALT").type(PrivacyType.CUSTOMER_ID)
                .pattern("(?:키|샘플)_[0-9]{4}").action(ProtectionAction.REDACT).build();
        DetectionPattern fold = DetectionPattern.builder("QA_FOLD").type(PrivacyType.CUSTOMER_ID)
                .pattern("(?iu:KEY)-[0-9]{4}END").action(ProtectionAction.REDACT).build();
        ForcedRule forced = ForcedRule.builder("QA_CAPTURE").type(PrivacyType.CUSTOMER_ID)
                .pattern("(?<=ID=)PRE([0-9]{4})").targetGroup("1").action(ProtectionAction.REDACT).build();
        try (PrivacyKit kit = PrivacyKit.builder().pattern(alias).pattern(fold).rule(forced).build()) {
            String input = "샘플_1234 key-5678END ID=PRE0001";
            ProtectionResult r = kit.protect(input);
            assertEquals("[REDACTED] [REDACTED] ID=PRE[REDACTED]", r.text());
            assertEquals(3, r.items().size());
            Finding middle = r.items().get(1).finding();
            assertEquals("key-5678END", input.substring(middle.start(), middle.end()));
            Finding captured = r.items().get(2).finding();
            assertEquals("0001", input.substring(captured.start(), captured.end()));
        }
    }

    @Test
    void actualRegexWorkContributesToTheCommonLimit() {
        PrivacyKit.Builder builder = PrivacyKit.builder();
        for (int i = 0; i < 100; i++) {
            // 두 글자 이상 필수 리터럴이 없어 VM 실행 횟수가 많은 경우에 공통 한도를 검증한다.
            builder.rule(ForcedRule.builder("QA_LIMIT_" + i).type(PrivacyType.CUSTOMER_ID).pattern("\\d{2}Z").build());
        }
        String input = new String(new char[4_000]).replace('\0', 'x');
        try (PrivacyKit kit = builder.build()) {
            ProtectionResult result = kit.protect(input);
            assertEquals(Completeness.PARTIAL, result.completeness());
            assertTrue(result.warnings().contains("WORK_BUDGET_EXCEEDED"));
            assertFalse(result.text().contains(input));
        }
    }
}
