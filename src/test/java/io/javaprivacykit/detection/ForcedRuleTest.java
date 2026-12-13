package io.javaprivacykit.detection;

import io.javaprivacykit.DetectionResult;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.ProtectionAction;

import org.junit.jupiter.api.Test;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * 강제 탐지 규칙 표적 검증(FORCE-01~05, FORCE-101~105, DET-07). 요구사항 예시와 조건 불일치·경계·중첩·반복·다중행·
 * 바이트 단위를 확인한다. 모든 입력은 합성 값이다(KR-11).
 */
class ForcedRuleTest {

    /** 요구사항 예시 1: ABC 뒤 3 code point 건너뛴 후 한글 3자(이름 프로파일) */
    private static ForcedRule abcName() {
        return ForcedRule.builder("ABC_NAME").type(PrivacyType.NAME_KR).anchor("ABC").skip(3)
                .target(3, ForcedRule.CharClass.HANGUL).build();
    }

    /** 요구사항 예시 2: HDR 뒤 숫자 2자리 다음 X 조건 충족 시 이후 숫자 6자 전체 보호 */
    private static ForcedRule.Builder hdr() {
        return ForcedRule.builder("HDR_NO").type(PrivacyType.CUSTOMER_ID).anchor("HDR")
                .expectClass(ForcedRule.CharClass.DIGIT, 2).expect("X").target(6, ForcedRule.CharClass.DIGIT);
    }

    /** 자동 탐지 OFF + 강제 규칙만 실행하는 인스턴스(DET-07) */
    private static PrivacyKit forcedOnly(ForcedRule... rules) {
        PrivacyKit.Builder b = PrivacyKit.builder().automaticDetection(false);
        for (ForcedRule r : rules) {
            b.rule(r);
        }
        return b.build();
    }

    private static String protect(PrivacyKit kit, String text) {
        return kit.protect(text).text();
    }

    /** 반복 앵커와 실패하는 긴 종료 조건이 작업량 한도를 우회해서는 안 된다(PERF-101). */
    @Test
    void failedLongAnchorPathsConsumeTheSharedBudget() {
        PrivacyKit.Builder b = PrivacyKit.builder().automaticDetection(false);
        for (int i = 0; i < 40; i++) {
            b.rule(ForcedRule.builder("AUDIT_" + i).type(PrivacyType.CUSTOMER_ID).anchor("A")
                    .targetUntil("QZ-NEVER", 4096).build());
        }
        StringBuilder input = new StringBuilder();
        for (int i = 0; i < 6000; i++) { input.append('A'); }
        try (PrivacyKit kit = b.build()) {
            ProtectionResult result = kit.protect(input);
            assertEquals(Completeness.PARTIAL, result.completeness());
            assertTrue(!result.text().contains(input.toString()));
        }
    }

    @Test
    void requirementExamples() {
        try (PrivacyKit kit = forcedOnly(abcName(), hdr().build())) {
            assertEquals("ABC001홍*동", protect(kit, "ABC001홍길동"));
            assertEquals("HDR12X12***6", protect(kit, "HDR12X123456"));
            // 조건 영역(HDR12X)은 보존하고 대상 구간만 변경(FORCE-102)
            DetectionResult r = kit.detect("HDR12X123456");
            assertEquals(1, r.count());
            assertEquals(6, r.findings().get(0).start());
            assertEquals(12, r.findings().get(0).end());
            assertEquals("FORCE:HDR_NO", r.findings().get(0).ruleId());
        }
    }

    @Test
    void conditionMismatchAndBoundariesLeaveTextUnchanged() {
        try (PrivacyKit kit = forcedOnly(abcName(), hdr().build())) {
            String[] unchanged = {
                "HDR1AX123456", // 숫자 2자리 조건 불일치
                "HDR12Y123456", // X 조건 불일치
                "HDR12X12345", // 대상 길이 부족(입력 끝)
                "HDR12X", // 대상 없음
                "HDR", // 시작 문자열만
                "ABC001홍길", // 한글 2자뿐
                "ABC001AB가", // 클래스 불일치
                "ABC", "", "XYZ001홍길동"};
            for (String u : unchanged) {
                assertEquals(u, protect(kit, u), "must stay unchanged: case length " + u.length());
            }
        }
    }

    @Test
    void repetitionFirstNthAndAll() {
        String in = "HDR12X111111 HDR34X222222 HDR56X333333";
        try (PrivacyKit all = forcedOnly(hdr().build())) {
            assertEquals("HDR12X11***1 HDR34X22***2 HDR56X33***3", protect(all, in));
        }
        try (PrivacyKit first = forcedOnly(hdr().firstOnly().build())) {
            assertEquals("HDR12X11***1 HDR34X222222 HDR56X333333", protect(first, in));
        }
        try (PrivacyKit nth = forcedOnly(hdr().nth(2).build())) {
            assertEquals("HDR12X111111 HDR34X22***2 HDR56X333333", protect(nth, in));
        }
        // 출력 차단은 미검사 범위의 완료를 보증하지 않는다.
        try (PrivacyKit limit = forcedOnly(hdr().maxMatches(2).action(io.javaprivacykit.policy.ProtectionAction.BLOCK).build())) {
            ProtectionResult blocked = limit.protect(in);
            assertTrue(blocked.blocked());
            assertEquals(Completeness.PARTIAL, blocked.completeness());
            assertEquals(limit.detect(in).completeness(), blocked.completeness());
            assertTrue(blocked.warnings().contains("FORCED_MATCH_LIMIT"));
            assertTrue(blocked.warnings().contains("POLICY_BLOCKED"));
        }
        try (PrivacyKit max = forcedOnly(hdr().maxMatches(2).build())) {
            // DET-11: all 규칙의 한도 초과분은 원문으로 성공 반환하지 않는다(미검사 대체 + PARTIAL). FIRST/NTH와 구분.
            ProtectionResult r = max.protect(in);
            assertEquals("HDR12X11***1 HDR34X22***2 HDR56X[JPK:UNSCANNED]", r.text());
            assertEquals(Completeness.PARTIAL, r.completeness());
        }
    }

    @Test
    void multiLineAndScope() {
        try (PrivacyKit kit = forcedOnly(hdr().build())) {
            assertEquals("HDR12X11***1\nHDR34X22***2", protect(kit, "HDR12X111111\nHDR34X222222"));
        }
        ForcedRule.Builder until = ForcedRule.builder("NAME_UNTIL").type(PrivacyType.CUSTOMER_ID).anchor("ID=")
                .targetUntil(";", 20);
        try (PrivacyKit line = forcedOnly(until.build())) {
            assertEquals("ID=AB***4;", protect(line, "ID=AB1234;"));
            // LINE 범위: 줄바꿈을 넘는 대상은 일치하지 않음
            assertEquals("ID=AB\n12;", protect(line, "ID=AB\n12;"));
            // 최대 길이를 넘으면 일치하지 않음(원문 유출이 아니라 규칙 불일치로 처리)
            assertEquals("ID=" + repeat('A', 21) + ";", protect(line, "ID=" + repeat('A', 21) + ";"));
        }
        try (PrivacyKit whole = forcedOnly(until.scope(ForcedRule.Scope.WHOLE).build())) {
            assertEquals("ID=A*\n*2;", protect(whole, "ID=AB\n12;"));
        }
    }

    @Test
    void alternativesAndNotConditions() {
        ForcedRule r = ForcedRule.builder("ALT").type(PrivacyType.CUSTOMER_ID).anchor("C:")
                .expect("A").target(4, ForcedRule.CharClass.DIGIT)
                .or().expect("B").notExpect("0").target(4, ForcedRule.CharClass.DIGIT).build();
        try (PrivacyKit kit = forcedOnly(r)) {
            assertEquals("C:A1**4 C:B1**4 C:B0123 C:C1234", protect(kit, "C:A1234 C:B1234 C:B0123 C:C1234"));
        }
        ForcedRule notDigit = ForcedRule.builder("NOTD").type(PrivacyType.CUSTOMER_ID).anchor("N:")
                .targetRange(2, 8, ForcedRule.CharClass.ALNUM).notClass(ForcedRule.CharClass.DIGIT).build();
        try (PrivacyKit kit = forcedOnly(notDigit)) {
            // 가변 길이 대상은 클래스가 이어지는 동안 최대 8자, 다음 문자가 숫자이면 불일치
            assertEquals("N:a**2 N:ABCDEFGH9", protect(kit, "N:ab12 N:ABCDEFGH9"));
        }
    }

    @Test
    void byteUnitsNeverSplitACharacter() {
        // UTF-8: 한글 1자 = 3바이트. 4바이트 건너뛰기는 문자 중간을 가리키므로 거부(FORCE-103)
        ForcedRule bad = ForcedRule.builder("BYTE_BAD").type(PrivacyType.NAME_KR).anchor("ABC").skip(4)
                .target(3, ForcedRule.CharClass.ANY).unit(ForcedRule.Unit.BYTE, StandardCharsets.UTF_8).build();
        try (PrivacyKit kit = forcedOnly(bad)) {
            assertEquals("ABC홍길동", protect(kit, "ABC홍길동"));
        }
        ForcedRule ok = ForcedRule.builder("BYTE_OK").type(PrivacyType.NAME_KR).anchor("ABC").skip(3)
                .target(9, ForcedRule.CharClass.HANGUL).unit(ForcedRule.Unit.BYTE, StandardCharsets.UTF_8).build();
        try (PrivacyKit kit = forcedOnly(ok)) {
            assertEquals("ABC001홍*동", protect(kit, "ABC001홍길동"));
        }
        assumeTrue(Charset.isSupported("x-windows-949"), "MS949 charset not available in this runtime");
        Charset ms949 = Charset.forName("x-windows-949");
        // MS949: 한글 1자 = 2바이트. 3바이트 건너뛰기는 두 번째 글자 중간 → 거부
        ForcedRule msBad = ForcedRule.builder("MS_BAD").type(PrivacyType.NAME_KR).anchor("ABC").skip(3)
                .target(2, ForcedRule.CharClass.ANY).unit(ForcedRule.Unit.BYTE, ms949).build();
        try (PrivacyKit kit = forcedOnly(msBad)) {
            assertEquals("ABC홍길동", protect(kit, "ABC홍길동"));
        }
        ForcedRule msOk = ForcedRule.builder("MS_OK").type(PrivacyType.NAME_KR).anchor("ABC").skip(3)
                .target(6, ForcedRule.CharClass.HANGUL).unit(ForcedRule.Unit.BYTE, ms949).build();
        try (PrivacyKit kit = forcedOnly(msOk)) {
            assertEquals("ABC001홍*동", protect(kit, "ABC001홍길동"));
        }
    }

    @Test
    void overlappingRulesUseMaskUnionOrSafeRedact() {
        // 모두 MASK인 겹침: 가림 위치 합집합(D-10)
        ForcedRule a = ForcedRule.builder("OVL_A").type(PrivacyType.CUSTOMER_ID).anchor("K1:")
                .target(6, ForcedRule.CharClass.DIGIT).format("KEEP_LAST:3").build();
        ForcedRule b = ForcedRule.builder("OVL_B").type(PrivacyType.MEMBER_ID).anchor("K1:123")
                .target(6, ForcedRule.CharClass.DIGIT).format("KEEP_FIRST:3").build();
        try (PrivacyKit kit = forcedOnly(a, b)) {
            assertEquals("K1:***456***", protect(kit, "K1:123456789"));
        }
        // 묶음 전체를 덮는 REDACT 안의 MASK: 전체 제거가 두 의무를 모두 충족하는 정상 적용이며 충돌 대체가 아니다(S07).
        ForcedRule whole = ForcedRule.builder("OVL_WHOLE").type(PrivacyType.MEMBER_ID).anchor("K1:")
                .target(9, ForcedRule.CharClass.DIGIT).action(ProtectionAction.REDACT).build();
        try (PrivacyKit kit = forcedOnly(a, whole)) {
            ProtectionResult r = kit.protect("K1:123456789 end");
            assertEquals("K1:[REDACTED] end", r.text());
            for (ProtectionResult.Item i : r.items()) {
                assertFalse(i.reasons().contains("CONFLICT_REDACT"), i.toString());
            }
        }
        // 부분 겹침 + 대체 액션: 묶음 전체 안전 REDACT
        ForcedRule c = ForcedRule.builder("OVL_C").type(PrivacyType.MEMBER_ID).anchor("K1:123")
                .target(6, ForcedRule.CharClass.DIGIT).action(ProtectionAction.REPLACE).build();
        try (PrivacyKit kit = forcedOnly(a, c)) {
            ProtectionResult r = kit.protect("K1:123456789 end");
            assertEquals("K1:[REDACTED] end", r.text());
            for (ProtectionResult.Item i : r.items()) {
                assertTrue(i.reasons().contains("CONFLICT_REDACT"), i.toString());
            }
        }
    }

    /** 운영 YAML 형태의 강제 패턴 규칙(SAMPLE_TOKEN, 합성 값) */
    private static String yamlRule(String id, String pattern, String action, String format) {
        return "  - id: " + id + "\n    type: SAMPLE_TOKEN\n    pattern: '" + pattern + "'\n    action: " + action + "\n"
                + (format == null ? "" : "    format: '" + format + "'\n");
    }

    private static ProtectionResult protectYaml(String yaml, String text) {
        try (PrivacyKit kit = PrivacyKit.builder(io.javaprivacykit.config.JpkConfig.parse(yaml)).build()) {
            return kit.protect(text);
        }
    }

    @Test
    void matchLimitsNeverLeaveUnscannedOriginalsAsComplete() {
        // R01: maxMatches 초과분은 원문 그대로 COMPLETE가 되면 안 된다(UNSCANNED 대체 + PARTIAL + 경고).
        String prefix = "detection:\n  automatic: false\nrules:\n";
        ProtectionResult over = protectYaml(prefix + yamlRule("TEST_CAP", "ZXQSECRET", "REDACT", null)
                + "    maxMatches: 1\n", "ZXQSECRET ZXQSECRET");
        assertEquals("[REDACTED] [JPK:UNSCANNED]", over.text());
        assertEquals(Completeness.PARTIAL, over.completeness());
        assertTrue(over.warnings().contains("FORCED_MATCH_LIMIT"), over.warnings().toString());
        assertTrue(!over.text().contains("ZXQSECRET"));
        // 한도와 정확히 같은 수는 정상 완료
        ProtectionResult exact = protectYaml(prefix + yamlRule("TEST_CAP", "ZXQSECRET", "REDACT", null)
                + "    maxMatches: 1\n", "ZXQSECRET only");
        assertEquals("[REDACTED] only", exact.text());
        assertEquals(Completeness.COMPLETE, exact.completeness());
        // 승인된 FIRST 선택은 사용자 의도에 따른 비보호 범위이므로 잔존 경고·부분 완료로 보지 않는다.
        ProtectionResult first = protectYaml(prefix + yamlRule("TEST_CAP", "ZXQSECRET", "REDACT", null)
                + "    match: first\n", "ZXQSECRET ZXQSECRET");
        assertEquals("[REDACTED] ZXQSECRET", first.text());
        assertEquals(Completeness.COMPLETE, first.completeness());
        assertTrue(first.warnings().isEmpty(), first.warnings().toString());
    }

    @Test
    void blockAndStrongerProtectionWinOverlaps() {
        // R02: 같은 구간·포함 구간의 BLOCK은 규칙 ID 정렬 순서와 무관하게 차단으로 이어진다.
        String prefix = "detection:\n  automatic: false\nrules:\n";
        String[][] cases = {
                {yamlRule("AA_MASK", "ZXQSECRET", "MASK", "ALL") + yamlRule("ZZ_BLOCK", "ZXQSECRET", "BLOCK", null),
                        "ZXQSECRET"},
                {yamlRule("AA_BLOCK", "ZXQSECRET", "BLOCK", null) + yamlRule("ZZ_MASK", "ZXQSECRET", "MASK", "ALL"),
                        "ZXQSECRET"},
                {yamlRule("AA_WIDE", "PZXQSECRETS", "MASK", "ALL") + yamlRule("ZZ_BLOCK", "ZXQSECRET", "BLOCK", null),
                        "PZXQSECRETS"}};
        for (String[] c : cases) {
            ProtectionResult r = protectYaml(prefix + c[0], c[1]);
            assertTrue(r.blocked(), r.toString());
            assertTrue(!r.text().contains("ZXQSECRET"), r.text());
        }
        // 포함된 안쪽 규칙의 더 강한 가림은 바깥 규칙의 약한 포맷으로 사라지지 않는다(가림 위치 합집합).
        ProtectionResult stronger = protectYaml(prefix + yamlRule("AA_WIDE", "PZXQSECRETS", "MASK", "MASK_FIRST:1")
                + yamlRule("ZZ_INNER", "ZXQSECRET", "MASK", "ALL"), "PZXQSECRETS");
        assertEquals("**********S", stronger.text());
    }

    @Test
    void protectionMarkersAndRuleExclusionsDoNotBypassForcedRules() {
        String prefix = "detection:\n  automatic: false\nrules:\n";
        // R03: 보호 마커처럼 보이는 접두어를 붙인 원문은 이미 보호된 값으로 취급하지 않는다(정확 일치만 인정).
        ProtectionResult fake = protectYaml(prefix + yamlRule("QA_FAKE", "\\[REDACTED\\]ZXQSECRET", "REDACT", null),
                "[REDACTED]ZXQSECRET");
        assertEquals("[REDACTED]", fake.text());
        assertEquals(Completeness.COMPLETE, fake.completeness());
        // R04: 내장 룰별 예외는 강제 규칙을 해제하지 않는다. 명시 ALLOW 의도는 유지한다.
        String allow = "policy:\n  ruleOverrides:\n    - id: EMAIL.pattern\n      excludePatterns: [ZXQSECRET]\n";
        assertEquals("*********", protectYaml(allow + prefix + yamlRule("QA_FORCE", "ZXQSECRET", "MASK", "ALL"),
                "ZXQSECRET").text());
        assertEquals("ZXQSECRET", protectYaml(allow + prefix + yamlRule("QA_FORCE", "ZXQSECRET", "ALLOW", null),
                "ZXQSECRET").text());
    }

    @Test
    void patternRulesUseTheSafeEngine() {
        ForcedRule p = ForcedRule.builder("PAT").type(PrivacyType.INTERNAL_CODE).pattern("[A-Z]{2}\\d{6}").build();
        try (PrivacyKit kit = forcedOnly(p)) {
            assertEquals("코드 AB****56 와 CD****21", protect(kit, "코드 AB123456 와 CD654321"));
        }
        ForcedRule ap = ForcedRule.builder("ANCHOR_PAT").type(PrivacyType.INTERNAL_CODE).anchor("ID=")
                .pattern("\\d{4}").build();
        try (PrivacyKit kit = forcedOnly(ap)) {
            assertEquals("ID=1**45 X=1234", protect(kit, "ID=12345 X=1234"));
        }
        // 역참조·무제한 lookaround·소유 수량자·atomic·한도 초과는 등록 단계에서 거부(FORCE-04, RX-02)
        for (String bad : new String[] {"(a)\\1", "(?=a*)b", "a++", "(a*)*b{2000}", "(?>a)"}) {
            assertEquals(ErrorCode.INVALID_CONFIG, assertThrows(PrivacyKitException.class,
                    () -> ForcedRule.builder("BAD").type(PrivacyType.INTERNAL_CODE).pattern(bad).build()).code());
        }
    }

    @Test
    void registrationValidation() {
        // 대상 단계 없음, 유형 없음, 시작 조건 없음, 노출 상한 위반 포맷, 잘못된 ID
        List<Runnable> bad = new ArrayList<Runnable>();
        bad.add(() -> ForcedRule.builder("NO_TARGET").type(PrivacyType.CUSTOMER_ID).anchor("A").skip(1).build());
        bad.add(() -> ForcedRule.builder("NO_TYPE").anchor("A").target(1, ForcedRule.CharClass.ANY).build());
        bad.add(() -> ForcedRule.builder("NO_START").type(PrivacyType.CUSTOMER_ID)
                .target(1, ForcedRule.CharClass.ANY).build());
        bad.add(() -> ForcedRule.builder("CAP").type(PrivacyType.RRN_KR).anchor("R:")
                .target(13, ForcedRule.CharClass.DIGIT).format("KEEP_LAST:4").build());
        bad.add(() -> ForcedRule.builder("AUTH").type(PrivacyType.PASSWORD).anchor("P:")
                .target(4, ForcedRule.CharClass.ANY).format("KEEP_FIRST:1").build());
        bad.add(() -> ForcedRule.builder("LABEL").type(PrivacyType.CUSTOMER_ID).anchor("L:")
                .target(4, ForcedRule.CharClass.ANY).action(ProtectionAction.REPLACE).format("REPLACE:a\nb").build());
        bad.add(() -> ForcedRule.builder("lower").type(PrivacyType.CUSTOMER_ID).anchor("A")
                .target(1, ForcedRule.CharClass.ANY).build());
        for (Runnable r : bad) {
            assertEquals(ErrorCode.INVALID_CONFIG, assertThrows(PrivacyKitException.class, r::run).code());
        }
        // 같은 ID 중복 등록 거부
        assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                () -> PrivacyKit.builder().rule(abcName()).rule(abcName())).code());
    }

    @Test
    void disabledAndExpiredRulesDoNothing() {
        ForcedRule off = hdr().enabled(false).build();
        ForcedRule expired = ForcedRule.builder("HDR_OLD").type(PrivacyType.CUSTOMER_ID).anchor("HDR")
                .expectClass(ForcedRule.CharClass.DIGIT, 2).expect("X").target(6, ForcedRule.CharClass.DIGIT)
                .expires(LocalDate.now().minusDays(1)).build();
        try (PrivacyKit kit = forcedOnly(off, expired)) {
            assertEquals("HDR12X123456", protect(kit, "HDR12X123456"));
        }
    }

    @Test
    void ruleActionsAndLabels() {
        ForcedRule redact = hdr().action(ProtectionAction.REDACT).format("REDACT:[CUST]").build();
        try (PrivacyKit kit = forcedOnly(redact)) {
            assertEquals("HDR12X[CUST]", protect(kit, "HDR12X123456"));
        }
        ForcedRule replace = hdr().action(ProtectionAction.REPLACE).build();
        try (PrivacyKit kit = forcedOnly(replace)) {
            assertEquals("HDR12X[CUSTOMER_ID]", protect(kit, "HDR12X123456"));
        }
        // 필수 보호층 유형에 비보호 액션(DETECT)을 지정해도 보호로 올라간다(KR-09)
        ForcedRule floor = ForcedRule.builder("RRN_DETECT").type(PrivacyType.RRN_KR).anchor("R:")
                .target(6, ForcedRule.CharClass.DIGIT).action(ProtectionAction.DETECT).build();
        try (PrivacyKit kit = forcedOnly(floor)) {
            ProtectionResult r = kit.protect("R:000000");
            assertEquals("R:******", r.text());
            assertTrue(r.items().get(0).reasons().contains("MANDATORY_FLOOR"));
        }
    }

    @Test
    void automaticOffWithForcedRulesAndSyntheticTests() {
        ForcedRule r = ForcedRule.builder("ABC_NAME").type(PrivacyType.NAME_KR).anchor("ABC").skip(3)
                .target(3, ForcedRule.CharClass.HANGUL).testCase("ABC001홍길동", "ABC001홍*동")
                .testCase("ABC00홍길동", "ABC00홍길동").build();
        try (PrivacyKit kit = forcedOnly(r)) {
            // 자동 탐지 OFF여도 강제 규칙은 동작하고, 자동 대상(전화번호)은 탐지하지 않음
            DetectionResult d = kit.detect("ABC001홍길동 연락처 010-0000-1234");
            assertEquals(1, d.count());
            assertEquals(PrivacyType.NAME_KR, d.findings().get(0).type());
            assertTrue(kit.testRules().isEmpty(), "synthetic rule tests must pass");
        }
        ForcedRule wrong = ForcedRule.builder("ABC_NAME").type(PrivacyType.NAME_KR).anchor("ABC").skip(3)
                .target(3, ForcedRule.CharClass.HANGUL).testCase("ABC001홍길동", "ABC001홍길동").build();
        try (PrivacyKit kit = forcedOnly(wrong)) {
            assertEquals("[ABC_NAME#1]", kit.testRules().toString());
        }
        // 자동 탐지 ON과 함께 쓰면 두 결과를 모두 보호
        try (PrivacyKit both = PrivacyKit.builder().rule(r).build()) {
            assertEquals("ABC001홍*동 연락처 010-****-1234", both.protect("ABC001홍길동 연락처 010-0000-1234").text());
        }
    }

    private static String repeat(char c, int n) {
        char[] a = new char[n];
        java.util.Arrays.fill(a, c);
        return new String(a);
    }

    private static ForcedRule.Builder scoped(String id) {
        return ForcedRule.builder(id).type(PrivacyType.of("QA_REF")).format("ALL;SEPARATORS:MASK");
    }

    private static PrivacyKit forced(ForcedRule rule) {
        return PrivacyKit.builder().automaticDetection(false).rule(rule).build();
    }

    /**
     * FQA-29(FORCE-01): 범위 LINE/RECORD/FIELD/WHOLE. 앵커+패턴 LINE은 앵커 자체가 줄바꿈을 포함하면 일치하지 않는다(단계형 LINE과 같음, LF·CRLF).
     * RECORD는 텍스트 연속 행·CSV 인용 셀 줄바꿈을 포함한 레코드 안, FIELD는 필드 값 안에서만 적용한다. n번째 순번은 입력 전체 기준이다.
     */
    @Test
    void recordAndFieldScopesAndLineAnchorBoundary() {
        for (String nl : new String[] {"\n", "\r\n"}) {
            String in = "BEGIN" + nl + "ref=ABC";
            try (PrivacyKit line = forced(scoped("A_LINE").anchor("BEGIN" + nl + "ref=").pattern("[A-Z]{3}").scope(ForcedRule.Scope.LINE).build());
                 PrivacyKit step = forced(scoped("S_LINE").anchor("BEGIN" + nl + "ref=").target(3, ForcedRule.CharClass.ALPHA)
                         .scope(ForcedRule.Scope.LINE).build());
                 PrivacyKit whole = forced(scoped("A_WHOLE").anchor("BEGIN" + nl + "ref=").pattern("[A-Z]{3}").scope(ForcedRule.Scope.WHOLE).build())) {
                assertEquals(in, line.protect(in).text());
                assertEquals(in, step.protect(in).text());
                assertFalse(whole.protect(in).text().contains("ABC"));
            }
            try (PrivacyKit line = forced(scoped("A_LINE2").anchor("ref=").pattern("[A-Z]{3}").scope(ForcedRule.Scope.LINE).build())) {
                String out = line.protect("BEGIN" + nl + "ref=ABC" + nl + "ref=" + nl + "XYZ").text();
                assertTrue(!out.contains("ABC") && out.contains("XYZ"), out);
            }
        }
        String log = "2026 INFO user=demo-\n  continued; status=OK\n2026 INFO user=next\nstatus;";
        try (PrivacyKit record = forced(scoped("R_REC").anchor("user=").targetUntil(";", 20).scope(ForcedRule.Scope.RECORD).build());
             PrivacyKit line = forced(scoped("R_LINE").anchor("user=").targetUntil(";", 20).scope(ForcedRule.Scope.LINE).build())) {
            String r = record.protect(log).text();
            assertTrue(!r.contains("demo-") && r.contains("user=next"), r);
            assertTrue(line.protect(log).text().contains("demo-"));
        }
        try (PrivacyKit k = forced(scoped("R_CSV").anchor("ID:").targetUntil("\"", 30).scope(ForcedRule.Scope.RECORD).build())) {
            io.javaprivacykit.io.StructuredInput.Result res = io.javaprivacykit.io.StructuredInput.protect(k,
                    "note,status\n\"ID:QA-\n77\",OK\n\"ID:QA-88\nnext\",OK\n", io.javaprivacykit.protection.InputFormat.CSV, null);
            assertFalse(res.protection().text().contains("QA-\n77"));
            assertEquals(Completeness.COMPLETE, res.protection().completeness());
        }
        try (PrivacyKit k = forced(scoped("F_VAL").pattern("QA-[0-9]{3}").scope(ForcedRule.Scope.FIELD).build())) {
            String out = k.protect("QA-456 first, then ref=QA-123 note=x").text();
            assertTrue(!out.contains("QA-123") && out.contains("QA-456"), out);
            String json = k.protect("{\"ref\":\"QA-123\",\"note\":\"x\"}").text();
            assertTrue(!json.contains("QA-123") && json.contains("\"note\":\"x\""), json);
        }
        try (PrivacyKit k = forced(scoped("F_CROSS").anchor("ref=").targetUntil(";", 40).scope(ForcedRule.Scope.FIELD).build())) {
            assertEquals("ref=abc note=def;", k.protect("ref=abc note=def;").text());
        }
        try (PrivacyKit k = forced(scoped("R_NTH").pattern("QA-[0-9]{3}").scope(ForcedRule.Scope.RECORD).nth(2).build())) {
            String out = k.protect("QA-111\nQA-222\nQA-333").text();
            assertTrue(out.contains("QA-111") && !out.contains("QA-222") && out.contains("QA-333"), out);
            assertFalse(k.verify("QA-111\nQA-222\nQA-333").ok());
        }
        String yaml = "rules:\n  - id: QA_FIELD\n    type: QA_REF\n    pattern: 'QA-[0-9]{3}'\n    scope: field\n    format: 'ALL;SEPARATORS:MASK'\n";
        try (PrivacyKit k = PrivacyKit.builder(io.javaprivacykit.config.JpkConfig.parse(yaml)).build()) {
            assertFalse(k.protect("ref=QA-123").text().contains("QA-123"));
        }
    }
}
