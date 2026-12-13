package io.javaprivacykit;

import io.javaprivacykit.classification.LegalBasis;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.integration.DataInspection;
import io.javaprivacykit.io.FileProtection;
import io.javaprivacykit.io.ObjectProtection;
import io.javaprivacykit.io.StreamProtection;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.PolicyScope;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.policy.ScopeContext;
import io.javaprivacykit.protection.ProtectOptions;
import io.javaprivacykit.spi.ProtectionEvent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.AbstractMap;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 공개 API 계약 회귀(QA31): 업무 범위 기준 검사(M04), 호출자 입력 예외의 원문 비노출(M08), 종료·재진입 거부(M58·M59),
 * 한도 초과 검증 구분(M61), 업무 범위별 HMAC 분리(M50), 법령 시행일(M24), 설정 빌더 의미와 이벤트 인자 검증(M90),
 * 규칙별 시험 판정(M97)을 실제 공개 API로 확인한다. 모든 값은 합성 값이다.
 */
class ApiContractRegressionTest {

    /** 예외 메시지·원인에 남으면 안 되는 합성 원문 표식 */
    private static final String CANARY = "QA-RAW-CANARY-5521";

    /** 결제 업무(PAY) 범위 정책: 휴대전화번호 전체 가림 */
    private static PolicyScope payScope(long revision) {
        Policy strict = Policy.builder().action(PrivacyType.PHONE_MOBILE, ProtectionAction.REDACT).revision(revision).build();
        return new PolicyScope("PAY", Collections.singletonMap("businessCode", "PAY"), strict);
    }

    private static ProtectOptions pay(PrivacyKit kit) {
        return kit.defaultOptions().context(ScopeContext.builder().businessCode("PAY").build());
    }

    @Test
    void verifyWithOptionsUsesTheSameScopedPolicyAsProtect() {
        // M04: 같은 업무 범위 옵션으로 보호·검사하면 같은 정책 revision을 쓰고, 다른 기준의 약한 보호는 미보호로 검출한다.
        try (PrivacyKit kit = PrivacyKit.builder().scope(payScope(77)).build()) {
            String input = "phone=010-0000-1234";
            ProtectionResult general = kit.protect(input);
            ProtectionResult scoped = kit.protect(input, pay(kit));
            assertEquals(Completeness.COMPLETE, general.completeness());
            assertEquals("phone=[REDACTED]", scoped.text());

            VerifyResult same = kit.verify(scoped.text(), pay(kit));
            assertTrue(same.ok(), same.toString());
            assertEquals(scoped.policyRevision(), same.policyRevision());
            assertEquals(77, same.policyRevision());

            // 기본 정책의 COMPLETE 결과라도 업무 범위 기준에서는 부분 가림이 보호 부족이다(protect 상태를 재사용하지 않음).
            VerifyResult weak = kit.verify(general.text(), pay(kit));
            assertFalse(weak.ok());
            assertEquals(1, weak.unprotected().size());
            assertEquals("PARTIALLY_MASKED", weak.unprotected().get(0).state().name());
            assertEquals(PrivacyType.PHONE_MOBILE, weak.unprotected().get(0).type());

            // 원문은 어느 기준에서도 미보호다. 기본 옵션 검사는 기본 보호와 같은 기준이다.
            assertFalse(kit.verify(input, pay(kit)).ok());
            VerifyResult byDefault = kit.verify(general.text());
            assertTrue(byDefault.ok());
            assertEquals(general.policyRevision(), byDefault.policyRevision());
            // 호출 정책을 직접 지정하면 업무 범위보다 우선한다(protect와 같은 우선순위).
            ProtectOptions explicit = pay(kit).policy(Policy.defaults());
            assertEquals(kit.protect(input, explicit).policyRevision(), kit.verify(general.text(), explicit).policyRevision());
            assertTrue(kit.verify(general.text(), explicit).ok());
            // Jpk 파사드도 같은 두 형식을 제공한다. null 인자 overload가 모호하지 않다.
            assertTrue(Jpk.verify(Jpk.protect(input).text()).ok());
            assertTrue(Jpk.verify(Jpk.protect(input).text(), null).ok());
            assertEquals(Completeness.EMPTY, kit.verify(null, null).completeness());
            assertEquals(Completeness.EMPTY, kit.verify(null).completeness());
        }
    }

    @Test
    void verifyRunsNoCallbacksOrTransforms() {
        // M04: 검사는 리스너 알림·사용자 보호기·값 변환을 실행하지 않는다.
        AtomicInteger events = new AtomicInteger();
        AtomicInteger customs = new AtomicInteger();
        Policy policy = Policy.builder().action(PrivacyType.PHONE_MOBILE, ProtectionAction.NOTIFY)
                .action(PrivacyType.EMAIL, ProtectionAction.CUSTOM).build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(policy).listener(e -> events.incrementAndGet())
                .customProtector(PrivacyType.EMAIL, (t, v) -> {
                    customs.incrementAndGet();
                    return "[CUSTOM]";
                }).build()) {
            String input = "phone=010-0000-1234 mail=qa.sample@example.invalid";
            kit.protect(input);
            int afterProtect = events.get();
            int customAfterProtect = customs.get();
            assertTrue(afterProtect > 0 && customAfterProtect > 0, "protect must run the configured callbacks");
            kit.verify(input);
            kit.verify(input, ProtectOptions.defaults());
            assertEquals(afterProtect, events.get());
            assertEquals(customAfterProtect, customs.get());
        }
    }

    @Test
    void simulationUsesTheSameRequestInterpretationAsProtect() {
        // M04: 시뮬레이션 현재 결과는 실제 protect와 같은 정책·revision·출력이다.
        try (PrivacyKit kit = PrivacyKit.builder().policy(Policy.builder().revision(9).build()).build()) {
            String input = "phone=010-0000-1234 mail=qa.sample@example.invalid";
            ProtectionResult actual = kit.protect(input);
            ProtectionResult simulated = kit.simulate(input).current();
            assertEquals(actual.text(), simulated.text());
            assertEquals(actual.policyRevision(), simulated.policyRevision());
            assertEquals(actual.policyRevision(), kit.verify(actual.text()).policyRevision());
        }
    }

    @Test
    void builderConfigReplacesConfiguredItemsAndKeepsCodeCallbacks() {
        // M90: builder().config(cfg)는 builder(cfg)와 같고, 앞서 코드로 지정한 설정 항목은 버리되 리스너는 유지한다.
        JpkConfig cfg = JpkConfig.defaults();
        String input = "phone=010-0000-1234";
        AtomicInteger events = new AtomicInteger();
        try (PrivacyKit viaConstructor = PrivacyKit.builder(cfg).build();
             PrivacyKit viaConfig = PrivacyKit.builder().disable(PrivacyType.PHONE_MOBILE).listener(e -> events.incrementAndGet())
                     .config(cfg).policy(Policy.builder().action(PrivacyType.PHONE_MOBILE, ProtectionAction.NOTIFY).build()).build()) {
            assertEquals(1, viaConstructor.detect(input).count());
            // config 앞의 disable은 설정 값으로 바뀌어 다시 탐지되고, config 뒤의 정책 지정은 유지된다.
            assertEquals(1, viaConfig.detect(input).count());
            viaConfig.protect(input);
            assertEquals(1, events.get(), "listener registered before config(...) must be retained");
        }
        assertEquals(ErrorCode.INVALID_ARGUMENT,
                assertThrows(PrivacyKitException.class, () -> PrivacyKit.builder().config(null)).code());
    }

    @Test
    void protectionEventValidatesArguments() {
        // M90: 리스너 단위 시험용 공개 생성자도 null·음수 인자를 거부한다.
        ProtectionEvent ok = new ProtectionEvent(PrivacyType.EMAIL, "R1", ProtectionAction.NOTIFY, 0, 3, 1);
        assertEquals("R1", ok.ruleId());
        assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                () -> new ProtectionEvent(null, "R1", ProtectionAction.NOTIFY, 0, 1, 1)).code());
        assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                () -> new ProtectionEvent(PrivacyType.EMAIL, null, ProtectionAction.NOTIFY, 0, 1, 1)).code());
        assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                () -> new ProtectionEvent(PrivacyType.EMAIL, "R1", null, 0, 1, 1)).code());
        assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                () -> new ProtectionEvent(PrivacyType.EMAIL, "R1", ProtectionAction.NOTIFY, -1, 1, 1)).code());
        assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                () -> new ProtectionEvent(PrivacyType.EMAIL, "R1", ProtectionAction.NOTIFY, 0, -1, 1)).code());
    }

    @Test
    void ruleTestsPassOnlyWhenTheRuleItselfProtects() {
        // M97: 양성 케이스는 다른 규칙이 같은 출력을 만들어도 그 규칙 자신이 보호하지 않으면 실패다.
        ForcedRule misses = ForcedRule.builder("QA_MISSES").type(PrivacyType.of("EMPLOYEE_ID")).anchor("absent=")
                .target(6, ForcedRule.CharClass.DIGIT).format("ALL").testCase("qa=123456", "qa=******").build();
        ForcedRule works = ForcedRule.builder("QA_WORKS").type(PrivacyType.of("EMPLOYEE_ID")).anchor("qa=")
                .target(6, ForcedRule.CharClass.DIGIT).format("ALL").testCase("qa=123456", "qa=******").build();
        try (PrivacyKit k = PrivacyKit.builder().automaticDetection(false).rule(misses).build()) {
            assertEquals(Collections.singletonList("QA_MISSES#1"), k.testRules());
        }
        try (PrivacyKit k = PrivacyKit.builder().automaticDetection(false).rule(misses).rule(works).build()) {
            assertEquals(Collections.singletonList("QA_MISSES#1"), k.testRules());
            assertEquals("qa=******", k.protect("qa=123456").text());
        }
        try (PrivacyKit k = PrivacyKit.builder().automaticDetection(false).rule(works).build()) {
            assertTrue(k.testRules().isEmpty());
        }
    }

    @Test
    void scopedHmacPseudonymsAreSeparatedPerScope() {
        // M50: 같은 정책을 공유하는 두 업무 범위도 범위마다 다른 HMAC 가명을 만든다.
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 7);
        Policy hmac = Policy.builder().action(PrivacyType.PHONE_MOBILE, ProtectionAction.HMAC).build();
        PolicyScope a = new PolicyScope("QA_A", Collections.singletonMap("businessCode", "QA_A"), hmac);
        PolicyScope b = new PolicyScope("QA_B", Collections.singletonMap("businessCode", "QA_B"), hmac);
        try (PrivacyKit kit = PrivacyKit.builder().hmacKey("qa-k1", key).scope(a).scope(b).build()) {
            String input = "phone=010-0000-1234";
            String ra = kit.protect(input, kit.defaultOptions().context(ScopeContext.builder().businessCode("QA_A").build())).text();
            String rb = kit.protect(input, kit.defaultOptions().context(ScopeContext.builder().businessCode("QA_B").build())).text();
            assertFalse(ra.contains("0000-1234") || rb.contains("0000-1234"));
            assertNotEquals(ra, rb);
            // 같은 범위의 반복 호출은 같은 가명이다(결정적).
            assertEquals(ra, kit.protect(input, kit.defaultOptions().context(ScopeContext.builder().businessCode("QA_A").build())).text());
        }
    }

    @Test
    void legalBasesExposeEffectiveDates() {
        // M24: 법령 근거마다 시행일 필드가 있고, 확인된 값은 yyyy-MM-dd 형식이다.
        List<LegalBasis> bases = TypeCatalog.builtIn().legalBases();
        assertFalse(bases.isEmpty());
        for (LegalBasis basis : bases) {
            String date = basis.effectiveDate();
            assertNotNull(date, basis.id());
            if (basis.effectiveDateVerified()) {
                assertTrue(date.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}"), basis.id() + " " + date);
            } else {
                assertTrue(date.isEmpty() || date.equals("-"), basis.id() + " " + date);
            }
        }
    }

    /** 모든 읽기에서 원문 표식을 담은 예외를 던지는 호출자 입력 */
    private static final CharSequence HOSTILE = new CharSequence() {
        @Override public int length() { throw new IllegalStateException(CANARY); }
        @Override public char charAt(int index) { throw new IllegalStateException(CANARY); }
        @Override public CharSequence subSequence(int start, int end) { throw new IllegalStateException(CANARY); }
        @Override public String toString() { throw new IllegalStateException(CANARY); }
    };

    private static void assertNoCanary(Throwable t) {
        for (Throwable x = t; x != null; x = x.getCause()) {
            assertFalse(String.valueOf(x.getMessage()).contains(CANARY), "raw caller message leaked: " + x);
            assertFalse(x instanceof IllegalStateException, "caller exception propagated: " + x);
        }
    }

    @Test
    void hostileCallerInputNeverLeaksIntoExceptions() {
        // M08: 호출자 CharSequence·Map.Entry 구현의 예외 메시지(원문 포함 가능)를 그대로 노출하지 않는다.
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 3);
        try (PrivacyKit kit = PrivacyKit.builder().hmacKey("qa-k1", key).encryptionKey("qa-e1", key).build()) {
            List<Runnable> calls = Arrays.<Runnable>asList(
                    () -> kit.protect(HOSTILE), () -> kit.detect(HOSTILE), () -> kit.verify(HOSTILE),
                    () -> kit.verify(HOSTILE, ProtectOptions.defaults()), () -> kit.mask(HOSTILE),
                    () -> kit.maskText(HOSTILE, null), () -> kit.classify(HOSTILE),
                    () -> kit.validate(PrivacyType.EMAIL, HOSTILE), () -> kit.encrypt(HOSTILE),
                    () -> kit.hmac(PrivacyType.EMAIL, HOSTILE), () -> kit.simulate(HOSTILE),
                    () -> kit.mask(PrivacyType.EMAIL, HOSTILE));
            for (Runnable call : calls) {
                PrivacyKitException e = assertThrows(PrivacyKitException.class, call::run);
                assertNoCanary(e);
            }
            // 외부 Map.Entry의 키·값 접근 예외도 원문 메시지 없이 처리한다.
            Map<String, Iterable<String>> headers = new HashMap<String, Iterable<String>>() {
                @Override
                public java.util.Set<Map.Entry<String, Iterable<String>>> entrySet() {
                    Map.Entry<String, Iterable<String>> hostile = new AbstractMap.SimpleEntry<String, Iterable<String>>("x", null) {
                        @Override public String getKey() { throw new IllegalStateException(CANARY); }
                        @Override public Iterable<String> getValue() { throw new IllegalStateException(CANARY); }
                    };
                    return Collections.singleton(hostile);
                }
            };
            try {
                DataInspection.Result r = DataInspection.headers(kit, headers);
                assertNotEquals(Completeness.COMPLETE, r.completeness());
            } catch (PrivacyKitException e) {
                assertNoCanary(e);
            }
        }
    }

    @Test
    void closedInstanceRejectsEveryEntryBeforeCallingCallerCode(@TempDir Path dir) throws Exception {
        // M58: 종료된 인스턴스는 빈 스트림·빈 헤더·디렉터리·DTO 호출도 CLOSED로 거부하고 호출자 어댑터를 먼저 실행하지 않는다.
        PrivacyKit kit = PrivacyKit.create();
        kit.close();
        AtomicInteger adapterCalls = new AtomicInteger();
        Path input = Files.createDirectories(dir.resolve("in"));
        Path output = dir.resolve("out");
        List<Runnable> calls = Arrays.<Runnable>asList(
                () -> StreamProtection.protect(kit, new StringReader(""), new StringWriter(), null),
                () -> DataInspection.headers(kit, Collections.<String, Iterable<String>>emptyMap()),
                () -> FileProtection.protect(kit, input, output, FileProtection.Options.defaults()),
                () -> ObjectProtection.protectDto(kit, "dto", d -> {
                    adapterCalls.incrementAndGet();
                    return Collections.<String, Object>emptyMap();
                }, null),
                () -> kit.verify("", null));
        for (Runnable call : calls) {
            assertEquals(ErrorCode.CLOSED, assertThrows(PrivacyKitException.class, call::run).code());
        }
        assertEquals(0, adapterCalls.get());
        assertFalse(Files.exists(output));
    }

    @Test
    void callbacksCannotReenterTheSameInstance(@TempDir Path dir) throws Exception {
        // M59: DTO 어댑터·파일 진행 콜백 안에서 같은 인스턴스의 보호 API로 다시 들어오는 호출은 거부된다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            AtomicReference<ErrorCode> inner = new AtomicReference<ErrorCode>();
            try {
                ObjectProtection.protectDto(kit, "dto", d -> {
                    try {
                        kit.protect("phone=010-0000-1234");
                    } catch (PrivacyKitException e) {
                        inner.set(e.code());
                        throw e;
                    }
                    return Collections.<String, Object>singletonMap("phone", "010-0000-1234");
                }, null);
            } catch (PrivacyKitException expected) {
                // 어댑터 실패는 호출 실패로 전달될 수 있다. 중요한 것은 내부 재진입이 거부되었는지다.
            }
            assertEquals(ErrorCode.PROCESSING_FAILED, inner.get());

            Path input = Files.createDirectories(dir.resolve("in"));
            Files.write(input.resolve("a.txt"), "phone=010-0000-1234\n".getBytes(StandardCharsets.UTF_8));
            AtomicReference<ErrorCode> fromProgress = new AtomicReference<ErrorCode>();
            FileProtection.Result r = FileProtection.protect(kit, input, dir.resolve("out"), FileProtection.Options.defaults()
                    .progress(entry -> {
                        try {
                            kit.protect("x");
                        } catch (PrivacyKitException e) {
                            fromProgress.set(e.code());
                        }
                    }));
            assertNotNull(r);
            assertEquals(ErrorCode.PROCESSING_FAILED, fromProgress.get());
            // 콜백 범위를 벗어나면 정상 호출할 수 있다.
            assertEquals(Completeness.COMPLETE, kit.protect("phone=010-0000-1234").completeness());
        }
    }

    @Test
    void emptyValidationHasNoInspectedValue() {
        // 유효성 판정과 검사 범위를 모든 내장 유형에서 독립적으로 확인한다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (io.javaprivacykit.classification.TypeInfo info : TypeCatalog.builtIn().all()) {
                for (String input : new String[]{"", "  "}) {
                    ValidationResult result = kit.validate(info.type(), input);
                    assertEquals(Completeness.EMPTY, result.completeness());
                    assertFalse(result.valid());
                    assertEquals(0, result.count());
                    assertTrue(result.elapsedNanos() >= 0);
                    assertEquals(kit.detect("").policyRevision(), result.policyRevision());
                }
            }
        }
    }

    @Test
    void validationThatHitsTheLimitIsNotReportedAsInvalid() {
        // M61: 작업·크기 한도로 검증을 끝내지 못하면 "유효하지 않음"이 아니라 LIMIT_EXCEEDED다.
        try (PrivacyKit kit = PrivacyKit.builder().maxInputChars(32).build()) {
            StringBuilder longEmail = new StringBuilder();
            while (longEmail.length() < 64) {
                longEmail.append("qasample");
            }
            longEmail.append("@example.invalid");
            assertEquals(ErrorCode.LIMIT_EXCEEDED, assertThrows(PrivacyKitException.class,
                    () -> kit.validate(PrivacyType.EMAIL, longEmail)).code());
            // 한도 안의 형식 오류는 기존대로 valid=false다.
            assertFalse(kit.validate(PrivacyType.EMAIL, "not-an-email").valid());
        }
    }
}
