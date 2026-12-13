package io.javaprivacykit.advisor;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 샘플 기반 규칙 추천 표적 검증(ADV-15). 모든 샘플은 합성 값이며 추천 결과·YAML·toString에 실제 값이 복제되지 않는지 함께
 * 확인한다. 추천은 읽기 전용이므로 기준 인스턴스와 설정이 바뀌지 않아야 한다.
 */
class RuleAdvisorTest {

    private static final String SAMPLE = "INFO 사번=[[EMP-123456]] 고객번호=[[CUST-987654]] 상태=SUCCESS\n"
            + "INFO 사번=[[EMP-654321]] 고객번호=[[CUST-123987]] 상태=SUCCESS";

    @Test void explicitFormatIsSeparateFromMaskAndDetailsContainNoSample() {
        // 후보의 평가 좌표에는 보호 대상 문자열 자체가 없어야 한다.
        RuleSuggestionRequest request=RuleSuggestionRequest.builder()
                .inputFormat(io.javaprivacykit.protection.InputFormat.JSON)
                .marked("{\"code\":\"[[EMP-123456]]\"}").build();
        try(PrivacyKit kit=PrivacyKit.create()){
            RuleSuggestionResult result=RuleAdvisor.suggest(kit,request);
            assertFalse(result.suggestions().isEmpty());
            for(RuleSuggestion candidate:result.suggestions()){
                assertTrue(candidate.details().get(0).endsWith("[9,19)"),candidate.details().toString());
                assertFalse(candidate.details().toString().contains("EMP-123456"));
            }
        }
    }

    private static void assertNoRaw(RuleSuggestionResult r, String... values) {
        for (String v : values) {
            assertFalse(r.toString().contains(v), r.toString());
            for (RuleSuggestion s : r.suggestions()) {
                assertFalse(s.yaml().contains(v) || s.toString().contains(v), s.yaml());
            }
        }
    }

    @Test
    void markedLogSampleIsVerifiedAndTheSavedPatchProtectsUnseenSamples() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String unseen = "INFO 사번=EMP-345678 고객번호=CUST-456789 상태=SUCCESS";
            String before = kit.protect(unseen).text();
            RuleSuggestionResult r = RuleAdvisor.suggest(kit, RuleSuggestionRequest.builder().marked(SAMPLE).build());
            assertEquals(RuleSuggestionResult.Status.VERIFIED, r.status(), r.toString());
            assertEquals(4, r.targets().size());
            RuleSuggestion best = r.best();
            assertNotNull(best);
            assertEquals(RuleSuggestion.Status.VERIFIED, best.status());
            assertEquals(4, best.protectedTargets());
            assertEquals(0, best.extraProtected() + best.negativeChanged() + best.reducedProtection());
            assertTrue(best.preview().get(0).matches("[·*\r\n]+"), best.preview().toString());
            assertTrue(best.preview().get(0).contains("**********"), best.preview().toString());
            assertNoRaw(r, "EMP-123456", "CUST-987654", "EMP-654321", "CUST-123987", "123456", "987654");
            // 저장한 최소 설정을 새 인스턴스에 적용: 추천에 쓰지 않은 샘플도 보호하고 정상 상태값은 유지
            try (PrivacyKit applied = PrivacyKit.builder(best.applyTo(JpkConfig.defaults())).build()) {
                assertEquals("INFO 사번=********** 고객번호=*********** 상태=SUCCESS", applied.protect(unseen).text());
            }
            // 추천은 읽기 전용: 기준 인스턴스의 결과가 그대로다
            assertEquals(before, kit.protect(unseen).text());
            // 그룹: 사번끼리, 고객번호끼리
            assertEquals(r.targets().get(0).group(), r.targets().get(2).group());
            assertEquals(r.targets().get(1).group(), r.targets().get(3).group());
            assertTrue(r.targets().get(0).group() != r.targets().get(1).group());
        }
    }

    @Test
    void alreadyProtectedTargetsNeedNoRule() {
        JpkConfig cfg = JpkConfig.parse("policy:\n  formats:\n    PHONE_MOBILE: 'ALL;SEPARATORS:MASK'\n");
        try (PrivacyKit kit = PrivacyKit.builder(cfg).build()) {
            RuleSuggestionResult r = RuleAdvisor.suggest(kit, "연락처 010-0000-1234 입니다", "010-0000-1234");
            assertEquals(RuleSuggestionResult.Status.ALREADY_PROTECTED, r.status());
            assertTrue(r.suggestions().isEmpty());
            assertEquals(RuleSuggestionResult.TargetState.PROTECTED, r.targets().get(0).current());
            assertEquals("PHONE_MOBILE", r.targets().get(0).detectedType());
        }
        // 요청 보호 수준이 기본 형식(가운데 가림)과 같으면 기본 설정으로 충분하다
        try (PrivacyKit kit = PrivacyKit.create()) {
            RuleSuggestionResult r = RuleAdvisor.suggest(kit, RuleSuggestionRequest.builder()
                    .value("연락처 010-0000-1234 입니다", "010-0000-1234").format("PHONE_MIDDLE").build());
            assertEquals(RuleSuggestionResult.Status.ALREADY_PROTECTED, r.status(), r.toString());
        }
    }

    @Test
    void negativeSamplesPreferTheFieldRuleOverABroadPattern() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            RuleSuggestionResult r = RuleAdvisor.suggest(kit, RuleSuggestionRequest.builder()
                    .marked("job ref=[[QX-123456]] ok").marked("job ref=[[QX-654321]] ok")
                    .negative("job task=QX-345678 ok").build());
            assertEquals(RuleSuggestionResult.Status.VERIFIED, r.status(), r.toString());
            assertEquals(RuleSuggestion.Kind.FIELD_RULE, r.best().kind());
            assertTrue(r.best().yaml().contains("targetGroup: '1'"), r.best().yaml());
            boolean patternFlagged = false;
            for (RuleSuggestion s : r.suggestions()) {
                if (s.kind() == RuleSuggestion.Kind.PATTERN_RULE) {
                    patternFlagged = s.status() == RuleSuggestion.Status.NEEDS_REVIEW
                            && s.reasons().contains("NEGATIVE_SAMPLE_CHANGED") && s.negativeChanged() > 0;
                }
            }
            assertTrue(patternFlagged, r.suggestions().toString());
            assertNoRaw(r, "QX-123456", "QX-654321", "QX-345678");
        }
    }

    @Test
    void variableLogPositionsAndFieldBoundaries() {
        JpkConfig base = JpkConfig.defaults();
        try (PrivacyKit kit = PrivacyKit.builder(base).build()) {
            RuleSuggestionResult r = RuleAdvisor.suggest(kit, RuleSuggestionRequest.builder()
                    .marked("INFO ref=[[QX-12]] status=OK")
                    .marked("DEBUG worker=LONG ref = [[QX-123456]] status=OK")
                    .negative("INFO task=QX-1234 otherref=QX-1234 status=OK").build());
            assertEquals(RuleSuggestionResult.Status.VERIFIED, r.status(), r.toString());
            try (PrivacyKit applied = PrivacyKit.builder(r.best().applyTo(base)).build()) {
                String input = "DEBUG trace=LONGER ref\t= QX-1234 otherref=QX-1234 ref=QX-12 status=OK";
                assertEquals("DEBUG trace=LONGER ref\t= ******* otherref=QX-1234 ref=***** status=OK",
                        applied.protect(input).text());
                assertEquals("longer.ref=QX-1234", applied.protect("longer.ref=QX-1234").text());
            }
        }
    }

    @Test
    void automaticDetectionOffStillGetsAForcedRule() {
        JpkConfig cfg = JpkConfig.parse("detection:\n  automatic: false\n");
        try (PrivacyKit kit = PrivacyKit.builder(cfg).build()) {
            RuleSuggestionResult r = RuleAdvisor.suggest(kit, "ref=QX-123456 상태=OK", "QX-123456");
            assertEquals(RuleSuggestionResult.Status.VERIFIED, r.status(), r.toString());
            assertTrue(r.best().reasons().contains("SINGLE_VALUE_GENERALIZED"));
            assertEquals(RuleAdvisor.NEUTRAL_TYPE, r.best().type()); // 유형 근거가 없으면 중립 사용자 정의 유형
            try (PrivacyKit applied = PrivacyKit.builder(r.best().applyTo(cfg)).build()) {
                assertEquals("ref=********* 상태=OK", applied.protect("ref=QX-777777 상태=OK").text());
            }
        }
    }

    @Test
    void selectedOccurrenceAndExtraProtectionAreReported() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            RuleSuggestionResult r = RuleAdvisor.suggest(kit, RuleSuggestionRequest.builder()
                    .value("code ZX-11 again ZX-11", "ZX-11", 2).build());
            assertEquals(1, r.targets().size());
            assertEquals(17, r.targets().get(0).start());
            assertEquals(RuleSuggestionResult.Status.NEEDS_REVIEW, r.status());
            assertTrue(r.best().extraProtected() > 0 && r.best().reasons().contains("EXTRA_PROTECTION_IN_SAMPLES"));
        }
    }

    @Test
    void markedInputValidationAndCoordinates() {
        RuleSuggestionRequest ok = RuleSuggestionRequest.builder()
                .marked("a \\[[x\\]] ref=[[QX-1]]\r\n😀 ref=[[QX-2]]").build();
        String text = ok.samples().get(0).text();
        assertEquals("a [[x]] ref=QX-1\r\n😀 ref=QX-2", text); // 이스케이프 복원, CRLF·surrogate 보존
        assertEquals("QX-1", text.substring(ok.samples().get(0).targets().get(0).start(),
                ok.samples().get(0).targets().get(0).end()));
        assertEquals("QX-2", text.substring(ok.samples().get(0).targets().get(1).start(),
                ok.samples().get(0).targets().get(1).end()));
        for (String bad : new String[] {"[[open", "[[]] empty", "[[a [[b]] ]]", "stray ]]", "no marks"}) {
            PrivacyKitException e = assertThrows(PrivacyKitException.class,
                    () -> RuleSuggestionRequest.builder().marked(bad).build());
            assertEquals(ErrorCode.INVALID_ARGUMENT, e.code());
            assertFalse(e.getMessage().contains(bad), e.getMessage());
        }
        assertThrows(PrivacyKitException.class, () -> RuleSuggestionRequest.of("abc", "zzz"));
        assertThrows(PrivacyKitException.class, () -> RuleSuggestionRequest.builder().target("abc", 1, 1).build());
        assertThrows(PrivacyKitException.class, () -> RuleSuggestionRequest.builder()
                .target("abcdef", 0, 3).target("abcdef", 2, 4).build());
        assertFalse(ok.toString().contains("QX-1") || ok.samples().get(0).toString().contains("QX-1"));
    }

    @Test
    void limitsAreEnforced() {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i <= RuleSuggestionRequest.MAX_TARGETS; i++) {
            b.append("v=[[QX-").append(i).append("]] ");
        }
        PrivacyKitException e = assertThrows(PrivacyKitException.class,
                () -> RuleSuggestionRequest.builder().marked(b.toString()).build());
        assertEquals(ErrorCode.LIMIT_EXCEEDED, e.code());
    }

    @Test
    void unsupportedGroupsMakeTheSuggestionPartial() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            // 지원하지 않는 문자만으로 된 대상(필드 이름 없음)은 그룹 후보를 만들지 못한다.
            RuleSuggestionResult r = RuleAdvisor.suggest(kit, RuleSuggestionRequest.builder()
                    .marked("x [[★★★]] ref=[[QX-123456]]").build());
            assertEquals(RuleSuggestionResult.Status.NEEDS_REVIEW, r.status(), r.toString());
            assertTrue(r.reasons().contains("GROUP_UNSUPPORTED"), r.reasons().toString());
            assertTrue(r.best().reasons().contains("GROUP_UNSUPPORTED"));
            assertTrue(r.best().preview().isEmpty()); // 미보호 대상이 있으면 미리보기를 내지 않는다
        }
    }

    @Test
    void wholeRecordSelectionMasksOnlyRecordsOfTheSameKind() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            RuleSuggestionResult r = RuleAdvisor.suggest(kit, RuleSuggestionRequest.builder()
                    .marked("[[TRX|A1|2026-11-28|ok]]\nHDR|batch|done\n[[TRX|B2|2026-11-29|ok]]").build());
            assertEquals(RuleSuggestionResult.Status.VERIFIED, r.status(), r.toString());
            assertEquals(RuleSuggestion.Kind.RECORD_RULE, r.best().kind());
            assertEquals("********************\n··············\n********************", r.best().preview().get(0));
        }
    }

    @Test
    void equalVisibleCountsDoNotMakeDifferentPositionsEquivalent() {
        JpkConfig cfg = JpkConfig.parse("rules:\n  - id: DEMO_KEEP\n    type: DEMO_VALUE\n"
                + "    pattern: '[A-Z]{6}'\n    format: KEEP_LAST:3\n");
        try (PrivacyKit kit = PrivacyKit.builder(cfg).build()) {
            RuleSuggestionResult result = RuleAdvisor.suggest(kit, RuleSuggestionRequest.builder()
                    .value("ref=ABCDEF", "ABCDEF").format("KEEP_FIRST:3").build());
            assertFalse(result.status() == RuleSuggestionResult.Status.ALREADY_PROTECTED);
            assertFalse(RuleAdvisor.suggest(kit, "    ", "    ").status() == RuleSuggestionResult.Status.ALREADY_PROTECTED);
        }
    }

    @Test
    void recommendationHasNoCallbacksAndKeepsTheEffectiveBuilderBasis() {
        java.util.concurrent.atomic.AtomicInteger callbacks = new java.util.concurrent.atomic.AtomicInteger();
        JpkConfig config = JpkConfig.parse("policy:\n  actions:\n    PHONE_MOBILE: CUSTOM\n    EMAIL: NOTIFY\n");
        try (PrivacyKit kit = PrivacyKit.builder(config).listener(event -> callbacks.incrementAndGet())
                .customProtector(io.javaprivacykit.classification.PrivacyType.PHONE_MOBILE,
                        (type, value) -> { callbacks.incrementAndGet(); return "[SUPPRESSED]"; }).build()) {
            RuleSuggestionResult result = RuleAdvisor.suggest(kit, "ref=QX-123456 phone=010-0000-1234 mail=a@example.test",
                    "QX-123456");
            assertEquals(0, callbacks.get());
            assertFalse(result.status() == RuleSuggestionResult.Status.VERIFIED);
        }
        try (PrivacyKit kit = PrivacyKit.builder().automaticDetection(false).build()) {
            RuleSuggestionResult result = RuleAdvisor.suggest(kit, "ref=QX-123456 phone=010-0000-1234", "QX-123456");
            assertEquals(RuleSuggestionResult.Status.VERIFIED, result.status());
            assertTrue(result.best().reasons().contains("BUILDER_OVERRIDES_REQUIRED"));
            assertThrows(PrivacyKitException.class, () -> result.best().applyTo(JpkConfig.defaults()));
        }
    }

    @Test
    void recommendationCannotOverwriteAChangedSettingOrEchoUnknownFields() {
        JpkConfig base = JpkConfig.defaults();
        RuleSuggestionResult result = RuleAdvisor.suggestWithConfig(base,
                RuleSuggestionRequest.of("\u001b[0m secretKeyCanary=QX-123456 normalCanary", "QX-123456"));
        assertEquals(RuleSuggestionResult.Status.VERIFIED, result.status());
        RuleSuggestion candidate = result.best();
        assertFalse(candidate.yaml().contains("secretKeyCanary"));
        assertTrue(candidate.preview().get(0).matches("[·*]+"));
        String block = "rules:\n  - id: " + candidate.ruleIds().get(0)
                + "\n    type: USER_DEFINED\n    pattern: 'QX-[0-9]{6}'\n    action: BLOCK\n";
        assertThrows(PrivacyKitException.class, () -> candidate.applyTo(base.override(block)));
        assertNotNull(candidate.applyTo(base));
        assertThrows(PrivacyKitException.class,
                () -> RuleSuggestionRequest.builder().target("x😀z", 1, 2));
    }

    @Test
    void fixedWidthSuggestionUsesTheExistingLayoutAndKeepsByteOffsets() {
        String record = "TRX|한글|OK";
        for (String cs : new String[] {"UTF-8", "MS949", "EUC-KR"}) {
            java.nio.charset.Charset charset = java.nio.charset.Charset.forName(cs);
            JpkConfig defaults = JpkConfig.defaults();
            RuleSuggestionResult run = RuleAdvisor.suggestWithConfig(defaults, RuleSuggestionRequest.builder()
                    .fixedWidth(charset, io.javaprivacykit.detection.OffsetUnit.BYTE)
                    .target(record, 4, 6).build());
            assertEquals(RuleSuggestionResult.Status.VERIFIED, run.status(), run.toString());
            assertEquals(RuleSuggestion.Kind.RECORD_LAYOUT, run.best().kind());
            try (PrivacyKit kit = PrivacyKit.builder(run.best().applyTo(defaults)).build()) {
                String protectedRecord = kit.protect("TRX|시험|OK").text();
                assertTrue(protectedRecord.startsWith("TRX|") && protectedRecord.endsWith("|OK"));
                assertFalse(protectedRecord.contains("시험"));
                assertEquals(record.getBytes(charset).length, protectedRecord.getBytes(charset).length);
            }
        }
    }

    @Test
    void groupFormatsAndEscapedJsonUseTheSelectedOriginalSpans() {
        String input = "ref=QX-123456 사번=EMP-345678";
        RuleSuggestionRequest.Builder groups = RuleSuggestionRequest.builder()
                .group(1, null, "KEEP_LAST:2").value(input, "QX-123456")
                .group(2, null, "ALL;SEPARATORS:MASK").value(input, "EMP-345678");
        try (PrivacyKit kit = PrivacyKit.create()) {
            RuleSuggestionResult r = RuleAdvisor.suggest(kit, groups.build());
            assertEquals(RuleSuggestionResult.Status.VERIFIED, r.status(), r.toString());
            try (PrivacyKit applied = PrivacyKit.builder(r.best().applyTo(JpkConfig.defaults())).build()) {
                assertTrue(applied.protect(input).text().contains("56 사번=**********"));
            }
            RuleSuggestionResult json = RuleAdvisor.suggest(kit, "{\"ref\":\"QX-\\u0031\\u0032\",\"ok\":true}",
                    "QX-\\u0031\\u0032");
            assertEquals(RuleSuggestionResult.Status.VERIFIED, json.status(), json.toString());
            assertFalse(json.best().yaml().contains("0031"));
        }
    }

    @Test
    void namedFieldsAndRecordSelectionPreserveSourceCoordinates() {
        String input = "{\"ref\":\"QX-\\u0031\\u0032\",\"memo\":\"ref: other\"}";
        RuleSuggestionRequest fields = RuleSuggestionRequest.builder().field(input, "ref").build();
        assertEquals(1, fields.samples().get(0).targets().size());
        RuleSuggestionRequest.Target field = fields.samples().get(0).targets().get(0);
        assertEquals("QX-\\u0031\\u0032", input.substring(field.start(), field.end()));
        RuleSuggestionRequest records = RuleSuggestionRequest.builder().record("HDR|batch\r\nTRX|A1\r\n", 2).build();
        RuleSuggestionRequest.Sample sample = records.samples().get(0);
        RuleSuggestionRequest.Target target = sample.targets().get(0);
        assertEquals("TRX|A1", sample.text().substring(target.start(), target.end()));
    }

    @Test
    void relativeRecordFieldsUseDelimitersAndProtectOnlyTheSelectedGroup() {
        // 공개 전문 식별자와 일정한 상대 위치를 사용하되 주변 필드와 길이가 다른 음성 예시는 그대로 둔다.
        String ignored = "HDR|AA|887766|OK\r\nTRX|AX|8877661|OK\r\nTRX|A|887766|OK\r\n";
        JpkConfig defaults = JpkConfig.defaults();
        RuleSuggestionResult result = RuleAdvisor.suggestWithConfig(defaults, RuleSuggestionRequest.builder()
                .marked("HDR|OK\r\nTRX|AA|[[123456]]|OK\r\n").marked("TRX|BB|[[654321]]\r\n")
                .negative(ignored).build());
        assertEquals(RuleSuggestionResult.Status.VERIFIED, result.status(), result.toString());
        RuleSuggestion suggestion = result.best();
        assertTrue(suggestion.reasons().contains("RECORD_RELATIVE_FIELD"));
        assertFalse(suggestion.yaml().contains("AA") || suggestion.yaml().contains("123456"), suggestion.yaml());
        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse(suggestion.applyTo(defaults).toYaml())).build()) {
            assertEquals("TRX|CC|******|OK\r\nTRX|DD|******", kit.protect("TRX|CC|135792|OK\r\nTRX|DD|246810").text());
            assertEquals(ignored, kit.protect(ignored).text());
        }
    }

    @Test
    void mixedGroupsProtectRepeatedJsonFieldsAndSelectedRecords() {
        // 같은 요청에서 JSON 필드 전체 가림과 두 레코드의 서로 다른 가림 형식을 검증한다.
        String json = "{\"ref\":\"QX-\\u0031\\u0032\",\"next\":{\"ref\":\"QX-34\"},\"status\":\"keep\"}";
        String records = "HDR|keep\r\nTRX|A1|ZZ\r\nREC|B2\r\n";
        String negative = "{\"status\":\"QX-11\"}";
        JpkConfig defaults = JpkConfig.defaults();
        RuleSuggestionResult result = RuleAdvisor.suggestWithConfig(defaults, RuleSuggestionRequest.builder()
                .group(1, null, "ALL;SEPARATORS:MASK").field(json, "ref")
                .group(2, null, "KEEP_LAST:2").record(records, 2)
                .group(3, null, "ALL;SEPARATORS:MASK").record(records, 3)
                .negative(negative).build());
        assertEquals(RuleSuggestionResult.Status.VERIFIED, result.status(), result.toString());
        assertEquals(4, result.targets().size());
        try (PrivacyKit kit = PrivacyKit.builder(result.best().applyTo(defaults)).build()) {
            assertEquals("{\"ref\":\"***************\",\"next\":{\"ref\":\"*****\"},\"status\":\"keep\"}",
                    kit.protect(json).text());
            assertEquals("HDR|keep\r\n***|**|ZZ\r\n******\r\n", kit.protect(records).text());
            assertEquals(negative, kit.protect(negative).text());
        }
    }

    @Test
    void newRuleIdsNeverOverwriteExistingRules() {
        JpkConfig cfg = JpkConfig.parse("rules:\n  - id: SUGGESTED_USER_DEFINED_1\n    type: SAMPLE_TOKEN\n"
                + "    pattern: 'ZZZ'\n    action: MASK\n");
        RuleSuggestionResult r = RuleAdvisor.suggestWithConfig(cfg, RuleSuggestionRequest.of("ref=QX-123456 ok", "QX-123456"));
        assertTrue(r.best().ruleIds().get(0).startsWith("SUGGESTED_USER_DEFINED_"));
        assertFalse(r.best().ruleIds().contains("SUGGESTED_USER_DEFINED_1"), r.best().ruleIds().toString());
        JpkConfig merged = r.best().applyTo(cfg);
        assertEquals(2, ((java.util.List<?>) merged.value("rules")).size()); // 기존 규칙 유지
        assertEquals(cfg.tree(), JpkConfig.parse(cfg.toYaml()).tree()); // 기준 설정 불변
    }
}
