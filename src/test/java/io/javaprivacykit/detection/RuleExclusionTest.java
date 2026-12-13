package io.javaprivacykit.detection;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** 개별 오탐 제외 계약: 후보 전체 일치, 다른 룰 계속 평가, 필수/강제 보호. */
class RuleExclusionTest {
    private static DetectionPattern first(String... exclusions) {
        return DetectionPattern.builder("MEMBER_RULE").type(PrivacyType.of("DEMO_MEMBER"))
                .pattern("M-[A-Z][0-9]{5}").score(95).action(ProtectionAction.REDACT)
                .excludePatterns(exclusions).build();
    }
    @Test void optionalMultipleFullMatchAndOtherOccurrences() {
        try (PrivacyKit k = PrivacyKit.builder().pattern(first("M-X[0-9]{5}", "M-Z00000", "P12345")).build()) {
            assertEquals("M-X12345 [REDACTED] M-Z00000 [REDACTED]", k.protect("M-X12345 M-P12345 M-Z00000 M-Z00001").text());
            assertEquals(2, k.detect("M-X12345 M-P12345 M-Z00000 M-Z00001").count());
        }
        try (PrivacyKit k = PrivacyKit.builder().pattern(first()).build()) {
            assertEquals("[REDACTED]", k.protect("M-X12345").text());
        }
    }
    @Test void otherRuleStillFindsSameValueAndForcedRuleStillWorks() {
        DetectionPattern other = DetectionPattern.builder("ALT_RULE").type(PrivacyType.of("DEMO_MEMBER"))
                .pattern("M-X[0-9]{5}").score(90).action(ProtectionAction.REDACT).build();
        try (PrivacyKit k = PrivacyKit.builder().pattern(first("M-X[0-9]{5}")).pattern(other).build()) {
            assertEquals("USER:ALT_RULE", k.detect("M-X12345").findings().get(0).ruleId());
            assertEquals("[REDACTED]", k.protect("M-X12345").text());
        }
        ForcedRule force = ForcedRule.builder("FORCE_MEMBER").type(PrivacyType.CUSTOMER_ID)
                .pattern("M-X[0-9]{5}").action(ProtectionAction.REDACT).build();
        try (PrivacyKit k = PrivacyKit.builder().pattern(first("M-X[0-9]{5}")).rule(force).build()) {
            assertEquals("[REDACTED]", k.protect("M-X12345").text());
        }
    }
    @Test void builtinRuleOnlyAndOtherBuiltinOrUserSurvives() {
        Policy p = Policy.builder().ruleExcludePatterns("EMAIL.pattern", "service@example\\.invalid").build();
        try (PrivacyKit k = PrivacyKit.builder().policy(p).build()) {
            assertEquals(0, k.detect("service@example.invalid").count());
            assertEquals("service@example.invalid", k.protect("service@example.invalid").text());
            assertEquals(1, k.detect("other@example.invalid").count());
        }
        DetectionPattern other = DetectionPattern.builder("EMAIL_ALT").type(PrivacyType.EMAIL)
                .pattern("service@example\\.invalid").score(95).action(ProtectionAction.REDACT).build();
        try (PrivacyKit k = PrivacyKit.builder().policy(p).pattern(other).build()) {
            assertEquals("USER:EMAIL_ALT", k.detect("service@example.invalid").findings().get(0).ruleId());
            assertEquals("[REDACTED]", k.protect("service@example.invalid").text());
        }
    }
    @Test void groupAndOriginalCoordinates() {
        DetectionPattern grouped = DetectionPattern.builder("GROUP_TEST").type(PrivacyType.of("DEMO_MEMBER"))
                .pattern("TAG\\((M-[A-Z][0-9]{5})\\)").group("1").score(95)
                .action(ProtectionAction.REDACT).excludePatterns("M-X[0-9]{5}").build();
        try (PrivacyKit k = PrivacyKit.builder().pattern(grouped).build()) {
            assertEquals("TAG(M-X12345) TAG([REDACTED])", k.protect("TAG(M-X12345) TAG(M-P12345)").text());
            Finding f = k.detect("TAG(M-X12345) TAG(M-P12345)").findings().get(0);
            assertEquals("M-P12345", "TAG(M-X12345) TAG(M-P12345)".substring(f.start(), f.end()));
        }
    }
    @Test void invalidMandatoryAndUnsafeExclusionsRejected() {
        assertThrows(PrivacyKitException.class, () -> first("(a)\\1"));
        assertThrows(PrivacyKitException.class, () -> first(""));
        assertThrows(PrivacyKitException.class, () -> Policy.builder().ruleExcludePatterns("CARD_PAN.luhn", ".*"));
        assertThrows(PrivacyKitException.class, () -> Policy.builder().ruleExcludePatterns("MISSING.rule", ".*"));
        assertThrows(PrivacyKitException.class, () -> DetectionPattern.builder("MANDATORY_TEST")
                .type(PrivacyType.RRN_KR).pattern("R[0-9]{6}").excludePatterns(".*").build());
    }
    @Test void yamlPolicyAndPatternAndNoGlobalOption() {
        String yaml = "policy:\n  ruleOverrides:\n    - id: EMAIL.pattern\n      excludePatterns: ['service@example\\.invalid']\n"
                + "patterns:\n  - id: MEMBER_RULE\n    type: DEMO_MEMBER\n    pattern: 'M-[A-Z][0-9]{5}'\n"
                + "    excludePatterns: ['M-X[0-9]{5}']\n    action: REDACT\n    score: 95\n";
        try (PrivacyKit k = PrivacyKit.builder(JpkConfig.parse(yaml)).build()) {
            assertEquals("M-X12345 [REDACTED] service@example.invalid", k.protect("M-X12345 M-P12345 service@example.invalid").text());
        }
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse("policy:\n  detectionExcludePatterns: ['.*']\n"));
    }
    @Test void simulationReportsActualWinningRuleAndAction() {
        DetectionPattern other = DetectionPattern.builder("ALT_RULE").type(PrivacyType.of("DEMO_MEMBER"))
                .pattern("M-X[0-9]{5}").score(90).action(ProtectionAction.REDACT).build();
        try (PrivacyKit k = PrivacyKit.builder().pattern(first("M-X[0-9]{5}")).pattern(other).build()) {
            io.javaprivacykit.ProtectionResult.Item item = k.simulate("test M-X12345").current().items().get(0);
            assertEquals("USER:ALT_RULE", item.finding().ruleId());
            assertEquals(5, item.finding().start());
            assertEquals(13, item.finding().end());
            assertEquals(ProtectionAction.REDACT, item.action());
            assertTrue(item.changed());
        }
    }
}
