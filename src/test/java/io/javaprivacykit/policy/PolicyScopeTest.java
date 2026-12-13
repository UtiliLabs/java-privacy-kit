package io.javaprivacykit.policy;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.exception.PrivacyKitException;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 업무 범위별 정책 회귀(FQA-31, POL-01/03): 신뢰된 호출자 범위 정보로만 범위 정책을 고르고(입력 본문의 logger= 값은 무시),
 * 조건 수·일치 길이·등록 순서로 재현 가능하게 선택하며, 호출 정책이 우선하고 필수 보호층은 어떤 범위에서도 유지된다.
 * API 빌더와 YAML scopes가 같은 결과를 낸다. 값은 모두 합성이다.
 */
class PolicyScopeTest {
    private static final String TEXT = "email=qa.scope@example.invalid password=Qa-Scope-Secret1!";

    private static Map<String, String> match(String... kv) {
        Map<String, String> m = new LinkedHashMap<String, String>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put(kv[i], kv[i + 1]);
        }
        return m;
    }

    @Test
    void trustedContextSelectsScopePolicyAndMandatoryStays() {
        Policy all = Policy.builder().format(PrivacyType.EMAIL, "ALL").build();
        Policy allowEmail = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.ALLOW).build();
        try (PrivacyKit kit = PrivacyKit.builder()
                .scope(new PolicyScope("PRIVATE_LOGS", match("logger", "qa.private"), all))
                .scope(new PolicyScope("PRIVATE_BILLING", match("logger", "qa.private", "application", "billing"), allowEmail))
                .build()) {
            String base = kit.protect(TEXT).text();
            ScopeContext child = ScopeContext.builder().logger("qa.private.sub").build();
            String scoped = kit.protect(TEXT, kit.defaultOptions().context(child)).text();
            assertTrue(base.contains("@example.invalid") && !scoped.contains("@example.invalid"), base + " / " + scoped);
            // 점 경계가 아닌 접두어(qa.privateX)는 일치하지 않는다.
            assertEquals(base, kit.protect(TEXT, kit.defaultOptions().context(ScopeContext.builder().logger("qa.privateX").build())).text());
            // 조건 수가 많은 범위가 우선한다(ALLOW라도 필수 비밀번호는 보호).
            String billing = kit.protect(TEXT, kit.defaultOptions().context(ScopeContext.builder().logger("qa.private")
                    .application("billing").build())).text();
            assertTrue(billing.contains("qa.scope@example.invalid") && !billing.contains("Qa-Scope-Secret1!"), billing);
            // 호출 정책이 범위 정책보다 우선한다.
            assertEquals(base, kit.protect(TEXT, kit.defaultOptions().context(child).policy(kit.policy())).text());
            // 입력 본문의 logger= 값은 범위를 정하지 않는다.
            assertEquals(kit.protect("logger=qa.private " + TEXT).text(),
                    kit.protect("logger=qa.private " + TEXT, kit.defaultOptions()).text());
        }
        assertThrows(PrivacyKitException.class, () -> ScopeContext.builder().with("tenant", "x"));
        assertThrows(PrivacyKitException.class, () -> ScopeContext.builder().logger("a\nb"));
        assertThrows(PrivacyKitException.class, () -> new PolicyScope("bad id", match("logger", "x"), Policy.defaults()));
        assertThrows(PrivacyKitException.class, () -> new PolicyScope("EMPTY_MATCH", Collections.<String, String>emptyMap(), Policy.defaults()));
        assertThrows(PrivacyKitException.class, () -> PrivacyKit.builder()
                .scope(new PolicyScope("DUP", match("logger", "a"), Policy.defaults()))
                .scope(new PolicyScope("DUP", match("logger", "b"), Policy.defaults())));
    }

    @Test
    void yamlScopesMatchTheApiAndRejectUnknownKeys() {
        String yaml = "scopes:\n  - id: PRIVATE_LOGS\n    logger: qa.private\n    policy:\n      formats:\n        EMAIL: ALL\n"
                + "  - id: KR_TEAM\n    country: kr\n    httpPath: /api/member\n    policy:\n      actions:\n        EMAIL: REDACT\n";
        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse(yaml)).build()) {
            assertEquals(2, kit.scopes().size());
            String scoped = kit.protect(TEXT, kit.defaultOptions().context(ScopeContext.builder().logger("qa.private").build())).text();
            assertFalse(scoped.contains("@example.invalid"), scoped);
            String member = kit.protect(TEXT, kit.defaultOptions().context(ScopeContext.builder().country("KR")
                    .httpPath("/api/member/42").build())).text();
            assertTrue(member.contains("[REDACTED]") && !member.contains("qa.scope"), member);
            String other = kit.protect(TEXT, kit.defaultOptions().context(ScopeContext.builder().country("KR")
                    .httpPath("/api/members").build())).text();
            assertTrue(other.contains("@example.invalid"), other);
        }
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse("scopes:\n  - id: BAD\n    tenant: x\n    policy: {}\n"));
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse("scopes:\n  - id: BAD\n    logger: x\n    policy:\n      nope: 1\n"));
    }
}
