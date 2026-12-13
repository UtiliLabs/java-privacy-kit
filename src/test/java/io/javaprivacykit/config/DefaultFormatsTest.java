package io.javaprivacykit.config;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeInfo;
import io.javaprivacykit.policy.Policy;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** 독립 제공 137개 정답 및 설정 합성의 계약 회귀. */
class DefaultFormatsTest {
    @Test void suppliedTypedOracleInBothScopes() throws Exception {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(getClass().getResourceAsStream("/target-137-typed-oracle.tsv"), StandardCharsets.UTF_8));
             PrivacyKit api = PrivacyKit.builder(JpkConfig.defaults(JpkConfig.Scope.JAVA_API)).build();
             PrivacyKit cli = PrivacyKit.builder(JpkConfig.parse("policy:\n  preset: DEFAULT\n", JpkConfig.Scope.CLI)).build()) {
            assertNotNull(r.readLine());
            int count = 0; String line;
            while ((line = r.readLine()) != null) {
                String[] c = line.split("\t", -1);
                PrivacyType t = PrivacyType.of(c[0]);
                String v = decode(c[2]), expected = decode(c[3]);
                assertEquals(c[1], TypeCatalog.builtIn().get(t).defaultFormat(), c[0]);
                assertEquals(expected, api.mask(t, v), c[0]);
                assertEquals(expected, cli.mask(t, v), c[0]);
                assertEquals("DETECT_ONLY".equals(c[1]) ? v : expected, api.mask(t, v, "DEFAULT"), c[0]);
                count++;
            }
            assertEquals(137, count);
        }
    }
    @Test void presetsAndExplicitLayersRemainDistinct() {
        for (JpkConfig.Scope scope : JpkConfig.Scope.values()) {
            for (Policy.Preset preset : Policy.Preset.values()) {
                JpkConfig c = JpkConfig.parse("policy:\n  preset: " + preset + "\n", scope);
                Policy reference = Policy.of(preset);
                try (PrivacyKit kit = PrivacyKit.builder(c).build()) {
                    for (TypeInfo i : TypeCatalog.builtIn().all()) {
                        PrivacyType t = i.type();
                        assertEquals(reference.effectiveFormat(t), kit.policy().effectiveFormat(t), preset + "/" + t);
                        assertEquals(reference.effectiveAction(t, null), kit.policy().effectiveAction(t, null), preset + "/" + t);
                    }
                }
                assertEquals("default", c.origin("policy.formats.BANK_ACCOUNT"));
            }
            JpkConfig base = JpkConfig.parse("policy:\n  preset: FINANCE\n", scope);
            JpkConfig chosen = base.override("policy:\n  formats:\n    BANK_ACCOUNT: 'KEEP:2,2'\n");
            assertTrue(chosen.changedPaths(base).contains("policy.formats.BANK_ACCOUNT"));
            assertEquals("KEEP:2,2", chosen.value("policy.formats.BANK_ACCOUNT"));
            try (PrivacyKit old = PrivacyKit.builder(base).build(); PrivacyKit changed = PrivacyKit.builder(chosen).build();
                 PrivacyKit restored = PrivacyKit.builder(JpkConfig.parse(chosen.toMinimalYaml(), scope)).build();
                 PrivacyKit reset = PrivacyKit.builder(chosen.override("policy:\n  formats:\n    BANK_ACCOUNT: null\n")).build()) {
                assertEquals("***-******-*****", old.mask(PrivacyType.BANK_ACCOUNT, "123-456789-01234"));
                assertEquals("12*-******-***34", changed.mask(PrivacyType.BANK_ACCOUNT, "123-456789-01234"));
                assertEquals(changed.mask(PrivacyType.BANK_ACCOUNT, "123-456789-01234"), restored.mask(PrivacyType.BANK_ACCOUNT, "123-456789-01234"));
                assertEquals(old.mask(PrivacyType.BANK_ACCOUNT, "123-456789-01234"), reset.mask(PrivacyType.BANK_ACCOUNT, "123-456789-01234"));
            }
        }
    }
    private static String decode(String s) { return new String(Base64.getDecoder().decode(s), StandardCharsets.UTF_8); }
}
