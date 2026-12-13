package io.javaprivacykit.config;

import io.javaprivacykit.Jpk;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.config.ConfigSchema;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.internal.store.Home;
import io.javaprivacykit.metadata.Version;
import io.javaprivacykit.policy.Policy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * YAML·설정 스키마·병합·최소 YAML·설정 기반 인스턴스 검증(CFG-01~07, D-18, RX-06, UX-01/05/06). 합성 값만 쓴다(KR-11).
 */
class ConfigTest {

    @TempDir
    Path dir;

    private static String yamlError(String y) {
        return assertThrows(Yaml.YamlError.class, () -> Yaml.parse(y.getBytes(StandardCharsets.UTF_8))).code();
    }

    private static PrivacyKitException configError(String y) {
        return assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(y));
    }

    @Test
    void yamlSubsetAndRegexEscapes() {
        Map<?, ?> m = (Map<?, ?>) Yaml.parse(("a: '\\d{4}'\nb: \"\\\\d{4}\"\nc: [x, 'y, z', 3]\nd: |-\n  line1\n  line2\n"
                + "e: |+\n  keep\n\nf: yes\ng: 010\n").getBytes(StandardCharsets.UTF_8)).root();
        assertEquals("\\d{4}", m.get("a")); // 작은따옴표: 역슬래시 그대로
        assertEquals("\\d{4}", m.get("b")); // 큰따옴표: 두 번 써야 같은 값
        assertEquals(Arrays.asList("x", "y, z", 3L), m.get("c"));
        assertEquals("line1\nline2", m.get("d"));
        assertEquals("keep\n\n", m.get("e"));
        assertEquals("yes", m.get("f")); // YAML 1.1 암시 변환 회피
        assertEquals("010", m.get("g")); // 앞자리 0 숫자는 문자열(번호 손실 방지)
        // 정규식을 큰따옴표에 그대로 쓰면 명시 오류
        assertEquals("BAD_ESCAPE", yamlError("p: \"\\d{4}\"\n"));
        String[][] bad = {{"a: &x 1\n", "ANCHOR_UNSUPPORTED"}, {"a: *x\n", "ALIAS_UNSUPPORTED"},
            {"a: !!str 1\n", "TAG_UNSUPPORTED"}, {"<<: 1\n", "MERGE_KEY_UNSUPPORTED"}, {"a: 1\na: 2\n", "DUPLICATE_KEY"},
            {"a:\n\tb: 1\n", "TAB_INDENT"}, {"---\na: 1\n", "MULTI_DOCUMENT_OR_DIRECTIVE"}, {"a: {b: 1}\n",
            "FLOW_MAPPING_UNSUPPORTED"}, {"a: >\n  x\n", "FOLDED_UNSUPPORTED"}, {"a: 'x\n", "UNTERMINATED_QUOTE"}};
        for (String[] b : bad) {
            assertEquals(b[1], yamlError(b[0]), b[0]);
        }
        StringBuilder deep = new StringBuilder();
        for (int k = 0; k < 40; k++) {
            for (int s = 0; s < k; s++) {
                deep.append("  ");
            }
            deep.append("k").append(k).append(":\n");
        }
        assertEquals("TOO_DEEP", yamlError(deep.toString()));
        byte[] big = new byte[Yaml.MAX_BYTES + 1];
        Arrays.fill(big, (byte) 'a');
        assertEquals("TOO_LARGE", assertThrows(Yaml.YamlError.class, () -> Yaml.parse(big)).code());
        assertEquals("INVALID_UTF8", assertThrows(Yaml.YamlError.class,
                () -> Yaml.parse(new byte[] {'a', ':', ' ', (byte) 0xC3, (byte) 0x28})).code());
        byte[] bom = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, 'a', ':', ' ', '1'};
        assertEquals(1L, ((Map<?, ?>) Yaml.parse(bom).root()).get("a"));
    }

    @Test
    void schemaErrorsCarryPositionAndGuidanceWithoutValues() {
        PrivacyKitException e = configError("policy:\n  presett: FINANCE\n");
        assertEquals(ErrorCode.INVALID_CONFIG, e.code());
        assertTrue(e.getMessage().contains("2:3") && e.getMessage().contains("UNKNOWN_KEY")
                && e.getMessage().contains("policy.preset"), e.getMessage());
        assertTrue(configError("policy:\n  preset: BANK\n").getMessage().contains("allowed:"));
        assertTrue(configError("detection:\n  contextBefore: 999\n").getMessage().contains("OUT_OF_RANGE"));
        assertTrue(configError("detection:\n  enable: [TRANSACTON_ID]\n").getMessage().contains("TRANSACTION_ID"));
        assertTrue(configError("policy:\n  allow:\n    exact: [ZXQSECRET]\n").getMessage().contains("UNKNOWN_KEY"));
        // 엔진 검증: 필수층 비활성화, 노출 상한, 위험 정규식(값 원문 비노출)
        assertTrue(configError("detection:\n  disable: [RRN_KR]\n").getMessage().contains("mandatory"));
        assertTrue(configError("policy:\n  formats:\n    RRN_KR: 'KEEP_LAST:4'\n").getMessage().contains("policy"));
        PrivacyKitException rx = configError("patterns:\n  - id: SECRET_NO\n    type: SECRET_NO\n    pattern: '(a)\\1'\n");
        assertTrue(rx.getMessage().contains("patterns[0]") && rx.getMessage().contains("BACKREFERENCE"), rx.getMessage());
        assertTrue(configError("patterns:\n  - id: A1\n    type: X1\n    pattern: a\n  - id: A1\n    type: X1\n"
                + "    pattern: b\n").getMessage().contains("DUPLICATE_ID"));
        assertTrue(configError("policy:\n  allow:\n    exact: [\"010-0000-1234\"]\n  preset: NOPE\n").getMessage()
                .indexOf("010-0000-1234") < 0, "values must not be echoed");
    }

    /**
     * FQA-24: 같은 입력 층에서 대소문자·공백 정규화 후 같은 유형 키(EMAIL/email)는 DUPLICATE_KEY로 거부한다. 단일 소문자 키·값,
     * 명시 null 해제, 문자열 필드의 숫자는 기존처럼 허용한다. FQA-25: 미등록 키·유형 ID가 아닌 키의 원문은 진단에 나오지 않고
     * 위치와 알려진 이름 제안은 유지된다.
     */
    @Test
    void normalizedDuplicateKeysAreRejectedAndUnverifiedKeysAreHidden() {
        PrivacyKitException f = configError("policy:\n  formats:\n    EMAIL: ALL\n    email: EMAIL_LOCAL\n");
        assertTrue(f.getMessage().contains("DUPLICATE_KEY") && f.getMessage().contains("4:5"), f.getMessage());
        assertTrue(configError("policy:\n  actions:\n    EMAIL: REDACT\n    ' email ': ALLOW\n").getMessage().contains("DUPLICATE_KEY"));
        assertEquals("REDACT", ((Map<?, ?>) ((Map<?, ?>) JpkConfig.parse("policy:\n  actions:\n    email: redact\n").tree()
                .get("policy")).get("actions")).get("EMAIL"));
        JpkConfig.parse("policy:\n  formats:\n    EMAIL: null\n  actions:\n    EMAIL: null\n");
        JpkConfig.parse("profiles:\n  - id: DEMO_P\n    name: 123\n");
        String secret = "qaSyntheticSecretXYZ9";
        PrivacyKitException top = configError(secret + ": 1\n");
        assertTrue(top.getMessage().contains("UNKNOWN_KEY") && top.getMessage().contains("1:1") && !top.getMessage().contains(secret),
                top.getMessage());
        assertFalse(configError("policy:\n  " + secret + ": 1\n").getMessage().contains(secret));
        PrivacyKitException key = configError("policy:\n  actions:\n    'password=Qa-Synth-1!': REDACT\n");
        assertTrue(key.getMessage().contains("INVALID_TYPE_ID") && !key.getMessage().contains("Qa-Synth-1!"), key.getMessage());
    }

    @Test
    void multipleYamlOverrideMergeRules() throws Exception {
        Path a = dir.resolve("company.yml");
        Path b = dir.resolve("app.yml");
        Files.write(a, ("policy:\n  preset: FINANCE\n  formats:\n    CARD_PAN: ALL\n    EMAIL: ALL\n"
                + "detection:\n  enable: [FILE_PATH]\npatterns:\n  - id: M1\n    type: MEMBER_NO\n    pattern: 'M-\\d{8}'\n"
                + "    score: 50\n  - id: M2\n    type: MEMBER_NO\n    pattern: 'N-\\d{8}'\n").getBytes(StandardCharsets.UTF_8));
        Files.write(b, ("policy:\n  formats:\n    CARD_PAN: null\ndetection:\n  enable: [TRANSACTION_ID]\n"
                + "patterns:\n  - id: M1\n    score: 90\n  - id: M2\n    remove: true\n").getBytes(StandardCharsets.UTF_8));
        JpkConfig c = JpkConfig.load(a, b);
        assertEquals("FINANCE", c.value("policy.preset")); // mapping 키별 병합: 앞 파일 값 유지
        assertNull(c.value("policy.formats.CARD_PAN")); // null = 지정 해제
        assertEquals("ALL", c.value("policy.formats.EMAIL"));
        assertEquals(Arrays.asList("TRANSACTION_ID"), c.value("detection.enable")); // 일반 목록은 교체
        List<?> pats = (List<?>) c.value("patterns");
        assertEquals(1, pats.size()); // id별 병합 + remove
        assertEquals(90L, c.value("patterns[0].score"));
        assertEquals("M-\\d{8}", c.value("patterns[0].pattern"));
        assertEquals("company.yml", c.origin("policy.preset"));
        assertEquals("app.yml", c.origin("detection.enable"));
        assertEquals("default", c.origin("protect.recheck"));
        assertTrue(c.changedPaths(null).contains("policy.preset"));
        // 실행별 Override(원본 불변)
        JpkConfig o = c.override("policy:\n  preset: STRICT\n");
        assertEquals("STRICT", o.value("policy.preset"));
        assertEquals("FINANCE", c.value("policy.preset"));
    }

    @Test
    void groupToggleAndComparisonPreserveProtection() {
        String rule="rules:\n  - id: QA_GROUP\n    type: CUSTOMER_ID\n    pattern: SYNTHETICVALUE\n    action: REDACT\n    group: SALES\n";
        JpkConfig active=JpkConfig.parse(rule);
        JpkConfig disabled=active.override("policy:\n  disableRuleGroups: [SALES]\n");
        try(PrivacyKit original=PrivacyKit.builder(active).build();
            PrivacyKit off=PrivacyKit.builder(disabled).build();
            PrivacyKit restored=PrivacyKit.builder(JpkConfig.parse(active.toMinimalYaml(Policy.Preset.AUDIT))).build()){
            assertEquals("[REDACTED]",original.protect("SYNTHETICVALUE").text());
            assertEquals("SYNTHETICVALUE",off.protect("SYNTHETICVALUE").text());
            assertEquals("[REDACTED]",restored.protect("SYNTHETICVALUE").text());
            assertEquals(original.protect("phone=010-0000-1234").text(),restored.protect("phone=010-0000-1234").text());
        }
    }

    @Test
    void minimalYamlReproducesTheEffectiveConfig() {
        JpkConfig c = JpkConfig.parse("policy:\n  preset: HR\n  actions:\n    EMAIL: HMAC\ndetection:\n  mode: PROTECTION\n"
                + "rules:\n  - id: HDR_NO\n    type: CUSTOMER_ID\n    anchor: HDR\n    steps:\n      - expectClass: DIGIT\n"
                + "        count: 2\n      - expect: X\n      - target: 6\n        class: DIGIT\n");
        String min = c.toMinimalYaml();
        assertFalse(min.contains("recheck"), "defaults must not appear: " + min);
        assertEquals(c.tree(), JpkConfig.parse(min).tree());
        assertEquals(c.tree(), JpkConfig.parse(c.toYaml()).tree());
        String vsPreset = c.toMinimalYaml(Policy.Preset.HR);
        assertTrue(vsPreset.contains("policy:\n  preset: HR\n"), vsPreset); // 스키마 순서 출력, 프리셋 이름은 항상 포함
        assertEquals(c.tree(), JpkConfig.parse(vsPreset).tree());
        // 주석 달린 기본 YAML(한국어 원본·영어 재생성본)은 그대로 읽으면 각 영역의 기본 설정과 같다
        for (Locale l : new Locale[] {Locale.KOREAN, Locale.ENGLISH}) {
            assertEquals(JpkConfig.defaults().tree(), JpkConfig.parse(JpkConfig.defaultYaml(l)).tree());
            assertEquals(JpkConfig.defaults(JpkConfig.Scope.CLI).tree(), JpkConfig.parse(JpkConfig.defaultYaml(
                    JpkConfig.Scope.CLI, l), JpkConfig.Scope.CLI).tree());
        }
    }

    @Test
    void configBuildsTheSameEngine() throws Exception {
        byte[] k = new byte[32];
        Arrays.fill(k, (byte) 3);
        Files.createDirectories(dir.resolve("keys"));
        Home.writeNew(dir.resolve("keys/h1.key"), Base64.getEncoder().encode(k));
        Path y = dir.resolve("jpk.yml");
        Files.write(y, ("policy:\n  actions:\n    EMAIL: HMAC\n    PHONE_MOBILE: REDACT\nkeys:\n  hmac:\n    id: h1\n"
                + "    file: keys/h1.key\nrules:\n  - id: HDR_NO\n    type: CUSTOMER_ID\n    anchor: HDR\n    steps:\n"
                + "      - expectClass: DIGIT\n        count: 2\n      - expect: X\n      - target: 6\n        class: DIGIT\n"
                + "    tests:\n      - input: HDR12X123456\n        expected: HDR12X12***6\n").getBytes(StandardCharsets.UTF_8));
        try (PrivacyKit kit = PrivacyKit.fromYaml(y)) {
            String out = kit.protect("메일 user@example.com 연락처 010-0000-1234 HDR12X123456").text();
            assertTrue(out.startsWith("메일 PSN:h1:") && out.contains("연락처 [REDACTED]") && out.endsWith("HDR12X12***6"),
                    out);
            assertTrue(kit.testRules().isEmpty());
        }
        try (PrivacyKit kit = Jpk.load(y)) {
            assertEquals(1, kit.rules().size());
        }
        // protect.failClosed=false 설정이 인스턴스 기본 옵션으로 적용
        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse("protect:\n  failClosed: false\ndetection:\n  maxInputChars: 10\n")).build()) {
            assertTrue(kit.protect("앞부분 정상 메일 user@example.com").text().endsWith("user@example.com"));
        }
        // 키 파일 누락은 IO_FAILED(설정 원문·키 원문 없음)
        Files.delete(dir.resolve("keys/h1.key"));
        assertEquals(ErrorCode.IO_FAILED, assertThrows(PrivacyKitException.class, () -> PrivacyKit.fromYaml(y)).code());
    }

    @Test
    void jsonSchemaFileIsInSyncWithTheSchemaDefinition() throws Exception {
        Path f = Paths.get("doc", "config", "jpk-schema.json");
        assertTrue(Files.exists(f), "run: java -jar <jar> config schema > doc/config/jpk-schema.json");
        String expected = ConfigSchema.jsonSchema(Version.current().product());
        assertEquals(expected, new String(Files.readAllBytes(f), StandardCharsets.UTF_8),
                "doc/config/jpk-schema.json is stale; regenerate with: config schema");
        assertEquals(expected, JpkConfig.jsonSchema());
        Path defaults = Paths.get("doc", "config", "jpk-default.yml");
        assertEquals(JpkConfig.defaultYaml(java.util.Locale.KOREAN),
                new String(Files.readAllBytes(defaults), StandardCharsets.UTF_8));
        assertEquals(JpkConfig.defaults().tree(), JpkConfig.load(defaults).tree());
        assertFalse(ConfigSchema.search("프리셋").isEmpty());
        assertEquals("policy.preset", ConfigSchema.find("policy.preset").path());
        assertEquals("policy.actions", ConfigSchema.find("policy.actions.EMAIL").path());
        assertEquals("patterns[].score", ConfigSchema.find("patterns[3].score").path());
    }

    @Test
    void emptyFlowMappingAndInvalidUtf8AreExplained() {
        // 빈 YAML 표기 {}는 빈 설정, 다른 문자셋으로 저장한 파일은 위치와 해결 방법을 알려 준다.
        assertEquals(JpkConfig.defaults().tree(), JpkConfig.parse("{}\n").tree());
        assertEquals(JpkConfig.defaults().tree(), JpkConfig.parse("# comment\n{}  # empty\n").tree());
        byte[] ms949 = "a: 1\n# 한글\n".getBytes(java.nio.charset.Charset.forName("MS949"));
        Yaml.YamlError e = assertThrows(Yaml.YamlError.class, () -> Yaml.parse(ms949));
        assertEquals("INVALID_UTF8", e.code());
        assertEquals(2, e.line());
        assertTrue(e.getMessage().contains("save it as UTF-8"), e.getMessage());
    }
}
