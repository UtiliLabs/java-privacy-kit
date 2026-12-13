package io.javaprivacykit.config;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.config.ConfigSchema;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.policy.Policy;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 설정 아키텍처 회귀(Q01/Q02/Q04/Q06, CFG-01/12/18~21, QA-16): 내장 기본 YAML은 정확히 2개이며 각각 완전한 원본이고, 로더는
 * 그 원본만 사용한다. Agent 전용 옵션은 공통 스키마의 agent 영역이다. id 기반 목록의 없는 대상 삭제는 적용 전에 거부한다.
 */
class DefaultConfigTest {

    private static final String BASE = "/io/javaprivacykit/config/";

    private static byte[] resource(String name) throws Exception {
        try (InputStream in = JpkConfig.class.getResourceAsStream(BASE + name)) {
            if (in == null) {
                return null;
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            int n;
            while ((n = in.read(chunk)) >= 0) {
                out.write(chunk, 0, n);
            }
            return out.toByteArray();
        }
    }

    @Test
    void exactlyTwoCompleteBuiltInDefaults() throws Exception {
        byte[] api = resource(JpkConfig.API_RESOURCE);
        byte[] ops = resource(JpkConfig.OPERATIONS_RESOURCE);
        assertTrue(api != null && ops != null, "both built-in defaults must be packaged");
        assertNull(resource("agent-default.yml"), "Agent-only default YAML must not exist (CFG-01/12)");
        // 추출 원본(한국어)은 패키지 리소스와 바이트가 같다(CFG-12)
        assertEquals(new String(api, StandardCharsets.UTF_8), JpkConfig.defaultYaml(Locale.KOREAN));
        assertEquals(new String(ops, StandardCharsets.UTF_8), JpkConfig.defaultYaml(JpkConfig.Scope.CLI, Locale.KOREAN));
        assertEquals(new String(ops, StandardCharsets.UTF_8),
                JpkConfig.defaultYaml(JpkConfig.Scope.AGENT, Locale.KOREAN));
        // 원본의 주석·순서·값이 공통 스키마 정의와 동기화되어 있다(설명 누락·오래된 키 검출)
        assertEquals(new String(api, StandardCharsets.UTF_8),
                JpkConfig.generatedYaml(JpkConfig.Scope.JAVA_API, Locale.KOREAN));
        assertEquals(new String(ops, StandardCharsets.UTF_8),
                JpkConfig.generatedYaml(JpkConfig.Scope.CLI, Locale.KOREAN));
        // 각 원본은 기본값 있는 모든 항목을 직접 담는 완전한 설정이다(CFG-19, 코드 기본값 보완 없음)
        Map<String, Object> apiTree = rawTree(api);
        Map<String, Object> opsTree = rawTree(ops);
        assertTrue(ConfigSchema.missing(apiTree, false).isEmpty(), ConfigSchema.missing(apiTree, false).toString());
        assertTrue(ConfigSchema.missing(opsTree, true).isEmpty(), ConfigSchema.missing(opsTree, true).toString());
        assertFalse(apiTree.containsKey("agent"), "standalone API defaults must not carry Agent options");
        // 불완전한 원본은 누락 경로를 보고한다(배포 결함 검출)
        Map<String, Object> partial = new LinkedHashMap<String, Object>(opsTree);
        partial.remove("protect");
        assertEquals(Arrays.asList("protect"), ConfigSchema.missing(partial, true));
        Map<String, Object> noAgent = new LinkedHashMap<String, Object>(opsTree);
        noAgent.remove("agent");
        assertEquals(Arrays.asList("agent"), ConfigSchema.missing(noAgent, true));
        // 문서 사본은 API 원본과 바이트가 같다(문서 사본은 런타임 원본이 아님)
        assertTrue(Arrays.equals(api, Files.readAllBytes(Paths.get("doc", "config", "jpk-default.yml"))),
                "doc/config/jpk-default.yml must be a byte copy of api-default.yml");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> rawTree(byte[] yaml) {
        return (Map<String, Object>) Yaml.parse(yaml).root();
    }

    @Test
    void operationsDefaultsKeepTheWasLogStrengtheningAndAgentSection() {
        JpkConfig cli = JpkConfig.defaults(JpkConfig.Scope.CLI);
        JpkConfig agent = JpkConfig.defaults(JpkConfig.Scope.AGENT);
        JpkConfig api = JpkConfig.defaults();
        // CLI·Agent는 같은 원본(같은 값), 서로 다른 불변 스냅샷
        assertEquals(cli.tree(), agent.tree());
        assertNotSame(cli, agent);
        assertEquals("WAS_LOG", cli.value("policy.preset")); // 기존 Agent 기본의 WAS_LOG 강화 보존(Q01)
        assertEquals("DEFAULT", api.value("policy.preset")); // 독립 API 기본은 영향 없음
        assertEquals(Boolean.TRUE, cli.value("agent.enabled"));
        assertEquals(Boolean.FALSE, cli.value("agent.required"));
        assertEquals(Boolean.TRUE, cli.value("agent.hotReload"));
        assertEquals(500L, cli.value("agent.pollMillis"));
        assertEquals(Boolean.TRUE, cli.value("agent.accessLog"));
        assertNull(api.value("agent"));
        assertEquals(Policy.Preset.WAS_LOG, cli.policy().preset());
        try (PrivacyKit kit = PrivacyKit.builder(cli).build()) {
            // WAS_LOG 강화 유형(FILE_PATH 옵트인)이 운영 기본에서 실제로 적용된다
            assertTrue(kit.enabledTypes().contains(io.javaprivacykit.classification.PrivacyType.FILE_PATH));
        }
        try (PrivacyKit kit = PrivacyKit.builder(api).build()) {
            assertFalse(kit.enabledTypes().contains(io.javaprivacykit.classification.PrivacyType.FILE_PATH));
        }
    }

    @Test
    void agentSectionIsPartOfTheCommonSchema() {
        // Q02: 공통 스키마가 agent 영역을 받아들인다(독립 API는 값을 사용하지 않음)
        JpkConfig c = JpkConfig.parse("agent:\n  enabled: true\n  pollMillis: 1000\n");
        assertEquals(1000L, c.value("agent.pollMillis"));
        JpkConfig b = JpkConfig.defaults(JpkConfig.Scope.AGENT).override("agent:\n  hotReload: false\n");
        assertEquals(Boolean.FALSE, b.value("agent.hotReload"));
        assertEquals(Boolean.TRUE, b.value("agent.enabled")); // 누락은 상속
        assertEquals("agent.hotReload", b.changedPaths(null).get(0));
        // 알 수 없는 키·범위 밖·잘못된 타입은 거부
        for (String bad : new String[] {"agent:\n  enable: true\n", "agent:\n  pollMillis: 10\n",
                "agent:\n  required: maybe\n", "agent: true\n"}) {
            assertEquals(ErrorCode.INVALID_CONFIG,
                    assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(bad)).code(), bad);
        }
        assertFalse(ConfigSchema.search("hotReload").isEmpty());
        assertTrue(JpkConfig.jsonSchema().contains("\"agent\""));
    }

    @Test
    void idListRemovalMustTargetAnExistingEntry() {
        // Q04/CFG-20: 없는 id 삭제는 모든 id 목록에서 적용 전에 거부한다.
        String[] missing = {
            "patterns:\n  - id: NONEXISTENT\n    remove: true\n",
            "rules:\n  - id: NONEXISTENT\n    remove: true\n",
            "policy:\n  ruleOverrides:\n    - id: PHONE_MOBILE.pattern\n      remove: true\n",
            "keys:\n  decryption:\n    - id: old\n      remove: true\n",
        };
        for (String y : missing) {
            PrivacyKitException e = assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(y), y);
            assertEquals(ErrorCode.INVALID_CONFIG, e.code());
            assertTrue(e.getMessage().contains("REMOVE_MISSING"), e.getMessage());
        }
        // 실제로 있는 id 삭제는 정상(여러 층), 삭제 후 재추가 가능, 비활성화는 삭제와 구별된다
        JpkConfig added = JpkConfig.parse("patterns:\n  - id: MEMBER_NO\n    type: MEMBER_ID\n    pattern: 'M-[0-9]{8}'\n");
        JpkConfig disabled = added.override("patterns:\n  - id: MEMBER_NO\n    enabled: false\n");
        assertEquals(1, ((java.util.List<?>) disabled.value("patterns")).size());
        JpkConfig removed = disabled.override("patterns:\n  - id: MEMBER_NO\n    remove: true\n");
        assertTrue(((java.util.List<?>) removed.value("patterns")).isEmpty());
        assertThrows(PrivacyKitException.class, () -> removed.override("patterns:\n  - id: MEMBER_NO\n    remove: true\n"));
        JpkConfig again = removed.override("patterns:\n  - id: MEMBER_NO\n    type: MEMBER_ID\n    pattern: 'M-[0-9]{8}'\n");
        assertEquals(1, ((java.util.List<?>) again.value("patterns")).size());
        // 같은 층의 중복 id는 거부
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse("patterns:\n  - id: A1\n    type: MEMBER_ID\n"
                + "    pattern: 'x'\n  - id: A1\n    remove: true\n"));
    }
}
