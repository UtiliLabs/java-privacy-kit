package io.javaprivacykit.internal.agent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 읽거나 검증하지 못한 설정의 필수 보호 선언 판정(C02). 설정 로딩이 실패해도 필수 선언을 놓쳐 일반 모드로 약화되지 않아야
 * 하며, 다른 영역의 required 키나 주석은 필수 선언으로 보지 않는다.
 */
class RequiredDeclarationTest {

    @TempDir
    Path dir;

    private boolean declares(String yaml) throws Exception {
        Path file = dir.resolve("c" + System.nanoTime() + ".yml");
        Files.write(file, yaml.getBytes(StandardCharsets.UTF_8));
        return AgentRuntime.declaresRequired(file);
    }

    @Test
    void blockAndFlowDeclarationsAreRecognized() throws Exception {
        assertTrue(declares("agent:\n  required: true\n  pollMillis: [broken\n"));
        assertTrue(declares("agent:\n  enabled: true\n  required: 'true'\n"));
        assertTrue(declares("agent: {required: true}\n"));
        assertTrue(declares("agent: {enabled: true, required: true, stdio: false}\n"));
        assertTrue(declares("# comment\r\nagent:\r\n  required: true\r\n"));
    }

    @Test
    void quotedEscapedIndentedAndBomDeclarationsSurviveInvalidYaml() throws Exception {
        assertTrue(declares("\"agent\":\n  \"required\": true\n  pollMillis: [broken\n"));
        assertTrue(declares("\uFEFFagent:\n  required: true\n  pollMillis: [broken\n"));
        assertTrue(declares("  agent:\n    required: true\n    pollMillis: [broken\n"));
        assertTrue(declares("\"ag\\u0065nt\":\n  \"requ\\u0069red\": true\n  pollMillis: [broken\n"));
        assertTrue(declares("'agent': {'required': true, stdio: false}\n"));
        assertTrue(declares("agent: {enabled: true, required: true\n"));
        assertFalse(declares("agent: {note: 'ignore, required: true', required: false}\n"));
        assertFalse(declares("agent:\n  required: false\n  invalid: [broken\n# required: true\n"));
        assertFalse(declares("agent:\n  required: trueish\n  invalid: [broken\n"));
        assertFalse(declares("other:\n  required: true\nagent:\n  required: false\n  invalid: [broken\n"));
        assertFalse(declares("agent:\n  note: |\n    required: true\n  invalid: [broken\n"));
    }

    @Test
    void otherSectionsCommentsAndFalseAreNotRequired() throws Exception {
        assertFalse(declares("agent:\n  required: false\n"));
        assertFalse(declares("agent:\n  # required: true\n"));
        assertFalse(declares("profiles:\n  - id: X\n    required: true\n"));
        assertFalse(declares("agent: {required: false}\n"));
        assertFalse(AgentRuntime.declaresRequired(dir.resolve("missing.yml")));
    }
}
