package io.javaprivacykit.config;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.Policy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * 설정 계약 회귀(QA31): 미등록 사용자 유형 참조 거부(M53), 강제 규칙 메타데이터(M96), 키 파일 상대 경로 기준(M98),
 * 목록 원소의 유효값 출처(M99), 비밀 파일 상위 symlink 거부(M100), 짝 없는 surrogate 거부(M57)를 공개 API로 확인한다.
 */
class ConfigContractRegressionTest {

    private static ErrorCode code(Runnable r) {
        return assertThrows(PrivacyKitException.class, r::run).code();
    }

    @Test
    void undefinedCustomTypeReferencesAreRejected() {
        // M53: 정의되지 않은 사용자 유형의 포맷·액션 참조는 설정 오류이며 인스턴스를 만들지 않는다.
        assertEquals(ErrorCode.INVALID_CONFIG, code(() -> PrivacyKit.builder(
                JpkConfig.parse("policy:\n  formats:\n    QA_UNDEFINED_TYPE: ALL\n")).build()));
        assertEquals(ErrorCode.INVALID_CONFIG, code(() -> PrivacyKit.builder(
                JpkConfig.parse("policy:\n  actions:\n    QA_UNDEFINED_TYPE: REDACT\n")).build()));
        // 규칙으로 등록한 사용자 유형은 포맷 참조와 탐지 ON/OFF가 정상 동작한다.
        String registered = "rules:\n  - id: QA_REF\n    type: QA_REF_TYPE\n    pattern: 'REF-([0-9]{6})'\n    targetGroup: '1'\n"
                + "    action: MASK\n    format: ALL\npolicy:\n  formats:\n    QA_REF_TYPE: ALL\n";
        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse(registered)).build()) {
            assertEquals("ref REF-******", kit.protect("ref REF-123456").text());
        }
    }

    @Test
    void forcedRuleMetadataIsAcceptedFromYamlAndBuilder() {
        // M96: 강제 규칙의 name·description·group을 YAML과 Builder에서 관리한다.
        String yaml = "rules:\n  - id: QA_META\n    name: QA meta rule\n    description: synthetic metadata rule\n    group: QA_GROUP\n"
                + "    type: CUSTOMER_ID\n    pattern: 'qa=([0-9]{6})'\n    targetGroup: '1'\n    action: MASK\n    format: ALL\n";
        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse(yaml)).build()) {
            assertEquals("qa=******", kit.protect("qa=123456").text());
            ForcedRule rule = kit.rules().get("QA_META");
            assertEquals("QA meta rule", rule.name());
            assertEquals("synthetic metadata rule", rule.description());
            assertEquals("QA_GROUP", rule.group());
        }
    }

    @Test
    void keyFilesResolveAgainstTheDeclaringYamlDirectory(@TempDir Path dir) throws Exception {
        // M98: 같은 이름의 키 파일이라도 각 YAML 디렉터리 기준으로 읽는다(뒤 파일이 앞 파일의 키 경로를 바꾸지 않음).
        Path a = Files.createDirectories(dir.resolve("a"));
        Path b = Files.createDirectories(dir.resolve("b"));
        byte[] keyA = new byte[32];
        byte[] keyB = new byte[32];
        Arrays.fill(keyA, (byte) 1);
        Arrays.fill(keyB, (byte) 2);
        // 키 파일은 운영과 같이 소유자 전용 권한으로 만든다(비공개 파일 검사 대상).
        io.javaprivacykit.internal.store.Home.writeNew(a.resolve("key.bin"), keyA);
        io.javaprivacykit.internal.store.Home.writeNew(b.resolve("key.bin"), keyB);
        Files.write(a.resolve("common.yml"), "keys:\n  hmac:\n    id: qa-a\n    file: key.bin\n".getBytes(StandardCharsets.UTF_8));
        Files.write(b.resolve("app.yml"), "keys:\n  encryption:\n    id: qa-b\n    file: key.bin\n".getBytes(StandardCharsets.UTF_8));
        String alone;
        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.load(a.resolve("common.yml"))).build()) {
            alone = kit.hmac(PrivacyType.EMAIL, "qa.sample@example.invalid");
        }
        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.load(a.resolve("common.yml"), b.resolve("app.yml"))).build()) {
            assertEquals(alone, kit.hmac(PrivacyType.EMAIL, "qa.sample@example.invalid"));
            String envelope = kit.encrypt("qa-value");
            assertEquals("qa-value", kit.decrypt(envelope));
        }
        // 암호화 키는 B 디렉터리의 키를 쓴다: A 키만으로 만든 인스턴스는 B 봉투를 복호화할 수 없다.
        try (PrivacyKit onlyB = PrivacyKit.builder(JpkConfig.load(b.resolve("app.yml"))).build();
             PrivacyKit both = PrivacyKit.builder(JpkConfig.load(a.resolve("common.yml"), b.resolve("app.yml"))).build()) {
            assertEquals("qa-value", onlyB.decrypt(both.encrypt("qa-value")));
        }
    }

    @Test
    void listElementOriginsNameTheDeclaringFile(@TempDir Path dir) throws Exception {
        // M99: 목록 원소의 유효값 출처는 기본값이 아니라 그 값을 선언한 파일이다.
        Path base = dir.resolve("base.yml");
        Path overlay = dir.resolve("overlay.yml");
        Files.write(base, ("patterns:\n  - id: QA_ONE\n    type: CUSTOMER_ID\n    pattern: 'ONE-[0-9]{4}'\n"
                + "  - id: QA_TWO\n    type: CUSTOMER_ID\n    pattern: 'TWO-[0-9]{4}'\n").getBytes(StandardCharsets.UTF_8));
        Files.write(overlay, "patterns:\n  - id: QA_TWO\n    score: 90\n".getBytes(StandardCharsets.UTF_8));
        JpkConfig cfg = JpkConfig.load(base, overlay);
        assertNotEquals("default", cfg.origin("patterns[0].pattern"));
        assertTrue(cfg.origin("patterns[0].pattern").contains("base.yml"), cfg.origin("patterns[0].pattern"));
        assertTrue(cfg.origin("patterns[1].pattern").contains("base.yml"), cfg.origin("patterns[1].pattern"));
        assertTrue(cfg.origin("patterns[1].score").contains("overlay.yml"), cfg.origin("patterns[1].score"));
    }

    @Test
    void secretFilesBehindDirectorySymlinksAreRejected(@TempDir Path dir) throws Exception {
        // M100: 키 파일 자체뿐 아니라 상위 디렉터리 symlink를 통과하는 경로도 거부한다(POSIX symlink를 만들 수 있는 환경).
        Path real = Files.createDirectories(dir.resolve("real"));
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 5);
        Files.write(real.resolve("key.bin"), key);
        Path link = dir.resolve("link");
        try {
            Files.createSymbolicLink(link, real);
        } catch (UnsupportedOperationException | java.io.IOException | SecurityException e) {
            assumeTrue(false, "symbolic links are not available: " + e);
        }
        Files.write(dir.resolve("app.yml"), "keys:\n  hmac:\n    id: qa-k\n    file: link/key.bin\n".getBytes(StandardCharsets.UTF_8));
        assertEquals(ErrorCode.IO_FAILED, code(() -> PrivacyKit.builder(JpkConfig.load(dir.resolve("app.yml"))).build()));
    }

    @Test
    void loneSurrogatesAreRejectedInFormats() {
        // M57: 가림 문자·치환값에 짝 없는 surrogate를 허용하지 않는다(설정과 직접 API 모두).
        assertEquals(ErrorCode.INVALID_CONFIG, code(() -> Policy.builder().format(PrivacyType.EMAIL, "CHAR:\uD800").build()));
        assertEquals(ErrorCode.INVALID_CONFIG, code(() -> Policy.builder().format(PrivacyType.EMAIL, "CHAR:\uDC00").build()));
        assertEquals(ErrorCode.INVALID_CONFIG, code(() -> PrivacyKit.builder(
                JpkConfig.parse("policy:\n  formats:\n    EMAIL: \"CHAR:\\uD800\"\n")).build()));
        try (PrivacyKit kit = PrivacyKit.create()) {
            ErrorCode direct = code(() -> kit.mask(PrivacyType.EMAIL, "qa.sample@example.invalid", "CHAR:\uD800"));
            assertTrue(direct == ErrorCode.INVALID_CONFIG || direct == ErrorCode.INVALID_ARGUMENT, direct.name());
        }
    }
}
