package io.javaprivacykit.internal.admin;

import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.metadata.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 이관 파일 버전 호환성 회귀(FQA-26, CFG-07, MIG-03): 체크섬이 맞아도 현재보다 새롭거나 해석할 수 없는 제품·카탈로그 버전은
 * INVALID_CONFIG로 거부하고, 같은 버전(SAME)과 이전 버전(UPGRADE)은 허용하며 결과에 원본 버전과 판정을 보고한다.
 */
class ConfigTransferVersionTest {
    @TempDir
    Path dir;

    @SuppressWarnings("unchecked")
    private Path rewritten(String product, String catalog) throws Exception {
        JpkConfig base = JpkConfig.defaults(JpkConfig.Scope.CLI);
        byte[] exported = ConfigTransfer.export(base, ConfigTransfer.selection(null));
        Map<String, Object> manifest = (Map<String, Object>) Json.parse(new String(exported, StandardCharsets.UTF_8));
        manifest.remove("sha256");
        manifest.put("product", product);
        manifest.put("catalog", catalog);
        // 원본 제품 체크섬 규칙(sha256 제외 JSON의 SHA-256)으로 다시 서명해 체크섬 검사를 통과시킨다.
        String sum = Admin.hex(Admin.sha256(Json.write(manifest).getBytes(StandardCharsets.UTF_8)));
        Map<String, Object> out = new LinkedHashMap<String, Object>(manifest);
        out.put("sha256", sum);
        Path f = dir.resolve(product + "-" + catalog + ".json");
        Files.write(f, Json.write(out).getBytes(StandardCharsets.UTF_8));
        return f;
    }

    private Map<String, Object> prepare(Path f) {
        Map<String, Object> report = new LinkedHashMap<String, Object>();
        ConfigTransfer.prepare(f, JpkConfig.defaults(JpkConfig.Scope.CLI), ConfigTransfer.selection(null), false,
                ConfigTransfer.Conflict.ERROR, report);
        return report;
    }

    @Test
    void newerOrUnrecognizedVersionsAreRejectedAndOlderVersionsAreReported() throws Exception {
        String product = Version.current().product(), catalog = Version.current().catalog();
        Map<String, Object> same = prepare(rewritten(product, catalog));
        assertEquals("SAME", same.get("compatibility"));
        assertEquals(product, same.get("sourceProduct"));
        Map<String, Object> older = prepare(rewritten("0.0.1", "2020.1.1.1"));
        assertEquals("UPGRADE", older.get("compatibility"));
        for (String[] bad : new String[][] {{"999.0.0", catalog}, {product, "9999.1.1.1"}, {"abc", catalog}, {product, "x1"},
            {"0.1", "2026.11.28"}}) {
            boolean newer = !bad[0].equals("abc") && !bad[1].equals("x1") && !bad[0].equals("0.1");
            Path f = rewritten(bad[0], bad[1]);
            if (!newer) {
                // "0.1"은 0.1.0과 같은 숫자 구간이므로 카탈로그만 새로워 거부된다.
                assertThrows(PrivacyKitException.class, () -> prepare(f), bad[0] + "/" + bad[1]);
                continue;
            }
            PrivacyKitException e = assertThrows(PrivacyKitException.class, () -> prepare(f));
            assertEquals(ErrorCode.INVALID_CONFIG, e.code());
            assertTrue(e.getMessage().contains("newer"), e.getMessage());
        }
        assertFalse(prepare(rewritten(product + "-SNAPSHOT", catalog)).isEmpty());
    }
}
