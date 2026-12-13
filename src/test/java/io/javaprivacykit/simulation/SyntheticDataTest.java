package io.javaprivacykit.simulation;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.cli.JpkCli;
import io.javaprivacykit.detection.Finding;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 합성 데이터 생성기 검증(EXT-19, QA-01): 재현성, 정상 값 탐지, 비정상·오탐 유사 값 미탐지, API·CLI 동일 결과.
 */
class SyntheticDataTest {

    private static boolean found(PrivacyKit kit, String text, PrivacyType t) {
        for (Finding f : kit.detect(text).findings()) {
            if (f.type() == t) {
                return true;
            }
        }
        return false;
    }

    @Test
    void sameSeedSameOutput() {
        assertEquals(SyntheticData.seed(7).text(50), SyntheticData.seed(7).text(50));
        assertNotEquals(SyntheticData.seed(7).text(50), SyntheticData.seed(8).text(50));
        assertEquals(SyntheticData.seed(3).jsonLines(5), SyntheticData.seed(3).jsonLines(5));
    }

    @Test
    void validValuesAreDetectedAsTheirType() {
        List<String> missed = new ArrayList<String>();
        try (PrivacyKit kit = PrivacyKit.create()) {
            SyntheticData g = SyntheticData.seed(20261127L);
            for (PrivacyType t : SyntheticData.supportedTypes()) {
                for (int i = 0; i < 20; i++) {
                    String s = g.sentence(t, SyntheticData.Kind.VALID);
                    if (!found(kit, s, t)) {
                        missed.add(t.id() + "#" + i);
                    }
                }
            }
        }
        assertTrue(missed.isEmpty(), "valid synthetic values not detected: " + missed);
    }

    @Test
    void invalidAndLookAlikeValuesAreNotReported() {
        PrivacyType[] checked = {PrivacyType.RRN_KR, PrivacyType.CARD_PAN, PrivacyType.BUSINESS_REG_KR};
        try (PrivacyKit kit = PrivacyKit.create()) {
            SyntheticData g = SyntheticData.seed(11);
            for (PrivacyType t : checked) {
                for (int i = 0; i < 30; i++) {
                    String v = g.value(t, SyntheticData.Kind.INVALID);
                    assertFalse(found(kit, "값 " + v + " 끝", t), t + " invalid value detected #" + i);
                }
            }
            for (int i = 0; i < 50; i++) {
                String s = g.sentence(PrivacyType.RRN_KR, SyntheticData.Kind.NEGATIVE);
                for (Finding f : kit.detect(s).findings()) {
                    String id = f.type().id();
                    assertFalse(id.equals("RRN_KR") || id.equals("CARD_PAN") || id.equals("PHONE_MOBILE")
                            || id.equals("BANK_ACCOUNT"), "look-alike reported as " + id + " #" + i);
                }
            }
        }
    }

    @Test
    void cliMatchesApi() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int code = JpkCli.run(new String[] {"test", "generate", "--seed", "42", "--count", "5"},
                new ByteArrayInputStream(new byte[0]), out, new ByteArrayOutputStream());
        assertEquals(0, code);
        assertEquals(SyntheticData.seed(42).text(5), new String(out.toByteArray(), StandardCharsets.UTF_8));
        // 값 단위 출력은 문서화된 --as jsonl(줄마다 JSON 문자열 하나)로 받는다. text·jsonl 외 값은 rc2다(M55).
        ByteArrayOutputStream o2 = new ByteArrayOutputStream();
        assertEquals(0, JpkCli.run(new String[] {"test", "gen", "-t", "CARD_PAN", "--kind", "INVALID", "--as", "jsonl", "--count", "3"},
                new ByteArrayInputStream(new byte[0]), o2, new ByteArrayOutputStream()));
        String expected = "";
        SyntheticData g = SyntheticData.seed(1);
        for (int i = 0; i < 3; i++) {
            expected += io.javaprivacykit.internal.json.Json.write(g.value(PrivacyType.CARD_PAN, SyntheticData.Kind.INVALID)) + "\n";
        }
        assertEquals(expected, new String(o2.toByteArray(), StandardCharsets.UTF_8));
    }
}
