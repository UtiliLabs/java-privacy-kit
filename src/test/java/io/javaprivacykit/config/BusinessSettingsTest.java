package io.javaprivacykit.config;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.config.JpkConfig.Section;
import io.javaprivacykit.detection.DetectOptions;
import io.javaprivacykit.detection.OffsetUnit;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.DetectionMode;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.protection.ProtectOptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Q14의 설정 수명주기와 같은 엔진에서의 사전·고정폭·프로파일 적용을 확인한다. */
class BusinessSettingsTest {
    @TempDir
    Path temp;

    private static final String DICTIONARY = "dictionaries:\n"
            + "  - id: SAMPLE_TERMS\n    type: SAMPLE_TOKEN\n    entries: [Demo-Code]\n    caseSensitive: true\n"
            + "  - id: SAMPLE_CONTEXT\n    type: SAMPLE_TOKEN\n    entries: [업무표식]\n    purpose: CONTEXT\n";

    @Test
    void replaceRequiresExistingEffectiveEntry() {
        String edit=DICTIONARY.replace("id: SAMPLE_TERMS","id: SAMPLE_TERMS\n    replace: true");
        assertThrows(PrivacyKitException.class,()->JpkConfig.parse(edit));
        JpkConfig original=JpkConfig.parse(DICTIONARY);
        JpkConfig changed=original.override(edit.replace("Demo-Code","Demo-Other"));
        assertEquals(changed.tree(),JpkConfig.parse(changed.toMinimalYaml()).tree());
        assertTrue(original.sectionYaml(Section.DICTIONARIES).contains("Demo-Code"));
        // 숫자 치환에 비숫자 패딩이 필요한 폭은 거부한다.
        String numeric=layout("UTF-8",7,4)+"        format: 'REPLACE:0000'\n";
        JpkConfig.parse(numeric);
        assertThrows(PrivacyKitException.class,()->JpkConfig.parse(numeric.replace("0000","00")));
    }

    @Test
    void dictionaryUsesSharedContextThresholdAndStableSettings() throws Exception {
        JpkConfig base = JpkConfig.parse(DICTIONARY);
        Path exported = temp.resolve("dictionary.yml");
        Files.write(exported, base.sectionYaml(Section.DICTIONARIES).getBytes(StandardCharsets.UTF_8));
        JpkConfig imported = JpkConfig.defaults().withSection(Section.DICTIONARIES, exported);
        JpkConfig disabled = imported.withEntry(Section.DICTIONARIES, patch("SAMPLE_TERMS", "enabled", false));
        try (PrivacyKit kit = PrivacyKit.builder(imported).build(); PrivacyKit disabledKit = PrivacyKit.builder(disabled).build();
                PrivacyKit standalone = PrivacyKit.create()) {
            assertTrue(kit.detect("업무표식 Demo-Code").findings().stream().anyMatch(f ->
                    f.ruleId().equals("DICTIONARY:SAMPLE_TERMS") && f.evidence().contains("DICTIONARY_CONTEXT")));
            assertTrue(kit.detect("업무표식 demo-code").findings().isEmpty()); // 대소문자를 구분한다.
            assertTrue(kit.detect("업무표식 XDemo-Code").findings().isEmpty()); // 토큰 중간은 제외한다.
            assertTrue(kit.detect("Demo-Code").findings().isEmpty()); // 문맥 없는 경계 일치만으로 보호하지 않는다.
            assertFalse(kit.protect("업무표식 Demo-Code").text().contains("Demo-Code"));
            assertTrue(disabledKit.detect("업무표식 Demo-Code").findings().isEmpty());
            assertTrue(standalone.detect("업무표식 Demo-Code").findings().isEmpty());
        }
        assertEquals(2, base.entries(Section.DICTIONARIES).size());
        assertEquals(1, imported.withoutEntry(Section.DICTIONARIES, "SAMPLE_TERMS").entries(Section.DICTIONARIES).size());
        assertTrue(imported.reset(Section.DICTIONARIES).entries(Section.DICTIONARIES).isEmpty());
        Map<String, Object> exact = patch("SAMPLE_TERMS", "matchMode", "EXACT");
        exact.put("caseSensitive", false);
        exact.put("entries", Arrays.asList("Ä-Code"));
        try (PrivacyKit kit = PrivacyKit.builder(base.withEntry(Section.DICTIONARIES, exact)).build()) {
            DetectOptions broad = DetectOptions.defaults().mode(DetectionMode.PROTECTION);
            assertTrue(kit.detect("ä-code").findings().isEmpty());
            assertEquals(1, kit.detect("ä-code", broad).findings().size());
            assertTrue(kit.detect("x ä-code", broad).findings().isEmpty());
        }
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(DICTIONARY
                + "  - id: SAMPLE_TERMS\n    type: SAMPLE_TOKEN\n    entries: [Duplicated]\n"));
    }

    @Test
    void layoutKeepsBytePositionsForKoreanCharsetsAndOtherCandidates() {
        String record = "R한글42";
        for (String charset : Arrays.asList("UTF-8", "MS949", "EUC-KR")) {
            Charset cs = Charset.forName(charset);
            int fieldWidth = "한글".getBytes(cs).length;
            try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse(layout(charset, fieldWidth + 3, fieldWidth))).build()) {
                ProtectionResult result = kit.protectRecordBytes(record.getBytes(cs), "SAMPLE_LAYOUT", null);
                assertEquals(fieldWidth + 3, result.text().getBytes(cs).length);
                assertTrue(result.text().startsWith("R") && result.text().endsWith("42"));
                assertFalse(result.text().contains("한글"));
                assertEquals("SAMPLE_LAYOUT", kit.selectLayout(record));
                assertEquals(OffsetUnit.UTF16, result.items().get(0).finding().offsetUnit());
                assertEquals(1, result.items().get(0).finding().start());
                assertEquals(3, result.items().get(0).finding().end());
                assertThrows(PrivacyKitException.class, () -> kit.protectRecord("R한글4", "SAMPLE_LAYOUT", null));
            }
        }
        String withPhone = "RDEMO phone=010-0000-1234";
        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse(layout("UTF-8", withPhone.length(), 4))).build()) {
            String safe = kit.protect(withPhone).text();
            assertEquals(withPhone.length(), safe.length());
            assertFalse(safe.contains("DEMO") || safe.contains("010-0000-1234"));
        }
    }

    @Test
    void layoutRejectsAmbiguityOverlapSplitAndInvalidEncoding() {
        String yaml = layout("UTF-8", 9, 6);
        int row = yaml.indexOf("  - id:");
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(yaml.replace("length: 6", "length: 10")));
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(yaml.replace("UTF-8", "UTF-16")));
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(yaml
                + "      - id: SECOND\n        start: 3\n        length: 1\n        type: MEMBER_ID\n"));
        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse(yaml + yaml.substring(row).replace("SAMPLE_LAYOUT", "SECOND_LAYOUT"))).build()) {
            assertThrows(PrivacyKitException.class, () -> kit.protect("R한글42"));
        }
        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse(yaml.replace("start: 2", "start: 3").replace("length: 6", "length: 5"))).build()) {
            assertThrows(PrivacyKitException.class, () -> kit.protect("R한글42"));
            byte[] invalid = new byte[] {'R', (byte) 0xC2, ' ', ' ', ' ', ' ', ' ', '4', '2'};
            assertThrows(PrivacyKitException.class, () -> kit.protectRecordBytes(invalid, "SAMPLE_LAYOUT", null));
        }
    }

    @Test
    void profileOrderRoundTripAndValidationAreIndependent() {
        String yaml = "profiles:\n  - id: SAMPLE_PARENT\n    extends: FINANCE\n    overrides:\n"
                + "      detection:\n        contextBefore: 80\n        contextAfter: 64\n"
                + "      protect:\n        recheck: false\n"
                + "  - id: SAMPLE_CHILD\n    extends: SAMPLE_PARENT\n    overrides:\n"
                + "      detection:\n        contextAfter: 13\n";
        JpkConfig configured = JpkConfig.parse(yaml).withProfile("SAMPLE_CHILD")
                .override("detection:\n  contextBefore: 24\n");
        assertEquals("FINANCE", configured.value("policy.preset"));
        assertEquals(24L, configured.value("detection.contextBefore")); // 명시적 기본값도 상속보다 우선한다.
        assertEquals(13L, configured.value("detection.contextAfter"));
        assertEquals(Boolean.FALSE, configured.value("protect.recheck"));
        assertEquals(24L, JpkConfig.parse(configured.toYaml()).value("detection.contextBefore"));
        // R08: toYaml·toMinimalYaml은 재현 YAML이다. 다시 읽으면 최종 설정 전체가 같고, 프로파일 적용 결과를 값으로 굳히지 않는다.
        JpkConfig reloaded = JpkConfig.parse(configured.toYaml());
        assertEquals(configured.tree(), reloaded.tree());
        assertEquals(configured.tree(), JpkConfig.parse(configured.toMinimalYaml()).tree());
        assertEquals("SAMPLE_CHILD", reloaded.value("activeProfile"));
        assertEquals(8L, reloaded.withProfile(null).value("detection.contextAfter")); // 선택 해제 시 상속 전 값으로 복귀
        assertFalse(configured.toYaml().contains("contextAfter: 13\n  contextBefore"), configured.toYaml());
        assertEquals(8L, configured.withProfile(null).value("detection.contextAfter"));
        assertEquals(8L, JpkConfig.defaults().value("detection.contextAfter"));
        assertTrue(configured.compareProfiles("SAMPLE_CHILD", "SAMPLE_PARENT").contains("detection.contextAfter"));
        assertEquals("SECRET", configured.cloneProfile("SECRET", "SAMPLE_CLONE").withProfile("SAMPLE_CLONE")
                .policy().preset().name());
        assertThrows(PrivacyKitException.class, () -> configured.withoutEntry(Section.PROFILES, "SAMPLE_PARENT"));
        assertThrows(PrivacyKitException.class, () -> configured.withProfile("SAMPLE_UNKNOWN"));
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(yaml.replace("extends: FINANCE", "extends: SAMPLE_CHILD")));
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(yaml.replace("contextBefore: 80", "disable: [RRN_KR]")));
        assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(yaml.replace("id: SAMPLE_CHILD", "id: STRICT")));
        try (PrivacyKit kit = PrivacyKit.builder(configured).policy(Policy.defaults()).build()) {
            assertEquals("DEFAULT", kit.policy().preset().name()); // Builder가 선택된 업무 설정에 우선한다.
            assertFalse(kit.protect("phone=010-0000-1234", ProtectOptions.defaults()).text().contains("010-0000-1234"));
        }
        assertNull(JpkConfig.defaults().value("activeProfile"));
    }

    /**
     * FQA-20 고정폭 padding 계약: '*', '#', ASCII 공백 1개를 4개 문자셋·BYTE/CODE_POINT·MASK/REDACT에서 허용하고
     * 폭·앞뒤 정상 영역·COMPLETE를 유지한다. 보호 결과의 재보호와 padding·공백뿐인 빈 필드도 COMPLETE다(REDACT padding을 원문으로 오판하지 않음).
     */
    @Test
    void layoutPaddingAllowsAsciiSpaceAndRedactKeepsWidth() {
        for (String charset : Arrays.asList("UTF-8", "MS949", "EUC-KR", "US-ASCII")) {
            Charset cs = Charset.forName(charset);
            String value = charset.equals("US-ASCII") ? "AB" : "한글";
            String record = "R" + value + "42";
            for (String unit : Arrays.asList("BYTE", "CODE_POINT")) {
                boolean bytes = unit.equals("BYTE");
                int width = bytes ? value.getBytes(cs).length : value.length();
                for (String action : Arrays.asList("MASK", "REDACT")) {
                    for (String padding : Arrays.asList("*", "#", " ")) {
                        String yaml = layout(charset, width + 3, width).replace("offsetUnit: BYTE", "offsetUnit: " + unit)
                                + "        action: " + action + "\n        padding: '" + padding + "'\n";
                        String id = charset + "/" + unit + "/" + action + "/'" + padding + "'";
                        try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse(yaml)).build()) {
                            ProtectionResult result = bytes ? kit.protectRecordBytes(record.getBytes(cs), "SAMPLE_LAYOUT", null)
                                    : kit.protectRecord(record, "SAMPLE_LAYOUT", null);
                            String out = result.text();
                            assertEquals(io.javaprivacykit.detection.Completeness.COMPLETE, result.completeness(), id + " " + out);
                            assertTrue(out.startsWith("R") && out.endsWith("42") && !out.contains(value.substring(0, 1)), id + " " + out);
                            assertEquals(bytes ? record.getBytes(cs).length : record.length(), bytes ? out.getBytes(cs).length : out.length(), id);
                            if (action.equals("REDACT")) {
                                // 폭을 넘는 [REDACTED]는 padding만 남는다.
                                assertEquals("R" + new String(new char[bytes ? width : value.length()]).replace("\0", padding) + "42", out, id);
                            }
                            ProtectionResult again = bytes ? kit.protectRecordBytes(out.getBytes(cs), "SAMPLE_LAYOUT", null)
                                    : kit.protectRecord(out, "SAMPLE_LAYOUT", null);
                            assertEquals(io.javaprivacykit.detection.Completeness.COMPLETE, again.completeness(), id + " again " + again.text());
                        }
                    }
                }
            }
        }
        for (String padding : Arrays.asList(" ", "*")) {
            String yaml = layout("UTF-8", 7, 4) + "        action: REDACT\n        padding: '" + padding + "'\n";
            try (PrivacyKit kit = PrivacyKit.builder(JpkConfig.parse(yaml)).build()) {
                for (String empty : Arrays.asList("R    42", "R****42")) {
                    assertEquals(io.javaprivacykit.detection.Completeness.COMPLETE, kit.protectRecord(empty, "SAMPLE_LAYOUT", null).completeness(), empty);
                }
            }
        }
        for (String rejected : Arrays.asList("-", "x", "  ", "●")) {
            assertThrows(PrivacyKitException.class, () -> JpkConfig.parse(layout("UTF-8", 5, 2) + "        padding: '" + rejected + "'\n"), rejected);
        }
    }

    private static String layout(String charset, int recordLength, int fieldLength) {
        return "layouts:\n  - id: SAMPLE_LAYOUT\n    offsetUnit: BYTE\n    charset: " + charset
                + "\n    recordLength: " + recordLength + "\n    selector:\n      prefix: R\n    fields:\n"
                + "      - id: VALUE\n        start: 2\n        length: " + fieldLength + "\n        type: MEMBER_ID\n";
    }

    private static Map<String, Object> patch(String id, String key, Object value) {
        Map<String, Object> entry = new LinkedHashMap<String, Object>(Collections.<String, Object>singletonMap("id", id));
        entry.put(key, value);
        return entry;
    }
}
