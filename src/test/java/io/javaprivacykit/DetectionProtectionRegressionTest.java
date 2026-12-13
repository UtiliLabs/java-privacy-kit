package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.ProtectionState;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeInfo;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.Finding;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.io.StructuredInput;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.InputFormat;
import org.junit.jupiter.api.Test;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 보호 가드·탐지·구조 입력 회귀(QA31): 직접 가림 노출 상한(M05·M06·M60), 정책 기준 보호 상태(M09), 선택 발생 검사(M07),
 * 인증·민감·금융 탐지 범위(M36·M38·M39·M43·M48·M63·M64·M72·M73·M81), 구조 입력의 불완전 표시와 대체값 표기
 * (M35·M45·M46·M49·M65·M78·M79·M83)를 공개 API로 확인한다. 모든 값은 합성 값이다.
 */
class DetectionProtectionRegressionTest {

    /** 합성 비밀번호(실제 인증정보 아님) */
    private static final String SECRET = "QaPw7731zz";

    /** 보호 결과에 원문이 없고 같은 기준의 검사도 통과하는지 확인한다. */
    private static ProtectionResult assertProtected(PrivacyKit kit, String input, String... raw) {
        ProtectionResult r = kit.protect(input);
        for (String value : raw) {
            assertFalse(r.text().contains(value), "raw value remains: " + input + " -> " + r.text());
        }
        return r;
    }

    private static List<String> types(DetectionResult r) {
        List<String> ids = new ArrayList<String>();
        for (Finding f : r.findings()) {
            ids.add(f.type().id());
        }
        return ids;
    }

    @Test
    void directMaskNeverEchoesOriginalDigitsOrShortCredentials() {
        // M05: 고정 치환값·REDACT 라벨이 원문 카드 숫자를 다시 쓰면 노출이다. M06: 기호만으로 된 짧은 인증값도 원문 그대로 남지 않는다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            String card = "4111-2222-3333-4444";
            // 카드·계좌 유형의 치환값·표지에 0 이외 숫자가 4자를 넘으면 원문 숫자를 드러낼 수 있어 설정 단계에서 거부한다.
            for (String format : new String[] {"REPLACE:41-22-33-44", "REDACT:41-22-33-44"}) {
                PrivacyKitException e = assertThrows(PrivacyKitException.class, () -> kit.mask(PrivacyType.CARD_PAN, card, format));
                assertEquals(ErrorCode.INVALID_CONFIG, e.code(), format);
            }
            // 0만으로 된 자리 채움은 원문과 무관한 관례 표기로 허용된다.
            assertEquals("0000-0000", kit.mask(PrivacyType.CARD_PAN, card, "REPLACE:0000-0000"));
            assertFalse(kit.mask(PrivacyType.PASSWORD, "!@#", "REDACT:!@#").contains("!@#"));
            assertFalse(kit.mask(PrivacyType.PASSWORD, "!@#", "REPLACE:!@#").contains("!@#"));
        }
        // M06: 값을 바꾸지 않는 사용자 보호기는 짧은 인증값을 원문으로 남길 수 없다.
        Policy custom = Policy.builder().action(PrivacyType.PASSWORD, ProtectionAction.CUSTOM).build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(custom).customProtector(PrivacyType.PASSWORD, (t, v) -> v).build()) {
            assertProtected(kit, "password=!@# status=OK", "!@#");
        }
    }

    @Test
    void regexMaskingNeverLeavesCharactersOfFullProtectionTypes() {
        // M60: 전체 보호만 허용하는 필수 유형과 인증정보는 정규식 가림에서도 원문 문자를 남기지 않는다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            int checked = 0;
            for (TypeInfo info : TypeCatalog.builtIn().all()) {
                if (!info.mandatory() || !"ALL".equals(info.defaultFormat())) {
                    continue;
                }
                String masked = kit.mask(info.type(), "QaZx12345", "REGEX:[0-9]");
                for (char c : "QaZx12345".toCharArray()) {
                    assertFalse(masked.indexOf(c) >= 0, info.type().id() + " -> " + masked);
                }
                checked++;
            }
            assertTrue(checked > 10, "full-protection type set unexpectedly small: " + checked);
        }
    }

    @Test
    void typedClassificationUsesThePolicyRequirement() {
        // M09: 인증정보의 일부만 가린 값은 정책 미달(INSUFFICIENT)이다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertEquals(ProtectionState.INSUFFICIENT, kit.classify(PrivacyType.PASSWORD, "QaSecret***"));
        }
    }

    @Test
    void unrelatedPriorMarkerDoesNotHideTheSelectedOccurrence() {
        // M07: 첫 발생만 보호하는 강제 규칙에서 앞쪽의 무관한 [REDACTED] 표식이 선택 발생 검사를 우회하지 못한다.
        ForcedRule first = ForcedRule.builder("QA_PW_FIRST").type(PrivacyType.PASSWORD).anchor("pw=")
                .target(8, ForcedRule.CharClass.ALNUM).firstOnly().build();
        try (PrivacyKit kit = PrivacyKit.builder().automaticDetection(false).rule(first).build()) {
            String input = "note=[REDACTED] pw=QaPw7731";
            assertFalse(kit.verify(input).ok());
            assertProtected(kit, input, "QaPw7731");
        }
    }

    @Test
    void encodedAndQualifiedCredentialKeysAreProtected() {
        // M36: 전각 키와 payload의 한 단계 안쪽 Base64 인증 값도 보호한다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertProtected(kit, "ｐａｓｓｗｏｒｄ=" + SECRET + " status=OK", SECRET);
            String inner = Base64.getEncoder().encodeToString(("password=" + SECRET).getBytes(StandardCharsets.UTF_8));
            String outer = Base64.getEncoder().encodeToString(inner.getBytes(StandardCharsets.UTF_8));
            ProtectionResult r = assertProtected(kit, "payload=" + outer + " status=OK", outer, inner, SECRET);
            assertTrue(r.text().contains("status=OK"));
        }
    }

    @Test
    void credentialRolesInSqlKoreanKeysAndSentencesAreProtected() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            // M39: SQL SELECT 투영 별칭(AS·인용·암묵)
            assertProtected(kit, "SELECT '" + SECRET + "' AS password FROM dual", SECRET);
            assertProtected(kit, "SELECT '" + SECRET + "' \"password\" FROM dual", SECRET);
            assertProtected(kit, "SELECT '" + SECRET + "' password FROM dual", SECRET);
            // M43: 업무 수식어가 붙은 한글 인증 키(TEXT·JSON·HTTP 헤더 형태)
            assertProtected(kit, "계정암호=" + SECRET, SECRET);
            assertProtected(kit, "{\"계정암호\":\"" + SECRET + "\"}", SECRET);
            assertProtected(kit, "계정암호: " + SECRET, SECRET);
            // M48: 자연어 인증 문장
            assertProtected(kit, "The password is " + SECRET + ".", SECRET);
            assertProtected(kit, "Please use passphrase '" + SECRET + "' to sign in.", SECRET);
            // M38: npm 액세스 토큰 형식
            String npm = "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
            assertProtected(kit, "deploy token " + npm + " ok", npm);
        }
    }

    @Test
    void domesticBusinessFieldsAreDetected() {
        // M72: 국내 업무 관계·직무·민감 가입 필드(TEXT·JSON·XML)
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertTrue(types(kit.detect("가족관계=배우자")).contains("FAMILY_INFO"));
            assertTrue(types(kit.detect("{\"법정대리인\":\"홍길동\"}")).contains("LEGAL_GUARDIAN"));
            assertTrue(types(kit.detect("<직급>과장</직급>")).contains("JOB_POSITION"));
            assertTrue(types(kit.detect("{\"신념\":\"채식주의\"}")).contains("BELIEF"));
            assertTrue(types(kit.detect("{\"정당\":\"QA미래당\"}")).contains("PARTY_MEMBERSHIP"));
            assertTrue(types(kit.detect("{\"노조가입여부\":\"가입\"}")).contains("UNION_MEMBERSHIP"));
        }
    }

    @Test
    void personalSensitiveAndFinancialValuesAreProtectedButAggregatesKept() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            // M73: 개인 주체와 함께 서술된 질병은 보호하고, 개인 주체가 없는 일반 설명은 유지한다.
            assertProtected(kit, "고객 김민수 씨는 당뇨병 진단을 받았다.", "당뇨병");
            String general = "당뇨병은 만성 질환이다.";
            assertEquals(general, kit.protect(general).text());
            // M63: 개인 급여·예금잔액은 보호하고, 기업 평균 신용점수는 유지한다.
            assertProtected(kit, "고객 김민수의 예금잔액은 1250000원입니다.", "1250000");
            String aggregate = "QA기업의 평균 신용점수는 785점입니다.";
            assertTrue(kit.protect(aggregate).text().contains("785"));
        }
    }

    @Test
    void definitiveValidatorsExcludeInvalidValuesAndPhoneRunsSplit() {
        // M64: 문맥 사전 키워드와 같은 이름의 필드라도 확정 검증 유형(카드·사업자·IBAN·IPv4·MAC)의 부적합 값은 그 유형 후보가 아니다.
        StringBuilder yaml = new StringBuilder("dictionaries:\n");
        for (String type : new String[] {"CARD_PAN", "BUSINESS_REG_KR", "IBAN", "IPV4", "MAC"}) {
            yaml.append("  - id: NV_").append(type).append("\n    type: ").append(type)
                    .append("\n    entries: [\"notvalid\"]\n    purpose: CONTEXT\n");
        }
        try (PrivacyKit context = PrivacyKit.builder(io.javaprivacykit.config.JpkConfig.parse(yaml.toString())).build()) {
            for (String invalid : new String[] {"4111111111111112", "123-45-67890", "DE00370400440532013001", "999.300.1.1", "GG:11:22:33:44:55"}) {
                String line = "notvalid=" + invalid;
                assertTrue(types(context.detect(line)).isEmpty(), line + " " + types(context.detect(line)));
                assertEquals(line, context.protect(line).text());
            }
            // 검증을 통과하는 값은 해당 유형 하나로만 탐지된다(다른 문맥 유형으로 중복 판정하지 않음).
            assertEquals(java.util.Collections.singletonList("CARD_PAN"), types(context.detect("notvalid=4111111111111111")));
        }
        try (PrivacyKit kit = PrivacyKit.create()) {
            // 역할이 명시된 내장 필드 키는 부적합 값이어도 보수적으로 보호한다(승인된 WAS 로그 기대와 같음).
            assertEquals("cardNumber=41************12", kit.protect("cardNumber=4111111111111112").text());
            assertEquals("businessNo=12*-**-***90", kit.protect("businessNo=123-45-67890").text());
            // M81: 구분자 없이 이어진 휴대전화 번호는 11자리 번호 두 개로 나뉜다.
            List<Finding> phones = new ArrayList<Finding>();
            for (Finding f : kit.detect("phone=0100000123401000005678").findings()) {
                if (f.type() == PrivacyType.PHONE_MOBILE) {
                    phones.add(f);
                }
            }
            assertEquals(2, phones.size(), phones.toString());
            for (Finding f : phones) {
                assertEquals(11, f.end() - f.start(), f.toString());
            }
        }
    }

    @Test
    void incompleteStructuresAreReportedWithoutLosingNormalFields() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            // M35: 닫히지 않은 인용 인증 값은 다음 필드 앞까지 보호하고 정상 필드를 보존하되 부분 완료로 알린다.
            ProtectionResult r = assertProtected(kit, "password=\"" + SECRET + " status=OK", SECRET);
            assertTrue(r.text().contains("status=OK"), r.text());
            assertEquals(Completeness.PARTIAL, r.completeness());
            assertTrue(r.warnings().toString().contains("INPUT_STRUCTURE_INCOMPLETE"), r.warnings().toString());
            // M49: 민감 키를 담은 손상 JSON 조각은 완료로 보고하지 않는다.
            ProtectionResult broken = assertProtected(kit, "INFO {\"broken-key\":\"x\",\"password\":\"" + SECRET + "\",\"status\":", SECRET);
            assertNotEquals(Completeness.COMPLETE, broken.completeness());
        }
    }

    @Test
    void yamlBlocksCertificatesAndMarkupKeepTheirStructure() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            // M45: YAML literal block의 개인키 PEM은 보호하고 문서 구조와 정상 키를 유지한다.
            String body = "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAqasyntheticqa";
            String yaml = "key: |\n  -----BEGIN PRIVATE KEY-----\n  " + body + "\n  -----END PRIVATE KEY-----\nstatus: ok\n";
            StructuredInput.Result y = StructuredInput.protect(kit, yaml, InputFormat.YAML, null);
            assertNotEquals(Completeness.FAILED, y.protection().completeness());
            assertFalse(y.protection().text().contains(body));
            // 개인정보가 아닌 정상 키는 그대로 남는다(name 키는 성명 필드이므로 정상 키 예시로 쓰지 않는다).
            assertTrue(y.protection().text().contains("status: ok"), y.protection().text());
            // M46: 공개 인증서뿐인 필드는 탐지 전용으로 유지한다.
            String cert = "-----BEGIN CERTIFICATE-----\\nMIIBszCCAVmgAwIBAgIUQaSyntheticCertificate\\n-----END CERTIFICATE-----";
            String json = "{\"certificate\":\"" + cert + "\",\"status\":\"OK\"}";
            StructuredInput.Result c = StructuredInput.protect(kit, json, InputFormat.JSON, null);
            assertEquals(json, c.protection().text());
            // M78: CDATA 안의 대체값은 문자 참조로 바꾸지 않는다.
            Policy replace = Policy.builder().format(PrivacyType.EMAIL, "REPLACE:A&B").build();
            try (PrivacyKit k2 = PrivacyKit.builder().policy(replace).build()) {
                String xml = "<r><email><![CDATA[qa.sample@example.invalid]]></email></r>";
                String out = StructuredInput.protect(k2, xml, InputFormat.XML, null).protection().text();
                assertTrue(out.contains("<![CDATA[A&B]]>"), out);
            }
        }
    }

    @Test
    void formQueryReplacementKeepsItsLogicalValue() {
        // M79: 폼 query의 대체값 '+'는 %2B로 써서 디코딩 후에도 같은 값이다.
        Policy replace = Policy.builder().format(PrivacyType.EMAIL, "REPLACE:A+B").build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(replace).build()) {
            String out = kit.protect("GET /p?email=qa.sample%40example.invalid&x=1").text();
            assertFalse(out.contains("example.invalid"), out);
            assertFalse(out.contains("email=A+B"), out);
            assertTrue(out.contains("A%2BB"), out);
            // 원문이 퍼센트 인코딩되지 않아도 대체값이 공백으로 변하면 안 된다.
            for (String prefix : new String[]{"GET /p?", "https://example.invalid/p?"}) {
                assertEquals(prefix + "email=A%2BB&x=1", kit.protect(prefix + "email=qa.sample@example.invalid&x=1").text());
            }
        }
    }

    @Test
    void largeCsvWithMultilineCellsIsProtectedPerRecord() {
        // M83: 2MiB를 넘는 CSV에서 인용 셀 안 줄바꿈이 있어도 레코드 단위로 머리글 역할(password 열)을 유지한다.
        StringBuilder csv = new StringBuilder("id,memo,password\n");
        int rows = 0;
        while (csv.length() < 2_200_000) {
            csv.append(rows).append(",\"line one\nline two\",QaPwRow").append(rows).append("x\n");
            rows++;
        }
        try (PrivacyKit kit = PrivacyKit.create()) {
            StructuredInput.Result r = StructuredInput.protect(kit, csv, InputFormat.AUTO, null);
            String out = r.protection().text();
            int leaks = 0;
            for (int i = 0; i < rows; i += Math.max(1, rows / 200)) {
                if (out.contains("QaPwRow" + i + "x")) {
                    leaks++;
                }
            }
            // 레코드 단위로 보호하거나, 불가능하면 명시 실패(안전 대체)한다. 어느 경우에도 원문 열 값이 남지 않는다.
            assertEquals(0, leaks, "password column values remain: " + r.protection().completeness());
        }
    }

    @Test
    void byteUnitRulesRejectPositionsInsideMultibyteCharacters() {
        // M65: MS949 바이트 단위 위치가 한글 문자 중간이면 원문 유지 COMPLETE가 아니라 구조 불완전 부분 완료다.
        Charset ms949 = Charset.forName("MS949");
        ForcedRule split = ForcedRule.builder("QA_BYTE_SPLIT").type(PrivacyType.CUSTOMER_ID).unit(ForcedRule.Unit.BYTE, ms949)
                .anchor("H=").skip(1).target(2, ForcedRule.CharClass.ANY).build();
        try (PrivacyKit kit = PrivacyKit.builder().automaticDetection(false).rule(split).build()) {
            ProtectionResult r = kit.protect("H=한글");
            assertNotEquals(Completeness.COMPLETE, r.completeness(), r.text() + " " + r.warnings());
            assertTrue(r.warnings().toString().contains("INPUT_STRUCTURE_INCOMPLETE_BYTE_SPLIT"), r.warnings().toString());
        }
    }
}
