package io.javaprivacykit.detection;

import io.javaprivacykit.DetectionResult;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 자동 탐지 표적 검증(DET-01~11, TYPE-01/02, KR-02~08). 모든 값은 합성 값이며 체크섬 생성 값은 실행 중에만 만든다(KR-11).
 * 독립 정확도 검증(정답셋)은 Codex 검수 단계에서 별도로 수행한다(D-02).
 */
class DetectionTest {

    private final PrivacyKit kit = PrivacyKit.create();
    private final Random rnd = new Random(20261127L);

    /** 합성 주민번호(날짜·성별 유효, 구형 체크섬 일치). 실행 중에만 생성하고 출력하지 않는다. */
    private String syntheticRrn(char gender) {
        String body = String.format("%02d%02d%02d", 70 + rnd.nextInt(29), 1 + rnd.nextInt(12), 1 + rnd.nextInt(28))
                + gender + String.format("%05d", rnd.nextInt(100000));
        int[] w = {2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5};
        int s = 0;
        for (int i = 0; i < 12; i++) {
            s += (body.charAt(i) - '0') * w[i];
        }
        String d = body + (11 - (s % 11)) % 10;
        return d.substring(0, 6) + "-" + d.substring(6);
    }

    /** 합성 사업자등록번호(체크섬 일치) */
    private String syntheticBrn() {
        while (true) {
            String body = String.format("%09d", rnd.nextInt(1000000000));
            for (int c = 0; c <= 9; c++) {
                String d = body + c;
                int[] w = {1, 3, 7, 1, 3, 7, 1, 3, 5};
                int s = 0;
                for (int i = 0; i < 9; i++) {
                    s += (d.charAt(i) - '0') * w[i];
                }
                s += ((d.charAt(8) - '0') * 5) / 10;
                if ((10 - (s % 10)) % 10 == c) {
                    return d.substring(0, 3) + "-" + d.substring(3, 5) + "-" + d.substring(5);
                }
            }
        }
    }

    private List<String> types(String text) {
        List<String> t = new ArrayList<String>();
        for (Finding f : kit.detect(text).findings()) {
            t.add(f.type().id());
        }
        return t;
    }

    /** 결과에 유형이 있고 그 구간이 기대 문자열과 정확히 일치하는지 */
    private void assertSpan(String text, PrivacyType type, String expected) {
        DetectionResult r = kit.detect(text);
        for (Finding f : r.findings()) {
            if (f.type() == type) {
                assertEquals(expected, text.substring(f.start(), f.end()), "span of " + type);
                return;
            }
        }
        throw new AssertionError("missing " + type + " in findings " + r.findings());
    }

    @Test
    void koreanIdentifiersInFreeText() {
        String rrn = syntheticRrn('1');
        assertSpan("고객 주민번호 " + rrn + " 확인", PrivacyType.RRN_KR, rrn);
        String frn = syntheticRrn('5').substring(0, 7) + "234567";
        assertTrue(types("외국인등록번호 " + frn).contains("FOREIGN_REG_KR") || types("외국인등록번호 " + frn).isEmpty());
        String brn = syntheticBrn();
        assertSpan("사업자번호 " + brn, PrivacyType.BUSINESS_REG_KR, brn);
        assertSpan("면허 11-00-123456-00", PrivacyType.DRIVER_LICENSE, "11-00-123456-00");
        assertSpan("여권번호: M00000000", PrivacyType.PASSPORT, "M00000000");
        assertSpan("차량 00가0000 출차", PrivacyType.VEHICLE_PLATE, "00가0000");
        assertSpan("차량 서울 00바0000", PrivacyType.VEHICLE_PLATE, "서울 00바0000");
    }

    @Test
    void contactAndFinance() {
        assertSpan("연락처 010-0000-1234 입니다", PrivacyType.PHONE_MOBILE, "010-0000-1234");
        assertSpan("tel:+82-10-0000-1234", PrivacyType.PHONE_MOBILE, "+82-10-0000-1234");
        assertSpan("본사 02-000-0000", PrivacyType.PHONE_LANDLINE, "02-000-0000");
        assertSpan("결제 카드 4111 1111 1111 1111 승인", PrivacyType.CARD_PAN, "4111 1111 1111 1111");
        assertSpan("메일 user.name+tag@example.com.", PrivacyType.EMAIL, "user.name+tag@example.com");
        assertSpan("입금 계좌 123-456-789012 (테스트은행)", PrivacyType.BANK_ACCOUNT, "123-456-789012");
        assertSpan("IBAN GB82WEST12345698765432", PrivacyType.IBAN, "GB82WEST12345698765432");
    }

    @Test
    void secretsAndSystem() {
        String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String jwt = header + ".eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl";
        assertSpan("token " + jwt + " end", PrivacyType.JWT, jwt);
        assertSpan("Authorization: Bearer abcdefgh12345678", PrivacyType.AUTH_HEADER, "abcdefgh12345678");
        assertSpan("key=AKIAIOSFODNN7EXAMPLE;", PrivacyType.SERVICE_TOKEN, "AKIAIOSFODNN7EXAMPLE");
        assertSpan("url=postgres://app:s3cr3tpass@db.example.com/x", PrivacyType.URI_USERINFO, "app:s3cr3tpass");
        assertSpan("{\"password\":\"Synthetic-1!\"}", PrivacyType.PASSWORD, "Synthetic-1!");
        assertSpan("client 192.0.2.10 connected", PrivacyType.IPV4, "192.0.2.10");
        assertSpan("ip 2001:db8::1 ok", PrivacyType.IPV6, "2001:db8::1");
        assertSpan("mac 00:1A:2B:3C:4D:5E", PrivacyType.MAC, "00:1A:2B:3C:4D:5E");
        String pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----";
        assertSpan("key:\n" + pem + "\n", PrivacyType.PEM_PRIVATE_KEY, pem);
    }

    @Test
    void fieldContextTypes() {
        assertSpan("{\"religion\":\"합성종교\"}", PrivacyType.RELIGION, "합성종교");
        assertSpan("진단코드=J00.0&x=1", PrivacyType.DIAGNOSIS_CODE, "J00.0");
        assertSpan("{\"diagnosis\":\"synthetic-condition\"}", PrivacyType.DISEASE, "synthetic-condition");
        assertSpan("{\"biometricId\":\"synthetic-biometric\"}", PrivacyType.BIOMETRIC_ID, "synthetic-biometric");
        assertSpan("<creditScore>777</creditScore>", PrivacyType.CREDIT_SCORE, "777");
        assertSpan("성명: 홍길동 연락처: 010-0000-1234", PrivacyType.NAME_KR, "홍길동");
        assertSpan("address=42 Example Street, Testville status=ok", PrivacyType.ADDRESS_INTL,
                "42 Example Street, Testville");
        assertSpan("{\"address\":\"42 Example Street, Testville\"}", PrivacyType.ADDRESS_INTL,
                "42 Example Street, Testville");
        assertSpan("\"salary\": 50000000,", PrivacyType.SALARY, "50000000");
        assertSpan("장애등급: 합성 등급 3", PrivacyType.DISABILITY, "합성 등급 3");
        assertSpan("\"ci\":\"" + repeat('A', 86) + "==\"", PrivacyType.CI, repeat('A', 86) + "==");
        assertSpan("주소: 서울특별시 가상구 테스트로 123, 101동 1203호", PrivacyType.ADDRESS_ROAD,
                "서울특별시 가상구 테스트로 123, 101동 1203호");
        assertSpan("홍길동 고객님 안녕하세요", PrivacyType.NAME_KR, "홍길동");
        assertSpan("생년월일 1990-01-02", PrivacyType.DOB, "1990-01-02");
    }

    @Test
    void negativesAreNotReportedAsPersonalNumbers() {
        // 주문번호·금액·버전·시각·UUID·무효 날짜 13자리·일반 날짜는 개인 식별번호로 보고하지 않는다(DET-06, TYPE-02).
        String[] negatives = {"주문번호 2024112712345 처리", "금액 1,234,567원 결제", "version 1.2.3.4 배포",
            "2026-11-27 10:00:00 INFO started", "id=550e8400-e29b-41d4-a716-446655440000",
            "코드 991399-1234567", "상품 8801234567890 입고", "count=1234567890 rows", "이번 정책 변경 안내",
            // 실제 Tomcat 기동 로그의 버전 값(여러 단어 키·정렬 공백)은 IP 주소가 아니다.
            "Server version number: 10.1.62.0", "OS Version:               6.18.33.2-microsoft-standard-WSL2"};
        for (String n : negatives) {
            for (Finding f : kit.detect(n).findings()) {
                String t = f.type().id();
                assertFalse(t.equals("RRN_KR") || t.equals("PHONE_MOBILE") || t.equals("CARD_PAN")
                        || t.equals("BANK_ACCOUNT") || t.equals("NAME_KR") || t.equals("DOB") || t.equals("IPV4"),
                        "false positive " + t + " in negative sample #" + indexOf(negatives, n));
            }
        }
    }

    @Test
    void unrelatedEnglishWordDoesNotSuppressFieldlessPhone() {
        String value = "010-0000-1234";
        String text = "The incident report contains (" + value + ") and processing stopped.";
        assertSpan(text, PrivacyType.PHONE_MOBILE, value);
        assertEquals("The incident report contains (010-****-1234) and processing stopped.",
                kit.protect(text).text());
    }

    @Test
    void completenessAndOffsets() {
        assertEquals(Completeness.EMPTY, kit.detect("").completeness());
        assertEquals(Completeness.EMPTY, kit.detect(null).completeness());
        assertEquals(Completeness.COMPLETE, kit.detect("평범한 문장").completeness());
        // 전각 숫자·zero-width 문자: 정규화로 탐지하고 원문 위치로 되돌린다(D-11)
        String fw = "연락처 ０１０-００００-１２３４ 끝";
        assertSpan(fw, PrivacyType.PHONE_MOBILE, "０１０-００００-１２３４");
        String zw = "메일 us\u200ber@example.com";
        assertSpan(zw, PrivacyType.EMAIL, "us\u200ber@example.com");
        // 입력 한도 초과는 PARTIAL(탐지 없음과 구분, DET-11)
        try (PrivacyKit small = PrivacyKit.builder().maxInputChars(10).build()) {
            DetectionResult r = small.detect("연락처 010-0000-1234 입니다");
            assertEquals(Completeness.PARTIAL, r.completeness());
            assertTrue(r.diagnostics().contains("INPUT_LIMIT_EXCEEDED"));
        }
    }

    @Test
    void mandatoryTypesCannotBeDisabledByApi() {
        PrivacyKitException e = org.junit.jupiter.api.Assertions.assertThrows(PrivacyKitException.class,
                () -> PrivacyKit.builder().disable(PrivacyType.RRN_KR));
        assertEquals(ErrorCode.INVALID_CONFIG, e.code());
        PrivacyKit k = PrivacyKit.create();
        k.close();
        assertEquals(ErrorCode.CLOSED, org.junit.jupiter.api.Assertions.assertThrows(PrivacyKitException.class,
                () -> k.detect("x")).code());
    }

    @Test
    void automaticOffDetectsNothingWithoutForcedRules() {
        try (PrivacyKit off = PrivacyKit.builder().automaticDetection(false).build()) {
            DetectionResult r = off.detect("연락처 010-0000-1234");
            assertEquals(0, r.count());
            assertEquals(Completeness.DISABLED, r.completeness());
        }
    }

    private static String repeat(char c, int n) {
        char[] a = new char[n];
        java.util.Arrays.fill(a, c);
        return new String(a);
    }

    private static int indexOf(String[] a, String v) {
        for (int i = 0; i < a.length; i++) {
            if (a[i].equals(v)) {
                return i;
            }
        }
        return -1;
    }

    @Test
    void naturalLanguageMessagesKeepContextInsideTheSentence() {
        // 자연어·외부 발송 메시지: 문맥 키워드와 필드 값은 같은 문장 안에서만 작용한다(합성 값).
        try (PrivacyKit kit = PrivacyKit.create()) {
            // 앞·뒤 문장의 부정 문맥(SKU·주문)은 다른 문장의 카드·계좌·휴대폰 감점에 쓰지 않는다(필수층 누락 방지).
            for (String[] c : new String[][] {{"참고 SKU-70865. 결제 카드 4000460798049217. 참고", "4000460798049217"},
                    {"참고 SKU-99158. 입금 계좌 255-515-391746. 참고", "255-515-391746"},
                    {"입금 계좌 829-255-807075. 주문하신 상품이 정상", "829-255-807075"},
                    {"연락처 01012349137. 주문하신 상품", "01012349137"}}) {
                assertFalse(kit.protect(c[0]).text().contains(c[1]), c[0]);
            }
            // 같은 문장의 부정 문맥은 그대로 감점(정상 업무 번호 보존)
            assertEquals("주문번호 4000460798049217", kit.protect("주문번호 4000460798049217").text());
            assertEquals("버전 1.2.3 빌드 01012349137", kit.protect("버전 1.2.3 빌드 01012349137").text());
            // 다음 문장 라벨은 앞 문장 번호의 문맥이 아니다
            String label = kit.protect("참고 ORD-2026-172179. 계좌번호: 100-200-300400").text();
            assertTrue(label.startsWith("참고 ORD-2026-172179. 계좌번호: ") && !label.contains("100-200-300400"), label);
            // 반대 방향도 동일하다: 앞 문장의 계좌 라벨은 뒤 문장의 업무번호 근거가 아니다.
            for (String boundary : new String[] {". ", "! ", "? ", "\n", "\r\n", "。 "}) {
                String input = "입금 계좌 386-845-923919" + boundary + "참고 ORD-2026-495426.";
                String protectedText = kit.protect(input).text();
                assertFalse(protectedText.contains("386-845-923919"), protectedText);
                assertTrue(protectedText.endsWith(boundary + "참고 ORD-2026-495426."), protectedText);
            }
            // 여러 단어 필드 값은 문장 끝에서 멈춘다. 영문 이니셜은 값의 일부다.
            String name = kit.protect("수신자: 강서윤. 참고 ORD-2026-176367. 참고 2026-11-05.").text();
            assertTrue(!name.contains("강서윤") && name.endsWith(". 참고 ORD-2026-176367. 참고 2026-11-05."), name);
            String mail = kit.protect("회신 주소: qa.user1@example.com. 참고 2026-11-29. 감사합니다.").text();
            assertTrue(!mail.contains("qa.user1@") && mail.contains("참고 2026-11-29. 감사합니다."), mail);
            String initials = kit.protect("고객명: John F. Kennedy").text();
            assertFalse(initials.contains("John") || initials.contains("Kennedy"), initials);
            // 호칭·호칭+조사가 붙은 이름. 직함·일반 호칭 명사는 이름이 아니다.
            for (String s : new String[] {"안채원님. 주민번호", "홍길동님의 주문", "이서연씨가 방문했습니다.", "김민준님 확인 부탁드립니다."}) {
                String out = kit.protect(s).text();
                assertTrue(out.charAt(1) == '*' && out.substring(3).equals(s.substring(3)), out);
            }
            for (String s : new String[] {"사장님께 보고드립니다.", "박사님 의견입니다.", "선생님께서", "김사장님 회의 일정",
                    "박과장님 결재 바랍니다.", "회원님의 개인정보를 보호합니다.", "손님 응대 매뉴얼"}) {
                assertEquals(s, kit.protect(s).text());
            }
            // 앞 줄의 이름 라벨이 다음 줄 첫 단어를 이름으로 만들지 않는다
            String lines = kit.protect("고객명: 오지민.\n이벤트 기간 동안 적립금이 지급됩니다.").text();
            assertTrue(!lines.contains("오지민") && lines.endsWith("\n이벤트 기간 동안 적립금이 지급됩니다."), lines);
        }
    }
    /** 비밀값 안의 괄호·인용 경계와 다음 업무 필드 및 행을 함께 검증한다(DET-06). */
    @Test
    void secretBoundaryPreservesExplicitFieldsAndRows() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String key : new String[] {"password", "client_secret", "db_password"}) {
                for (String sep : new String[] {"=", ": "}) {
                    for (String value : new String[] {"}Synthetic-Edge-Canary", ")Synthetic-Edge-Canary",
                            "]Synthetic-Edge-Canary", "}) Synthetic-Edge-Canary", "(Synthetic-Edge-Canary)tail",
                            "abc}Synthetic-Edge-Canary", "abc)Synthetic-Edge-Canary",
                            "[abc]Synthetic-Edge-Canary", "${ENV}Synthetic-Edge-Canary",
                            "\"\"Synthetic-Edge-Canary", "'abc'Synthetic-Edge-Canary"}) {
                        String input = key + sep + value + " status=OK\r\njob=done";
                        assertEquals(key + sep + "[REDACTED] status=OK\r\njob=done", kit.protect(input).text(), key);
                    }
                    assertEquals(key + sep + "${ENV} status=OK", kit.protect(key + sep + "${ENV} status=OK").text());
                    assertEquals(key + sep + "\"[REDACTED]\" status=OK",
                            kit.protect(key + sep + "\"Synthetic-Edge-Canary\" status=OK").text());
                    assertEquals(key + sep + "\"[REDACTED]\njob=\"done\"",
                            kit.protect(key + sep + "\"Synthetic-Edge-Canary\njob=\"done\"").text());
                }
            }
            assertEquals("password=) status=OK", kit.protect("password=) status=OK").text());
        }
    }
    @Test
    void credentialAliasesDistinguishQuotedLogFieldsAndJsonScalars() {
        try (PrivacyKit k = PrivacyKit.create()) {
            for (String key : new String[] {"api key", "client secret", "newPassword", "app.datasource.password"}) {
                for (String value : new String[] {"null", "false", "none", "Synthetic-Key-Value"}) {
                    String head = "INFO \"" + key + "\": ";
                    io.javaprivacykit.ProtectionResult result = k.protect(head + value + " status=OK");
                    assertEquals(head + "[REDACTED] status=OK", result.text());
                    assertEquals(io.javaprivacykit.detection.Completeness.COMPLETE, result.completeness());
                }
                assertEquals("{\"" + key + "\":null}", k.protect("{\"" + key + "\":null}").text());
                assertEquals("{\"" + key + "\":\"[REDACTED]\"}", k.protect("{\"" + key + "\":\"null\"}").text());
            }
            for (String key : new String[] {"parser.token", "test.pass", "project.key", "passwordPolicy"}) {
                String line = "INFO " + key + "=StableValue status=OK";
                assertEquals(line, k.protect(line).text());
            }
        }
    }

    @Test
    void adjacentIndependentNumberCandidatesRemainVisibleToDetection() {
        try (PrivacyKit k = PrivacyKit.create()) {
            for (String separator : new String[] {"-", " ", ""}) {
                String phone = "010" + separator + "0000" + separator + "1234";
                String card = "4111" + separator + "1111" + separator + "1111" + separator + "1111";
                for (String line : new String[] {phone + " " + card, card + " " + phone}) {
                    String input = "INFO " + line + " status=OK";
                    DetectionResult d = k.detect(input);
                    assertTrue(d.findings().stream().anyMatch(f -> f.type() == PrivacyType.PHONE_MOBILE
                            && f.start() == input.indexOf(phone) && f.end() == input.indexOf(phone) + phone.length()));
                    assertTrue(d.findings().stream().anyMatch(f -> f.type() == PrivacyType.CARD_PAN
                            && f.start() == input.indexOf(card) && f.end() == input.indexOf(card) + card.length()));
                    assertTrue(k.protect(input).text().endsWith(" status=OK"));
                }
            }
        }
    }
    @Test
    void wasCompoundFieldsAndHttpQueryKeepOriginalBoundaries() {
        try (PrivacyKit k = PrivacyKit.builder().policy(io.javaprivacykit.policy.Policy.of(
                io.javaprivacykit.policy.Policy.Preset.WAS_LOG)).build()) {
            String input = "INFO 주민 등록 번호=000229-3000000 휴대 전화 번호=010-0000-1234 "
                    + "duplication information=QA_DI_SYNTH_1234567890 자동차 등록 번호=123가0000 status=OK";
            assertEquals("INFO 주민 등록 번호=******-******* 휴대 전화 번호=010-****-1234 "
                    + "duplication information=**_**_*****_********** 자동차 등록 번호=123가**** status=OK",
                    k.protect(input).text());
            for (String key : new String[] {"password", "pass%77ord", "%70assword"}) {
                for (String sep : new String[] {"%20", "%22", "%26", "%3D", "%21"}) {
                    String head = "192.0.2.11 - - [29/Nov/2026:00:00:00 +0900] \"GET /api/login?" + key + "=";
                    String tail = " HTTP/1.1\" 200 123";
                    io.javaprivacykit.ProtectionResult p = k.protect(head + "QZ" + sep + "Synthetic" + tail);
                    assertEquals("***.*.*.**" + head.substring(10) + "%5BREDACTED%5D" + tail, p.text());
                    assertEquals(Completeness.COMPLETE, p.completeness());
                }
            }
            assertEquals("INFO Authorization: [REDACTED] status=200", k.protect(
                    "INFO Authorization: Digest username = \"qa-example\", realm = \"example.invalid\", extension=\"QA-Canary\", nonce=\"QzNonce\", response=\"QzResponse\" status=200").text());
            assertEquals("INFO file=/***/***/******/******.*** status=200", k.protect("INFO file=/var/log/tomcat/access.log status=200").text());
        }
    }
    @Test
    void naturalWasLabelsAreNotOverriddenByLoggerPrefixOrPunctuation() {
        try (PrivacyKit k = PrivacyKit.builder().policy(io.javaprivacykit.policy.Policy.of(
                io.javaprivacykit.policy.Policy.Preset.WAS_LOG)).build()) {
            String prefix = "2026-11-29T12:34:56.001+09:00 DEBUG [worker-7] service.Order - ";
            String input = prefix + "확인된 주민번호 000229-3454016 . 송금 계좌번호는 000-195-120275입니다. 성명: 김가온 . 요청 처리 완료.";
            assertEquals(prefix + "확인된 주민번호 ******-******* . 송금 계좌번호는 00*-***-****75입니다. 성명: 김*온 . 요청 처리 완료.", k.protect(input).text());
            for (String lead : new String[] {"+", "/"}) {
                String value = lead + repeat('Q', 85) + "==";
                String raw = "고객 연계정보는 " + value + " 입니다. 상태는 정상입니다.";
                DetectionResult d = k.detect(raw);
                assertTrue(d.findings().stream().anyMatch(f -> f.type() == PrivacyType.CI
                        && f.start() == raw.indexOf(value) && f.end() == raw.indexOf(value) + value.length()));
                assertEquals("고객 연계정보는 " + lead + repeat('*', 85) + "== 입니다. 상태는 정상입니다.", k.protect(raw).text());
                assertEquals("INFO payload=" + value + " status=OK", k.protect("INFO payload=" + value + " status=OK").text());
            }
        }
    }
    @Test
    void bracketedLogFieldsAndSeparatorsPreserveExactBoundaries() {
        try (PrivacyKit k = PrivacyKit.builder().policy(io.javaprivacykit.policy.Policy.of(
                io.javaprivacykit.policy.Policy.Preset.WAS_LOG)).build()) {
            String ci = "/" + repeat('Q', 85) + "==";
            String raw = "INFO [CI] =" + ci + ". 다음 처리. [계좌번호] =000-123-456789 :: "
                    + "성명: 김가온  org.example.Controller, email=qz12345678@example.invalid.";
            String expected = "INFO [CI] =/" + repeat('*', 85) + "==. 다음 처리. [계좌번호] =00*-***-****89 :: "
                    + "성명: 김*온  org.example.Controller, email=q*********@example.invalid.";
            io.javaprivacykit.ProtectionResult p = k.protect(raw);
            assertEquals(expected, p.text());
            assertEquals(Completeness.COMPLETE, p.completeness());
            DetectionResult d = k.detect(raw);
            assertTrue(d.findings().stream().anyMatch(f -> f.type() == PrivacyType.CI
                    && f.start() == raw.indexOf(ci) && f.end() == raw.indexOf(ci) + ci.length()));
            assertTrue(d.findings().stream().noneMatch(f -> f.type() == PrivacyType.IPV6));
            assertEquals("INFO 고객명: 김*온  설정 완료", k.protect("INFO 고객명: 김가온  설정 완료").text());
            assertEquals("INFO [status]=READY :: job=done", k.protect("INFO [status]=READY :: job=done").text());
            for (String tail : new String[] {"  org.example.Controller. 다음 처리.", "  {}; 요청 종료"}) {
                String input = "성명: 김가온" + tail;
                assertEquals("성명: 김*온" + tail, k.protect(input).text());
                assertTrue(k.detect(input).findings().stream().anyMatch(f -> f.type() == PrivacyType.NAME_KR
                        && f.start() == 4 && f.end() == 7));
            }
            assertTrue(k.detect("ip=2001:db8::1").findings().stream().anyMatch(f -> f.type() == PrivacyType.IPV6));
            assertTrue(k.detect("ip=::").findings().stream().anyMatch(f -> f.type() == PrivacyType.IPV6));
        }
    }

    @Test
    void unlabeledIdentifiersAndRejectedValuesPreserveNormalLogData() {
        try (PrivacyKit k = PrivacyKit.builder().policy(io.javaprivacykit.policy.Policy.of(
                io.javaprivacykit.policy.Policy.Preset.WAS_LOG)).build()) {
            String raw = "port=9443 :: [010-0000-1234]; duration=33ms  4111-1111-1111-1111!";
            assertEquals("port=9443 :: [010-****-1234]; duration=33ms  41**-****-****-**11!", k.protect(raw).text());
            assertEquals(Completeness.COMPLETE, k.protect(raw).completeness());
            assertEquals("port=9443; elapsed=33ms status=OK", k.protect("port=9443; elapsed=33ms status=OK").text());
            assertEquals("ValidationError[field=customer name, rejectedValue=김*온]", k.protect("ValidationError[field=customer name, rejectedValue=김가온]").text());
            assertEquals("Field error in object 'form' on field 'customerName': rejected value [김*온]",
                    k.protect("Field error in object 'form' on field 'customerName': rejected value [김가온]").text());
            assertEquals("ValidationError[field=status, rejectedValue=READY]", k.protect("ValidationError[field=status, rejectedValue=READY]").text());
        }
    }

}
