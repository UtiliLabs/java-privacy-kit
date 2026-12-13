package io.javaprivacykit.io;

import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 구조화 보호 결과, 구문 오류, 자동 형식 인식 및 입력 스트림 소유권을 검증한다(IO-01~03, UX-04). */
class StructuredInputTest {

    @Test
    void jsonRetainsKeysAndContainersWhileProtectingValues() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String json = "{\"password\":\"Fixture-Canary!\",\"nested\":[null,true,42,\"일반 값\"]}";
            StructuredInput.Result result = StructuredInput.protect(kit, json, InputFormat.AUTO, null);
            assertEquals(InputFormat.JSON, result.format());
            assertTrue(result.structurePreserved());
            assertTrue(result.protection().text().contains("\"nested\":[null,true,42,\"일반 값\"]"));
            assertFalse(result.protection().text().contains("Fixture-Canary!"));
            assertEquals(ErrorCode.INVALID_ARGUMENT,
                    assertThrows(PrivacyKitException.class,
                            () -> StructuredInput.protect(kit, "{\"x\":1,\"x\":2}", InputFormat.JSON, null)).code());
        }
    }

    @Test
    void byteChunksPreserveEncodingAndTheCallerKeepsTheStream() {
        byte[] bytes = "{\"label\":\"한글\",\"password\":\"Stream-Canary!\"}".getBytes(StandardCharsets.UTF_8);
        AtomicBoolean closed = new AtomicBoolean();
        ByteArrayInputStream input = new ByteArrayInputStream(bytes) {
            @Override
            public synchronized int read(byte[] buffer, int off, int len) {
                // 모든 UTF-8 문자와 탐지 토큰을 청크 경계로 분리한다.
                return super.read(buffer, off, Math.min(len, 1));
            }

            @Override
            public void close() {
                closed.set(true);
            }
        };
        try (PrivacyKit kit = PrivacyKit.create()) {
            StructuredInput.Result result = StructuredInput.protectStream(kit, input,
                    StandardCharsets.UTF_8, InputFormat.JSON, null);
            assertFalse(closed.get());
            assertTrue(result.protection().text().contains("한글"));
            assertFalse(result.protection().text().contains("Stream-Canary!"));
        }
    }

    @Test
    void xmlRejectsDoctypeAndCsvPreservesRecordShape() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertTrue(StructuredInput.protect(kit, "<root><item id=\"7\">항목</item></root>",
                    InputFormat.XML, null).structurePreserved());
            assertEquals(ErrorCode.INVALID_ARGUMENT,
                    assertThrows(PrivacyKitException.class, () -> StructuredInput.protect(kit,
                            "<!DOCTYPE root><root/>", InputFormat.XML, null)).code());
            String csv = "name,note\r\n\"sample,first\",\"password=Csv-Canary!\"\r\n";
            StructuredInput.Result protectedCsv = StructuredInput.protect(kit, csv, InputFormat.CSV, null);
            assertTrue(protectedCsv.structurePreserved());
            assertFalse(protectedCsv.protection().text().contains("Csv-Canary!"));
        }
    }

    @Test
    void automaticRecognitionIsConservative() {
        // UX-04/Q13: 확실한 구조만 인식하고 모호하면 TEXT(구조 보존 주장 없음)로 전체 문자열을 검사한다.
        String[][] cases = {
            {"{\"a\":1, \"phone\":\"010-0000-1234\"}", "JSON"},
            {"<r><phone>010-0000-1234</phone></r>", "XML"},
            {"name\tphone\n홍길동\t010-0000-1234\n", "TSV"},
            {"name,phone\n홍길동,010-0000-1234\n", "CSV"},
            {"# 설정\napp.user=sample\napp.phone=010-0000-1234\n", "PROPERTIES"},
            {"customer:\n  name: 홍길동\n  phone: '010-0000-1234'\n", "YAML"},
            {"2026-11-27 10:00:00 INFO user=sample phone=010-0000-1234", "TEXT"},
            {"안녕하세요, 연락처는 010-0000-1234입니다.\n문의는 메일로, 부탁드립니다, 감사합니다.", "TEXT"},
            {"{broken 010-0000-1234", "TEXT"},
            {"Note: please call 010-0000-1234\nlater today", "TEXT"},
            {"연락처 010-0000-1234", "TEXT"},
        };
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String[] c : cases) {
                StructuredInput.Result r = StructuredInput.protect(kit, c[0], InputFormat.AUTO, null);
                assertEquals(c[1], r.format().name(), c[0]);
                assertEquals(!"TEXT".equals(c[1]), r.structurePreserved(), c[0]);
                assertFalse(r.protection().text().contains("010-0000-1234"), c[0] + " -> " + r.protection().text());
            }
            assertEquals(InputFormat.TEXT, StructuredInput.protect(kit, "", InputFormat.AUTO, null).format());
        }
    }

    /**
     * FQA-10: 지원 YAML literal block(|, |-, 주석, 중첩·목록, CRLF)은 AUTO에서 YAML로 인식해 보호한다. 미지원 folded(>)·들여쓰기 표시(|2)는
     * 안전한 TEXT fallback(구조 보존 주장 없음)으로 보호한다. TEXT 경로의 자격증명 block 본문도 탐지·독립 감사가 같은 경계로 보호·검증한다.
     */
    @Test
    void yamlLiteralBlockIsRecognizedAndProtectedInAutoAndText() {
        String secret = "CanaryQ7!";
        String[][] cases = {
            {"password: |\n  " + secret + "\nstatus: OK", "YAML"},
            {"password: |-\n  " + secret + "\nstatus: OK\n", "YAML"},
            {"password: | # synthetic\n  " + secret + "\nstatus: OK", "YAML"},
            {"db:\n  password: |\n    " + secret + "\n  user: app\nstatus: OK", "YAML"},
            {"users:\n  - name: demo\n    password: |\n      " + secret + "\nstatus: OK", "YAML"},
            {"password: |\r\n  " + secret + "\r\nstatus: OK\r\n", "YAML"},
            {"password: >\n  " + secret + "\n  second-part\nstatus: OK", "TEXT"},
            {"password: |2\n  " + secret + "\n\n  tail-line\nstatus: OK", "TEXT"},
        };
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String[] c : cases) {
                StructuredInput.Result auto = StructuredInput.protect(kit, c[0], InputFormat.AUTO, null);
                String out = auto.protection().text();
                assertEquals(c[1], auto.format().name(), c[0]);
                assertEquals(!"TEXT".equals(c[1]), auto.structurePreserved(), c[0]);
                assertEquals(Completeness.COMPLETE, auto.protection().completeness(), c[0]);
                assertTrue(!out.contains(secret) && out.contains("status: OK"), c[0] + " -> " + out);
                ProtectionResult text = kit.protect(c[0]);
                assertTrue(!text.text().contains(secret) && text.text().contains("status: OK"), c[0] + " -> " + text.text());
                assertFalse(kit.verify(c[0]).ok(), c[0]);
                assertTrue(kit.verify(text.text()).ok(), text.text());
            }
            // 일반 로그·값 안의 '|', 업무 block은 보호 대상이 아니며 그대로 둔다.
            String log = "2026-12-05 INFO status: OK | user: demo\n  continuation line\nnext: value";
            assertEquals(log, kit.protect(log).text());
            String note = "note: |\n  ordinary text\nstatus: OK";
            StructuredInput.Result r = StructuredInput.protect(kit, note, InputFormat.AUTO, null);
            assertEquals(InputFormat.YAML, r.format());
            assertEquals(note, r.protection().text());
        }
    }

    @Test
    void keyFallbackKeepsStructuredOutputButIsNotComplete() {
        // Q18: 키 없는 HMAC 요청은 구조를 유지한 REDACT 결과를 주되 PARTIAL로 알린다(구조 형식도 동일).
        Policy p = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.HMAC).build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).build()) {
            StructuredInput.Result r = StructuredInput.protect(kit, "{\"mail\":\"user@example.com\"}",
                    InputFormat.JSON, null);
            assertEquals("{\"mail\":\"[REDACTED]\"}", r.protection().text());
            assertEquals(Completeness.PARTIAL, r.protection().completeness());
            assertTrue(r.structurePreserved());
        }
    }

    @Test
    void escapedAndEncodedValuesAreProtectedInTheirOwnNotation() {
        // C07: 이스케이프·문자 참조·연속 행·URL 인코딩으로 표기한 개인정보도 디코딩한 내용으로 보호하고 같은 표기로 다시 쓴다.
        String[][] cases = {
            {"JSON", "{\"ph\\u006fne\":\"010\\u002d0000\\u002d1234\",\"note\":\"tel:\\t010-0000-5678\\nend\",\"ok\":1}"},
            {"XML", "<root><phone>&#48;10-0000-1234</phone><a v=\"&#x30;10-0000-5678\"/></root>"},
            {"PROPERTIES", "phone=\\u0030\\u0031\\u0030-0000-1234\nmobile=010-0000-\\\n    5678\nstatus=OK\n"},
            {"TEXT", "GET /call?phone=010%2D0000%2D1234&x=%30%31%30-0000-5678 status=OK"},
            {"JSON", "{\"url\":\"https://example.invalid/?tel=010%2D0000%2D1234\"}"}};
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String[] c : cases) {
                InputFormat format = InputFormat.valueOf(c[0]);
                StructuredInput.Result r = StructuredInput.protect(kit, c[1], format, null);
                String out = r.protection().text();
                assertEquals(Completeness.COMPLETE, r.protection().completeness(), c[0] + " " + out);
                assertTrue(r.encodedValues() > 0, out);
                // 가린 자리의 원문과 그 인코딩 표기가 남지 않아야 한다(정책상 보이는 자리는 원래 표기를 보존).
                for (String raw : new String[] {"0000", "\\u002d0000", "&#48;10-0000", "&#x30;10-0000", "%2D0000"}) {
                    assertFalse(out.contains(raw), c[0] + " leaked " + raw + ": " + out);
                }
                if (format == InputFormat.XML) {
                    // S09: 바뀌지 않은 문자 참조는 원래 표기 그대로 두고 바뀐 자리만 같은 방식으로 다시 쓴다.
                    assertEquals("<root><phone>&#48;10-****-1234</phone><a v=\"&#x30;10-****-5678\"/></root>", out);
                }
                assertTrue(!out.contains("status=OK") || c[1].contains("status=OK"), out);
            }
            // 이스케이프가 있어도 개인정보가 아닌 값은 원래 표기를 그대로 둔다.
            String plain = "{\"msg\":\"line1\\nline2 \\u0041BC\"}";
            assertEquals(plain, StructuredInput.protect(kit, plain, InputFormat.JSON, null).protection().text());
        }
    }

    @Test
    void decodedValuesUseOriginalSpansAndFieldContext() {
        // C08: 디코딩 뷰 후보는 최초 입력의 원본 구간으로 결과에 남고(전처리 없음), 키·공백·구조는 그대로 복사된다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            String mixed = "{\"data\":\"\\u0030\\u0031\\u0030-\\u0030\\u0030\\u0030\\u0030-\\u0031\\u0032\\u0033\\u0034\","
                    + "\"phone\":\"010-0000-5678\"}";
            StructuredInput.Result r = StructuredInput.protect(kit, mixed, InputFormat.JSON, null);
            assertEquals(Completeness.COMPLETE, r.protection().completeness());
            assertEquals(2, r.protection().changedCount());
            java.util.Set<String> spans = new java.util.HashSet<String>();
            for (io.javaprivacykit.ProtectionResult.Item item : r.protection().items()) {
                spans.add(item.finding().start() + "-" + item.finding().end());
            }
            assertTrue(spans.contains("9-77") && spans.contains("88-101"), spans.toString());
            // escape된 키, 키와 값 사이 JSON 공백(개행·탭), escape 개행 뒤 값까지 필드 정책으로 보호
            for (String json : new String[] {"{\"pass\\u0077ord\":\"Qax-Secret-Demo-123\"}",
                    "{\"password\"\r\n  :\n  \"Qax-Secret-Demo-123\"}", "{\"password\":\"Qax-Secret-Demo-123\\nSECOND-CANARY\"}"}) {
                String out = StructuredInput.protect(kit, json, InputFormat.JSON, null).protection().text();
                assertFalse(out.contains("Qax-Secret") || out.contains("SECOND-CANARY"), out);
            }
            // 닫는 따옴표까지 보호(길이로 중간에서 끊지 않음)
            char[] q = new char[9000];
            java.util.Arrays.fill(q, 'q');
            String longValue = "{\"password\":\"" + new String(q) + "TAILCANARY\",\"status\":\"OK\"}";
            io.javaprivacykit.ProtectionResult longer = StructuredInput.protect(kit, longValue, InputFormat.JSON, null)
                    .protection();
            assertEquals(Completeness.COMPLETE, longer.completeness());
            assertFalse(longer.text().contains("TAILCANARY") || longer.text().contains("qqqqqqqqqqqqqqqqqqqq"));
            // URL: 퍼센트 표기 값만 보호하고 다른 구성 요소(%26)는 원래 표기 유지
            String url = StructuredInput.protect(kit, "{\"url\":\"https://example.invalid/?q=a%26b&phone=010%2D0000%2D1234\"}",
                    InputFormat.JSON, null).protection().text();
            assertTrue(url.contains("q=a%26b&phone=") && !url.contains("010%2D0000%2D1234"), url);
            // 같은 값 10개: 각 원본 구간이 하나씩 바뀐다
            StringBuilder dense = new StringBuilder("{");
            for (int i = 0; i < 10; i++) {
                dense.append(i == 0 ? "" : ",").append("\"data").append(i).append("\":\"010\\u002d0000\\u002d1234\"");
            }
            assertEquals(10, StructuredInput.protect(kit, dense.append('}'), InputFormat.JSON, null).protection()
                    .changedCount());
            // CSV 헤더 문맥
            String csv = StructuredInput.protect(kit, "password,status\nQax-Secret-Demo-123,OK\n", InputFormat.CSV, null)
                    .protection().text();
            assertTrue(!csv.contains("Qax-Secret") && csv.contains("password,status") && csv.contains(",OK"), csv);
            // 시스템 진단 이름 필드는 사람 이름이 아니다. 사람 이름 키는 계속 보호한다.
            assertEquals("Server version name: Apache Tomcat/10.1.62", kit.protect("Server version name: Apache Tomcat/10.1.62")
                    .text());
            assertEquals("OS Name: Linux", kit.protect("OS Name: Linux").text());
            for (String person : new String[] {"name: Alice Example", "customerName: Alice Example",
                    "{\"name\":\"Alice Example\"}"}) {
                assertFalse(kit.protect(person).text().contains("Alice Example"), person);
            }
        }
    }
    @Test
    void invalidXmlReferencesInTextDoNotAbortOtherProtection() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String bad : new String[] {"&#x110000;", "&#xFFFFFF;", "&#xD800;", "&#0;"}) {
                String input = "INFO payload=" + bad + " phone=010-0000-1234";
                String output = kit.mask(input);
                assertTrue(output.contains(bad));
                assertFalse(output.contains("010-0000-1234"));
            }
        }
    }

    @Test
    void quotedMultilineCsvAndTsvSecretsAreProtected() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (InputFormat format : new InputFormat[] {InputFormat.CSV, InputFormat.TSV}) {
                String sep = format == InputFormat.CSV ? "," : "\t";
                for (String eol : new String[] {"\n", "\r\n"}) {
                    String input = "password" + sep + "status" + eol
                            + "\"Qax-First" + eol + "SECOND-CANARY\"" + sep + "OK" + eol
                            + "\"Third\"\"Fourth\"" + sep + "DONE";
                    StructuredInput.Result r = StructuredInput.protect(kit, input, format, null);
                    assertTrue(r.structurePreserved());
                    assertEquals(Completeness.COMPLETE, r.protection().completeness());
                    assertFalse(r.protection().text().contains("SECOND-CANARY"));
                    assertFalse(r.protection().text().contains("Fourth"));
                    assertTrue(r.protection().text().contains(sep + "OK" + eol));
                    assertTrue(r.protection().text().contains(sep + "DONE"));
                }
            }
        }
    }

    @Test
    void longXmlSecretAndCdataAreProtectedWithoutSilentCutoff() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            StringBuilder secret = new StringBuilder();
            for (int i = 0; i < 4200; i++) {
                secret.append('x');
            }
            secret.append("SECOND-CANARY");
            for (String value : new String[] {secret.toString(), "<![CDATA[" + secret + "]]>"}) {
                String input = "<root><password>" + value + "</password><status>OK</status></root>";
                StructuredInput.Result r = StructuredInput.protect(kit, input, InputFormat.XML, null);
                assertEquals(Completeness.COMPLETE, r.protection().completeness());
                assertTrue(r.structurePreserved());
                assertFalse(r.protection().text().contains("SECOND-CANARY"));
                assertTrue(r.protection().text().contains("<status>OK</status>"));
            }
        }
    }


    @Test
    void mixedEscapesKeepRealBoundariesAndNonSensitiveValues() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String canary = "QAZ-Secret-Canary";
            for (String key : new String[] {"password", "pass\\u0077ord", "\\u0070assword", "passwor\\u0064"}) {
                for (String val : new String[] {canary, "a%22" + canary, "a&quot;" + canary,
                        "a\\\"" + canary, "a\\n" + canary, "a\\u0022" + canary}) {
                    String prefix = "{\"" + key + "\" \r\n:\t\n \"";
                    String suffix = "\",\"status\":\"OK\",\"label\":\"a%26b\"}";
                    ProtectionResult r = StructuredInput.protect(kit, prefix + val + suffix, InputFormat.JSON, null).protection();
                    assertEquals(Completeness.COMPLETE, r.completeness());
                    assertFalse(r.text().contains(canary));
                    assertTrue(r.text().startsWith(prefix) && r.text().endsWith(suffix));
                    assertTrue(r.items().stream().anyMatch(item -> item.changed()
                            && item.finding().start() == prefix.length()
                            && item.finding().end() == prefix.length() + val.length()));
                }
            }
        }
    }

    @Test
    void propertiesLogicalValueAndYamlBlockRespectAdjacentFields() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String secret = "QAZ-Secret-Canary";
            for (String nl : new String[] {"\n", "\r\n", "\r"}) {
                for (String key : new String[] {"password", "pass\\u0077ord", "app.password", "pass\\" + nl + "  word"}) {
                    String input = key + "=abc \\" + nl + "  " + secret + nl + "status=OK" + nl;
                    ProtectionResult r = StructuredInput.protect(kit, input, InputFormat.PROPERTIES, null).protection();
                    assertEquals(Completeness.COMPLETE, r.completeness(), input);
                    assertFalse(r.text().contains(secret), r.text());
                    assertTrue(r.text().endsWith("status=OK" + nl), r.text());
                }
            }
            for (String key : new String[] {"password", "\"password\"", "'password'"}) {
                for (String header : new String[] {"|", "|-", "|+"}) {
                    String input = "outer:\n  " + key + ": " + header + "\n    abc " + secret
                            + "\n    " + secret + "\n  status: OK\n";
                    ProtectionResult r = StructuredInput.protect(kit, input, InputFormat.YAML, null).protection();
                    assertEquals(Completeness.COMPLETE, r.completeness());
                    assertFalse(r.text().contains(secret), r.text());
                    assertTrue(r.text().endsWith("  status: OK\n"));
                }
            }
            String list = "- password: |\n    " + secret + "\n  status: OK\n";
            assertFalse(StructuredInput.protect(kit, list, InputFormat.YAML, null).protection().text().contains(secret));
            String text = "password=" + secret + " status=OK";
            StructuredInput.Result auto = StructuredInput.protect(kit, text, InputFormat.AUTO, null);
            assertEquals(InputFormat.TEXT, auto.format());
            assertFalse(auto.protection().text().contains(secret));
            assertTrue(auto.protection().text().endsWith("status=OK"));
            String multiLog = text + "\nuser=guest code=OK";
            StructuredInput.Result multi = StructuredInput.protect(kit, multiLog, InputFormat.AUTO, null);
            assertEquals(InputFormat.TEXT, multi.format());
            assertFalse(multi.protection().text().contains(secret));
            assertTrue(multi.protection().text().endsWith("status=OK\nuser=guest code=OK"));
            String multiProp = "password=abc " + secret + "\nstatus=OK";
            StructuredInput.Result prop = StructuredInput.protect(kit, multiProp, InputFormat.AUTO, null);
            assertEquals(InputFormat.PROPERTIES, prop.format());
            assertFalse(prop.protection().text().contains(secret));
            assertTrue(prop.protection().text().endsWith("status=OK"));
        }
    }

    @Test
    void onlyCompletePlaceholdersAreExempt() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String plain = "{\"password\":\"${ENV_PASSWORD}\"}";
            assertEquals(plain, kit.protect(plain).text());
            assertFalse(kit.protect("{\"password\":\"${ENV_PASSWORD}QAZ-Secret-Canary\"}").text().contains("QAZ-Secret-Canary"));
        }
    }

    @Test
    void sensitiveJsonParentsProtectEveryLeafAndKeepStructure() {
        // JSON 민감 부모 키의 객체·배열 값: 원본 구문의 문자열 leaf만 원본 좌표로 보호하고 내부 키·구조·외부 필드는 보존한다.
        String canary = "QAZ-Secret-Canary";
        String tail = ",\"status\":\"OK\"}";
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String in : new String[] {"{\"password\":{\"value\":\"" + canary + "\"}" + tail,
                    "{\"pass\\u0077ord\":{\"value\":\"" + canary + "\"}" + tail, "{\"password\":[\"" + canary + "\"]" + tail,
                    "{\"password\":{\"nested\":[\"" + canary + "\",\"" + canary + "\"]}" + tail,
                    "{\"password\" :\n [ \"" + canary + "\" ,\n {\"v\":\"" + canary + "\\\"x\"} ]" + tail}) {
                for (InputFormat format : new InputFormat[] {InputFormat.JSON, InputFormat.AUTO}) {
                    StructuredInput.Result r = StructuredInput.protect(kit, in, format, null);
                    ProtectionResult p = r.protection();
                    assertEquals(Completeness.COMPLETE, p.completeness(), in);
                    assertTrue(r.structurePreserved() && p.residual().isEmpty() && p.changedCount() > 0, in);
                    assertTrue(!p.text().contains(canary) && p.text().endsWith(tail), p.text());
                }
                assertFalse(kit.protect(in).text().contains(canary), in); // 일반 API(Agent 공통 경로)
            }
            // 여러 leaf가 각각의 원본 좌표로 바뀌고 내부 키·true/null은 그대로
            ProtectionResult multi = kit.protect("{\"password\":{\"a\":\"QAZ-one\",\"on\":true,\"x\":null,"
                    + "\"b\":[\"QAZ-two\",{\"c\":\"QAZ-three\"}]}" + tail);
            assertEquals(3, multi.changedCount());
            assertEquals("{\"password\":{\"a\":\"[REDACTED]\",\"on\":true,\"x\":null,\"b\":[\"[REDACTED]\",{\"c\":\"[REDACTED]\"}]}"
                    + tail, multi.text());
            // 정상 중첩 객체는 그대로 둔다
            String normal = "{\"profile\":{\"value\":\"normal-value\",\"list\":[1,2,\"x\"]}" + tail;
            assertEquals(normal, StructuredInput.protect(kit, normal, InputFormat.JSON, null).protection().text());
            // 내부 명시 키(같은 유형·다른 유형) 중복은 한 번만 보호되고 구조를 유지
            assertEquals("{\"password\":{\"password\":\"[REDACTED]\",\"phone\":\"[REDACTED]\"}" + tail,
                    StructuredInput.protect(kit, "{\"password\":{\"password\":\"QAZ-x\",\"phone\":\"010-0000-1234\"}" + tail,
                            InputFormat.JSON, null).protection().text());
            // 따옴표 없는 숫자 leaf는 JSON 문법을 지키는 보호가 불가능하므로 원문 COMPLETE가 아니라 명시적 실패
            assertThrows(PrivacyKitException.class, () -> StructuredInput.protect(kit,
                    "{\"password\":{\"pin\":918273}" + tail, InputFormat.JSON, null));
            // 긴 배열은 모든 원소, 중첩 한도 초과·닫히지 않은 값은 fail-closed(PARTIAL, 원문 없음)
            StringBuilder arr = new StringBuilder("{\"password\":[");
            for (int i = 0; i < 2000; i++) {
                arr.append(i == 0 ? "" : ",").append("\"QAZ-").append(i).append('"');
            }
            ProtectionResult longer = StructuredInput.protect(kit, arr.append(']').append(tail), InputFormat.JSON, null)
                    .protection();
            assertTrue(longer.completeness() == Completeness.COMPLETE && longer.changedCount() == 2000
                    && !longer.text().contains("QAZ-"));
            StringBuilder deep = new StringBuilder("{\"password\":");
            for (int i = 0; i < 70; i++) {
                deep.append('[');
            }
            ProtectionResult cut = kit.protect(deep.append("\"QAZ-deep\"").toString());
            assertTrue(cut.completeness() != Completeness.COMPLETE && !cut.text().contains("QAZ-deep"));
            ProtectionResult open = kit.protect("log {\"password\":{\"value\":\"QAZ-trunc");
            assertTrue(open.completeness() != Completeness.COMPLETE && !open.text().contains("QAZ-trunc"));
        }
    }
    @Test
    void sensitiveScalarAndNestedXmlYamlPreserveStructureAndDoNotTrustMarkerPrefix() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String secret = "QAZ-Secret-Canary";
            String[] xml = {
                "<root><password><value>" + secret + "</value></password><status>OK</status></root>",
                "<root><password>first<!-- comment -->" + secret + "</password><status>OK</status></root>",
                "<root><password>first<![CDATA[" + secret + "]]></password><status>OK</status></root>",
                "<root><password\tattr=\"ok>more\">" + secret + "</password><status>OK</status></root>",
                "<root><x:password xmlns:x=\"urn:test\">" + secret + "</x:password><status>OK</status></root>"
            };
            for (String input : xml) {
                ProtectionResult result = StructuredInput.protect(kit, input, InputFormat.XML, null).protection();
                assertEquals(Completeness.COMPLETE, result.completeness(), input);
                assertFalse(result.text().contains(secret), result.text());
                assertTrue(result.text().contains("<status>OK</status>"), result.text());
                assertEquals(result.text(), kit.protect(result.text()).text());
            }
            String normal = "<root><!-- <password>example --><status>OK</status></root>";
            assertEquals(normal, StructuredInput.protect(kit, normal, InputFormat.XML, null).protection().text());
            for (String input : new String[] {
                "password:\n  value: " + secret + "\nstatus: OK\n",
                "password:\n  - " + secret + "\nstatus: OK\n",
                "password: [\"" + secret + "\", '" + secret + "']\nstatus: OK\n",
                "password:\r\n  - value: '" + secret + "'\r\nstatus: OK\r\n",
                "password:\n- " + secret + "\nstatus: OK\n",
                "password:\n  entry:\n    value: " + secret + " # comment\nstatus: OK\n",
                "password:\n  entry: |\n    " + secret + "\nstatus: OK\n"
            }) {
                ProtectionResult result = StructuredInput.protect(kit, input, InputFormat.YAML, null).protection();
                assertEquals(Completeness.COMPLETE, result.completeness(), input);
                assertFalse(result.text().contains(secret), result.text());
                assertTrue(result.text().contains("status: OK"), result.text());
                assertEquals(result.text(), StructuredInput.protect(kit, result.text(), InputFormat.YAML, null).protection().text());
            }
            for (String literal : new String[] {"null", "true", "false", "none", "[REDACTED]" + secret}) {
                ProtectionResult result = kit.protect("{\"password\":\"" + literal + "\",\"status\":\"OK\"}");
                assertEquals("{\"password\":\"[REDACTED]\",\"status\":\"OK\"}", result.text());
            }
            assertEquals("password=[REDACTED] status=OK", kit.protect("password=[REDACTED]" + secret + " status=OK").text());
            assertEquals("password=[REDACTED] status=OK", kit.protect("password=[REDACTED] status=OK").text());
            assertThrows(PrivacyKitException.class, () -> StructuredInput.protect(kit,
                    "{\"password\":\n123456789,\"status\":\"OK\"}", InputFormat.JSON, null));
        }
    }

    @Test void nestedNonCredentialFieldNamesRetainStructureAndProtectLeaves() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String xml = "<root><customerName><first>Canary</first><last>Sample</last></customerName><status>OK</status></root>";
            StructuredInput.Result x = StructuredInput.protect(kit, xml, InputFormat.XML, null);
            assertTrue(x.structurePreserved());
            assertEquals("<root><customerName><first>C*****</first><last>S*****</last></customerName><status>OK</status></root>", x.protection().text());
            String yaml = "customerName:\n  first: Canary\n  last: Sample\nstatus: OK\n";
            StructuredInput.Result y = StructuredInput.protect(kit, yaml, InputFormat.YAML, null);
            assertTrue(y.structurePreserved());
            assertEquals("customerName:\n  first: C*****\n  last: S*****\nstatus: OK\n", y.protection().text());
            String normal = "<root><service><first>Canary</first><last>Sample</last></service><status>OK</status></root>";
            assertEquals(normal, StructuredInput.protect(kit, normal, InputFormat.XML, null).protection().text());
        }
    }
    @Test void mismatchedSensitiveJsonFragmentCannotReportComplete() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String input = "INFO \"password\": [\"QAZ-first\"} \"QAZ-tail\"] status=OK";
            ProtectionResult protectedText = kit.protect(input);
            assertEquals(Completeness.PARTIAL, protectedText.completeness());
            assertFalse(protectedText.text().contains("QAZ-first"));
            assertFalse(protectedText.text().contains("QAZ-tail"));
        }
    }
    @Test
    void delimitedRecordsAndLiteralSecretStringsAreNeverSilentlySkipped() {
        // IO-02 / DET-06: 명시 구분자, 모든 줄바꿈, 일반 열 이름 및 실제 문자열/타입 스칼라 구별.
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (InputFormat format : new InputFormat[] {InputFormat.CSV, InputFormat.TSV}) {
                String sep = format == InputFormat.CSV ? "," : "\t";
                String other = format == InputFormat.CSV ? "\t" : ",";
                for (String eol : new String[] {"\n", "\r\n", "\r"}) {
                    String header = "password" + sep + "\"description" + other + "field\"" + sep + "status" + eol;
                    String input = header + "\"false\"" + sep + "normal" + sep + "OK" + eol;
                    StructuredInput.Result r = StructuredInput.protect(kit, input, format, null);
                    assertEquals(Completeness.COMPLETE, r.protection().completeness());
                    assertEquals(header + "\"[REDACTED]\"" + sep + "normal" + sep + "OK" + eol, r.protection().text());
                    assertTrue(r.structurePreserved());
                    assertEquals(r.protection().text(), StructuredInput.protect(kit, input, InputFormat.AUTO, null).protection().text());
                    String malformed = "password" + sep + "status" + eol + "\"QZX-Synthetic-Secret" + sep + "OK" + eol;
                    ProtectionResult incomplete = StructuredInput.protect(kit, malformed, InputFormat.AUTO, null).protection();
                    assertTrue(incomplete.completeness() != Completeness.COMPLETE);
                    assertFalse(incomplete.text().contains("QZX-Synthetic-Secret"));
                    assertThrows(PrivacyKitException.class, () -> StructuredInput.protect(kit,
                            header + "QZX-Synthetic-Secret" + sep + "OK" + eol, format, null));
                    assertThrows(PrivacyKitException.class, () -> StructuredInput.protect(kit,
                            header + "QZX-Synthetic-Secret" + sep + "normal" + sep + "OK" + sep + "extra" + eol, format, null));
                    String log = "message" + sep + "status" + eol + "password=QZX-Synthetic-Secret" + sep + "OK" + eol;
                    assertFalse(StructuredInput.protect(kit, log, format, null).protection().text().contains("QZX-Synthetic-Secret"));
                    for (String key : new String[] {"pass%77ord", "pass\\u0077ord"}) {
                        String h = eol + key + sep + "status" + eol;
                        assertEquals(h + "[REDACTED]" + sep + "OK" + eol, StructuredInput.protect(kit,
                                h + "QZX-Synthetic-Secret" + sep + "OK" + eol, format, null).protection().text());
                    }
                    String embedded = "message" + sep + "status" + eol + "\"password=\"\"QZX-Synthetic-Secret\"\"\"" + sep + "OK" + eol;
                    assertEquals(embedded.replace("QZX-Synthetic-Secret", "[REDACTED]"),
                            StructuredInput.protect(kit, embedded, format, null).protection().text());
                }
            }
            for (String value : new String[] {"none", "true", "false", "null", "undefined", "N/A", "-"}) {
                String text = "password=\"" + value + "\" status=OK";
                assertEquals("password=\"[REDACTED]\" status=OK", kit.protect(text).text());
                assertEquals("password=[REDACTED]\nstatus=OK", StructuredInput.protect(kit,
                        "password=" + value + "\nstatus=OK", InputFormat.PROPERTIES, null).protection().text());
                assertEquals("<root password=\"[REDACTED]\"/>", StructuredInput.protect(kit,
                        "<root password=\"" + value + "\"/>", InputFormat.XML, null).protection().text());
            }
            String scalar = "{\"password\":null,\"status\":true}";
            assertEquals(scalar, StructuredInput.protect(kit, scalar, InputFormat.JSON, null).protection().text());
            String placeholder = "password=${ENV_PASSWORD} status=OK";
            assertEquals(placeholder, kit.protect(placeholder).text());
        }
    }

}
