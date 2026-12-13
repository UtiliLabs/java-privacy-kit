package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.PrivacyKitFaults;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.io.StructuredInput;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.validation.ValidatorResult;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 복합 인코딩(S09) 회귀 시험: 같은 인코딩 값 안의 복수·중첩 보호 대상을 논리 좌표에서 합성하고 같은 표기로 재인코딩하는지,
 * 편집 증거·독립 감사가 논리값으로 판정하는지, 디코딩 불가·양립 불가만 안전 대체하는지 확인한다. 모든 값은 합성 데이터다.
 */
class CompositeEncodingTest {
    private static byte[] key(int seed) { byte[] k = new byte[32]; Arrays.fill(k, (byte) seed); return k; }

    private static void protectedAs(PrivacyKit k, String input, String expected) {
        ProtectionResult r = k.protect(input);
        assertEquals(expected, r.text(), input);
        assertEquals(Completeness.COMPLETE, r.completeness(), input + " " + r.warnings());
        assertTrue(k.verify(r.text()).ok(), "protected output must verify: " + r.text());
    }

    @Test
    void multipleTargetsInsideOneUrlEncodedValueKeepTheirNotation() {
        try (PrivacyKit k = PrivacyKit.create()) {
            protectedAs(k, "redirect q=user%40example.com%2C010-1234-5678 done", "redirect q=u***%40example.com%2C010-****-5678 done");
            // HTTP 요청 대상의 한 구성요소 안 디코딩 값도 보호한다(원문 구분자 없음).
            protectedAs(k, "GET /api?q=user%40example.com%2C010-1234-5678 HTTP/1.1", "GET /api?q=u***%40example.com%2C010-****-5678 HTTP/1.1");
            // 원문 필드 후보와 디코딩 후보가 같은 값을 가리키면 충돌 대체가 아니라 논리값 하나로 합성한다.
            protectedAs(k, "email=user%40example.com", "email=u***%40example.com");
            // 바뀌지 않은 인코딩 단위(%2D)는 원래 표기를 보존하고 가린 자리만 다시 쓴다.
            protectedAs(k, "contact=010%2D1234%2D5678", "contact=010%2D****%2D5678");
            // 원문에서는 %20이 경계를 가려 찾지 못하는 값도 디코딩 경계로 보호한다.
            protectedAs(k, "memo=%ED%99%8D%EA%B8%B8%EB%8F%99%20010-1234-5678", "memo=%ED%99%8D%EA%B8%B8%EB%8F%99%20010-****-5678");
        }
    }

    @Test
    void encodedFinancialAndIdentityValuesAreVerifiedInLogicalCoordinates() {
        try (PrivacyKit k = PrivacyKit.create()) {
            // 이전에는 원본 바이트(%20·보존 자릿수)를 미보호로 오판해 출력 전체를 대체했다.
            protectedAs(k, "card=4111%201111%201111%201111", "card=41**%20****%20****%20**11");
            protectedAs(k, "log={\\\"card\\\":\\\"4111 1111 1111 1111\\\",\\\"ssn\\\":\\\"900101-1234567\\\"}",
                    "log={\\\"card\\\":\\\"41** **** **** **11\\\",\\\"ssn\\\":\\\"******-*******\\\"}");
        }
    }

    @Test
    void nestedJsonEscapesAndXmlReferencesAreReencodedExactly() {
        try (PrivacyKit k = PrivacyKit.create()) {
            String three = "{\"a\":\"{\\\"b\\\":\\\"{\\\\\\\"email\\\\\\\":\\\\\\\"user@example.com\\\\\\\",\\\\\\\"mobile\\\\\\\":\\\\\\\"010-1234-5678\\\\\\\"}\\\"}\"}";
            ProtectionResult r = StructuredInput.protect(k, three, InputFormat.JSON, null).protection();
            assertEquals(three.replace("user@", "u***@").replace("010-1234-5678", "010-****-5678"), r.text());
            assertEquals(Completeness.COMPLETE, r.completeness());
            String xml = "<v>user&#64;example.com 010&#45;1234&#45;5678</v>";
            ProtectionResult x = StructuredInput.protect(k, xml, InputFormat.XML, null).protection();
            assertEquals("<v>u***&#64;example.com 010&#45;****&#45;5678</v>", x.text());
            assertEquals(Completeness.COMPLETE, x.completeness());
        }
    }

    @Test
    void base64PayloadIsProtectedInsideTheDecodedValueAndReencoded() {
        String json = "{\"email\":\"user@example.com\",\"phone\":\"010-1234-5678\"}";
        String payload = Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
        try (PrivacyKit k = PrivacyKit.create()) {
            ProtectionResult r = k.protect("payload=" + payload);
            String expected = Base64.getEncoder().encodeToString("{\"email\":\"u***@example.com\",\"phone\":\"010-****-5678\"}".getBytes(StandardCharsets.UTF_8));
            assertEquals("payload=" + expected, r.text());
            assertEquals(Completeness.COMPLETE, r.completeness());
            assertTrue(k.verify(r.text()).ok());
            // 정규 Base64가 아닌 임의 토큰은 해석하지 않는다(명시 payload 필드만). token 키 값은 인증 토큰이므로
            // 해석·재인코딩 없이 값 전체를 삭제한다(PROT-03: token 기본 전체 삭제).
            assertEquals("token=[REDACTED]", k.protect("token=" + payload).text());
        }
    }

    @Test
    void opaqueActionsInsideEncodedContainersRoundTrip() throws Exception {
        Policy encrypt = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.ENCRYPT).build();
        try (PrivacyKit k = PrivacyKit.builder().policy(encrypt).encryptionKey("e1", key(7)).build()) {
            ProtectionResult r = k.protect("redirect q=user%40example.com done");
            assertEquals(Completeness.COMPLETE, r.completeness(), r.warnings().toString());
            String value = r.text().substring("redirect q=".length(), r.text().length() - " done".length());
            String envelope = URLDecoder.decode(value, "UTF-8");
            assertEquals("user@example.com", k.decrypt(envelope));
            // 이스케이프 JSON 조각 안의 @ 표기 값(2단계): 논리값을 암호화한 뒤 같은 단계로 다시 쓴다.
            String json = "{\"a\":\"{\\\"email\\\":\\\"user\\u0040example.com\\\"}\"}";
            ProtectionResult j = StructuredInput.protect(k, json, InputFormat.JSON, null).protection();
            assertEquals(Completeness.COMPLETE, j.completeness());
            String token = j.text().substring(j.text().indexOf("JPK1:"), j.text().indexOf("\\\"}\"}"));
            assertEquals("user@example.com", k.decrypt(token));
        }
        Policy hmac = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.HMAC).build();
        try (PrivacyKit k = PrivacyKit.builder().policy(hmac).hmacKey("h1", key(5)).build()) {
            String xml = "<v>user&#64;example.com</v>";
            String first = StructuredInput.protect(k, xml, InputFormat.XML, null).protection().text();
            assertEquals(first, StructuredInput.protect(k, xml, InputFormat.XML, null).protection().text());
            assertFalse(first.contains("user") || first.contains("&#64;example"), first);
        }
    }

    @Test
    void independentAuditRecoversAndRejectsFaultyEditsOnEncodedValues() {
        String source = "card=4111%201111%201111%201111";
        // 편집 없음: 독립 감사가 디코딩 의무를 복구해 논리 좌표로 보호한다.
        try (PrivacyKit k = PrivacyKitFaults.firstPass(list -> new ArrayList<Candidate>())) {
            ProtectionResult r = k.protect(source);
            assertFalse(r.text().contains("%201111%201111"), r.text());
            assertNotEquals(Completeness.FAILED, r.completeness());
        }
        // 부분·오좌표 편집: 의무 구간을 다 덮지 못하면 출력 전체를 실패 처리한다(원문 노출 없음).
        try (PrivacyKit k = PrivacyKitFaults.firstPass(list -> {
            List<Candidate> out = new ArrayList<Candidate>();
            for (Candidate c : list) out.add(c.type.equals(PrivacyType.CARD_PAN) ? c.moved(c.start, c.start + 10) : c);
            return out;
        })) {
            ProtectionResult r = k.protect(source);
            assertEquals(Completeness.PARTIAL, r.completeness());
            assertFalse(r.text().contains("1111%201111"), r.text());
        }
        // Base64 payload 편집 없음: 논리 의무를 복구해 Base64로 다시 쓴다.
        String payload = Base64.getEncoder().encodeToString("password=QA!Synthetic".getBytes(StandardCharsets.UTF_8));
        try (PrivacyKit k = PrivacyKitFaults.firstPass(list -> new ArrayList<Candidate>())) {
            String out = k.protect("payload=" + payload).text();
            assertFalse(out.contains(payload), out);
            assertTrue(out.equals("[REDACTED]") || new String(Base64.getDecoder().decode(out.substring(8)), StandardCharsets.UTF_8).equals("password=[REDACTED]"), out);
        }
    }

    /** 무작위 시험(Seed 20261205·1·777)에서 찾은 경계 결함의 고정 회귀 */
    @Test
    void fuzzFoundEncodingBoundariesStayProtected() {
        try (PrivacyKit k = PrivacyKit.create()) {
            // 이스케이프 JSON 조각 안 문자열 값의 자체 escape(2단계): 이전에는 탐지하지 못했다.
            protectedAs(k, "msg={\\\"card\\\":\\\"41\\\\u00311\\\\u00201111 111\\\\u0031 1\\\\u00311\\\\u0031\\\"} end",
                    "msg={\\\"card\\\":\\\"41**\\\\u0020**** **** **1\\\\u0031\\\"} end");
            // 중복 키 조각은 엔진 실패가 아니라 구조 불완전(PARTIAL)이며 원문을 내보내지 않는다.
            ProtectionResult dup = k.protect("msg={\\\"card\\\":\\\"4111 1111 1111 1111\\\",\\\"card\\\":\\\"4111 1111 1111 1111\\\"} end");
            assertEquals(Completeness.PARTIAL, dup.completeness());
            assertFalse(dup.text().contains("1111 1111"), dup.text());
            // payload 값 뒤에 공백과 다른 단어가 이어져도 Base64는 공백 앞에서 끝나며, 내부 escape 값도 연다.
            String inner = "{\"email\":\"qa.c\\u0061nary@example.com\"}";
            String payload = Base64.getEncoder().encodeToString(inner.getBytes(StandardCharsets.UTF_8));
            ProtectionResult p = k.protect("payload=" + payload + " ok");
            assertEquals(Completeness.COMPLETE, p.completeness(), p.warnings().toString());
            String decoded = new String(Base64.getDecoder().decode(p.text().substring(8, p.text().length() - 3)), StandardCharsets.UTF_8);
            assertTrue(decoded.startsWith("{\"email\":\"q") && decoded.endsWith("@example.com\"}") && !decoded.contains("canary") && !decoded.contains("c\\u0061nary"), decoded);
            assertTrue(k.verify(p.text()).ok());
            // XML 문자 참조: 참조를 닫는 ';'는 값 구분자가 아니고, 구분자를 나타내는 참조(&#38;)는 다음 필드 경계다.
            String xml = "<root><v>email=&#x71;a.canar&#x79;@exa&#109;ple&#x2e;&#x63;&#x6f;m&#38;passwor&#100;=&#x51;Zca&#110;&#x61;ry&#x21;77</v></root>";
            ProtectionResult x = StructuredInput.protect(k, xml, InputFormat.XML, null).protection();
            assertEquals("<root><v>email=&#x71;*.******@exa&#109;ple&#x2e;&#x63;&#x6f;m&#38;passwor&#100;=[REDACTED]</v></root>", x.text());
            assertEquals(Completeness.COMPLETE, x.completeness());
            ProtectionResult last = StructuredInput.protect(k, "<root><v>password=QZca&#x6e;a&#114;y!7&#55;</v></root>", InputFormat.XML, null).protection();
            assertEquals("<root><v>password=[REDACTED]</v></root>", last.text());
        }
    }

    private static String b64(String s) { return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8)); }
    private static String unb64(String s) { return new String(Base64.getDecoder().decode(s), StandardCharsets.UTF_8); }

    /** payload 안에서 다시 인코딩된 값(URL·이스케이프 JSON·인코딩 필드명·XML 참조)도 단독 입력과 같은 결과로 보호한다(중간 QA-01). */
    @Test
    void nestedTransformsInsidePayloadMatchStandaloneProtection() {
        try (PrivacyKit k = PrivacyKit.create()) {
            for (String inner : new String[] {"GET /api?q=password%3DSecretAlpha%26status%3DOK HTTP/1.1", "GET /api?q=hello%26password%3DSecretAlpha HTTP/1.1",
                    "log={\\\"password\\\":\\\"SecretAlpha\\\"}", "memo=pass%77ord%3DSecretAlpha", "<v>password&#61;SecretAlpha</v>"}) {
                String plain = k.protect(inner).text();
                assertFalse(plain.contains("SecretAlpha"), plain);
                ProtectionResult r = k.protect("payload=" + b64(inner));
                assertEquals(Completeness.COMPLETE, r.completeness(), inner + " " + r.warnings());
                assertEquals(plain, unb64(r.text().substring(8)), inner);
                assertTrue(k.verify(r.text()).ok(), inner);
            }
        }
    }

    /** 복합 인코딩 값의 마스킹·암호화·HMAC은 논리 원문 기준이다(중간 QA-02). */
    @Test
    void policiesApplyToTheLogicalValueAcrossEncodings() throws Exception {
        String urlPayload = "payload=" + b64("{\"email\":\"user%40example.com\",\"status\":\"OK\"}");
        String escapedPayload = "payload=" + b64("{\"email\":\"user\\u0040example.com\",\"status\":\"OK\"}");
        try (PrivacyKit k = PrivacyKit.create()) {
            protectedAs(k, "email=user&#64;example.com", "email=u***&#64;example.com");
            ProtectionResult r = k.protect(urlPayload);
            assertEquals("{\"email\":\"u***%40example.com\",\"status\":\"OK\"}", unb64(r.text().substring(8)));
            assertEquals(Completeness.COMPLETE, r.completeness());
        }
        Policy encrypt = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.ENCRYPT).build();
        try (PrivacyKit k = PrivacyKit.builder().policy(encrypt).encryptionKey("e1", key(7)).build()) {
            for (String s : new String[] {urlPayload, escapedPayload, "email=user%40example.com"}) {
                ProtectionResult r = k.protect(s);
                assertEquals(Completeness.COMPLETE, r.completeness(), s);
                String v = r.text().startsWith("payload=") ? unb64(r.text().substring(8)) : r.text();
                v = URLDecoder.decode(v, "UTF-8");
                int a = v.indexOf("JPK1:"), e = v.indexOf('"', a);
                assertEquals("user@example.com", k.decrypt(v.substring(a, e < 0 ? v.length() : e)), s);
            }
        }
        Policy hmac = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.HMAC).build();
        try (PrivacyKit k = PrivacyKit.builder().policy(hmac).hmacKey("h1", key(5)).build()) {
            String plain = k.protect("email=user@example.com").text().substring("email=".length());
            String fromUrl = URLDecoder.decode(unb64(k.protect(urlPayload).text().substring(8)), "UTF-8");
            String fromEscape = unb64(k.protect(escapedPayload).text().substring(8));
            assertTrue(fromUrl.contains("\"email\":\"" + plain + "\""), fromUrl + " vs " + plain);
            assertTrue(fromEscape.contains("\"email\":\"" + plain + "\""), fromEscape + " vs " + plain);
        }
    }

    // ---- 합성기 단위 시험(결정적 변환) ----

    /** MASK: HEAD=앞 3자, TAIL=뒤 4자, 그 밖=숫자 전체를 가림. REDACT=[REDACTED], REPLACE=<R>. */
    private static final CoreEngine.ValueTransform T = (type, action, format, value, work) -> {
        switch (action) {
            case MASK:
                if ("HEAD".equals(format)) return "***" + value.substring(3);
                if ("TAIL".equals(format)) return value.substring(0, value.length() - 4) + "****";
                return value.replaceAll("[0-9]", "*");
            case REDACT: return MaskPlan.REDACTED;
            case REPLACE: return "<R>";
            default: throw new IllegalStateException();
        }
    };

    private static CandidateResolver.Selection sel(int a, int b, int depth, ProtectionAction action, String format) {
        Candidate c = new Candidate(a, b, PrivacyType.PHONE_MOBILE, "T." + a + "." + b, Candidate.Origin.FORMAT, 90, 0, ValidatorResult.PASSED, null, null).remap(a, b, depth);
        return new CandidateResolver.Selection(c, action, format);
    }

    private static CandidateResolver.Selection base64(int length, int a, int b, ProtectionAction action, String format) {
        Candidate c = new Candidate(a, b, PrivacyType.PHONE_MOBILE, "B." + a + "." + b, Candidate.Origin.FORMAT, 90, 0, ValidatorResult.PASSED, null, null)
                .encodedIn(0, length, EncodedSpan.BASE64, a, b);
        return new CandidateResolver.Selection(c, action, format);
    }

    private static Set<Candidate> conflicts() { return Collections.newSetFromMap(new IdentityHashMap<Candidate, Boolean>()); }

    @Test
    void overlappingMasksInOneEncodedValueAreUnitedInLogicalCoordinates() {
        String raw = "010%2D1234%2D5678";
        Set<Candidate> conflicts = conflicts();
        EditComposition.Piece p = new EditComposition(T, new WorkLimit(100000), new TransformNotes(), conflicts)
                .compose(raw, 0, Arrays.asList(sel(0, 17, EncodedSpan.DECODED, ProtectionAction.MASK, "HEAD"), sel(6, 17, EncodedSpan.DECODED, ProtectionAction.MASK, "TAIL")));
        assertEquals("***%2D1234%2D****", p.replacement);
        assertEquals(EncodedSpan.DECODED, p.depth);
        assertEquals(1, p.logical.size());
        assertEquals("***-1234-****", p.logical.get(0).replacement());
        assertTrue(conflicts.isEmpty());
        assertTrue(new EditPlan.Edit(0, 17, p.replacement, p.depth, p.opaque).logical(p.logical).logicalConsistent(raw, new WorkLimit(100000)));
    }

    @Test
    void coveringRedactionInsideNestedJsonEscapeIsNotAConflict() {
        String raw = "x\\\\\\\"y 1234"; // 2단계 JSON escape: 논리값 x"y 1234
        assertEquals("x\"y 1234", EncodedSpan.of(raw, 2, new WorkLimit(1000)).logical());
        Set<Candidate> conflicts = conflicts();
        EditComposition.Piece p = new EditComposition(T, new WorkLimit(100000), new TransformNotes(), conflicts)
                .compose(raw, 0, Arrays.asList(sel(0, raw.length(), 2, ProtectionAction.REDACT, null), sel(raw.length() - 4, raw.length(), 2, ProtectionAction.MASK, null)));
        assertEquals(MaskPlan.REDACTED, p.replacement);
        assertEquals(2, p.depth);
        assertTrue(conflicts.isEmpty());
    }

    @Test
    void base64MembersComposeByLogicalOverlapAndOnlyIncompatibleGroupsAreRedacted() {
        String logical = "a=1234 b=5678";
        String raw = Base64.getEncoder().encodeToString(logical.getBytes(StandardCharsets.UTF_8));
        Set<Candidate> conflicts = conflicts();
        CandidateResolver.Selection replace = base64(raw.length(), 2, 6, ProtectionAction.REPLACE, null);
        CandidateResolver.Selection mask = base64(raw.length(), 4, 6, ProtectionAction.MASK, null);
        CandidateResolver.Selection other = base64(raw.length(), 9, 13, ProtectionAction.MASK, null);
        EditComposition.Piece p = new EditComposition(T, new WorkLimit(100000), new TransformNotes(), conflicts)
                .compose(raw, 0, Arrays.asList(replace, mask, other));
        assertEquals("a=[REDACTED] b=****", new String(Base64.getDecoder().decode(p.replacement), StandardCharsets.UTF_8));
        assertEquals(EncodedSpan.BASE64, p.depth);
        assertEquals(2, conflicts.size());
        assertTrue(conflicts.contains(replace.candidate) && conflicts.contains(mask.candidate));
        // 편집 증거 검증: 실제 대체가 기록된 논리 편집과 다르면 거부한다(결과 변조 결함 주입).
        WorkLimit w = new WorkLimit(100000);
        EditPlan.Edit honest = new EditPlan.Edit(0, raw.length(), p.replacement, p.depth, false).logical(p.logical);
        assertTrue(honest.logicalConsistent(raw, w));
        String forged = Base64.getEncoder().encodeToString("a=[REDACTED] b=5678".getBytes(StandardCharsets.UTF_8));
        assertFalse(new EditPlan.Edit(0, raw.length(), forged, p.depth, false).logical(p.logical).logicalConsistent(raw, w));
        SourceText source = new SourceText(raw, raw.length() + 1, w);
        EditPlan.Output out = new EditPlan(Collections.singletonList(honest)).apply(source, w);
        assertTrue(out.trace().verify(raw, out.text(), Collections.singletonList(honest), w));
        EditPlan.Edit tampered = new EditPlan.Edit(0, raw.length(), forged, p.depth, false).logical(p.logical);
        EditPlan.Output bad = new EditPlan(Collections.singletonList(tampered)).apply(source, w);
        assertFalse(bad.trace().verify(raw, bad.text(), Collections.singletonList(tampered), w));
    }

    @Test
    void undecodableContainerFallsBackToExplicitSafeReplacement() {
        String raw = "ab\\x12"; // 잘못된 JSON escape: 논리값을 정할 수 없다.
        assertNull(EncodedSpan.of(raw, 1, new WorkLimit(1000)));
        Set<Candidate> conflicts = conflicts();
        EditComposition.Piece p = new EditComposition(T, new WorkLimit(100000), new TransformNotes(), conflicts)
                .compose(raw, 0, Collections.singletonList(sel(0, raw.length(), 1, ProtectionAction.MASK, null)));
        assertEquals(MaskPlan.REDACTED, p.replacement);
        assertEquals(0, p.depth);
        assertEquals(1, conflicts.size());
        // 짝 없는 대리 문자로 풀리는 표기는 논리값으로 열지 않는다.
        assertNull(EncodedSpan.of("\\uD800", 1, new WorkLimit(1000)));
    }

    @Test
    void sharedBudgetBoundsComposition() {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 200; i++) b.append("%2D");
        String raw = b.toString();
        assertThrows(WorkLimit.Exhausted.class, () -> new EditComposition(T, new WorkLimit(50), new TransformNotes(), conflicts())
                .compose(raw, 0, Collections.singletonList(sel(0, raw.length(), EncodedSpan.DECODED, ProtectionAction.MASK, null))));
    }

    @Test
    void logicalMappingSnapsToEncodingUnitsAndPreservesUnchangedUnits() {
        WorkLimit w = new WorkLimit(10000);
        EncodedSpan s = EncodedSpan.of("x%41y", EncodedSpan.DECODED, w);
        assertEquals("xAy", s.logical());
        assertEquals(1, s.logicalStart(2));
        assertEquals(2, s.logicalEnd(2));
        assertEquals("x%41*", s.encode("xA*", w));
        // 가림 문자(*)는 URL 표기에서 그대로 쓸 수 있는 문자다.
        assertEquals("x**", s.encode("x**", w));
        // 구조 문자 escape는 재인코딩과 대칭이다.
        EncodedSpan q = EncodedSpan.of("a\\\"b", EncodedSpan.DECODED, w);
        assertEquals("a\"b", q.logical());
        assertEquals("a\\\"*", q.encode("a\"*", w));
        assertEquals("a\"*", EncodedSpan.of(q.encode("a\"*", w), EncodedSpan.DECODED, w).logical());
        // 길이가 바뀌는 보호값은 컨테이너 표기 방식으로 전체를 다시 쓴다.
        assertEquals("%5BREDACTED%5D", EncodedSpan.of("a%40b", EncodedSpan.DECODED, w).encode(MaskPlan.REDACTED, w));
    }
}
