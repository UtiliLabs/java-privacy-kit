package io.javaprivacykit;

import io.javaprivacykit.advisor.RuleAdvisor;
import io.javaprivacykit.advisor.RuleSuggestionRequest;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.integration.DataInspection;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.io.ObjectProtection;
import io.javaprivacykit.io.StreamProtection;
import io.javaprivacykit.io.StructuredInput;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.InputFormat;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.Reader;
import java.io.StringReader;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.sql.ResultSet;
import java.util.AbstractMap;
import java.util.Base64;
import java.util.Collections;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** 합성 값으로 외부 경계, 자연어·구조 판정 및 보호 결과의 QA37 회귀를 검증한다. */
class Qa37RegressionTest {
    private static final String CANARY = "SyntheticOnlySecret9!";

    @Test
    void externalProductExceptionsKeepOnlyTheCode() {
        Reader reader = reader(() -> { throw exposed(); });
        InputStream stream = new InputStream() { @Override public int read() { throw exposed(); } };
        assertSanitized(() -> JpkConfig.defaults().withReader(reader));
        assertSanitized(() -> JpkConfig.defaults().withStream(stream));
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertSanitized(() -> StructuredInput.protectReader(kit, reader, InputFormat.JSON, null));
            assertSanitized(() -> StructuredInput.protectStream(kit, stream, StandardCharsets.UTF_8, InputFormat.JSON, null));
            assertSanitized(() -> StreamProtection.protect(kit, reader, new StringWriter(), null));
            assertSanitized(() -> ObjectProtection.protect(kit, new AbstractMap<String, Object>() {
                @Override public Set<Entry<String, Object>> entrySet() { throw exposed(); }
            }, null));
            Iterable<String> headers = () -> { throw exposed(); };
            assertSanitized(() -> DataInspection.headers(kit, Collections.singletonMap("X-Test", headers)));
            ResultSet row = (ResultSet) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[]{ResultSet.class}, (proxy, method, args) -> { throw exposed(); });
            assertSanitized(() -> DataInspection.currentRow(kit, row));
        }
    }

    @Test
    void readerAndHeaderIteratorRejectSameInstanceReentry() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            Runnable callback = () -> kit.detect("ordinary");
            assertEquals(ErrorCode.PROCESSING_FAILED, assertThrows(PrivacyKitException.class,
                    () -> StructuredInput.protectReader(kit, reader(callback), InputFormat.JSON, null)).code());
            Iterable<String> headers = () -> { callback.run(); return Collections.singletonList("ok").iterator(); };
            assertEquals(ErrorCode.PROCESSING_FAILED, assertThrows(PrivacyKitException.class,
                    () -> DataInspection.headers(kit, Collections.singletonMap("X-Test", headers))).code());
            assertEquals(Completeness.COMPLETE, kit.detect("ordinary").completeness());
        }
    }

    @Test
    void yamlSourcesUseTheSameUtf8SizeLimit() {
        JpkConfig defaults = JpkConfig.defaults();
        int max = 1024 * 1024;
        for (String token : new String[]{"a", "한", "😀"}) {
            for (int size : new int[]{max - 1, max, max + 1}) {
                StringBuilder yaml = new StringBuilder("\ufeff#");
                int bytes = token.getBytes(StandardCharsets.UTF_8).length;
                for (int n = 4; n + bytes <= size; n += bytes) { yaml.append(token); }
                while (yaml.toString().getBytes(StandardCharsets.UTF_8).length < size) { yaml.append('x'); }
                String text = yaml.toString();
                Runnable[] load = {() -> JpkConfig.parse(text), () -> defaults.withReader(new StringReader(text)),
                    () -> defaults.withStream(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)))};
                for (Runnable loadOne : load) {
                    if (size <= max) { assertDoesNotThrow(loadOne::run); }
                    else { assertEquals(ErrorCode.INVALID_CONFIG, assertThrows(PrivacyKitException.class, loadOne::run).code()); }
                }
            }
        }
    }

    @Test
    void shortCustomRepresentationsDoNotExposeProtectedValues() {
        PrivacyType type = PrivacyType.of("QA37_VALUE");
        Policy policy = Policy.builder().action(type, ProtectionAction.CUSTOM).build();
        for (String raw : new String[]{"a", "ab", "abc", "한", "😀", "!!!", "@#$"}) {
            ForcedRule rule = ForcedRule.builder("QA37_VALUE").type(type).anchor("ref=")
                    .pattern(Pattern.quote(raw) + "(?= )").action(ProtectionAction.CUSTOM).build();
            String base64 = Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
            String url = Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder percent = new StringBuilder();
            for (byte b : raw.getBytes(StandardCharsets.UTF_8)) { percent.append(String.format(Locale.ROOT, "%%%02X", b & 0xff)); }
            String nested = Base64.getUrlEncoder().withoutPadding().encodeToString(percent.toString().getBytes(StandardCharsets.US_ASCII));
            for (String output : new String[]{"prefix" + raw + "suffix", raw.toUpperCase(Locale.ROOT), base64, url, percent.toString(), nested, "ZXV_TOKEN"}) {
                try (PrivacyKit kit = PrivacyKit.builder().policy(policy).rule(rule).customProtector(type, (t, value) -> output).build()) {
                    for (boolean recheck : new boolean[]{false, true}) {
                        ProtectionResult r = kit.protect("ref=" + raw + " status=KEEP", kit.defaultOptions().recheck(recheck));
                        boolean safe = "ZXV_TOKEN".equals(output);
                        assertEquals(safe ? Completeness.COMPLETE : Completeness.PARTIAL, r.completeness(), raw + "/" + output);
                        assertEquals("ref=" + (safe ? output : "[REDACTED]") + " status=KEEP", r.text(), raw + "/" + output);
                    }
                }
            }
        }
    }

    @Test
    void nullableRepeatCapturesMatchJavaAndLeaveEmptyGroupsUnprotected() {
        Random random = new Random(3620261212L);
        String[] inputs = Stream.concat(Stream.of("", "a", "b", "ab", "QaZ", "aabbaZ"),
                random.ints(120, 0, 256).mapToObj(n -> Integer.toBinaryString(n).replace('0', 'a').replace('1', 'b')))
                .toArray(String[]::new);
        for (String expression : new String[]{"(a?b?)*", "(a?b?)*?", "(a?b?)+", "(a?b?){1,4}", "Q(a?b?)*Z",
                "(?<chunk>a?(b?))*", "((a?)*b?)*", "(?:a?|b?)*", "(a?|b?)*?b", "(a?|b?){1,4}", "(a?|b?){2,4}?"}) {
            RulePattern p = RulePattern.compile(expression, false);
            for (String text : inputs) {
                Matcher expected = Pattern.compile(expression).matcher(text);
                RulePattern.Cursor actual = p.matcher(text, new WorkLimit(200000));
                assertEquals(expected.matches(), actual.matches(), expression + " " + text);
                if (expected.matches()) {
                    for (int g = 0; g <= expected.groupCount(); g++) {
                        assertEquals(expected.start(g), actual.start(g), expression + " " + text + " whole group " + g);
                        assertEquals(expected.end(g), actual.end(g), expression + " " + text + " whole group " + g);
                    }
                }
                expected.reset();
                actual = p.matcher(text, new WorkLimit(200000));
                while (expected.find()) {
                    assertTrue(actual.find(), expression + " " + text);
                    for (int g = 0; g <= expected.groupCount(); g++) {
                        assertEquals(expected.start(g), actual.start(g), expression + " " + text + " group " + g);
                        assertEquals(expected.end(g), actual.end(g), expression + " " + text + " group " + g);
                    }
                }
                assertFalse(actual.find(), expression + " " + text);
            }
        }
        try (PrivacyKit kit = PrivacyKit.builder().rule(ForcedRule.builder("EMPTY_CAPTURE")
                .type(PrivacyType.of("QA37_VALUE")).pattern("Q(a?b?)*Z").targetGroup("1").build()).build()) {
            assertEquals("QaZ", kit.protect("QaZ").text());
        }
    }

    @Test
    void naturalLanguageAndMalformedEmbeddedJsonPreserveTheirContracts() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String[] example : new String[][]{
                {"The user's password changed from QaOld9! to QaNew8!.", "QaOld9!", "QaNew8!"},
                {"QaReverse9! is now the account password.", "QaReverse9!"},
                {"The login secret is QaLogin9!.", "QaLogin9!"},
                {"His religion is Buddhism.", "Buddhism"},
                {"The patient suffered a fracture.", "fracture"},
                {"직원은 푸른노조에 가입했다.", "푸른노조"},
                {"김민수의 신념은 채식주의이다.", "채식주의"},
                {"고객은 미래당에 가입했다.", "미래당"}
            }) {
                ProtectionResult r=kit.protect(example[0]);
                for (int i=1;i<example.length;i++) { assertFalse(r.text().contains(example[i]), example[0] + " " + r.text()); }
                assertEquals(Completeness.COMPLETE, r.completeness(), example[0]);
            }
            for (String general : new String[]{"Buddhism is a religion.", "Fracture treatment guidelines.",
                    "노조에 대한 일반 안내입니다.", "신념 형성에 대한 설명이다."}) { assertEquals(general, kit.protect(general).text()); }
            ProtectionResult money=kit.protect("직원 김민수의 급여는 450만원이다 status=KEEP");
            assertEquals(Completeness.COMPLETE,money.completeness());
            assertTrue(money.text().contains("원이다 status=KEEP"));
            assertFalse(money.text().contains("450"));
            ProtectionResult broken=kit.protect("INFO {\"password\":\"QaProof!982\", broken-key: \"ok\"}");
            assertEquals(Completeness.PARTIAL,broken.completeness());
            assertFalse(broken.text().contains("QaProof!982"));
            assertThrows(PrivacyKitException.class, () -> kit.protectRecord(null,"layout",null));
            assertThrows(PrivacyKitException.class, () -> RuleAdvisor.suggest(null,RuleSuggestionRequest.of("data=QA42","QA42")));
        }
    }

    private static PrivacyKitException exposed() {
        return new PrivacyKitException(ErrorCode.IO_FAILED, CANARY, new IllegalStateException(CANARY));
    }

    private static void assertSanitized(Runnable action) {
        PrivacyKitException e = assertThrows(PrivacyKitException.class, action::run);
        assertEquals(ErrorCode.IO_FAILED, e.code());
        assertFalse(e.getMessage().contains(CANARY));
        assertNull(e.getCause());
    }

    private static Reader reader(Runnable callback) {
        return new Reader() {
            @Override public int read(char[] buffer,int offset,int length) { callback.run(); return -1; }
            @Override public void close() { }
        };
    }
}
