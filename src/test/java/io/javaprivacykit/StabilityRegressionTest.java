package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.io.StreamProtection;
import io.javaprivacykit.io.StructuredInput;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * 안정성 회귀시험: 공개 API의 경계 입력, 손상 구조의 결정적 난수 조합, 사용자 보호 함수 결함, 동시 사용, 스트림 장애,
 * 입력 한도에서 미처리 런타임 예외·원문 노출·불완전 결과의 완료 위장이 없는지 확인한다.
 * 모든 값은 합성 값이며, 실패 메시지에는 원문 대신 Seed·반복 번호·형식만 남긴다.
 */
class StabilityRegressionTest {
    /** 보호 결과에 남으면 안 되는 합성 비밀 값 */
    private static final String CANARY = "QAZ-Stability-Canary9!";
    /** 고정 회귀 Seed(실패 재현용) */
    private static final long FIXED_SEED = 20261204L;
    /**
     * 과거 신규 Seed에서 원문 노출을 재현한 Seed(고정 회귀): 여러 줄 SQL 리터럴·식별자, 루트 밖 XML 텍스트,
     * 손상된 XML 조각 본문, CSV 머리글 칸, 닫히지 않은 SQL 괄호·줄 끝 연산자 뒤 인증 필드 행, 여러 줄 SQL 대괄호 식별자.
     * 조각 목록을 바꾸면 재현이 달라진다.
     */
    private static final long[] REGRESSION_SEEDS = {1097674849809899L, 1097678502256400L, 1097770125367699L,
        1097845576831199L, 1097855673657500L, 1097858214521100L, 1137711751585700L, 1138000909199000L};
    /** 손상 입력을 만드는 조각: 열린/닫힌 괄호·인용, 구조·SQL·인코딩·제어 문자, 유니코드 경계(회귀 Seed 재현을 위해 순서·내용 고정) */
    private static final String[] FRAGMENTS = {"{", "}", "[", "]", "\"", "'", "`", "(", ")", "<root>", "</root>", "<a ",
        "<!--", "]]>", "<![CDATA[", "\"key\":", "\"key\":\"", "key: ", "- ", "|", "\n  ", "\r\n", "\r", "\t", " ", "  ",
        "SELECT * FROM t WHERE c='", "INSERT INTO t VALUES ('", "--", "/*", "*/", "\\", "\\u00", "\\u0041", "%7", "%3D",
        "${", "}", "jdbc:x://u:", "Bearer ", "Authorization: ", "-----BEGIN PRIVATE KEY-----", "010-", "4111 1111 ",
        "주민번호 ", "성명: ", "\uD800", "\uDC00", "\u0000", "\u001b[0m", "=", ":", ",", ";", "&", "?", "#", "@",
        "가", "A", "9", "....", "=="};
    /** 손상 입력과 함께 쓰는 형식(자동 인식·명시 구조 형식 모두) */
    private static final InputFormat[] FORMATS = {InputFormat.AUTO, InputFormat.TEXT, InputFormat.JSON, InputFormat.XML,
        InputFormat.YAML, InputFormat.CSV, InputFormat.TSV, InputFormat.PROPERTIES};

    /** 제품 예외(PrivacyKitException)만 허용하고 그 밖의 예외·오류는 실패로 기록한다. */
    private interface Call<T> {
        T run() throws Exception;
    }

    /** Java 8 호환 문자열 반복 */
    private static String repeat(String unit, int count) {
        StringBuilder b = new StringBuilder(unit.length() * count);
        for (int i = 0; i < count; i++) {
            b.append(unit);
        }
        return b.toString();
    }

    private static <T> T guarded(String label, Call<T> call) {
        try {
            return call.run();
        } catch (PrivacyKitException expected) {
            return null; // 명시적인 제품 오류(입력 거부·안전 실패)는 계약 안의 결과다.
        } catch (Exception | StackOverflowError | AssertionError unexpected) {
            fail(label + " -> " + unexpected.getClass().getName());
            return null;
        }
    }

    @Test
    void publicApiHandlesNullEmptyAndMalformedTextWithProductErrorsOnly() {
        String[] inputs = {null, "", " ", "\t\n", "\uD800", "\uDC00x", "a\uD800b", "\u0000", "\u001b[0m",
            "password=", "password=\"", "{", "[{\"a\":", "<a><b>", "'", "SELECT 'unterminated"};
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (int i = 0; i < inputs.length; i++) {
                final String in = inputs[i];
                final String label = "input#" + i;
                guarded(label + " detect", () -> kit.detect(in));
                ProtectionResult p = guarded(label + " protect", () -> kit.protect(in));
                if (p != null && p.completeness() != Completeness.COMPLETE && p.completeness() != Completeness.EMPTY
                        && p.completeness() != Completeness.DISABLED) {
                    assertFalse(p.warnings().isEmpty(), label + " incomplete result needs a reason");
                }
                guarded(label + " mask", () -> kit.mask(in));
                guarded(label + " verify", () -> kit.verify(in));
                guarded(label + " simulate", () -> kit.simulate(in));
                guarded(label + " classify", () -> kit.classify(in));
                guarded(label + " validate", () -> kit.validate(PrivacyType.EMAIL, in));
                guarded(label + " maskType", () -> kit.mask(PrivacyType.PHONE_MOBILE, in));
                guarded(label + " batch", () -> kit.protectBatch(Arrays.asList("ok", in, "password=" + CANARY)));
                for (InputFormat format : FORMATS) {
                    guarded(label + " structured " + format, () -> StructuredInput.protect(kit, in, format, null));
                }
            }
            // 키가 없는 암호화·HMAC·복호화는 평문 대체 없이 제품 오류로 끝난다.
            for (Call<?> call : Arrays.<Call<?>>asList(() -> kit.encrypt("x"), () -> kit.hmac(PrivacyType.EMAIL, "x"),
                    () -> kit.decrypt("not-an-envelope"))) {
                assertThrows(PrivacyKitException.class, call::run);
            }
            assertThrows(PrivacyKitException.class, () -> kit.validate(null, "x"));
            assertThrows(PrivacyKitException.class, () -> kit.protectRecord((String) null, "X", null));
        }
    }

    @Test
    void deterministicMalformedInputsNeverThrowOrLeakTheMarkedSecret() {
        long fresh = System.nanoTime();
        try (PrivacyKit kit = PrivacyKit.create()) {
            long[] seeds = Arrays.copyOf(REGRESSION_SEEDS, REGRESSION_SEEDS.length + 2);
            seeds[seeds.length - 2] = FIXED_SEED;
            seeds[seeds.length - 1] = fresh;
            for (long seed : seeds) {
                Random random = new Random(seed);
                for (int round = 0; round < 120; round++) {
                    String input = malformed(random);
                    String label = "seed=" + seed + " round=" + round;
                    ProtectionResult general = guarded(label + " protect", () -> kit.protect(input));
                    if (general != null) {
                        assertFalse(general.text().contains(CANARY), label + " general output leaked the secret");
                    }
                    InputFormat format = FORMATS[random.nextInt(FORMATS.length)];
                    StructuredInput.Result structured = guarded(label + " " + format,
                            () -> StructuredInput.protect(kit, input, format, null));
                    if (structured != null) {
                        assertFalse(structured.protection().text().contains(CANARY),
                                label + " " + format + " output leaked the secret");
                    }
                }
            }
        }
    }

    /** 손상 조각 사이에 "password=비밀" 한 개를 넣는다(줄 시작 위치는 다른 조각이 깨지 않게 줄바꿈 뒤에 둔다). */
    private static String malformed(Random random) {
        StringBuilder b = new StringBuilder();
        int before = 1 + random.nextInt(12);
        for (int i = 0; i < before; i++) {
            b.append(FRAGMENTS[random.nextInt(FRAGMENTS.length)]);
        }
        // 앞 조각이 역슬래시로 끝나면 Properties 행 연속으로 다음 줄이 앞 키에 합쳐지므로(키 "…password"), 빈 줄을 하나 더 넣어
        // 비밀 행이 모든 형식에서 독립 논리 행이 되게 한다(정답 가정 보정, 다른 Seed의 입력은 그대로).
        if (b.charAt(b.length() - 1) == '\\') {
            b.append('\n');
        }
        b.append('\n').append("password=").append(CANARY).append('\n');
        int after = random.nextInt(12);
        for (int i = 0; i < after; i++) {
            b.append(FRAGMENTS[random.nextInt(FRAGMENTS.length)]);
        }
        return b.toString();
    }

    @Test
    void customProtectorFaultsAreContainedWithoutRawOutput() {
        String value = "qa.stability@example.invalid";
        String text = "mail " + value + " end";
        List<io.javaprivacykit.spi.CustomProtector> faults = new ArrayList<io.javaprivacykit.spi.CustomProtector>();
        faults.add((type, v) -> { throw new IllegalStateException("synthetic protector fault"); });
        faults.add((type, v) -> null);
        faults.add((type, v) -> v);
        faults.add((type, v) -> "\uD800");
        Policy policy = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.CUSTOM).build();
        for (int i = 0; i < faults.size(); i++) {
            try (PrivacyKit kit = PrivacyKit.builder().policy(policy).customProtector(PrivacyType.EMAIL, faults.get(i))
                    .build()) {
                ProtectionResult r = guarded("fault#" + i, () -> kit.protect(text));
                assertTrue(r != null, "fault#" + i + " must return a result");
                assertFalse(r.text().contains(value), "fault#" + i + " leaked the protected value");
            }
        }
    }

    @Test
    void concurrentUseIsDeterministicAndClosedInstancesFailExplicitly() throws Exception {
        List<String> inputs = Arrays.asList("성명: 홍길동 연락처 010-0000-1234", "password=" + CANARY + " status=OK",
                "{\"email\":\"qa.user@example.invalid\",\"card\":\"4111111111111111\"}", "plain text only");
        PrivacyKit kit = PrivacyKit.create();
        List<String> expected = new ArrayList<String>();
        for (String in : inputs) {
            expected.add(kit.protect(in).text());
        }
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<Boolean>> futures = new ArrayList<Future<Boolean>>();
            for (int t = 0; t < 8; t++) {
                final int offset = t;
                futures.add(pool.submit(new Callable<Boolean>() {
                    @Override
                    public Boolean call() {
                        for (int i = 0; i < 100; i++) {
                            int k = (i + offset) % inputs.size();
                            if (!expected.get(k).equals(kit.protect(inputs.get(k)).text())) {
                                return false;
                            }
                        }
                        return true;
                    }
                }));
            }
            for (Future<Boolean> f : futures) {
                assertTrue(f.get(60, TimeUnit.SECONDS), "concurrent result differs from sequential result");
            }
        } finally {
            pool.shutdown();
            assertTrue(pool.awaitTermination(60, TimeUnit.SECONDS));
        }
        kit.close();
        kit.close(); // 반복 종료는 안전하다.
        assertEquals(ErrorCode.CLOSED, assertThrows(PrivacyKitException.class, () -> kit.protect("x")).code());
        assertEquals(ErrorCode.CLOSED, assertThrows(PrivacyKitException.class, () -> kit.verify("x")).code());
    }

    @Test
    void streamFailuresBecomeProductErrorsAndCallerStreamsStayOpen() {
        AtomicBoolean inputClosed = new AtomicBoolean(), outputClosed = new AtomicBoolean();
        InputStream failingInput = new InputStream() {
            private int served;
            @Override public int read() throws IOException {
                if (served++ < 16) {
                    return 'a';
                }
                throw new IOException("synthetic read failure");
            }
            @Override public void close() { inputClosed.set(true); }
        };
        ByteArrayOutputStream sink = new ByteArrayOutputStream() {
            @Override public void close() { outputClosed.set(true); }
        };
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertEquals(ErrorCode.IO_FAILED, assertThrows(PrivacyKitException.class, () -> StreamProtection.protect(kit,
                    failingInput, StandardCharsets.UTF_8, sink, StandardCharsets.UTF_8, null)).code());
            OutputStream failingOutput = new OutputStream() {
                @Override public void write(int b) throws IOException { throw new IOException("synthetic write failure"); }
                @Override public void close() { outputClosed.set(true); }
            };
            byte[] data = ("password=" + CANARY + "\n").getBytes(StandardCharsets.UTF_8);
            assertEquals(ErrorCode.IO_FAILED, assertThrows(PrivacyKitException.class, () -> StreamProtection.protect(kit,
                    new ByteArrayInputStream(data), StandardCharsets.UTF_8, failingOutput, StandardCharsets.UTF_8, null))
                    .code());
            byte[] invalid = {'p', 'w', '=', (byte) 0xC3, (byte) 0x28};
            assertEquals(ErrorCode.ENCODING_ERROR, assertThrows(PrivacyKitException.class, () -> StreamProtection.protect(
                    kit, new ByteArrayInputStream(invalid), StandardCharsets.UTF_8, new ByteArrayOutputStream(),
                    StandardCharsets.UTF_8, null)).code());
        }
        assertFalse(inputClosed.get(), "caller input stream must not be closed");
        assertFalse(outputClosed.get(), "caller output stream must not be closed");
    }

    @Test
    void oversizedInputAndExcessiveRuleWorkFailClosed() {
        String input = "plain prefix text " + repeat("x",64) + " password=" + CANARY;
        try (PrivacyKit small = PrivacyKit.builder().maxInputChars(32).build()) {
            ProtectionResult closed = small.protect(input);
            assertEquals(Completeness.PARTIAL, closed.completeness());
            assertFalse(closed.text().contains(CANARY));
            DetectionResult detected = small.detect(input);
            assertTrue(detected.diagnostics().contains("INPUT_LIMIT_EXCEEDED"));
        }
        // 작업량이 큰 사용자 규칙도 시간 안에 끝나며, 한도를 넘으면 미검사 원문을 내보내지 않는다.
        long start = System.nanoTime();
        try (PrivacyKit kit = guarded("heavy rule build", () -> PrivacyKit.builder()
                .rule(io.javaprivacykit.detection.ForcedRule.builder("QA_HEAVY").type(PrivacyType.CUSTOMER_ID)
                        .pattern("(?:[a-z]{0,40}[0-9]{0,40}){1,25}Z").build()).build())) {
            if (kit != null) {
                String heavy = repeat("a1",4000) + " password=" + CANARY;
                ProtectionResult r = kit.protect(heavy);
                assertFalse(r.text().contains(CANARY));
            }
        }
        assertTrue(TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - start) < 60, "work limit must bound the run time");
    }

    /**
     * ADD-02: "[2026-12-05 …] INFO", "<14>" syslog, "[0] …" 같은 로그 머리를 JSON·XML로 오인해 구조 불완전(PARTIAL)로 차단하지 않는다.
     * 일반 텍스트로 전체 검사하며 같은 행의 자격증명은 보호한다. 올바른 스칼라 배열 JSON은 구조로, 깨진 객체 JSON은 안전 실패로 유지한다.
     */
    @Test
    void bracketAndAngleLogHeadersAreTextNotBrokenStructures() {
        String[] logs = {"[2026-12-05 10:00:00] INFO user=demo status=OK\n[2026-12-05 10:00:01] INFO done",
            "<14>Dec 5 10:00:00 host app: user=demo status=OK", "<<< marker >>> user=demo", "[-] dash log", "[0] item zero",
            "[true] flag log", "[null] value", "[1,2] then text"};
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String log : logs) {
                ProtectionResult r = kit.protect(log);
                assertEquals(Completeness.COMPLETE, r.completeness(), log);
                assertEquals(log, r.text());
            }
            ProtectionResult secret = kit.protect("[2026-12-05 10:00:01] WARN password=Qa-Synth-Log-2! status=FAIL");
            assertEquals(Completeness.COMPLETE, secret.completeness());
            assertFalse(secret.text().contains("Qa-Synth-Log-2!"));
            assertEquals(Completeness.COMPLETE, kit.protect("[1, 2, 3]").completeness());
            // 객체로 시작하는 깨진 JSON은 기존처럼 구조 불완전으로 안전 실패한다.
            assertTrue(kit.protect("{\"password\":\"Qa-Synth-Log-3!\"").completeness() != Completeness.COMPLETE);
        }
    }
}
