package io.javaprivacykit.cli;

import io.javaprivacykit.Jpk;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.internal.store.Home;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CLI 업무·조회 명령 검증(API-07 동등성, CLI-02~06): stdin·파일 입력, 원문 비노출, 종료 코드, 약어 동일 경로, JSON 봉투,
 * 출력 파일 안전 쓰기, 문자셋, 키 파일, Java API와 같은 결과. 입력은 모두 합성 값이다(KR-11).
 */
class CliDataTest {

    private static final String SAMPLE = "성명: 홍길동 연락처: 010-0000-1234 메일 user@example.com 카드 4111 1111 1111 1111";

    @TempDir
    Path dir;

    @TempDir
    static Path installed;

    @BeforeAll
    static void initializeCli() {
        // 기존 API 동등성 검증도 실제 운영 스냅샷을 사용하는 CLI 경로를 실행한다.
        Path credential = installed.resolve("fixture.pass");
        Home.writeNew(credential, "Test-Fixture-28!".getBytes(StandardCharsets.UTF_8));
        CliTest.Result setup = run("", "init", "--new-pass-file", credential.toString(), "--recovery-output",
                installed.resolve("fixture.recovery").toString(), "--yes", "--json");
        assertEquals(0, setup.code, setup.out + setup.err);
    }

    static CliTest.Result run(String stdin, String... args) {
        String[] command = new String[args.length + 2];
        command[0] = "--home";
        command[1] = installed.resolve("jpk-home").toString();
        System.arraycopy(args, 0, command, 2, args.length);
        return execute(stdin, command);
    }

    static CliTest.Result execute(String stdin, String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = JpkCli.run(args, new ByteArrayInputStream(stdin.getBytes(StandardCharsets.UTF_8)), out, err);
        return new CliTest.Result(code, new String(out.toByteArray(), StandardCharsets.UTF_8),
                new String(err.toByteArray(), StandardCharsets.UTF_8));
    }

    @Test
    void detectAndVerifyNeverEchoRawValues() {
        CliTest.Result r = run(SAMPLE, "detect", "--json");
        assertEquals(1, r.code); // 발견 시 1(CLI-02)
        assertTrue(r.out.startsWith("{\"schema\":\"jpk.cli/1\",\"command\":\"detect\",\"ok\":true,\"exitCode\":1,"));
        assertTrue(r.out.contains("\"type\":\"PHONE_MOBILE\""));
        for (String raw : new String[] {"010-0000-1234", "user@example.com", "4111", "홍길동"}) {
            assertFalse(r.out.contains(raw) || r.err.contains(raw), "raw value leaked: " + raw);
        }
        assertEquals(0, run("평범한 문장입니다", "det").code);
        assertEquals(run(SAMPLE, "detect").out, run(SAMPLE, "det").out);
        CliTest.Result only = run(SAMPLE, "detect", "-t", "EMAIL", "-j");
        assertTrue(only.out.contains("\"count\":1"), only.out);
        // verify: 원문이 남으면 1, 마스킹된 텍스트는 0
        assertEquals(1, run(SAMPLE, "verify").code);
        String masked = Jpk.mask(SAMPLE);
        CliTest.Result ok = run(masked, "verify", "--json");
        assertEquals(0, ok.code, ok.out);
        assertTrue(ok.out.contains("\"ok\":true"));
    }

    @Test
    void userOutputCommandsPreserveSampleAndRunningJar() throws Exception {
        Path sample = dir.resolve("synthetic-advice.txt");
        byte[] sampleBytes = "ref=[[QX-123456]]".getBytes(StandardCharsets.UTF_8);
        Files.write(sample, sampleBytes);
        CliTest.Result same = run("", "rule", "suggest", "-f", sample.toString(), "--marked", "-o",
                sample.toString(), "--force");
        assertEquals(2, same.code, same.err);
        assertArrayEquals(sampleBytes, Files.readAllBytes(sample));
        Path origin = java.nio.file.Paths.get(System.getProperty("jpk.test.jar"));
        Path copy = Files.copy(origin, dir.resolve("release-copy.jar"));
        byte[] original = Files.readAllBytes(copy);
        String javaHome = System.getProperty("java.home");
        String executable = java.nio.file.Paths.get(javaHome, "bin", "java").toString();
        for (String[] options : new String[][] {{"mask", "-f", sample.toString()},
                {"config", "default"}, {"test", "generate"},
                {"rule", "suggest", "--marked", "-f", sample.toString()}}) {
            java.util.List<String> args = new java.util.ArrayList<String>(Arrays.asList(executable, "-jar",
                    copy.toString(), "--home", installed.resolve("jpk-home").toString()));
            args.addAll(Arrays.asList(options));
            args.addAll(Arrays.asList("-o", copy.toString(), "--force"));
            Process launched = new ProcessBuilder(args).redirectErrorStream(true).start();
            launched.getOutputStream().close();
            assertTrue(launched.waitFor(20, java.util.concurrent.TimeUnit.SECONDS), args.toString());
            assertEquals(2, launched.exitValue(), args.toString());
            assertArrayEquals(original, Files.readAllBytes(copy), args.toString());
        }
    }

    @Test
    void previewUsesNonSensitiveOutputAndChecksDestinationWithoutWriting() throws Exception {
        CliTest.Result simulation = run("phone=010-0000-1234", "simulate", "--preset", "AUDIT", "-j");
        assertEquals(0, simulation.code, simulation.err);
        assertFalse(simulation.out.contains("010-0000-1234") || simulation.out.contains("\"text\":"), simulation.out);
        assertTrue(simulation.out.contains("\"ruleId\":\"PHONE_MOBILE") && simulation.out.contains("\"action\":"), simulation.out);
        CliTest.Result detail = run("메일 user@example.com", "simulate", "--api");
        assertTrue(detail.out.contains("EMAIL.pattern") && detail.out.contains("MASK") && !detail.out.contains("user@example.com"), detail.out);
        Path sample = dir.resolve("input.txt");
        Files.write(sample, "phone=010-0000-1234".getBytes(StandardCharsets.UTF_8));
        assertEquals(2, run("", "protect", "-n", "-f", sample.toString(), "-o", sample.toString(), "--force").code);
        Path absent = dir.resolve("not-created").resolve("safe.txt");
        assertEquals(3, run("", "protect", "-n", "-f", sample.toString(), "-o", absent.toString()).code);
        Path acceptable = dir.resolve("safe.txt");
        CliTest.Result dry = run("", "protect", "-j", "-n", "-f", sample.toString(), "-o", acceptable.toString());
        assertEquals(0, dry.code, dry.err);
        assertTrue(dry.out.contains("\"destinationChecked\":true"), dry.out);
        assertFalse(Files.exists(acceptable));
        CliTest.Result marks = run("ref=[[QX-123456]]", "rule", "suggest", "--marked", "--select", "1:5-1:13", "-j");
        assertEquals(0, marks.code, marks.out + marks.err);
        assertFalse(marks.out.contains("QX-123456"));
    }

    @Test
    void maskAndProtectMatchJavaApi() {
        CliTest.Result m = run(SAMPLE, "mask");
        assertEquals(0, m.code, m.err);
        assertEquals(Jpk.mask(SAMPLE), m.out); // API·CLI 같은 엔진, 같은 결과(API-07)
        assertEquals(m.out, run(SAMPLE, "m").out);
        CliTest.Result p = run(SAMPLE, "protect");
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertEquals(kit.protect(SAMPLE).text(), p.out);
        }
        assertEquals(p.out, run(SAMPLE, "prot").out);
        // 프리셋 지정
        CliTest.Result strict = run(SAMPLE, "mask", "--preset", "STRICT");
        try (PrivacyKit kit = PrivacyKit.builder().policy(Policy.of(Policy.Preset.STRICT)).build()) {
            assertEquals(kit.mask(SAMPLE), strict.out);
        }
        // typed 마스킹: 줄마다, 줄 끝 보존
        CliTest.Result typed = run("010-0000-1234\r\n010-1111-2222\n", "mask", "-t", "PHONE_MOBILE", "--format",
                "KEEP_LAST:4");
        assertEquals("***-****-1234\r\n***-****-2222\n", typed.out);
        // dry-run: 결과 미출력, 근거는 stderr
        CliTest.Result dry = run(SAMPLE, "protect", "-n");
        assertEquals("", dry.out);
        assertTrue(dry.err.contains("PHONE_MOBILE") && dry.err.contains("MASK"));
        CliTest.Result j = run(SAMPLE, "protect", "-e", "--json");
        assertTrue(j.out.contains("\"items\":[") && j.out.contains("\"reasons\":"), j.out);
    }

    @Test
    void outputFileIsWrittenSafely() throws Exception {
        Path in = dir.resolve("in.txt");
        Files.write(in, SAMPLE.getBytes(StandardCharsets.UTF_8));
        Path out = dir.resolve("out.txt");
        CliTest.Result r = run("", "protect", "-f", in.toString(), "-o", out.toString());
        assertEquals(0, r.code, r.err);
        assertEquals(Jpk.protect(SAMPLE).text(), new String(Files.readAllBytes(out), StandardCharsets.UTF_8));
        CliTest.Result again = run("", "protect", "-f", in.toString(), "-o", out.toString());
        assertEquals(2, again.code); // 덮어쓰기는 --force 필요
        assertEquals(0, run("", "protect", "-f", in.toString(), "-o", out.toString(), "--force").code);
        assertEquals(2, run("", "protect", "-f", in.toString(), "-o", in.toString(), "--force").code);
        assertEquals(SAMPLE, new String(Files.readAllBytes(in), StandardCharsets.UTF_8));
        String[] left = dir.toFile().list();
        assertEquals(2, left.length, Arrays.toString(left)); // 임시 파일이 남지 않음
    }

    @Test
    void scanReadsArchiveEntriesWithoutExtractingOrChangingOriginals() throws Exception {
        Path archive = dir.resolve("deployment.jar");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
            zip.putNextEntry(new ZipEntry("logging/synthetic.log"));
            zip.write("password=Scan-Canary-Only!".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry("notice.txt"));
            zip.write("ordinary documentation".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        byte[] before = Files.readAllBytes(archive);
        CliTest.Result found = run("", "scan", archive.toString(), "--include", "**/*.log", "-j");
        assertEquals(1, found.code, found.out + found.err);
        assertTrue(found.out.contains("\"type\":\"PASSWORD\"") && found.out.contains("logging/synthetic.log"));
        assertFalse(found.out.contains("Scan-Canary-Only!"));
        CliTest.Result filtered = run("", "scan", archive.toString(), "--exclude", "**/*.log", "-j");
        assertEquals(0, filtered.code, filtered.out + filtered.err);
        assertArrayEquals(before, Files.readAllBytes(archive));
        assertEquals(1, dir.toFile().list().length, "압축은 디스크에 풀지 않는다");
    }

    @Test
    void structuredProtectionWritesOnlyToTheRequestedOutput() throws Exception {
        Path output = dir.resolve("protected.json");
        String input = "{\"password\":\"Output-Fixture!\",\"label\":\"일반 데이터\"}";
        CliTest.Result result = run(input, "protect", "--input-format", "json", "-j", "-o", output.toString());
        assertEquals(0, result.code, result.out + result.err);
        assertTrue(result.out.contains("\"structurePreserved\":true"));
        assertFalse(result.out.contains("\"text\""));
        String protectedText = new String(Files.readAllBytes(output), StandardCharsets.UTF_8);
        assertFalse(protectedText.contains("Output-Fixture!"));
        assertTrue(protectedText.contains("\"label\":\"일반 데이터\""));
    }

    @Test
    void baselineUsesAKeyAndReportsOnlyNewOccurrences() throws Exception {
        Path file = dir.resolve("fixture.log");
        Path baseline = dir.resolve("baseline.json");
        Path key = dir.resolve("baseline.key");
        byte[] syntheticKey = new byte[32];
        Arrays.fill(syntheticKey, (byte) 7);
        Home.writeNew(key, syntheticKey);
        String line = "password=Baseline-Fixture8!\n";
        Files.write(file, line.getBytes(StandardCharsets.UTF_8));
        CliTest.Result generated = run("", "scan", file.toString(), "--write-baseline", baseline.toString(),
                "--baseline-key-file", key.toString(), "-j");
        assertEquals(1, generated.code, generated.out + generated.err);
        String persisted = new String(Files.readAllBytes(baseline), StandardCharsets.UTF_8);
        assertTrue(persisted.contains("PSN:baseline:"));
        assertFalse(persisted.contains("Baseline-Fixture8!"));
        Files.write(file, ("ordinary content\n" + line).getBytes(StandardCharsets.UTF_8));
        assertEquals(0, run("", "scan", file.toString(), "--baseline", baseline.toString(),
                "--baseline-key-file", key.toString(), "-j").code);
        Files.write(file, (line + line).getBytes(StandardCharsets.UTF_8));
        CliTest.Result added = run("", "scan", file.toString(), "--baseline", baseline.toString(),
                "--baseline-key-file", key.toString(), "-j");
        assertEquals(1, added.code, added.out + added.err);
        assertTrue(added.out.contains("\"newCount\":1"), added.out);
    }

    @Test
    void charsetHandlingIsExplicit() throws Exception {
        assumeMs949();
        Charset ms949 = Charset.forName("x-windows-949");
        Path in = dir.resolve("ms949.txt");
        Files.write(in, ("연락처 010-0000-1234").getBytes(ms949));
        CliTest.Result r = run("", "mask", "-f", in.toString(), "--charset", "x-windows-949");
        assertEquals(0, r.code, r.err);
        assertEquals("연락처 010-****-1234", r.out);
        // 잘못된 인코딩은 조용히 깨뜨리지 않고 명시 오류(종료 코드 3)
        CliTest.Result bad = run("", "mask", "-f", in.toString());
        assertEquals(3, bad.code);
        assertTrue(bad.err.startsWith("[ENCODING_ERROR]"), bad.err);
    }

    private static void assumeMs949() {
        org.junit.jupiter.api.Assumptions.assumeTrue(Charset.isSupported("x-windows-949"));
    }

    @Test
    void keysComeFromFilesAndRoundTripWithTheApi() throws Exception {
        byte[] k = new byte[32];
        Arrays.fill(k, (byte) 5);
        Path key = dir.resolve("enc.key");
        Home.writeNew(key, Base64.getEncoder().encode(k));
        CliTest.Result e = run("user@example.com\n", "encrypt", "--key-file", key.toString(), "--key-id", "e9");
        assertEquals(0, e.code, e.err);
        String env = e.out.trim();
        assertTrue(env.startsWith("JPK1:e9:"), env);
        try (PrivacyKit kit = PrivacyKit.builder().decryptionKey("e9", k).build()) {
            assertEquals("user@example.com", kit.decrypt(env)); // CLI 암호화 → API 복호화(비결정적 기능의 의미 동등성)
        }
        assertEquals(e.code, run("x\n", "enc", "--key-file", key.toString()).code);
        CliTest.Result h = run("메일 user@example.com", "protect", "--action", "EMAIL=HMAC", "--hmac-key-file",
                key.toString());
        assertTrue(h.out.startsWith("메일 PSN:k1:"), h.out);
        // Q18: 키 없이 ENCRYPT·HMAC을 요청하면 원문 없이 REDACT로 대체하되 성공(0)이 아닌 처리 부분 실패(3)로 끝난다.
        for (String action : new String[] {"EMAIL=ENCRYPT", "EMAIL=HMAC"}) {
            CliTest.Result missing = run("메일 user@example.com", "protect", "--action", action, "--json");
            assertEquals(3, missing.code, missing.out);
            assertTrue(missing.out.contains("\"completeness\":\"PARTIAL\""), missing.out);
            assertTrue(missing.out.contains("KEY_MISSING"), missing.out);
            assertTrue(missing.out.contains("[REDACTED]"), missing.out);
            assertFalse(missing.out.contains("user@example.com"), missing.out);
        }
        assertEquals(2, run("x", "encrypt").code); // 키 파일 없으면 인자 오류
        directoryProtectionMatchesTheApi();
        Path bad = dir.resolve("bad.key");
        Files.write(bad, "short".getBytes(StandardCharsets.US_ASCII));
        assertEquals(2, run("x", "encrypt", "--key-file", bad.toString()).code);
    }

    /** Q08: CLI 디렉터리 보호는 FileProtection API와 같은 경로(원본 불변, 필터·dry-run·덮어쓰기·파일별 상태) */
    private void directoryProtectionMatchesTheApi() throws Exception {
        Path in = Files.createDirectories(dir.resolve("tree").resolve("sub"));
        Path root = in.getParent();
        Files.write(root.resolve("a.log"), "연락처 010-0000-1234\n".getBytes(StandardCharsets.UTF_8));
        Files.write(in.resolve("b.log"), "mail user@example.com\n".getBytes(StandardCharsets.UTF_8));
        Files.write(in.resolve("skip.txt"), "연락처 010-0000-9999\n".getBytes(StandardCharsets.UTF_8));
        Path out = dir.resolve("tree-out");
        CliTest.Result dry = run("", "protect", "-f", root.toString(), "-o", out.toString(), "-r", "-n", "-e", "--json");
        assertEquals(0, dry.code, dry.out);
        assertFalse(Files.exists(out), "dry-run must not write");
        assertTrue(dry.out.contains("\"ruleId\":\"PHONE_MOBILE.") && dry.out.contains("\"action\":\"MASK\""), dry.out);
        assertFalse(dry.out.contains("010-0000-1234") || dry.out.contains("user@example.com"));
        CliTest.Result r = run("", "prot", "-f", root.toString(), "-o", out.toString(), "-r", "--include", "**.log",
                "--json");
        assertEquals(0, r.code, r.out);
        assertTrue(r.out.contains("\"files\":2") && r.out.contains("\"written\":2"), r.out);
        assertEquals("연락처 010-****-1234\n", new String(Files.readAllBytes(out.resolve("a.log")),
                StandardCharsets.UTF_8));
        assertFalse(Files.exists(out.resolve("sub").resolve("skip.txt")));
        assertFalse(r.out.contains("010-0000-1234") || r.out.contains("user@example.com"));
        // 기존 출력은 --force 없이 교체하지 않는다(파일별 OUTPUT_EXISTS, 종료 코드 3)
        CliTest.Result again = run("", "protect", "-f", root.toString(), "-o", out.toString(), "-r", "--include",
                "**.log", "--json");
        assertEquals(3, again.code, again.out);
        assertTrue(again.out.contains("OUTPUT_EXISTS"), again.out);
        assertEquals(0, run("", "protect", "-f", root.toString(), "-o", out.toString(), "-r", "--include", "**.log",
                "--force", "--json").code);
        // 출력 없는 디렉터리 보호, 파일 보호에서 필터 사용은 인자 오류
        assertEquals(2, run("", "protect", "-f", root.toString()).code);
        assertEquals(2, run("x", "protect", "--include", "*.log").code);
        Path filtered = dir.resolve("filtered.log");
        CliTest.Result single = run("", "protect", "-f", root.resolve("a.log").toString(), "-o", filtered.toString(),
                "--exclude", "*.log", "--json");
        assertEquals(0, single.code, single.out);
        assertTrue(single.out.contains("\"files\":0"), single.out);
        assertFalse(Files.exists(filtered));
        // 원본 불변
        assertEquals("연락처 010-0000-1234\n", new String(Files.readAllBytes(root.resolve("a.log")),
                StandardCharsets.UTF_8));
        // 문서 추출 -o: 기존 파일은 --force로만 교체(mask -o와 같은 계약)
        Path yml = dir.resolve("default.yml");
        assertEquals(0, run("", "config", "default", "-o", yml.toString()).code);
        assertEquals(2, run("", "config", "default", "-o", yml.toString()).code);
        assertEquals(0, run("", "config", "default", "-o", yml.toString(), "--force").code);
    }

    @Test
    void validateClassifyAndSimulate() {
        CliTest.Result v = run("4111111111111111\n4111111111111112\n", "validate", "-t", "CARD_PAN");
        assertEquals(1, v.code);
        assertFalse(v.out.contains("4111"), "values must not be echoed");
        assertEquals(v.out, run("4111111111111111\n4111111111111112\n", "val", "-t", "CARD_PAN").out);
        assertEquals(2, run("x", "validate").code); // -t 필수
        CliTest.Result c = run("010-****-1234\n[REDACTED]\n", "classify", "--json");
        assertTrue(c.out.contains("PARTIALLY_MASKED") && c.out.contains("FULLY_MASKED"), c.out);
        CliTest.Result s = run("메일 user@example.com", "simulate", "--preset", "STRICT", "--json");
        assertEquals(0, s.code, s.out);
        assertTrue(s.out.contains("\"changes\":[") && s.out.contains("\"candidate\":{"), s.out);
        // 처리 시간 줄(M68)은 실행마다 값이 달라지므로 값만 고정하고 별칭 출력의 나머지 내용을 비교한다.
        // 두 언어의 전체 명칭·별칭 출력을 비교하고 자동화용 시간은 숫자여야 한다.
        for(String lang:new String[]{"en","ko"}){
            String full=run("메일 user@example.com","--lang",lang,"simulate").out;
            String alias=run("메일 user@example.com","-l",lang,"sim").out;
            assertTrue(full.matches("(?s).*[0-9]+\\.[0-9]{3} ms.*"),full);
            assertEquals(withoutTiming(full),withoutTiming(alias));
            String json=run("메일 user@example.com","-l",lang,"sim","--json").out;
            assertTrue(json.matches("(?s).*\"elapsedMillis\"\\s*:\\s*[0-9]+(?:\\.[0-9]+)?.*"),json);
        }
        String simulated = run("메일 user@example.com", "simulate").out;
        assertTrue(simulated.matches("(?s).*[0-9]+\\.[0-9]{3} ms.*"), simulated);
        assertEquals(withoutTiming(simulated), withoutTiming(run("메일 user@example.com", "sim").out));
    }

    /** 시뮬레이션 처리 시간 값(밀리초, 소수 셋째 자리)을 고정 표기로 바꾼다. */
    private static String withoutTiming(String out) {
        return out.replaceAll("[0-9]+\\.[0-9]{3} ms", "# ms");
    }

    @Test
    void formatPolicyAndRuleQueries() {
        assertTrue(run("", "format", "list").out.contains("KEEP_LAST:n"));
        assertEquals(run("", "format", "list").out, run("", "fmt", "ls").out);
        assertTrue(run("", "format", "get", "CARD_PAN").out.contains("KEEP:2,2"));
        assertEquals(0, run("", "format", "check", "-t", "CARD_PAN", "--format", "KEEP_LAST:4").code);
        CliTest.Result badFmt = run("", "format", "check", "-t", "RRN_KR", "--format", "KEEP_LAST:4");
        assertEquals(2, badFmt.code);
        assertEquals("***-****-1234\n", run("010-0000-1234\n", "format", "preview", "-t", "PHONE_MOBILE", "--format",
                "KEEP_LAST:4").out);
        CliTest.Result presets = run("", "policy", "presets", "--json");
        assertTrue(presets.out.contains("\"preset\":\"AUDIT\"") && presets.out.contains("\"protecting\":false"));
        CliTest.Result diff = run("", "pol", "diff", "--preset", "AUDIT", "--json");
        assertTrue(diff.out.contains("\"reduction\":true"), "AUDIT reduction must be visible");
        assertTrue(run("", "policy", "explain", "-t", "SALARY", "--preset", "FINANCE").out.contains("SALARY"));
        CliTest.Result rules = run("", "rule", "list", "-t", "CARD_PAN", "--json");
        assertTrue(rules.out.contains("CARD_PAN.luhn") && rules.out.contains("\"mandatory\":true"), rules.out);
        assertEquals(run("", "rule", "list").out, run("", "rules", "ls").out);
        assertEquals(0, run("", "r", "info", "PHONE_MOBILE.pattern").code);
        assertEquals(2, run("", "rule", "info", "NO.SUCH").code);
        assertTrue(run("", "rule", "validators").out.contains("LUHN"));
        CliTest.Result rc = run("", "rule", "check", "--pattern", "(a)\\1", "--json");
        assertEquals(2, rc.code);
        assertTrue(rc.out.contains("BACKREFERENCE_UNSUPPORTED") && rc.out.contains("\"hint\":"), rc.out);
    }

    @Test
    void ruleCheckAppliesTheRegexToTestInput() throws Exception {
        Path in = dir.resolve("t.txt");
        Files.write(in, "고객 CUST123456 / CUST654321".getBytes(StandardCharsets.UTF_8));
        CliTest.Result r = run("", "rule", "check", "--pattern", "CUST(?<no>\\d{6})", "-f", in.toString(), "-t",
                "CUSTOMER_ID", "--format", "REGEX:CUST(\\d+);GROUPS:1", "--json");
        assertEquals(0, r.code, r.out);
        assertTrue(r.out.contains("\"groups\":1") && r.out.contains("\"masked\":\"CUST******\""), r.out);
        assertFalse(r.out.contains("123456"), "matched raw values must not be printed");
    }
    /** 처리 시간의 고정 소수점 표기와 JSON 숫자 계약을 실행 속도와 무관하게 확인한다. */
    @Test void fixedElapsed() {
        long[] nanos={950000L,1000000L,1234000L,1234500000L};
        String[] expected={"0.950","1.000","1.234","1234.500"};
        for(String language:new String[]{"ko","en"})for(int i=0;i<nanos.length;i++){
            String printed=DataCommands.elapsed(io.javaprivacykit.internal.i18n.Messages.of(language),nanos[i]);
            assertTrue(printed.endsWith(expected[i]+" ms"), printed);
            assertEquals(new java.math.BigDecimal(expected[i]),DataCommands.millis(nanos[i]));
        }
    }
}
