package io.javaprivacykit.io;

import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.store.SafeFileOutput;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.DirectoryStream;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * 대용량 스트림·파일·디렉터리 보호 회귀(Q08/Q12, API-10/15, IO-03/04/102, FILE-01). 모든 값은 합성 값이다(KR-11).
 */
class FileProtectionTest {

    @TempDir
    Path dir;

    @Test
    void charsetCannotTurnAnArchiveIntoText() throws Exception {
        // 확장자가 없는 실제 압축 데이터와 정상 UTF-16 문서를 대조한다.
        Path source=dir.resolve("input"), out=dir.resolve("out");
        try(java.util.zip.ZipOutputStream zip=new java.util.zip.ZipOutputStream(Files.newOutputStream(source))){
            zip.putNextEntry(new java.util.zip.ZipEntry("entry"));
            zip.write("phone=010-0000-1234".getBytes(StandardCharsets.UTF_8));
        }
        byte[] before=Files.readAllBytes(source);
        try(PrivacyKit kit=PrivacyKit.create()){
            FileProtection.Options options=FileProtection.Options.defaults().charset(StandardCharsets.UTF_16LE)
                    .outputCharset(StandardCharsets.UTF_8);
            assertFalse(Completeness.COMPLETE==FileProtection.protect(kit,source,out,options).completeness());
            assertFalse(Files.exists(out));
            assertArrayEquals(before,Files.readAllBytes(source));
            Path plain=dir.resolve("text");
            Files.write(plain,"phone=010-0000-1234".getBytes(StandardCharsets.UTF_16LE));
            FileProtection.protect(kit,plain,out,options);
            assertEquals("phone=010-****-1234",new String(Files.readAllBytes(out),StandardCharsets.UTF_8));
        }
    }

    private static final String PEM = "-----BEGIN RSA PRIVATE KEY-----\n"
            + "MIIEowIBAAKCAQEAsyntheticSyntheticSyntheticSyntheticSyntheticSyntheticSynthetic0001\n"
            + "MIIEowIBAAKCAQEAsyntheticSyntheticSyntheticSyntheticSyntheticSyntheticSynthetic0002\n"
            + "-----END RSA PRIVATE KEY-----\n";

    /** 구간 경계(256Ki) 전후에 전화번호·여러 줄 키를 배치한 약 0.7M자 합성 로그(구간 3개 이상) */
    private static String largeLog() {
        StringBuilder b = new StringBuilder();
        int line = 0;
        while (b.length() < 700_000) {
            int boundary = StreamProtection.WINDOW - StreamProtection.MARGIN;
            if (b.length() > boundary - 120 && b.length() < boundary + 40 && b.indexOf("BEGIN RSA") < 0) {
                b.append(PEM); // 첫 구간 경계 근처를 가로지르는 여러 줄 토큰
            }
            b.append("2026-11-27 10:00:").append(String.format("%02d", line % 60)).append(" INFO 요청 ")
                    .append(line).append(" phone=010-0000-").append(String.format("%04d", line % 10000))
                    .append(" 상태=정상\n");
            line++;
        }
        return b.toString();
    }

    @Test
    void largeStreamsAreProtectedSegmentWiseWithoutSplittingTokens() throws Exception {
        String log = largeLog();
        try (PrivacyKit kit = PrivacyKit.create()) {
            StringWriter out = new StringWriter();
            StreamProtection.Result r = StreamProtection.protect(kit, new StringReader(log), out, null);
            String text = out.toString();
            assertEquals(log.length(), r.charsRead());
            assertEquals(text.length(), r.charsWritten());
            assertTrue(r.segments() >= 3, "input should be processed in several segments: " + r.segments());
            assertEquals(Completeness.COMPLETE, r.completeness());
            assertFalse(text.contains("010-0000-"), "raw phone survived a segment boundary");
            assertFalse(text.contains("Synthetic0001") || text.contains("Synthetic0002"), "multi-line key was split");
            // 줄 단위로 독립적인 입력은 전체 한 번에 보호한 결과와 같다(경계 처리로 결과가 달라지지 않음)
            assertEquals(kit.protect(log).text(), text);
            // 업무 줄 수 보존(여러 줄 PEM 키만 하나의 [REDACTED]로 대체된다)
            assertEquals(log.split("INFO", -1).length, text.split("INFO", -1).length);
            assertTrue(text.contains("[REDACTED]"));
        }
    }

    @Test
    void byteStreamsUseStrictCharsetsAndCallerOwnership() {
        AtomicBoolean closed = new AtomicBoolean();
        byte[] bytes = "연락처 010-0000-1234\r\n한글 줄\r\n".getBytes(StandardCharsets.UTF_8);
        ByteArrayInputStream in = new ByteArrayInputStream(bytes) {
            @Override
            public synchronized int read(byte[] b, int off, int len) {
                return super.read(b, off, Math.min(len, 1)); // 멀티바이트 문자를 바이트 단위로 쪼갠다
            }

            @Override
            public void close() {
                closed.set(true);
            }
        };
        ByteArrayOutputStream out = new ByteArrayOutputStream() {
            @Override
            public void close() {
                closed.set(true);
            }
        };
        try (PrivacyKit kit = PrivacyKit.create()) {
            StreamProtection.Result r = StreamProtection.protect(kit, in, StandardCharsets.UTF_8, out,
                    StandardCharsets.UTF_8, null);
            assertFalse(closed.get(), "caller streams must stay open");
            assertEquals("연락처 010-****-1234\r\n한글 줄\r\n", new String(out.toByteArray(), StandardCharsets.UTF_8));
            assertEquals(1, r.findings());
            // 잘못된 UTF-8·표현 불가 문자는 안전 오류
            PrivacyKitException bad = assertThrows(PrivacyKitException.class, () -> StreamProtection.protect(kit,
                    new ByteArrayInputStream(new byte[] {(byte) 0xff, 0x41}), StandardCharsets.UTF_8,
                    new ByteArrayOutputStream(), StandardCharsets.UTF_8, null));
            assertEquals(ErrorCode.ENCODING_ERROR, bad.code());
            assertEquals(ErrorCode.ENCODING_ERROR, assertThrows(PrivacyKitException.class, () -> StreamProtection
                    .protect(kit, new ByteArrayInputStream("한글".getBytes(StandardCharsets.UTF_8)),
                            StandardCharsets.UTF_8, new ByteArrayOutputStream(), StandardCharsets.US_ASCII, null))
                    .code());
            assertEquals(Completeness.EMPTY, StreamProtection.protect(kit, new StringReader(""), new StringWriter(),
                    null).completeness());
        }
    }

    /** 상태형 인코더를 종료해도 호출자 스트림은 계속 사용할 수 있어야 한다(API-10). */
    @Test
    void statefulCharsetIsFinalizedWithoutClosingCallerStream() {
        Charset charset = Charset.forName("ISO-2022-JP");
        String sample = "日本語";
        AtomicBoolean closed = new AtomicBoolean();
        ByteArrayOutputStream out = new ByteArrayOutputStream() {
            @Override public void close() { closed.set(true); }
        };
        try (PrivacyKit kit = PrivacyKit.builder().automaticDetection(false).build()) {
            StreamProtection.Result result = StreamProtection.protect(kit,
                    new ByteArrayInputStream(sample.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8,
                    out, charset, null);
            assertEquals(Completeness.DISABLED, result.completeness());
            assertArrayEquals(sample.getBytes(charset), out.toByteArray());
            assertFalse(closed.get());
            out.write('A');
            assertEquals(sample + "A", new String(out.toByteArray(), charset));
        }
        // 사용자 처리기가 미완성 surrogate를 반환해도 출력 인코더가 성공으로 삼키면 안 된다.
        io.javaprivacykit.classification.PrivacyType email = io.javaprivacykit.classification.PrivacyType.EMAIL;
        try (PrivacyKit kit = PrivacyKit.builder().policy(io.javaprivacykit.policy.Policy.builder()
                .action(email, io.javaprivacykit.policy.ProtectionAction.CUSTOM).build())
                .customProtector(email, (t, v) -> "\uD800").build()) {
            assertEquals(ErrorCode.ENCODING_ERROR, assertThrows(PrivacyKitException.class, () -> StreamProtection.protect(kit,
                    new ByteArrayInputStream("qa.user@example.invalid".getBytes(StandardCharsets.UTF_8)),
                    StandardCharsets.UTF_8, new ByteArrayOutputStream(), StandardCharsets.UTF_8, null)).code());
        }
    }

    private static byte[] hash(Path f) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(f));
    }

    @Test
    void longForcedRuleCrossesTheOldWindowAndNeverPublishesAnUnsafePrefix() throws Exception {
        String input = repeat("normal line\r\n", 18_300) + "QA_START" + repeat("A", 24_000) + "QA_END\r\n"
                + repeat("normal line\n", 3_100);
        JpkConfig config = JpkConfig.parse("rules:\n  - id: QA_STREAM\n    type: CUSTOMER_ID\n"
                + "    pattern: 'QA_STARTA+QA_END'\n    action: REDACT\n");
        try (PrivacyKit kit = PrivacyKit.builder(config).build()) {
            StringWriter out = new StringWriter();
            StreamProtection.Result streamed = StreamProtection.protect(kit, new StringReader(input), out, null);
            assertEquals(kit.protect(input).text(), out.toString());
            assertEquals(Completeness.COMPLETE, streamed.completeness());
            assertEquals(1, streamed.changed());
            assertFalse(out.toString().contains("QA_START"));
            assertFalse(out.toString().contains("QA_END"));

            StringWriter rejected = new StringWriter();
            String aboveLimit = input + repeat("x", StreamProtection.MAX_CARRY);
            assertEquals(ErrorCode.PROCESSING_FAILED, assertThrows(PrivacyKitException.class, () ->
                    StreamProtection.protect(kit, new StringReader(aboveLimit), rejected, null)).code());
            assertEquals("", rejected.toString(), "미확정 구간은 쓰지 않아야 한다");
        }
    }

    private static String repeat(String value, int count) {
        StringBuilder result = new StringBuilder(value.length() * count);
        for (int i = 0; i < count; i++) {
            result.append(value);
        }
        return result.toString();
    }

    @Test
    void outputHardLinksCannotAliasTheSource() throws Exception {
        Path source = Files.write(dir.resolve("one.txt"), "phone=010-0000-1234".getBytes(StandardCharsets.UTF_8));
        Path link = Files.createLink(dir.resolve("existing.txt"), source);
        byte[] original = hash(source);
        try (PrivacyKit kit = PrivacyKit.create()) {
            FileProtection.Result outcome = FileProtection.protect(kit, source, link,
                    FileProtection.Options.defaults().overwrite(true));
            assertEquals(Completeness.FAILED, outcome.completeness());
            assertEquals(0, outcome.written());
            assertArrayEquals(original, hash(source));
            assertTrue(Files.isSameFile(link, source));
        }
    }

    @Test
    void linkedOutputDirectoriesNeverChangeTheInputTree() throws Exception {
        Path input = Files.createDirectories(dir.resolve("origin/tree"));
        Path source = Files.write(input.resolve("one.txt"), "phone=010-0000-1234".getBytes(StandardCharsets.UTF_8));
        byte[] original = hash(source);
        Path alias = dir.resolve("alias");
        Path out = Files.createDirectories(dir.resolve("different"));
        Path nestedAlias = out.resolve("tree");
        linkDirectory(alias, input);
        linkDirectory(nestedAlias, input);
        try (PrivacyKit kit = PrivacyKit.create()) {
            FileProtection.Options force = FileProtection.Options.defaults().overwrite(true).recursive(true);
            assertEquals(Completeness.FAILED, FileProtection.protect(kit, source, alias.resolve("one.txt"),
                    force).completeness());
            assertEquals(Completeness.FAILED, FileProtection.protect(kit, dir.resolve("origin"), out,
                    force).completeness());
            assertEquals(Completeness.FAILED, FileProtection.protect(kit, source,
                    alias.resolve("missing/one.txt"), force).completeness());
            assertFalse(Files.exists(input.resolve("missing")));
            assertArrayEquals(original, hash(source));
        } finally {
            Files.deleteIfExists(nestedAlias);
            Files.deleteIfExists(alias);
        }
    }

    private static void linkDirectory(Path link, Path target) throws IOException, InterruptedException {
        if (System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("windows")) {
            // NTFS junction은 관리자 symlink 권한 없이 Windows reparse point를 실제로 검증한다.
            Process process = new ProcessBuilder("cmd.exe", "/d", "/c", "mklink", "/J",
                    link.toString(), target.toString()).redirectErrorStream(true).start();
            assertTrue(process.waitFor(10, TimeUnit.SECONDS));
            assertEquals(0, process.exitValue());
        } else {
            Files.createSymbolicLink(link, target);
        }
    }

    @Test
    void replacedOutputParentIsRejectedBeforeCommitAndTemporaryFileIsRemoved() throws Exception {
        Path sourceDir = Files.createDirectory(dir.resolve("source"));
        Path source = Files.write(sourceDir.resolve("one.txt"), "original".getBytes(StandardCharsets.UTF_8));
        Path targetDir = Files.createDirectory(dir.resolve("output"));
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(targetDir)) {
            assumeTrue(stream instanceof SecureDirectoryStream, "secure directory handles required for this test");
        }
        Path parked = dir.resolve("parked");
        byte[] original = hash(source);
        try {
            try (SafeFileOutput temporary = new SafeFileOutput(source, sourceDir, targetDir.resolve("one.txt"),
                    true, false)) {
                try (OutputStream stream = temporary.stream()) {
                    stream.write("protected".getBytes(StandardCharsets.UTF_8));
                }
                // 준비 단계와 공개 사이에 위치가 바뀌어도 수정 대상과 정리 대상은 원래 핸들로 유지된다.
                Files.move(targetDir, parked);
                linkDirectory(targetDir, sourceDir);
                assertThrows(PrivacyKitException.class, temporary::publish);
            }
            try (DirectoryStream<Path> children = Files.newDirectoryStream(parked)) {
                assertFalse(children.iterator().hasNext());
            }
            assertArrayEquals(original, hash(source));
        } finally {
            Files.deleteIfExists(targetDir);
        }
    }

    @Test
    void singleFileFiltersAndDirectoryDepthProduceDistinctOutcomes() throws Exception {
        Path input = Files.createDirectories(dir.resolve("input"));
        Path source = Files.write(input.resolve("one.log"), "phone=010-0000-1234".getBytes(StandardCharsets.UTF_8));
        Path out = dir.resolve("protected.txt");
        Path nested = input;
        for (int i = 0; i < FileProtection.MAX_DEPTH + 2; i++) {
            nested = Files.createDirectory(nested.resolve("d"));
        }
        Files.write(nested.resolve("two.log"), "phone=010-0000-5678".getBytes(StandardCharsets.UTF_8));
        try (PrivacyKit kit = PrivacyKit.create()) {
            FileProtection.Result excluded = FileProtection.protect(kit, source, out,
                    FileProtection.Options.defaults().pathPatterns(null, ".*\\.log"));
            assertEquals(Completeness.EMPTY, excluded.completeness());
            assertFalse(Files.exists(out));
            FileProtection.Result deep = FileProtection.protect(kit, input, dir.resolve("output"),
                    FileProtection.Options.defaults().recursive(true).dryRun(true));
            assertEquals(Completeness.PARTIAL, deep.completeness());
            assertTrue(deep.entries().stream().anyMatch(e -> "DEPTH_LIMIT".equals(e.reason())));
        }
    }

    @Test
    void directoriesAreProtectedIntoASeparateTreeWithPerFileStatus() throws Exception {
        Path in = Files.createDirectories(dir.resolve("in"));
        Files.createDirectories(in.resolve("sub"));
        Files.write(in.resolve("a.txt"), "연락처 010-0000-1234\n".getBytes(StandardCharsets.UTF_8));
        Files.write(in.resolve("b.json"), "{\"phone\":\"010-0000-5678\"}".getBytes(StandardCharsets.UTF_8));
        Files.write(in.resolve("c.bin"), new byte[] {1, 0, 2, 3});
        Files.write(in.resolve("sub").resolve("d.log"), "mail user@example.com\n".getBytes(StandardCharsets.UTF_8));
        Files.write(in.resolve("e.txt"), new byte[] {(byte) 0xb1, (byte) 0xe8}); // UTF-8로 읽을 수 없는 바이트
        Map<String, byte[]> originals = new HashMap<String, byte[]>();
        for (String n : new String[] {"a.txt", "b.json", "c.bin", "sub/d.log", "e.txt"}) {
            originals.put(n, hash(in.resolve(n)));
        }
        Path out = dir.resolve("out");
        List<String> seen = new ArrayList<String>();
        try (PrivacyKit kit = PrivacyKit.create()) {
            // dry-run: 아무 파일도 만들지 않는다
            FileProtection.Result dry = FileProtection.protect(kit, in, out, FileProtection.Options.defaults()
                    .recursive(true).dryRun(true));
            assertFalse(Files.exists(out));
            assertEquals(0, dry.written());
            FileProtection.Result r = FileProtection.protect(kit, in, out, FileProtection.Options.defaults()
                    .recursive(true).progress(e -> seen.add(e.path())));
            Map<String, FileProtection.Entry> byPath = new HashMap<String, FileProtection.Entry>();
            for (FileProtection.Entry e : r.entries()) {
                byPath.put(e.path(), e);
            }
            assertEquals(5, r.entries().size(), r.entries().toString());
            assertEquals(seen.size(), r.entries().size());
            assertEquals(Completeness.COMPLETE, byPath.get("a.txt").status());
            assertEquals(InputFormat.JSON, byPath.get("b.json").format());
            assertEquals("BINARY", byPath.get("c.bin").reason());
            assertEquals(Completeness.SKIPPED, byPath.get("c.bin").status());
            assertEquals(Completeness.COMPLETE, byPath.get("sub/d.log").status());
            assertEquals("ENCODING_ERROR", byPath.get("e.txt").reason());
            assertEquals(Completeness.PARTIAL, r.completeness());
            assertEquals(3, r.written());
            assertEquals("연락처 010-****-1234\n", new String(Files.readAllBytes(out.resolve("a.txt")),
                    StandardCharsets.UTF_8));
            assertEquals("{\"phone\":\"010-****-5678\"}", new String(Files.readAllBytes(out.resolve("b.json")),
                    StandardCharsets.UTF_8));
            assertFalse(new String(Files.readAllBytes(out.resolve("sub").resolve("d.log")), StandardCharsets.UTF_8)
                    .contains("user@example.com"));
            assertFalse(Files.exists(out.resolve("c.bin")) || Files.exists(out.resolve("e.txt")));
            // 원본은 바뀌지 않는다
            for (Map.Entry<String, byte[]> o : originals.entrySet()) {
                assertArrayEquals(o.getValue(), hash(in.resolve(o.getKey())), o.getKey());
            }
            // 덮어쓰기 금지 기본값, 허용 시 교체, 필터
            FileProtection.Result again = FileProtection.protect(kit, in.resolve("a.txt"), out,
                    FileProtection.Options.defaults());
            assertEquals("OUTPUT_EXISTS", again.entries().get(0).reason());
            assertEquals(Completeness.COMPLETE, FileProtection.protect(kit, in.resolve("a.txt"), out,
                    FileProtection.Options.defaults().overwrite(true)).entries().get(0).status());
            FileProtection.Result filtered = FileProtection.protect(kit, in, dir.resolve("only-log"),
                    FileProtection.Options.defaults().recursive(true).pathPatterns(".*[.]log", null));
            assertEquals(1, filtered.entries().size());
            // 출력이 입력과 같거나 입력 안이면 시작 전 거부, 입력 파일은 절대 쓰지 않는다
            assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                    () -> FileProtection.protect(kit, in, in.resolve("x"), null)).code());
            assertEquals("SAME_AS_INPUT", FileProtection.protect(kit, in.resolve("a.txt"), in.resolve("a.txt"),
                    FileProtection.Options.defaults().overwrite(true)).entries().get(0).reason());
            assertArrayEquals(originals.get("a.txt"), hash(in.resolve("a.txt")));
            // 취소: 첫 파일 이후 중단
            AtomicInteger calls = new AtomicInteger();
            FileProtection.Result cancelled = FileProtection.protect(kit, in, dir.resolve("cancel"),
                    FileProtection.Options.defaults().recursive(true).cancelWhen(() -> calls.incrementAndGet() > 1));
            assertTrue(cancelled.cancelled());
            assertEquals(1, cancelled.entries().size());
            assertEquals(Completeness.PARTIAL, cancelled.completeness());
            // MS949 명시 입력·UTF-8 출력(요구사항이 정의한 입출력 문자셋 지정)
            Charset ms949 = Charset.forName("x-windows-949");
            Files.write(in.resolve("ms.txt"), "연락처 010-0000-4321\n".getBytes(ms949));
            Path msOut = dir.resolve("ms-out.txt");
            FileProtection.protect(kit, in.resolve("ms.txt"), msOut, FileProtection.Options.defaults().charset(ms949)
                    .outputCharset(StandardCharsets.UTF_8));
            assertEquals("연락처 010-****-4321\n", new String(Files.readAllBytes(msOut), StandardCharsets.UTF_8));
        }
        // 임시 파일이 남지 않는다
        try (java.util.stream.Stream<Path> s = Files.walk(out)) {
            assertFalse(s.anyMatch(p -> p.getFileName().toString().startsWith(".jpk-")));
        }
    }

    @Test
    void filesReadByTheInstanceAreNeverOutputTargets() throws Exception {
        // C03: 설정이 실제로 읽은 YAML·overlay·키 파일(별칭 포함)은 호출자가 지정하지 않아도 출력 대상이 될 수 없다.
        Path d = Files.createTempDirectory(dir, "guard");
        Path key = d.resolve("hmac.bin");
        byte[] keyBytes = new byte[32];
        java.util.Arrays.fill(keyBytes, (byte) 7);
        io.javaprivacykit.internal.store.Home.writeNew(key, keyBytes);
        Path yaml = d.resolve("config.yml");
        byte[] yamlBytes = "keys:\n  hmac:\n    id: qa\n    file: hmac.bin\n".getBytes(StandardCharsets.UTF_8);
        Files.write(yaml, yamlBytes);
        Path layer = d.resolve("overlay.yml");
        Files.write(layer, "{}\n".getBytes(StandardCharsets.UTF_8));
        Path in = d.resolve("data.txt");
        Files.write(in, "phone=010-0000-1234".getBytes(StandardCharsets.UTF_8));
        java.util.List<Path> targets = new java.util.ArrayList<Path>(java.util.Arrays.asList(key, yaml, layer));
        try {
            targets.add(Files.createLink(d.resolve("key-alias"), key));
        } catch (UnsupportedOperationException | java.io.IOException e) {
            // 하드 링크를 지원하지 않는 파일 시스템은 직접 경로만 확인
        }
        try (PrivacyKit kit = PrivacyKit.fromYaml(yaml, layer)) {
            for (Path target : targets) {
                FileProtection.Result r = FileProtection.protect(kit, in, target,
                        FileProtection.Options.defaults().overwrite(true));
                assertEquals(0, r.written(), target.getFileName().toString());
                assertTrue(r.completeness() != Completeness.COMPLETE);
            }
            assertTrue(java.util.Arrays.equals(keyBytes, Files.readAllBytes(key)));
            assertTrue(java.util.Arrays.equals(yamlBytes, Files.readAllBytes(yaml)));
            FileProtection.Result ok = FileProtection.protect(kit, in, d.resolve("output.txt"), FileProtection.Options.defaults());
            assertEquals(Completeness.COMPLETE, ok.completeness());
            assertEquals(1, ok.written());
        }
    }

    /**
     * FQA-14: 구조화 한도(2 MiB)를 넘는 AUTO CSV/TSV는 머리글 열 역할을 유지한 레코드 단위 구조 보호로 처리한다(TEXT 강등 금지).
     * 레코드로 나눌 수 없는 JSON·YAML은 출력 없이 STRUCTURED_LIMIT로 실패하고, 일반 대용량 로그는 기존 TEXT 스트림으로 보호한다.
     */
    @Test
    void largeAutoFilesKeepColumnRolesOrFailClosed() throws Exception {
        String secret = "Qa-Synth-Csv-14!";
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String nl : new String[] {"\n", "\r\n"}) {
                StringBuilder csv = new StringBuilder("password,status" + nl + secret + ",OK" + nl);
                for (int i = 0; csv.length() < 2_200_000; i++) {
                    csv.append("none-").append(i).append(",OK").append(nl);
                }
                csv.append("\"multi").append(nl).append("line ").append(secret).append("\",OK").append(nl);
                FileProtection.Entry e = large(kit, "big" + nl.length() + ".csv", csv.toString());
                String out = new String(Files.readAllBytes(dir.resolve("out-big" + nl.length() + ".csv")), StandardCharsets.UTF_8);
                assertEquals(Completeness.COMPLETE, e.status(), e.reason());
                assertEquals(InputFormat.CSV, e.format());
                assertFalse(out.contains(secret));
                // 비밀번호 열의 모든 셀은 실제 비밀번호로 가리고(문서화된 CSV 계약), status 열과 레코드 수는 그대로다.
                assertTrue(out.startsWith("password,status" + nl + "[REDACTED],OK" + nl + "[REDACTED],OK" + nl) && !out.contains("none-1,"));
                assertEquals(csv.toString().split(nl, -1).length - 1, out.split(nl, -1).length, "인용 셀 안 줄바꿈 1개만 [REDACTED]로 대체");
            }
            StringBuilder tsv = new StringBuilder("password\tstatus\n" + secret + "\tOK\n");
            while (tsv.length() < 2_200_000) {
                tsv.append("none\tOK\n");
            }
            FileProtection.Entry t = large(kit, "big.tsv", tsv.toString());
            assertEquals(InputFormat.TSV, t.format());
            assertFalse(new String(Files.readAllBytes(dir.resolve("out-big.tsv")), StandardCharsets.UTF_8).contains(secret));
            StringBuilder json = new StringBuilder("{\"credentials\":{\"value\":\"" + secret + "\"},\"rows\":[");
            while (json.length() < 2_200_000) {
                json.append("\"none\",");
            }
            json.append("\"end\"]}");
            FileProtection.Entry j = large(kit, "big.json", json.toString());
            assertEquals(Completeness.FAILED, j.status());
            assertEquals("STRUCTURED_LIMIT", j.reason());
            assertFalse(Files.exists(dir.resolve("out-big.json")));
            StringBuilder yaml = new StringBuilder("db:\n  password: |\n    " + secret + "\nitems:\n");
            while (yaml.length() < 2_200_000) {
                yaml.append("  - name: demo\n");
            }
            assertEquals(Completeness.FAILED, large(kit, "big.yml", yaml.toString()).status());
            assertFalse(Files.exists(dir.resolve("out-big.yml")));
            StringBuilder log = new StringBuilder();
            while (log.length() < 2_200_000) {
                log.append("[2026-12-05 10:00:00] INFO user=demo status=OK\n");
            }
            log.append("[2026-12-05 10:00:01] WARN password=").append(secret).append(" status=FAIL\n");
            FileProtection.Entry l = large(kit, "big.log", log.toString());
            assertEquals(Completeness.COMPLETE, l.status(), l.reason());
            assertEquals(InputFormat.TEXT, l.format());
            assertFalse(new String(Files.readAllBytes(dir.resolve("out-big.log")), StandardCharsets.UTF_8).contains(secret));
            StringBuilder broken = new StringBuilder("password,status\n" + secret + ",OK\n");
            while (broken.length() < 2_200_000) {
                broken.append("none,OK\n");
            }
            broken.append("\"unclosed,OK\n");
            assertTrue(large(kit, "broken.csv", broken.toString()).status() != Completeness.COMPLETE);
            assertFalse(Files.exists(dir.resolve("out-broken.csv")));
        }
    }

    private FileProtection.Entry large(PrivacyKit kit, String file, String content) throws IOException {
        Path in = dir.resolve("in-" + file);
        Files.write(in, content.getBytes(StandardCharsets.UTF_8));
        return FileProtection.protect(kit, in, dir.resolve("out-" + file), FileProtection.Options.defaults()).entries().get(0);
    }
}
