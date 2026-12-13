package io.javaprivacykit.scan;

import io.javaprivacykit.Jpk;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.io.FileProtection;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * 파일 검사·보호 회귀(QA31): 손상 archive(M30), 체크포인트 경로 안전(M54), 설정 변경 시 체크포인트 무효화(M16),
 * dry-run 목적지 쓰기 판정(M22), 정상 class/JAR 완료(M66), 손상 상수 풀 불완전 표시(M67)를 확인한다. 합성 값만 사용한다.
 */
class ScanFileRegressionTest {

    private static final byte[] BODY = "password=QaPw7731zz\n".getBytes(StandardCharsets.UTF_8);

    private static byte[] zip(String name, byte[] body) throws IOException {
        ByteArrayOutputStream zb = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(zb)) {
            z.putNextEntry(new ZipEntry(name));
            z.write(body);
            z.closeEntry();
        }
        return zb.toByteArray();
    }

    private static byte[] gzip(byte[] body) throws IOException {
        ByteArrayOutputStream gb = new ByteArrayOutputStream();
        try (GZIPOutputStream g = new GZIPOutputStream(gb)) {
            g.write(body);
        }
        return gb.toByteArray();
    }

    @Test
    void damagedArchivesAreNotReportedComplete(@TempDir Path dir) throws Exception {
        // M30: 중앙 디렉터리 CRC가 변조된 ZIP과 뒤에 남은 바이트가 있는 GZIP은 COMPLETE가 아니다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            byte[] ok = zip("a.txt", BODY);
            Files.write(dir.resolve("ok.zip"), ok);
            assertEquals(Completeness.COMPLETE, FileScanner.scan(kit, dir.resolve("ok.zip"), ScanOptions.defaults()).completeness());
            byte[] bad = ok.clone();
            int cd = -1;
            for (int i = bad.length - 4; i >= 0; i--) {
                if (bad[i] == 'P' && bad[i + 1] == 'K' && bad[i + 2] == 1 && bad[i + 3] == 2) {
                    cd = i;
                    break;
                }
            }
            assertTrue(cd > 0);
            bad[cd + 16] ^= 0x5A; // 중앙 디렉터리의 CRC-32 필드
            Files.write(dir.resolve("crc.zip"), bad);
            assertNotEquals(Completeness.COMPLETE, FileScanner.scan(kit, dir.resolve("crc.zip"), ScanOptions.defaults()).completeness());
            byte[] gz = gzip(BODY);
            Files.write(dir.resolve("ok.txt.gz"), gz);
            assertEquals(Completeness.COMPLETE, FileScanner.scan(kit, dir.resolve("ok.txt.gz"), ScanOptions.defaults()).completeness());
            Files.write(dir.resolve("trail.txt.gz"), Arrays.copyOf(gz, gz.length + 4));
            assertNotEquals(Completeness.COMPLETE, FileScanner.scan(kit, dir.resolve("trail.txt.gz"), ScanOptions.defaults()).completeness());
        }
    }

    @Test
    void checkpointsNeverOverwriteInputsOrUnrelatedFiles(@TempDir Path dir) throws Exception {
        // M54: 체크포인트 경로가 입력 자체·입력 트리 안의 다른 파일·체크포인트가 아닌 기존 파일이면 거부하고 내용을 바꾸지 않는다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            Path tree = Files.createDirectories(dir.resolve("tree"));
            Path in1 = tree.resolve("in1.txt");
            Path in2 = tree.resolve("in2.txt");
            Path other = dir.resolve("unrelated.txt");
            Files.write(in1, BODY);
            Files.write(in2, BODY);
            Files.write(other, "keep me".getBytes(StandardCharsets.UTF_8));
            assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                    () -> FileScanner.scan(kit, in1, ScanOptions.defaults().checkpoint(in1))).code());
            assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                    () -> FileScanner.scan(kit, tree, ScanOptions.defaults().recursive(true).checkpoint(in2))).code());
            assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                    () -> FileScanner.scan(kit, tree, ScanOptions.defaults().recursive(true).checkpoint(other))).code());
            assertArrayEquals(BODY, Files.readAllBytes(in1));
            assertArrayEquals(BODY, Files.readAllBytes(in2));
            assertArrayEquals("keep me".getBytes(StandardCharsets.UTF_8), Files.readAllBytes(other));
        }
    }

    @Test
    void checkpointIsInvalidatedWhenRuleContentChanges(@TempDir Path dir) throws Exception {
        // M16: 같은 규칙 ID·revision이라도 규칙 내용이 바뀌면 이전 체크포인트로 파일을 건너뛰지 않는다.
        Path cp = dir.resolve("scan.ckpt");
        Path f = dir.resolve("m16.txt");
        Files.write(f, "code=XQ12345 memo=AB99887\n".getBytes(StandardCharsets.UTF_8));
        ForcedRule miss = ForcedRule.builder("QA_R").type(PrivacyType.CUSTOMER_ID).anchor("none=").target(7, ForcedRule.CharClass.ALNUM).build();
        ForcedRule hit = ForcedRule.builder("QA_R").type(PrivacyType.CUSTOMER_ID).anchor("memo=").target(7, ForcedRule.CharClass.ALNUM).build();
        int before;
        try (PrivacyKit k1 = PrivacyKit.builder().automaticDetection(false).rule(miss).build()) {
            before = FileScanner.scan(k1, f, ScanOptions.defaults().checkpoint(cp)).count();
        }
        try (PrivacyKit k2 = PrivacyKit.builder().automaticDetection(false).rule(hit).build()) {
            int fresh = FileScanner.scan(k2, f, ScanOptions.defaults()).count();
            assertEquals(0, before);
            assertEquals(1, fresh);
            assertEquals(fresh, FileScanner.scan(k2, f, ScanOptions.defaults().checkpoint(cp)).count());
        }
    }

    @Test
    void dryRunReportsTheSameWritabilityAsTheRealRun(@TempDir Path dir) throws Exception {
        // M22: 쓰기 불가 목적지(POSIX 0555, 비관리자)에서 dry-run도 실제 실행과 같이 실패로 보고한다.
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"), "POSIX permissions required");
        assumeFalse("root".equals(System.getProperty("user.name")), "root ignores directory permissions");
        Path in = Files.createDirectories(dir.resolve("in"));
        Files.write(in.resolve("a.txt"), BODY);
        Path out = Files.createDirectories(dir.resolve("out"));
        Files.setPosixFilePermissions(out, PosixFilePermissions.fromString("r-xr-xr-x"));
        try (PrivacyKit kit = PrivacyKit.create()) {
            FileProtection.Result dry = FileProtection.protect(kit, in, out, FileProtection.Options.defaults().dryRun(true).overwrite(true));
            FileProtection.Result real = FileProtection.protect(kit, in, out, FileProtection.Options.defaults().overwrite(true));
            assertEquals(real.failed(), dry.failed(), dry + " / " + real);
            assertTrue(dry.failed() > 0, dry.toString());
        } finally {
            Files.setPosixFilePermissions(out, PosixFilePermissions.fromString("rwx------"));
        }
    }

    /** 최소 class 바이트: variant 0은 정상, 1~3은 상수 풀 참조 종류가 틀린 손상 class */
    private static byte[] cls(int variant) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        DataOutputStream o = new DataOutputStream(b);
        o.writeInt(0xCAFEBABE);
        o.writeShort(0);
        o.writeShort(52);
        o.writeShort(8);
        o.writeByte(7);
        o.writeShort(variant == 1 ? 3 : 2);                 // #1 Class -> #2(변형1: Class를 가리킴)
        o.writeByte(1);
        o.writeUTF("QaSample");                             // #2 Utf8
        o.writeByte(7);
        o.writeShort(4);                                    // #3 Class -> #4
        o.writeByte(1);
        o.writeUTF("java/lang/Object");                     // #4 Utf8
        o.writeByte(9);
        o.writeShort(variant == 2 ? 4 : 3);                 // #5 Fieldref(변형2: class_index가 Utf8)
        o.writeShort(6);
        o.writeByte(12);
        o.writeShort(7);
        o.writeShort(variant == 3 ? 3 : 7);                 // #6 NameAndType(변형3: descriptor가 Class)
        o.writeByte(1);
        o.writeUTF("<init>");                               // #7 Utf8
        o.writeShort(0x21);
        o.writeShort(1);
        o.writeShort(3);
        o.writeShort(0);
        o.writeShort(0);
        o.writeShort(0);
        o.writeShort(0);
        return b.toByteArray();
    }

    @Test
    void classFilesAreCompleteWhenValidAndPartialWhenDamaged(@TempDir Path dir) throws Exception {
        try (PrivacyKit kit = PrivacyKit.create()) {
            // M66: 실제 컴파일된 정상 class와 그 class를 담은 JAR은 검사 완료다.
            byte[] real;
            try (InputStream in = Jpk.class.getResourceAsStream("Jpk.class")) {
                ByteArrayOutputStream b = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                for (int n; (n = in.read(buf)) > 0; ) {
                    b.write(buf, 0, n);
                }
                real = b.toByteArray();
            }
            Files.write(dir.resolve("Jpk.class"), real);
            assertEquals(Completeness.COMPLETE, FileScanner.scan(kit, dir.resolve("Jpk.class"), ScanOptions.defaults()).completeness());
            Files.write(dir.resolve("real.jar"), zip("io/javaprivacykit/Jpk.class", real));
            assertEquals(Completeness.COMPLETE, FileScanner.scan(kit, dir.resolve("real.jar"), ScanOptions.defaults()).completeness());
            // M67: 정상 최소 class는 완료, 상수 풀 참조 종류가 틀린 class는 완료로 보고하지 않는다.
            for (int v = 0; v <= 3; v++) {
                Path f = dir.resolve("QaSample" + v + ".class");
                Files.write(f, cls(v));
                Completeness c = FileScanner.scan(kit, f, ScanOptions.defaults()).completeness();
                if (v == 0) {
                    assertEquals(Completeness.COMPLETE, c, "variant 0");
                } else {
                    assertNotEquals(Completeness.COMPLETE, c, "variant " + v);
                }
            }
        }
    }
}
