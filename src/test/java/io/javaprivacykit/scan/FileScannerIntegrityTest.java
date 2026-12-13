package io.javaprivacykit.scan;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.detection.Completeness;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 파일 검사 완전성 회귀(FQA-06): 종료 구조(EOCD·중앙 디렉터리)가 없거나 위조된 ZIP과 잘리거나 무효인 클래스 파일을
 * 정상 검사 완료로 표시하지 않는다. 정상 항목의 탐지 결과는 보존하고, 정상 빈 ZIP·주석 ZIP·ZIP64 종료 구조·JAR는 그대로 성공한다.
 * 모든 값은 합성 시험값이다.
 */
class FileScannerIntegrityTest {
    /** 클래스 파일 상수 탐지 확인용 합성 상수 */
    static final String SYNTHETIC_CONSTANT = "password=Qa-Synth-Const-7!";

    @TempDir
    Path dir;

    @Test
    void damagedArchiveEndStructureIsNotReportedAsComplete() throws Exception {
        try (PrivacyKit kit = PrivacyKit.create()) {
            byte[] ok = zip("conf/app.properties", "password=Qa-Synth-Zip-1!\n", "conf/readme.txt", "hello\n");
            ScanResult valid = scan(kit, "ok.zip", ok);
            assertNotEquals(Completeness.PARTIAL, valid.completeness(), show(valid));
            assertTrue(valid.count() >= 1 && !reason(valid, "ARCHIVE_STRUCTURE_INVALID"), show(valid));
            // EOCD 22바이트 제거: 로컬 항목 탐지는 보존하되 전체는 PARTIAL
            ScanResult truncated = scan(kit, "noeocd.zip", Arrays.copyOf(ok, ok.length - 22));
            assertTrue(truncated.completeness() == Completeness.PARTIAL && reason(truncated, "ARCHIVE_STRUCTURE_INVALID")
                    && truncated.count() >= 1, show(truncated));
            // 중앙 디렉터리 없이 항목 1개·크기 46을 선언한 EOCD만
            ByteBuffer eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN);
            eocd.putInt(0x06054b50).putShort((short) 0).putShort((short) 0).putShort((short) 1).putShort((short) 1).putInt(46).putInt(0)
                    .putShort((short) 0);
            ScanResult forged = scan(kit, "forged.zip", eocd.array());
            assertTrue(forged.completeness() != Completeness.COMPLETE && forged.completeness() != Completeness.EMPTY, show(forged));
            // 중앙 디렉터리 선언 항목 수 축소(로컬 2개, 선언 1개)
            byte[] fewer = ok.clone();
            fewer[fewer.length - 22 + 8] = 1;
            fewer[fewer.length - 22 + 10] = 1;
            ScanResult mismatch = scan(kit, "fewer.zip", fewer);
            assertTrue(mismatch.completeness() == Completeness.PARTIAL && reason(mismatch, "ARCHIVE_STRUCTURE_INVALID"), show(mismatch));
            // 중첩 손상 ZIP도 전파된다.
            ScanResult nested = scan(kit, "outer.jar", zipBytes("lib/inner.zip", Arrays.copyOf(ok, ok.length - 22)));
            assertTrue(nested.completeness() == Completeness.PARTIAL && reason(nested, "ARCHIVE_STRUCTURE_INVALID"), show(nested));
            // 정상 빈 ZIP·주석 ZIP·ZIP64 종료 구조는 성공
            ScanResult empty = scan(kit, "empty.zip", zip());
            assertTrue(empty.entries().isEmpty() && empty.completeness() != Completeness.PARTIAL, show(empty));
            ByteArrayOutputStream commented = new ByteArrayOutputStream();
            try (ZipOutputStream z = new ZipOutputStream(commented)) {
                z.setComment("synthetic comment");
                z.putNextEntry(new ZipEntry("a.txt"));
                z.write("hello".getBytes(StandardCharsets.UTF_8));
                z.closeEntry();
            }
            ScanResult comment = scan(kit, "comment.zip", commented.toByteArray());
            assertFalse(reason(comment, "ARCHIVE_STRUCTURE_INVALID") || comment.completeness() == Completeness.PARTIAL, show(comment));
            ScanResult zip64 = scan(kit, "zip64.zip", toZip64(ok));
            assertTrue(zip64.count() >= 1 && !reason(zip64, "ARCHIVE_STRUCTURE_INVALID") && zip64.completeness() != Completeness.PARTIAL,
                    show(zip64));
        }
    }

    @Test
    void truncatedOrInvalidClassFilesAreNotReportedAsComplete() throws Exception {
        byte[] cls;
        try (InputStream in = FileScannerIntegrityTest.class.getResourceAsStream("FileScannerIntegrityTest.class")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = in.read(buffer)) > 0) {
                out.write(buffer, 0, n);
            }
            cls = out.toByteArray();
        }
        try (PrivacyKit kit = PrivacyKit.create()) {
            ScanResult valid = scan(kit, "Valid.class", cls);
            assertTrue(valid.count() >= 1 && !reason(valid, "MALFORMED_OR_UNSUPPORTED_INPUT"), show(valid));
            for (int pool : new int[] {0, 1, 2}) {
                ByteBuffer header = ByteBuffer.allocate(10);
                header.putInt(0xCAFEBABE).putShort((short) 0).putShort((short) 52).putShort((short) pool);
                assertIncomplete(scan(kit, "Header" + pool + ".class", header.array()));
            }
            assertIncomplete(scan(kit, "Half.class", Arrays.copyOf(cls, cls.length / 2)));
            assertIncomplete(scan(kit, "Cut.class", Arrays.copyOf(cls, cls.length - 1)));
            assertIncomplete(scan(kit, "Trailing.class", Arrays.copyOf(cls, cls.length + 1)));
            // JAR 안의 정상 클래스는 성공
            ScanResult jar = scan(kit, "ok.jar", zipBytes("io/Sample.class", cls));
            assertTrue(jar.count() >= 1 && !reason(jar, "ARCHIVE_STRUCTURE_INVALID") && !reason(jar, "MALFORMED_OR_UNSUPPORTED_INPUT"), show(jar));
        }
    }

    private static void assertIncomplete(ScanResult r) {
        assertTrue(r.completeness() != Completeness.COMPLETE && r.completeness() != Completeness.EMPTY, show(r));
    }

    private ScanResult scan(PrivacyKit kit, String file, byte[] data) throws IOException {
        Path d = dir.resolve(UUID.randomUUID().toString());
        Files.createDirectories(d);
        Files.write(d.resolve(file), data);
        return FileScanner.scan(kit, d, ScanOptions.defaults());
    }

    private static byte[] zip(String... nameValue) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(b)) {
            for (int i = 0; i < nameValue.length; i += 2) {
                z.putNextEntry(new ZipEntry(nameValue[i]));
                z.write(nameValue[i + 1].getBytes(StandardCharsets.UTF_8));
                z.closeEntry();
            }
        }
        return b.toByteArray();
    }

    private static byte[] zipBytes(String name, byte[] value) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(b)) {
            z.putNextEntry(new ZipEntry(name));
            z.write(value);
            z.closeEntry();
        }
        return b.toByteArray();
    }

    /** 정상 ZIP의 종료 구조를 ZIP64 EOCD·위치자 + 표식 EOCD로 바꾼다(항목·중앙 디렉터리는 그대로). */
    private static byte[] toZip64(byte[] z) {
        int eocd = z.length - 22;
        ByteBuffer in = ByteBuffer.wrap(z).order(ByteOrder.LITTLE_ENDIAN);
        int total = in.getShort(eocd + 10) & 0xffff;
        long size = in.getInt(eocd + 12) & 0xffffffffL, offset = in.getInt(eocd + 16) & 0xffffffffL;
        ByteBuffer out = ByteBuffer.allocate(eocd + 56 + 20 + 22).order(ByteOrder.LITTLE_ENDIAN);
        out.put(z, 0, eocd);
        int record = out.position();
        out.putInt(0x06064b50).putLong(44).putShort((short) 45).putShort((short) 45).putInt(0).putInt(0).putLong(total).putLong(total)
                .putLong(size).putLong(offset);
        out.putInt(0x07064b50).putInt(0).putLong(record).putInt(1);
        out.putInt(0x06054b50).putShort((short) 0).putShort((short) 0).putShort((short) 0xFFFF).putShort((short) 0xFFFF)
                .putInt(0xFFFFFFFF).putInt(0xFFFFFFFF).putShort((short) 0);
        return out.array();
    }

    private static boolean reason(ScanResult r, String reason) {
        for (ScanResult.Entry e : r.entries()) {
            if (reason.equals(e.reason())) {
                return true;
            }
        }
        return false;
    }

    private static String show(ScanResult r) {
        StringBuilder b = new StringBuilder(r.completeness() + " scanned=" + r.scanned() + " count=" + r.count());
        for (ScanResult.Entry e : r.entries()) {
            b.append(" [").append(e.completeness()).append(' ').append(e.reason()).append(']');
        }
        return b.toString() + (SYNTHETIC_CONSTANT.isEmpty() ? "" : "");
    }

    /** 로컬 항목 탐지와 별도로 중앙 헤더 메타데이터·ZIP64 위치를 검증한다. */
    @Test void inconsistentArchiveMetadata() throws Exception {
        try (PrivacyKit kit = PrivacyKit.create()) {
            byte[] ok = zip("record.log", "ordinary line\n");
            int central = ByteBuffer.wrap(ok).order(ByteOrder.LITTLE_ENDIAN).getInt(ok.length - 6);
            for (int field : new int[]{8, 10, 20, 34}) {
                byte[] changed = ok.clone();
                changed[central + field] ^= 1;
                assertIncomplete(scan(kit, "central" + field + ".zip", changed));
            }
            byte[] extended = toZip64(ok);
            ByteBuffer.wrap(extended).order(ByteOrder.LITTLE_ENDIAN).putLong(extended.length - 34, Long.MAX_VALUE);
            assertIncomplete(scan(kit, "range.zip", extended));
        }
    }
}
