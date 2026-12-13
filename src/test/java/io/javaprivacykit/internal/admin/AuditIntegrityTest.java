package io.javaprivacykit.internal.admin;

import io.javaprivacykit.internal.store.Home;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 감사 로그 무결성 회귀(FQA-22, ADM-05): 회전 이력이 없거나 있는 로그에서 앞·중간·끝 삭제, 수정, 순서 변경, 시작 경계 제거를 탐지하고
 * 정상 회전(보존 기간이 지나 지워진 앞부분)은 정상으로 판정한다. 감사 항목에는 경로 이름만 있고 값·비밀 원문은 없다.
 */
class AuditIntegrityTest {
    @TempDir
    Path temp;

    private Audit audit(String name, long rotate, int entries) {
        Home home = Home.resolve(temp.resolve(name).toString());
        home.create();
        Audit audit = new Audit(home, rotate);
        for (int i = 0; i < entries; i++) {
            audit.append("config.set", i + 1, "OK", Collections.singletonList("policy.formats.EMAIL"));
        }
        return audit;
    }

    private Path log(String name, int n) {
        return temp.resolve(name).resolve("audit").resolve(n == 0 ? "audit.log" : "audit.log." + n);
    }

    private static List<String> lines(Path f) throws Exception {
        return new ArrayList<String>(Arrays.asList(new String(Files.readAllBytes(f), StandardCharsets.UTF_8).split("\n")));
    }

    private static void write(Path f, List<String> lines) throws Exception {
        Files.write(f, (String.join("\n", lines) + "\n").getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void deletionsAndEditsWithoutRotationAreDetected() throws Exception {
        assertTrue(audit("ok", Audit.ROTATE_BYTES, 25).verify().ok);
        String[] cases = {"first", "middle", "last", "swap", "edit", "head"};
        for (String c : cases) {
            Audit a = audit(c, Audit.ROTATE_BYTES, 25);
            Path f = log(c, 0);
            List<String> l = lines(f);
            switch (c) {
                case "first": l.remove(0); break;
                case "middle": l.remove(10); break;
                case "last": l.remove(l.size() - 1); break;
                case "swap": Collections.swap(l, 3, 4); break;
                case "edit": l.set(5, l.get(5).replace("config.set", "config.get")); break;
                default: Files.write(temp.resolve(c).resolve("state").resolve("audit.head"),
                        l.get(l.size() - 1).replaceAll(".*\"hash\":\"([0-9a-f]{64})\".*", "$1").getBytes(StandardCharsets.US_ASCII));
            }
            write(f, l);
            Audit.Check check = a.verify();
            if (c.equals("head")) {
                // 시작 경계가 없는 한 줄 head는 회전 파일이 없을 때 GENESIS 시작으로 본다(정상 로그는 그대로 통과).
                assertTrue(check.ok, c + " " + check.problem);
            } else {
                assertFalse(check.ok, c);
            }
        }
    }

    @Test
    void normalRotationKeepsChainAndPrefixDeletionAfterRotationIsDetected() throws Exception {
        // 작은 회전 크기로 보존 개수(KEEP)를 넘겨 가장 오래된 파일이 실제로 지워지게 한다.
        Audit a = audit("rot", 600, 60);
        assertTrue(Files.exists(log("rot", Audit.KEEP)), "rotation must reach KEEP files");
        Audit.Check ok = a.verify();
        assertTrue(ok.ok, ok.problem);
        assertTrue(ok.entries < 60, "oldest entries were removed by retention");
        // 정상 회전 뒤에도 기록·검증이 이어진다.
        a.append("config.set", 61, "OK", Collections.singletonList("policy.preset"));
        assertTrue(a.verify().ok);
        // 가장 오래된 남은 파일의 첫 줄 삭제(회전 아닌 삭제)는 탐지한다.
        Path oldest = log("rot", Audit.KEEP);
        List<String> l = lines(oldest);
        l.remove(0);
        write(oldest, l);
        Audit.Check broken = a.verify();
        assertFalse(broken.ok);
        assertEquals("log start removed or start boundary mismatch", broken.problem);
    }

    @Test
    void missingStartBoundaryWithRotatedFilesIsNotTrusted() throws Exception {
        Audit a = audit("legacy", 600, 60);
        Path head = temp.resolve("legacy").resolve("state").resolve("audit.head");
        String first = new String(Files.readAllBytes(head), StandardCharsets.US_ASCII).split("\n")[0];
        // 시작 경계를 지운 head(회전 파일 존재)는 앞부분 삭제와 구별할 수 없으므로 정상으로 판정하지 않는다.
        Files.write(head, first.getBytes(StandardCharsets.US_ASCII));
        assertFalse(a.verify().ok);
        // 전체 로그 삭제도 탐지한다.
        Audit b = audit("all", Audit.ROTATE_BYTES, 5);
        Files.delete(log("all", 0));
        assertFalse(b.verify().ok);
    }
}
