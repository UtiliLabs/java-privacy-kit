package io.javaprivacykit.cli;

import io.javaprivacykit.internal.store.Home;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CLI 인증 경계 전수 검사(Q09, ADM-03/07, CLI-04, HAND-01): 등록부의 모든 리프 명령을 정식 이름·모든 별칭 조합으로 실행해
 * ADMIN 명령은 인증 없이 종료 코드 4로 거부되고 운영 설정이 바뀌지 않는지, 초기화가 필요한 업무 명령은 초기화 전 거부되는지,
 * 공개 명령은 초기화 없이 인증 오류를 내지 않는지 확인한다. 실제 TTY 입력은 다루지 않는다(비TTY 경로).
 */
class AccessMatrixTest {

    @TempDir
    Path dir;

    /** 실행할 경로 하나(이름 조합)와 등록 항목 */
    private static final class Leaf {
        final List<String> path;
        final CommandSpec spec;

        Leaf(List<String> path, CommandSpec spec) {
            this.path = path;
            this.spec = spec;
        }
    }

    private static List<Leaf> leaves() {
        List<Leaf> out = new ArrayList<Leaf>();
        for (CommandSpec top : Commands.registry().commands()) {
            List<String> topNames = new ArrayList<String>(top.aliases);
            topNames.add(0, top.name);
            for (String t : topNames) {
                if (!top.hasSubcommands()) {
                    out.add(new Leaf(Arrays.asList(t), top));
                    continue;
                }
                for (CommandSpec child : top.children()) {
                    List<String> childNames = new ArrayList<String>(child.aliases);
                    childNames.add(0, child.name);
                    for (String c : childNames) {
                        out.add(new Leaf(Arrays.asList(t, c), child));
                    }
                }
            }
        }
        return out;
    }

    private static CliTest.Result run(Path home, List<String> path) {
        List<String> args = new ArrayList<String>(Arrays.asList("--home", home.toString(), "--json"));
        args.addAll(path);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = JpkCli.run(args.toArray(new String[0]), new ByteArrayInputStream(new byte[0]), out, err);
        return new CliTest.Result(code, new String(out.toByteArray(), StandardCharsets.UTF_8),
                new String(err.toByteArray(), StandardCharsets.UTF_8));
    }

    private static byte[] digest(Path f) throws Exception {
        return Files.exists(f) ? MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(f)) : new byte[0];
    }

    @Test
    void everyAdminPathRequiresAuthenticationAndChangesNothing() throws Exception {
        Path home = dir.resolve("home");
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Matrix-Fixture-Auth9!".getBytes(StandardCharsets.UTF_8));
        assertEquals(0, JpkCli.run(new String[] {"--home", home.toString(), "--json", "init", "--new-pass-file",
            pass.toString(), "--recovery-output", dir.resolve("r.txt").toString(), "--yes"},
            new ByteArrayInputStream(new byte[0]), new ByteArrayOutputStream(), new ByteArrayOutputStream()));
        Path config = home.resolve("config").resolve("jpk.yml");
        byte[] before = digest(config);
        List<String> admin = new ArrayList<String>();
        List<String> wrong = new ArrayList<String>();
        for (Leaf l : leaves()) {
            if (l.spec.access != Access.ADMIN) {
                continue;
            }
            admin.add(String.join(" ", l.path));
            CliTest.Result r = run(home, l.path);
            if (r.code != 4 || !r.out.contains("\"code\":\"AUTH_REQUIRED\"")) {
                wrong.add(l.path + " -> " + r.code + " " + r.out);
            }
        }
        assertTrue(admin.size() > 40, "ADMIN paths were not enumerated: " + admin);
        assertTrue(wrong.isEmpty(), "unauthenticated admin paths: " + wrong);
        assertArrayEquals(before, digest(config), "an unauthenticated admin path changed the managed configuration");
    }

    @Test
    void initializationGateAndOpenCommandsBeforeInit() {
        Path home = dir.resolve("fresh");
        List<String> wrong = new ArrayList<String>();
        for (Leaf l : leaves()) {
            CliTest.Result r = run(home, l.path);
            boolean gated = l.spec.access == Access.ADMIN || l.spec.requiresInitialization;
            if (gated && (r.code != 4 || !r.out.contains("AUTH_REQUIRED"))) {
                wrong.add("gated " + l.path + " -> " + r.code);
            }
            if (!gated && r.code == 4) {
                wrong.add("open " + l.path + " asked for authentication");
            }
        }
        assertTrue(wrong.isEmpty(), wrong.toString());
    }
}
