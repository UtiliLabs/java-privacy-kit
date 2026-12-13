package io.javaprivacykit.cli;

import io.javaprivacykit.internal.store.Home;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 이관 파일의 선택 범위, 충돌·미리보기 및 revision 복원을 실제 CLI에서 검증한다(MIG-01~06). */
class TransferCliTest {

    @TempDir
    Path dir;

    @Test
    void transferValidatesBeforeApplyingAndRestoresWithNewRevision() throws Exception {
        Path pass = dir.resolve("synthetic.pass");
        Path recovery = dir.resolve("synthetic.recovery");
        Home.writeNew(pass, "Migration-Fixture8!".getBytes(StandardCharsets.UTF_8));
        expect(0, run(null, "init", "--new-pass-file", pass.toString(), "--recovery-output", recovery.toString(), "--yes"));
        Path source = dir.resolve("first.yml");
        Path target = dir.resolve("second.yml");
        Files.write(source, rules("CODE-A", false));
        Files.write(target, rules("CODE-B", true));
        expect(0, run(pass, "cfg", "apply", "-f", source.toString(), "--yes"));
        Path bundle = dir.resolve("settings.json");
        expect(0, run(pass, "exp", "--select", "rules", "-o", bundle.toString()));
        String encoded = new String(Files.readAllBytes(bundle), StandardCharsets.UTF_8);
        assertTrue(encoded.contains("\"sourceRevision\":2"));
        assertFalse(encoded.contains("\"keys\"") || encoded.contains("\"protect\"") || encoded.contains("verifier"));

        expect(0, run(pass, "cfg", "apply", "-f", target.toString(), "--yes"));
        expect(0, run(pass, "cfg", "backup", "--yes"));
        expect(2, run(pass, "imp", "-f", bundle.toString(), "--dry-run"));
        CliTest.Result preview = run(pass, "cfg", "import", "-f", bundle.toString(), "--on-conflict", "replace", "-n");
        expect(0, preview);
        assertTrue(preview.out.contains("\"applied\":false") && preview.out.contains("\"revision\":3"));
        Path damaged = dir.resolve("damaged.json");
        Files.write(damaged, encoded.replace("CODE-A", "CODE-C").getBytes(StandardCharsets.UTF_8));
        expect(3, run(pass, "imp", "-f", damaged.toString(), "--dry-run"));

        CliTest.Result imported = run(pass, "imp", "-f", bundle.toString(), "--on-conflict", "replace", "--yes");
        expect(0, imported);
        assertTrue(imported.out.contains("\"revision\":4"));
        assertTrue(run(pass, "cfg", "show").out.contains("CODE-A"));
        assertTrue(run(pass, "cfg", "get", "protect.recheck").out.contains("\"value\":true"));
        expect(0, run(pass, "cfg", "verify-backup", "3"));
        CliTest.Result restored = run(pass, "cfg", "restore", "3", "--yes");
        expect(0, restored);
        assertTrue(restored.out.contains("\"revision\":5"));
        assertTrue(run(pass, "cfg", "show").out.contains("CODE-B"));
    }

    private static byte[] rules(String syntheticPattern, boolean recheck) {
        String yaml = "protect:\n  recheck: " + recheck + "\nrules:\n  - id: FIXTURE_RULE\n"
                + "    type: CUSTOMER_ID\n    pattern: '" + syntheticPattern + "'\n    action: REDACT\n";
        return yaml.getBytes(StandardCharsets.UTF_8);
    }

    private CliTest.Result run(Path credential, String... args) {
        List<String> command = new ArrayList<String>(Arrays.asList("--home", dir.resolve("home").toString(), "-j"));
        command.addAll(Arrays.asList(args));
        if (credential != null) {
            command.add("--admin-pass-file");
            command.add(credential.toString());
        }
        return CliDataTest.execute("", command.toArray(new String[0]));
    }

    private static void expect(int code, CliTest.Result result) {
        assertEquals(code, result.code, result.out + result.err);
    }
}
