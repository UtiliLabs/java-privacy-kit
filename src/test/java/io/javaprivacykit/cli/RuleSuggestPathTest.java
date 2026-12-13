package io.javaprivacykit.cli;

import io.javaprivacykit.PrivacyKit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 추천 저장 경로 안내의 Java/셸 문법 및 실제 저장 파일 사용 회귀(C05). */
class RuleSuggestPathTest {
    @TempDir
    Path dir;

    @Test
    void javaLiteralPreservesPathCharacters() {
        assertEquals("\"recommended.yml\"", RuleSuggestCommand.javaPathLiteral("recommended.yml"));
        assertEquals("\"C:\\\\QA 폴더\\\\a.yml\"", RuleSuggestCommand.javaPathLiteral("C:\\QA 폴더\\a.yml"));
        assertEquals("\"a\\\"b\\012.yml\"", RuleSuggestCommand.javaPathLiteral("a\"b\n.yml"));
    }

    @Test
    void shellQuotingKeepsOneArgument() {
        assertEquals("recommended.yml", RuleSuggestCommand.shellPath("recommended.yml", false));
        assertEquals("\"QA 폴더/a.yml\"", RuleSuggestCommand.shellPath("QA 폴더/a.yml", false));
        assertEquals("'a'\"'\"'b$1.yml'", RuleSuggestCommand.shellPath("a'b$1.yml", false));
        assertEquals("'a''b$1.yml'", RuleSuggestCommand.shellPath("a'b$1.yml", true));
        assertEquals(null, RuleSuggestCommand.shellPath("a\nb.yml", false));
    }

    @Test
    void savedYamlAndJavaGuideUseActualPathInBothLanguages() throws Exception {
        Path sample = dir.resolve("sample.txt");
        Files.write(sample, "ref=[[QX-123456]]\n".getBytes(StandardCharsets.UTF_8));
        for (String lang : new String[] {"ko", "en"}) {
            for (String name : new String[] {"recommended.yml", "공백 QA.yml", "a'b$1.yml"}) {
                Path output = dir.resolve(lang + "-" + name);
                CliTest.Result r = CliTest.run("--home", dir.resolve("unused-home").toString(), "--lang", lang,
                        "rule", "suggest", "-f", sample.toString(), "--marked", "-o", output.toString());
                assertEquals(0, r.code, r.out + r.err);
                assertTrue(r.out.contains("PrivacyKit.fromYaml(Paths.get(" + RuleSuggestCommand.javaPathLiteral(output.toString()) + "))"), r.out);
                assertTrue(Files.isRegularFile(output));
                try (PrivacyKit kit = PrivacyKit.fromYaml(output)) {
                    assertEquals("ref=*********", kit.protect("ref=QX-123456").text());
                }
            }
        }
    }
}
