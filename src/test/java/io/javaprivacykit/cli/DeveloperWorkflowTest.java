package io.javaprivacykit.cli;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.advisor.RuleAdvisor;
import io.javaprivacykit.SimulationResult;
import io.javaprivacykit.advisor.RuleSuggestionRequest;
import io.javaprivacykit.advisor.RuleSuggestionResult;
import io.javaprivacykit.classification.PrivacyType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import static org.junit.jupiter.api.Assertions.*;

class DeveloperWorkflowTest {
    @TempDir Path dir;
    private CliTest.Result run(String input, String... args) { return CliDataTest.execute(input, args); }
    private String read(Path file) throws Exception { return new String(Files.readAllBytes(file), StandardCharsets.UTF_8); }
    @Test void noCodeWorkflowAndIndependentOverlay() throws Exception {
        Path home = dir.resolve("uninitialized"), patch = dir.resolve("rules.yml"), out = dir.resolve("preview.txt");
        String line = "INFO ref=QX-1234 status=OK";
        CliTest.Result suggest = run("ref=[[QX-1234]]", "--home",home.toString(),"rule","suggest","--api","--marked","--type","CUSTOM:BUSINESS_REF","-o",patch.toString(),"-j");
        assertEquals(0,suggest.code,suggest.out+suggest.err);
        assertFalse(read(patch).contains("QX-1234"));
        CliTest.Result sim = run(line,"--home",home.toString(),"sim","--api","--candidate-file",patch.toString(),"-o",out.toString(),"-j");
        assertEquals(0,sim.code,sim.out+sim.err);
        assertTrue(sim.out.contains("\"scope\":\"api\""));
        assertFalse(sim.out.contains("QX-1234"));
        assertEquals("INFO ref=******* status=OK",read(out));
        try (PrivacyKit base = PrivacyKit.create(); PrivacyKit candidate = PrivacyKit.fromYaml(patch)) {
            SimulationResult r=base.simulateWith(line,candidate);
            assertEquals(read(out),r.candidate().text());
            assertEquals(line,r.current().text());
            assertEquals(1,r.changes().size());
            assertEquals(candidate.protect(line).text(),r.candidate().text());
            assertEquals(line,base.protect(line).text());
        }
        assertFalse(Files.exists(home));
        assertEquals(4,run(line,"--home",home.toString(),"sim","-j").code);
        assertEquals(2,run(line,"sim","--api","--candidate-file",patch.toString(),"-o",patch.toString(),"-j").code);
        assertEquals(2,run(line,"sim","--api","--candidate-file",patch.toString(),"-o",out.toString(),"-j").code);
        assertEquals("INFO ref=******* status=OK",read(out));
    }
    @Test void typeSelectionAndManualPreview() throws Exception {
        Path base=dir.resolve("base.yml");
        Files.write(base,("policy:\n  formats:\n    PHONE_MOBILE: 'ALL;CHAR:#'\n").getBytes(StandardCharsets.UTF_8));
        String phone="010-0000-1234";
        CliTest.Result valid=run(phone,"validate","--config",base.toString(),"-t","PHONE_MOBILE","-j");
        assertEquals(0,valid.code,valid.out+valid.err);
        assertEquals(1,run(phone,"validate","--api","-t","EMAIL","-j").code);
        CliTest.Result preview=run(phone,"format","preview","--config",base.toString(),"-t","PHONE_MOBILE","-j");
        assertEquals(0,preview.code,preview.out+preview.err);
        try(PrivacyKit kit=PrivacyKit.fromYaml(base)) {assertTrue(preview.out.contains(kit.mask(PrivacyType.of("PHONE_MOBILE"),phone)));}
        CliTest.Result wrong=run("phone=[["+phone+"]]","rule","suggest","--api","--marked","--type","EMAIL","-j");
        assertTrue(wrong.out.contains("TYPE_SELECTION_CONFLICT"),wrong.out);
        assertTrue(wrong.out.contains("\"typeConflict\":true"),wrong.out);
        assertFalse(wrong.out.contains(phone));
        try(PrivacyKit kit=PrivacyKit.create()) {
            RuleSuggestionRequest req=RuleSuggestionRequest.builder().marked("phone=[["+phone+"]] mail=[[qa@example.invalid]]")
                    .targetIntent(0,0,PrivacyType.of("PHONE_MOBILE"),"DEFAULT")
                    .targetIntent(0,1,PrivacyType.of("EMAIL"),"DEFAULT").build();
            RuleSuggestionResult r=RuleAdvisor.suggest(kit, req);
            assertEquals("PHONE_MOBILE",r.targets().get(0).requestedType());
            assertEquals("EMAIL",r.targets().get(1).requestedType());
            assertTrue(r.targets().get(0).typeValidation().valid());
            assertTrue(r.targets().get(1).typeValidation().valid());
        }
    }
    @Test void unquotedSecretPreservesFollowingFields() {
        try (PrivacyKit kit=PrivacyKit.create()) {
            String text="INFO password=abc QAZ-Secret-Canary status = OK";
            String got=kit.protect(text).text();
            assertFalse(got.contains("QAZ-Secret-Canary"),got);
            assertTrue(got.endsWith("status = OK"),got);
            assertEquals("INFO password=[REDACTED] status=OK",kit.protect("INFO password=[REDACTED] status=OK").text());
        }
    }
    @Test void unquotedSecretWithNoNextFieldIsProtectedThroughLineEnd() {
        String[] keys = {"password", "clientSecret", "dbPassword"};
        try (PrivacyKit kit=PrivacyKit.create()) {
            for (String key : keys) {
                String in = "INFO " + key + "=abc QAZ-Secret-Canary";
                String out = kit.protect(in).text();
                assertFalse(out.contains("QAZ-Secret-Canary"), out);
                assertEquals("INFO " + key + "=[REDACTED]", out);
                assertEquals(out, kit.protect(out).text());
                assertEquals(out + "\r\nINFO status=OK", kit.protect(in + "\r\nINFO status=OK").text());
                assertEquals(out + " status=OK", kit.protect(in + " status=OK").text());
                for (String suffix : new String[] {";", ",", ")", "&status=OK", "|status=OK", "; status=OK", "\tstatus=OK"}) {
                    assertEquals(out + suffix, kit.protect(in + suffix).text());
                }
                assertFalse(kit.protect("INFO " + key + "=[REDACTED] QAZ-Secret-Canary").text().contains("QAZ-Secret-Canary"));
            }
            assertEquals("INFO otherpassword=abc QAZ-Secret-Canary",kit.protect("INFO otherpassword=abc QAZ-Secret-Canary").text());
        }
    }
    @Test void bracketedUnquotedSecretsAndTabDelimitedFieldSelection() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String key : new String[] {"password", "clientSecret", "dbPassword"}) {
                for (String separator : new String[] {"=", ": "}) {
                    for (String secret : new String[] {"{QAZ-canary}", "[QAZ-canary] tail", "[QAZ-canary",
                            "[abc]QAZ-canary", "${ENV_PASSWORD}QAZ-canary", "{one,QAZ-canary}",
                            "/QAZ-canary", "//QAZ-canary", "=QAZ-canary"}) {
                        String prefix = "INFO " + key + separator;
                        String input = prefix + secret + " status=OK";
                        assertEquals(prefix + "[REDACTED] status=OK", kit.protect(input).text(), input);
                    }
                    String template = "INFO " + key + separator + "${ENV_PASSWORD} status=OK";
                    assertEquals(template, kit.protect(template).text());
                }
            }
            RuleSuggestionRequest request = RuleSuggestionRequest.builder()
                    .field("INFO ref\t=\tQX-9876 status=OK", "ref").build();
            assertEquals(1, RuleAdvisor.suggest(kit, request).targets().size());
        }
    }
}
