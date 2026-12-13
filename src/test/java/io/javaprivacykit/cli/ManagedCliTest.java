package io.javaprivacykit.cli;

import io.javaprivacykit.Jpk;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.protection.ProtectOptions;
import io.javaprivacykit.internal.store.Home;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Locale;

import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 관리 명령의 인증·revision·실제 보호·LKG 경로를 함께 검증한다(HAND-01~07). */
class ManagedCliTest {

    @TempDir
    Path dir;

    @Test
    void managedDataAndAliasesRequireInitializationAndUseTheCommittedPolicy() throws Exception {
        // 초기화 없이 처리하지 않으며 안전한 조회와 도움말은 사용할 수 있다.
        assertCode(4, run("password=Synthetic-Test!", "det"));
        assertCode(0, run("", "config", "default"));
        assertCode(0, run("", "config", "set", "--help"));
        assertTrue(run("", "stat", "-j").out.contains("\"initialized\":false"));
        Path pass = dir.resolve("synthetic.pass");
        Path recovery = dir.resolve("synthetic.recovery");
        Home.writeNew(pass, "Stage4-Test-Value7!".getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "init", "--new-pass-file", pass.toString(), "--recovery-output",
                recovery.toString(), "--yes", "--json"));
        assertTrue(Files.size(recovery) > 0);

        assertCode(4, run("", "cfg", "set", "detection.automatic", "false", "--yes", "-j"));
        assertCode(0, run("", "cfg", "set", "detection.automatic", "false", "--yes",
                "--admin-pass-file", pass.toString(), "-j"));
        CliTest.Result now = run("password=Synthetic-Test! 위치=010-0000-1234", "prot", "-j");
        assertCode(0, now);
        assertTrue(now.out.contains("010-0000-1234"), "일반 자동 탐지는 꺼져야 한다");
        assertFalse(now.out.contains("Synthetic-Test!"), "필수 보호는 유지돼야 한다");
        // 경계 없는 비밀번호는 후속 단어를 독립 필드로 추정하지 않는다(필수 보호 유지).
        CliTest.Result ambiguous = run("password=Synthetic-Test! QAZ-Secret-Canary", "prot", "-j");
        assertCode(0, ambiguous);
        assertFalse(ambiguous.out.contains("QAZ-Secret-Canary"));
        assertFalse(ambiguous.out.contains("Synthetic-Test!"));
        assertCode(2, run("password=Synthetic-Test!", "prot", "--fail-open", "-j"));
        assertCode(2, run("password=Synthetic-Test!", "prot", "--mode", "PRECISION", "-j"));
        assertCode(2, run("", "detection", "disable", "type", "PASSWORD", "--yes",
                "--admin-pass-file", pass.toString(), "-j"));
        assertTrue(run("", "detection", "status", "-j").out.contains("\"effectiveAutomatic\":false"));
        Path forced = dir.resolve("forced.yml");
        Files.write(forced, ("rules:\n  - id: CUSTOM_FIXTURE\n    type: CUSTOMER_ID\n"
                + "    pattern: 'CUSTOM-ONLY'\n    action: REDACT\n").getBytes(StandardCharsets.UTF_8));
        assertCode(4, run("", "r", "add", "-f", forced.toString(), "--yes", "-j"));
        assertCode(0, run("", "r", "add", "-f", forced.toString(), "--yes",
                "--admin-pass-file", pass.toString(), "-j"));
        CliTest.Result protectedRule = run("CUSTOM-ONLY", "protect", "-j");
        assertCode(0, protectedRule);
        assertFalse(protectedRule.out.contains("CUSTOM-ONLY"));
        assertTrue(run("", "rule", "configured", "--admin-pass-file", pass.toString(), "-j")
                .out.contains("CUSTOM_FIXTURE"));
        assertCode(0, run("", "format", "set", "-t", "EMAIL", "--format", "ALL", "--yes",
                "--admin-pass-file", pass.toString(), "-j"));
        assertTrue(run("", "fmt", "effective", "-t", "EMAIL", "--admin-pass-file", pass.toString(), "-j")
                .out.contains("\"format\":\"ALL\""));
        assertCode(4, run("", "dec", "--output", dir.resolve("forbidden.txt").toString(), "-j"));
        assertFalse(Files.exists(dir.resolve("forbidden.txt")));

        // 현재 파일이 없어도 커밋된 LKG를 사용한다. 둘 다 없으면 입력을 출력하지 않는다.
        Files.delete(dir.resolve("jpk-home/config/jpk.yml"));
        assertTrue(run("", "status", "-j").out.contains("\"configState\":\"DEGRADED\""));
        assertCode(0, run("password=Synthetic-Test!", "protect", "-j"));
        Files.delete(dir.resolve("jpk-home/state/lkg.yml"));
        CliTest.Result missing = run("password=Synthetic-Test!", "protect", "-j");
        assertCode(3, missing);
        assertTrue(missing.out.contains("INTEGRITY_FAILED"));
        assertFalse(missing.out.contains("Synthetic-Test!"));
    }

    @Test
    void managedAndStandaloneSettingsRemainIndependentInBothDirections() throws Exception {
        String phone = "휴대전화: 010-0000-1234";
        String marker = "SYNTHETIC-ISOLATION-TOKEN";
        String input = phone + "\n" + marker;
        String independent = Jpk.mask(input);
        assertFalse(independent.contains("010-0000-1234"), independent);
        assertTrue(independent.contains(marker));

        Path pass = dir.resolve("isolation.pass");
        Home.writeNew(pass, "Scope-Fixture-Value7!".getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("isolation.recovery").toString(), "--yes", "-j"));
        assertCode(0, run("", "detection", "disable", "type", "PHONE_MOBILE", "--yes",
                "--admin-pass-file", pass.toString(), "-j"));
        Path yaml = dir.resolve("scope.yml");
        String rule = "rules:\n  - id: ISOLATION_MARKER\n    type: CUSTOMER_ID\n"
                + "    pattern: 'SYNTHETIC-ISOLATION-TOKEN'\n    action: REDACT\n";
        Files.write(yaml, rule.getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "r", "add", "-f", yaml.toString(), "--yes",
                "--admin-pass-file", pass.toString(), "-j"));
        String managed = run(input, "protect", "--input-format", "TEXT").out;
        assertTrue(managed.contains("010-0000-1234"), managed);
        assertFalse(managed.contains(marker), managed);

        // 기본 API와 명시 YAML 인스턴스는 같은 JVM의 CLI 설정과 서로 격리된다.
        Path apiYaml = dir.resolve("api.yml");
        Files.write(apiYaml, "detection:\n  disable: [PHONE_MOBILE]\n".getBytes(StandardCharsets.UTF_8));
        try (PrivacyKit api = PrivacyKit.fromYaml(yaml); PrivacyKit other = PrivacyKit.fromYaml(apiYaml)) {
            assertEquals(independent, Jpk.mask(input));
            assertFalse(api.protect(input).text().contains(marker));
            assertFalse(api.protect(input).text().contains("010-0000-1234"));
            assertEquals(input, other.mask(input));
            String strict = api.protect(input, ProtectOptions.defaults().policy(Policy.of(Policy.Preset.STRICT))).text();
            assertFalse(strict.contains("010-0000-1234"));
            assertTrue(other.mask(input).contains("010-0000-1234"));
            assertEquals(managed, run(input, "protect", "--input-format", "TEXT").out);

            assertCode(0, run("", "cfg", "reset", "--yes", "--admin-pass-file", pass.toString(), "-j"));
            assertEquals(independent, Jpk.mask(input));
            assertFalse(api.protect(input).text().contains(marker));
            assertEquals(input, other.mask(input));
            assertTrue(new String(Files.readAllBytes(apiYaml), StandardCharsets.UTF_8).contains("PHONE_MOBILE"));
            try (PrivacyKit restored = PrivacyKit.builder(JpkConfig.defaults()).build()) {
                assertEquals(independent, restored.mask(input));
                assertEquals(independent, run(input, "protect", "--input-format", "TEXT").out);
            }
        }
    }

    @Test
    void windowsSharingViolationKeepsCommittedRevision() throws Exception {
        assumeTrue(System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("windows"));
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Stage4-Lock-Test9!".getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("synthetic.recovery").toString(), "--yes", "-j"));
        // Windows의 공유 삭제 거부 핸들을 사용해 실제 파일 교체 실패를 확인한다.
        Class<?> options = Class.forName("com.sun.nio.file.ExtendedOpenOption");
        OpenOption noDelete = (OpenOption) options.getField("NOSHARE_DELETE").get(null);
        Path active = dir.resolve("jpk-home/config/jpk.yml");
        try (FileChannel ignored = FileChannel.open(active, StandardOpenOption.READ, noDelete)) {
            assertCode(3, run("", "cfg", "set", "detection.automatic", "false", "--yes",
                    "--admin-pass-file", pass.toString(), "-j"));
            assertTrue(run("", "status", "-j").out.contains("\"revision\":1"));
        }
        assertCode(0, run("", "cfg", "set", "detection.automatic", "false", "--yes",
                "--admin-pass-file", pass.toString(), "-j"));
        assertTrue(run("", "status", "-j").out.contains("\"revision\":2"));
    }

    @Test
    void ruleSearchTestAndResetCompleteTheRuleLifecycle() throws Exception {
        // FORCE-03(Q14): 검색·테스트 실행·초기화·그룹 일괄 변경. 테스트 케이스는 합성 값만 쓴다.
        CliTest.Result search = run("", "rule", "search", "phone", "-j");
        assertCode(0, search);
        assertTrue(search.out.contains("PHONE_MOBILE.pattern"), search.out);
        assertCode(2, run("", "rule", "search", "-j"));
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Rule-Life-Fixture8!".getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("r.txt").toString(), "--yes", "-j"));
        Path ok = dir.resolve("ok.yml");
        Files.write(ok, ("rules:\n  - id: HDR_NO\n    type: CUSTOMER_ID\n    anchor: HDR\n    steps:\n"
                + "      - target: 4\n        class: DIGIT\n    tests:\n      - input: HDR1234\n"
                + "        expected: HDR1**4\n").getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "r", "add", "-f", ok.toString(), "--yes", "--admin-pass-file", pass.toString(), "-j"));
        assertCode(4, run("", "rule", "test", "-j")); // 운영 규칙 상세 실행은 관리자 인증
        CliTest.Result passed = run("", "rule", "test", "--admin-pass-file", pass.toString(), "-j");
        assertCode(0, passed);
        assertTrue(passed.out.contains("\"rules\":1") && passed.out.contains("\"failed\":[]"), passed.out);
        Path bad = dir.resolve("bad.yml");
        Files.write(bad, ("rules:\n  - id: BAD_NO\n    type: CUSTOMER_ID\n    anchor: BAD\n    steps:\n"
                + "      - target: 2\n        class: DIGIT\n    tests:\n      - input: BAD1234\n"
                + "        expected: BAD1234\n").getBytes(StandardCharsets.UTF_8));
        // 시험 사례가 실패하는 규칙은 저장 전에 거부되며(DET-12, M97) 오류에 시험 입력값을 쓰지 않는다.
        CliTest.Result rejected = run("", "r", "add", "-f", bad.toString(), "--yes", "--admin-pass-file", pass.toString(), "-j");
        assertCode(2, rejected);
        assertTrue(rejected.out.contains("BAD_NO") && !rejected.out.contains("BAD1234"), rejected.out);
        assertFalse(run("", "rule", "configured", "--admin-pass-file", pass.toString(), "-j").out.contains("BAD_NO"));
        // 저장된 규칙도 이후 정책 변경으로 시험이 실패하면 rule test가 실패 ID와 종료 코드 1을 돌려준다(입력값 비노출).
        assertCode(0, run("", "cfg", "set", "policy.formats.CUSTOMER_ID", "ALL", "--yes", "--admin-pass-file",
                pass.toString(), "-j"));
        CliTest.Result failed = run("", "rule", "test", "--admin-pass-file", pass.toString(), "-j");
        assertCode(1, failed);
        assertTrue(failed.out.contains("HDR_NO#1") && !failed.out.contains("HDR1234"), failed.out);
        // 그룹 일괄 비활성 → 초기화로 내장 규칙 설정만 복원(사용자 규칙 유지)
        assertCode(0, run("", "rule", "disable", "group", "NUMBER", "--yes", "--admin-pass-file", pass.toString(),
                "-j"));
        assertTrue(run("010-0000-1234", "detect", "-j").out.contains("\"count\":0"));
        assertCode(0, run("", "rule", "reset", "--yes", "--admin-pass-file", pass.toString(), "-j"));
        assertTrue(run("010-0000-1234", "detect", "-j").out.contains("PHONE_MOBILE"));
        assertTrue(run("", "rule", "configured", "--admin-pass-file", pass.toString(), "-j").out.contains("HDR_NO"));
        // --kind forced 초기화는 사용자 강제 규칙 전체 삭제
        assertCode(0, run("", "rule", "reset", "--kind", "forced", "--yes", "--admin-pass-file", pass.toString(),
                "-j"));
        assertFalse(run("", "rule", "configured", "--admin-pass-file", pass.toString(), "-j").out.contains("HDR_NO"));
    }

    @Test
    void profileListShowsPresetsUserProfilesAndActiveProfile() throws Exception {
        // R06: profile list(별칭 ls)는 JSON·사람 출력 모두 내장 프로파일 8종, 사용자 프로파일, activeProfile을 보여 준다.
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Profile-List-Fixture8!".getBytes(StandardCharsets.UTF_8));
        assertCode(4, run("", "profile", "list", "-j")); // 초기화 전: 인증 필요
        assertCode(0, run("", "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("r.txt").toString(), "--yes", "-j"));
        assertCode(4, run("", "profile", "list", "-j")); // 관리자 인증 없이 운영 프로파일을 조회하지 않는다
        Path profile = dir.resolve("profile.yml");
        Files.write(profile, "profiles:\n  - id: DEMO_FINANCE\n    extends: FINANCE\n    overrides:\n      detection:\n        contextAfter: 13\n"
                .getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "profile", "create", "-f", profile.toString(), "--yes", "--admin-pass-file",
                pass.toString(), "-j"));
        assertCode(0, run("", "profile", "activate", "DEMO_FINANCE", "--yes", "--admin-pass-file", pass.toString(),
                "-j"));
        CliTest.Result json = run("", "profile", "ls", "--admin-pass-file", pass.toString(), "-j");
        assertCode(0, json);
        for (String preset : new String[] {"DEFAULT", "WAS_LOG", "FINANCE", "MEDICAL", "HR", "SECRET", "AUDIT",
                "STRICT"}) {
            assertTrue(json.out.contains("{\"id\":\"" + preset + "\""), json.out);
        }
        assertTrue(json.out.contains("\"id\":\"DEMO_FINANCE\"") && json.out.contains("\"extends\":\"FINANCE\""), json.out);
        assertTrue(json.out.contains("\"activeProfile\":\"DEMO_FINANCE\""), json.out);
        CliTest.Result ko = run("", "--lang", "ko", "profile", "list", "--admin-pass-file", pass.toString());
        assertCode(0, ko);
        assertTrue(ko.out.contains("presets (8):") && ko.out.contains("금융") && ko.out.contains("activeProfile: DEMO_FINANCE"),
                ko.out);
        CliTest.Result en = run("", "--lang", "en", "prof", "ls", "--admin-pass-file", pass.toString());
        assertCode(0, en);
        assertTrue(en.out.contains("Finance") && en.out.contains("DEMO_FINANCE"), en.out);
    }

    /** 실제 관리자 저장과 재조회에서 충돌 분류·수정 이력·원문 비노출을 대조한다. */
    @Test
    void rulePreviewAndHistory() throws Exception {
        Path pass=dir.resolve("synthetic.pass"),file=dir.resolve("rules.yml");
        Home.writeNew(pass,"Local-Preview-Fixture8!".getBytes(StandardCharsets.UTF_8));
        String p=pass.toString();
        assertCode(0,run("","init","--new-pass-file",p,"--recovery-output",dir.resolve("r.txt").toString(),"--yes","-j"));
        String yaml="rules:\n  - id: DEMO_ONE\n    group: SALES\n    name: 주문 코드\n    description: Synthetic order\n    type: CUSTOMER_ID\n    pattern: 'AB[0-9]{4}'\n"
                +"  - id: DEMO_TWO\n    type: CUSTOMER_ID\n    pattern: 'AB[0-9]{4}'\n"
                +"  - id: DEMO_THREE\n    type: CUSTOMER_ID\n    pattern: 'B[0-9]{4}'\n"
                +"  - id: DEMO_FOUR\n    type: CUSTOMER_ID\n    pattern: 'Z[A-Z]+'\n";
        Files.write(file,yaml.getBytes(StandardCharsets.UTF_8));
        CliTest.Result diff=run("","config","diff","-f",file.toString(),"--admin-pass-file",p,"-j");
        assertCode(0,diff);
        for(String kind:new String[]{"CONFIRMED","SAMPLE_OVERLAP","POTENTIAL"})assertTrue(diff.out.contains(kind),diff.out);
        CliTest.Result added=run("","rule","add","-f",file.toString(),"--yes","--admin-pass-file",p,"-j");
        assertCode(0,added);
        assertTrue(added.out.contains("SAMPLE_OVERLAP")&&!added.out.contains("[0-9]"),added.out);
        Files.write(file,"rules:\n  - id: DEMO_ONE\n    description: qa@example.invalid\n    createdRevision: 99\n".getBytes(StandardCharsets.UTF_8));
        CliTest.Result edit=run("","rule","edit","-f",file.toString(),"--yes","--admin-pass-file",p);
        assertCode(0,edit);
        assertTrue((edit.out+edit.err).contains("CONFIRMED"),edit.out+edit.err);
        String info=run("","rule","configured","DEMO_ONE","--admin-pass-file",p,"-j").out;
        for(String key:new String[]{"주문 코드","\"createdRevision\":2","\"updatedRevision\":3","rule.edit","exclusions"})
            assertTrue(info.contains(key),info);
        assertFalse(info.contains("qa@example"),info);
        assertCode(0,run("","rule","clone","DEMO_ONE","DEMO_COPY","--yes","--admin-pass-file",p,"-j"));
        String copy=run("","rule","configured","DEMO_COPY","--admin-pass-file",p,"-j").out;
        assertTrue(copy.contains("\"createdRevision\":4")&&copy.contains("rule.clone"),copy);
        assertCode(0,run("","rule","disable","group","SALES","--yes","--admin-pass-file",p,"-j"));
        String disabled=run("","rule","configured","DEMO_ONE","--admin-pass-file",p,"-j").out;
        assertTrue(disabled.contains("groupDisabled")&&disabled.contains("\"updatedRevision\":3"),disabled);
        assertCode(0,run("","config","restore","2","--yes","--admin-pass-file",p,"-j"));
        String restored=run("","rule","configured","DEMO_ONE","--admin-pass-file",p,"-j").out;
        assertTrue(restored.contains("Synthetic order")&&restored.contains("\"updatedRevision\":2"),restored);
        String bundle=dir.resolve("rules.json").toString();
        assertCode(0,run("","export","--select","rules","-o",bundle,"--admin-pass-file",p,"-j"));
        assertCode(0,run("","rule","remove","DEMO_ONE","--yes","--admin-pass-file",p,"-j"));
        assertCode(0,run("","import","-f",bundle,"--yes","--admin-pass-file",p,"-j"));
        String imported=run("","rule","configured","DEMO_ONE","--admin-pass-file",p,"-j").out;
        assertTrue(imported.contains("Synthetic order")&&imported.contains("config.import"),imported);
    }

    @Test
    void partialYamlAndLeafSettingsKeepUnrelatedConfiguration() throws Exception {
        // U01~U04: 부분 YAML 적용·리프 조회/변경/해제는 지정한 항목만 바꾸고 기존 규칙과 다른 유형 설정을 유지한다.
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Leaf-Config-Fixture8!".getBytes(StandardCharsets.UTF_8));
        String p = pass.toString();
        assertCode(0, run("", "init", "--new-pass-file", p, "--recovery-output", dir.resolve("r.txt").toString(),
                "--yes", "-j"));
        Path rule = dir.resolve("emp.yml");
        Files.write(rule, ("rules:\n  - id: DEMO_EMPLOYEE\n    type: EMPLOYEE_ID\n    anchor: \"EMP-\"\n    steps:\n"
                + "      - target: 6\n        class: DIGIT\n").getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "rule", "add", "-f", rule.toString(), "--yes", "--admin-pass-file", p, "-j"));
        Path partial = dir.resolve("override.yml");
        Files.write(partial, "policy:\n  formats:\n    PHONE_MOBILE: ALL\n    EMAIL: ALL\n".getBytes(StandardCharsets.UTF_8));
        // U01: diff와 apply는 현재 운영 설정 위 같은 후보를 쓴다(규칙 삭제가 diff에 나오지 않고 적용 후에도 유지).
        CliTest.Result diff = run("", "config", "diff", "-f", partial.toString(), "--admin-pass-file", p, "-j");
        assertCode(0, diff);
        assertTrue(diff.out.contains("\"paths\":[\"policy.formats.PHONE_MOBILE\",\"policy.formats.EMAIL\"]"), diff.out);
        assertCode(0, run("", "config", "apply", "-f", partial.toString(), "--yes", "--admin-pass-file", p, "-j"));
        assertTrue(run("", "rule", "configured", "--admin-pass-file", p, "-j").out.contains("DEMO_EMPLOYEE"));
        CliTest.Result again = run("", "config", "apply", "-f", partial.toString(), "--yes", "--admin-pass-file", p, "-j");
        assertTrue(again.out.contains("\"changed\":false"), again.out); // 재실행은 revision을 만들지 않는다
        // U02: 정확한 리프 조회와 미존재 유형의 안정 오류
        CliTest.Result leaf = run("", "config", "get", "policy.formats.PHONE_MOBILE", "--admin-pass-file", p, "-j");
        assertTrue(leaf.out.contains("\"path\":\"policy.formats.PHONE_MOBILE\",\"value\":\"ALL\""), leaf.out);
        assertCode(2, run("", "config", "get", "policy.formats.NO_SUCH_TYPE", "--admin-pass-file", p, "-j"));
        // U04: 한 유형 해제는 그 유형만 내장값으로 되돌린다.
        assertCode(0, run("", "config", "unset", "policy.formats.PHONE_MOBILE", "--yes", "--admin-pass-file", p, "-j"));
        CliTest.Result map = run("", "config", "get", "policy.formats", "--admin-pass-file", p, "-j");
        assertTrue(map.out.contains("\"value\":{\"EMAIL\":\"ALL\"}"), map.out);
        assertTrue(run("", "config", "get", "policy.formats.PHONE_MOBILE", "--admin-pass-file", p, "-j").out
                .contains("\"value\":null,\"source\":\"default\""));
        assertCode(2, run("", "config", "unset", "policy.formats.NO_SUCH_TYPE", "--yes", "--admin-pass-file", p, "-j"));
        // U03: 리프 값 설정(다른 유형 유지), 잘못된 형식은 revision 불변
        assertCode(0, run("", "config", "set", "policy.formats.PHONE_MOBILE", "KEEP_LAST:4", "--yes",
                "--admin-pass-file", p, "-j"));
        String before = run("", "status", "-j").out;
        assertCode(2, run("", "config", "set", "policy.formats.PHONE_MOBILE", "NOT_A_FORMAT", "--yes",
                "--admin-pass-file", p, "-j"));
        assertEquals(before, run("", "status", "-j").out);
        String formats = run("", "config", "get", "policy.formats", "--admin-pass-file", p, "-j").out;
        assertTrue(formats.contains("\"EMAIL\":\"ALL\"") && formats.contains("\"PHONE_MOBILE\":\"KEEP_LAST:4\"")
                && formats.contains("\"sources\":{"), formats);
        CliTest.Result masked = run("tel 010-0000-1234 mail sample@example.invalid EMP-123456", "mask");
        assertTrue(masked.out.contains("EMP-12***6") && !masked.out.contains("sample@example.invalid")
                && !masked.out.contains("EMP-123456"), masked.out);
        // validate는 초기화·인증 없이 파일 자체만 내장 기본값 기준으로 검사한다.
        assertTrue(run("", "config", "validate", "-f", partial.toString(), "-j").out.contains("\"base\":\"cli-default\""));
    }

    @Test
    void ruleSuggestIsReadOnlyUntilExplicitlySavedOrApplied() throws Exception {
        // ADV-10·12·15: 초기화 전 독립 기본값으로 추천, 비대화형은 대상 지정 필수, JSON·YAML에 원문 없음, 적용은 인증·확인 후.
        String marked = "INFO 사번=[[EMP-123456]] 고객번호=[[CUST-987654]] 상태=SUCCESS\n"
                + "INFO 사번=[[EMP-654321]] 고객번호=[[CUST-123987]] 상태=SUCCESS\n";
        assertCode(2, run(marked, "rule", "suggest", "-j")); // 대상 지정 방식 없음: 프롬프트·대기 없이 오류
        CliTest.Result json = run(marked, "rule", "suggest", "--marked", "-j");
        assertCode(0, json);
        assertTrue(json.out.contains("\"status\":\"VERIFIED\"") && json.out.contains("\"basis\":\"api-default\""), json.out);
        for (String raw : new String[] {"EMP-123456", "CUST-987654", "123456", "SUCCESS"}) {
            assertFalse(json.out.contains(raw), raw + " leaked: " + json.out);
        }
        Path out = dir.resolve("recommended.yml");
        assertCode(0, run(marked, "rule", "suggest", "--marked", "-o", out.toString(), "-j"));
        String yaml = new String(Files.readAllBytes(out), StandardCharsets.UTF_8);
        assertFalse(yaml.contains("123456") || yaml.contains("987654"), yaml);
        assertCode(2, run(marked, "rule", "suggest", "--marked", "-o", out.toString(), "-j")); // 덮어쓰기는 --force
        // 값 목록 파일과 위치 지정(1부터, 끝 열 포함)
        Path values = dir.resolve("values.txt");
        Files.write(values, "QX-123456\n".getBytes(StandardCharsets.UTF_8));
        CliTest.Result byValue = run("ref=QX-123456 ok", "rule", "suggest", "--target-file", values.toString(), "-j");
        assertTrue(byValue.out.contains("\"line\":1,\"column\":5,\"length\":9"), byValue.out);
        CliTest.Result bySelect = run("ref=QX-123456 ok", "rule", "suggest", "--select", "1:5-1:13", "-j");
        assertTrue(bySelect.out.contains("\"line\":1,\"column\":5,\"length\":9"), bySelect.out);
        assertCode(2, run("ref=QX-123456 ok", "rule", "suggest", "--select", "1:5-9:9", "-j"));
        assertCode(2, run(marked, "rule", "suggest", "--marked", "--apply", "--yes", "-j")); // 운영 홈 없음
        // 관리형: 기존 규칙 보존, 인증·확인 후 적용, 같은 샘플 재검증
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Suggest-Fixture-Auth8!".getBytes(StandardCharsets.UTF_8));
        String p = pass.toString();
        assertCode(0, run("", "init", "--new-pass-file", p, "--recovery-output", dir.resolve("r.txt").toString(),
                "--yes", "-j"));
        Path rule = dir.resolve("demo.yml");
        Files.write(rule, ("rules:\n  - id: DEMO_RULE\n    type: SAMPLE_TOKEN\n    pattern: 'ZQ[0-9]{4}'\n"
                + "    action: MASK\n").getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "rule", "add", "-f", rule.toString(), "--yes", "--admin-pass-file", p, "-j"));
        String before = run("", "status", "-j").out;
        CliTest.Result managed = run(marked, "rule", "suggest", "--marked", "-j");
        assertTrue(managed.out.contains("\"basis\":\"managed\""), managed.out);
        assertEquals(before, run("", "status", "-j").out); // 추천만으로 revision 불변
        assertCode(4, run(marked, "rule", "suggest", "--marked", "--apply", "--yes", "-j")); // 인증 필요
        CliTest.Result applied = run(marked, "rule", "suggest", "--marked", "--pick", "2", "--apply", "--yes",
                "--admin-pass-file", p, "-j");
        assertCode(0, applied);
        assertTrue(applied.out.contains("\"recheck\":\"ALREADY_PROTECTED\""), applied.out);
        String rules = run("", "rule", "configured", "--admin-pass-file", p, "-j").out;
        assertTrue(rules.contains("DEMO_RULE") && rules.contains("SUGGESTED_"), rules);
        CliTest.Result masked = run("INFO 사번=EMP-345678 고객번호=CUST-456789 상태=SUCCESS", "mask");
        assertTrue(masked.out.contains("사번=********** 고객번호=*********** 상태=SUCCESS"), masked.out);
    }

    @Test
    void outputsNeverOverwriteKeysInputsOrManagedSettings() throws Exception {
        // C03/C04: 단일·배치 출력은 사용한 키·입력·운영 홈(설정·상태)을 --force로도 덮어쓰지 않고 쓰기 전에 거부한다.
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Output-Guard-Fixture8!".getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("r.txt").toString(), "--yes", "-j"));
        Path key = dir.resolve("hmac.bin");
        byte[] keyBytes = new byte[32];
        java.util.Arrays.fill(keyBytes, (byte) 7);
        Home.writeNew(key, keyBytes);
        Path data = dir.resolve("data.txt");
        Files.write(data, "phone=010-0000-1234".getBytes(StandardCharsets.UTF_8));
        Path config = dir.resolve("jpk-home").resolve("config").resolve("jpk.yml");
        byte[] configBefore = Files.readAllBytes(config);
        String h = "--home";
        String home = dir.resolve("jpk-home").toString();
        assertCode(2, CliDataTest.execute("", h, home, "protect", "-f", data.toString(), "--action", "PHONE_MOBILE=HMAC",
                "--hmac-key-file", key.toString(), "--key-id", "qa", "-o", key.toString(), "--force", "-j"));
        assertCode(2, CliDataTest.execute("", h, home, "protect", "-f", data.toString(), "-r", "-o", config.toString(),
                "--force", "-j"));
        Path tree = dir.resolve("in");
        Files.createDirectories(tree);
        Files.write(tree.resolve("a.log"), "phone=010-0000-1234\n".getBytes(StandardCharsets.UTF_8));
        assertCode(2, CliDataTest.execute("", h, home, "protect", "-f", tree.toString(), "-r", "-o",
                dir.resolve("jpk-home").resolve("state").toString(), "--force", "-j"));
        assertCode(2, CliDataTest.execute("", h, home, "protect", "-f", data.toString(), "-o", data.toString(),
                "--force", "-j"));
        // 독립 YAML(--config)이 참조하는 키 파일도 출력 대상이 될 수 없다(상대 경로는 YAML 위치 기준).
        Path yaml = dir.resolve("standalone.yml");
        Files.write(yaml, "keys:\n  hmac:\n    file: 'hmac.bin'\n".getBytes(StandardCharsets.UTF_8));
        assertCode(2, CliDataTest.execute("INFO ref=[[QX-123456]] ok\n", "rule", "suggest", "--config", yaml.toString(),
                "--marked", "-o", key.toString(), "--force", "-j"));
        assertTrue(java.util.Arrays.equals(keyBytes, Files.readAllBytes(key)));
        assertTrue(java.util.Arrays.equals(configBefore, Files.readAllBytes(config)));
        // 정상 경로: 새 결과 파일, 기존 일반 결과의 --force 교체, 새 출력 디렉터리
        Path out = dir.resolve("out.txt");
        assertCode(0, CliDataTest.execute("", h, home, "protect", "-f", data.toString(), "--action",
                "PHONE_MOBILE=HMAC", "--hmac-key-file", key.toString(), "--key-id", "qa", "-o", out.toString(), "-j"));
        assertFalse(new String(Files.readAllBytes(out), StandardCharsets.UTF_8).contains("010-0000-1234"));
        assertCode(0, CliDataTest.execute("", h, home, "protect", "-f", data.toString(), "-o", out.toString(),
                "--force", "-j"));
        assertCode(0, CliDataTest.execute("", h, home, "protect", "-f", tree.toString(), "-r", "-o",
                dir.resolve("protected-tree").toString(), "-j"));
    }

    @Test
    void suggestNextStepsUseTheActualSavedFile() throws Exception {
        // C05: 저장 후 안내는 실제 저장 경로(공백·한글 포함)를 쓰고, 저장하지 않았으면 존재하지 않는 파일을 안내하지 않는다.
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Suggest-Next-Fixture8!".getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("r.txt").toString(), "--yes", "-j"));
        String marked = "INFO ref=[[QX-123456]] ok\nINFO ref=[[QX-654321]] ok\n";
        Path saved = dir.resolve("custom 설정.yml");
        CliTest.Result en = run(marked, "--lang", "en", "rule", "suggest", "--marked", "-o", saved.toString());
        assertCode(0, en);
        assertTrue(en.out.contains("config apply -f \"" + saved + "\"") && !en.out.contains("recommended.yml"), en.out);
        CliTest.Result unsaved = run(marked, "--lang", "en", "rule", "suggest", "--marked");
        assertTrue(unsaved.out.contains("--apply") && !unsaved.out.contains("config apply -f"), unsaved.out);
        CliTest.Result json = run(marked, "rule", "suggest", "--marked", "-o", dir.resolve("x.yml").toString(),
                "-j");
        assertTrue(json.out.contains("\"output\":\"" + dir.resolve("x.yml").toString().replace("\\", "\\\\") + "\""),
                json.out);
    }

    /**
     * FQA-28/45, EXT-01: status/doctor가 Agent 상태 파일의 확정 진단 필드(제품 버전·시작 시각·backend/JUL hook·Logback 카운터·
     * 보호 지점·실행 환경)를 표시하고, 같은 호스트의 종료된 PID는 EXITED로 구별한다. doctor canary는 검사가 완전할 때만 PROTECTED이며
     * 입력 한도로 안전 대체된 경우 PARTIAL이다. 알 수 없는 상태 값은 UNKNOWN으로 표시한다.
     */
    @Test
    void statusAndDoctorReportAgentDiagnosticsAndCanaryCompleteness() throws Exception {
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Stage4-Test-Value7!".getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("synthetic.recovery").toString(), "--yes", "--json"));
        Home home = Home.resolve(dir.resolve("jpk-home").toString());
        long now = System.currentTimeMillis();
        String state = "{\"started\":" + now + ",\"product\":\"0.0.1\",\"savedRevision\":1,\"activeRevision\":1,\"configState\":\"OK\","
                + "\"coverage\":\"PARTIAL\",\"julFormatters\":1,\"logbackOutputHook\":\"HOOKED\",\"log4jOutputHook\":\"weird\","
                + "\"julFormatterHook\":\"INSTALLED\",\"logbackUnverifiedAppenders\":2,\"logbackRejectedAppenders\":0,"
                + "\"protectionPoint\":\"JUL_FORMATTED_OUTPUT\",\"javaVersion\":\"21.0.8\",\"server\":\"TOMCAT\",\"agentLoader\":\"ISOLATED\","
                + "\"hostId\":\"" + io.javaprivacykit.internal.store.AgentStatus.hostId() + "\",\"checked\":" + now + "}";
        // 존재하지 않는 큰 PID(같은 호스트 기록)
        Home.writeAtomic(home.path(Home.STATE, "agent-999999999-" + now + ".json"), state.getBytes(StandardCharsets.UTF_8));
        String status = run("", "stat", "-j").out;
        for (String field : new String[] {"\"product\":\"0.0.1\"", "\"started\":" + now, "\"logbackOutputHook\":\"HOOKED\"",
            "\"log4jOutputHook\":\"UNKNOWN\"", "\"julFormatterHook\":\"INSTALLED\"", "\"logbackUnverifiedAppenders\":2",
            "\"logbackRejectedAppenders\":0", "\"protectionPoint\":\"JUL_FORMATTED_OUTPUT\"", "\"server\":\"TOMCAT\"",
            "\"agentLoader\":\"ISOLATED\"", "\"javaVersion\":\"21.0.8\""}) {
            assertTrue(status.contains(field), field + " in " + status);
        }
        boolean processApi;
        try {
            Class.forName("java.lang.ProcessHandle");
            processApi = true;
        } catch (ClassNotFoundException e) {
            processApi = false;
        }
        // Java 9+는 PID 생존을 확인해 EXITED, Java 8은 판단할 수 없으므로 시각 기준(RECENT)이다.
        assertTrue(status.contains(processApi ? "\"heartbeat\":\"EXITED\"" : "\"heartbeat\":\"RECENT\""), status);
        String doctor = run("", "doctor", "-j").out;
        assertTrue(doctor.contains("\"protectionCanary\":\"PROTECTED\"") && doctor.contains("\"crypto\":{")
                && doctor.contains("AGENT_VERSION_MISMATCH") && doctor.contains("\"homePermissions\""), doctor);
        assertCode(0, run("", "cfg", "set", "detection.maxInputChars", "2", "--yes", "--admin-pass-file", pass.toString(), "-j"));
        String partial = run("", "doctor", "-j").out;
        assertTrue(partial.contains("\"protectionCanary\":\"PARTIAL\"") && partial.contains("PROTECTION_INCOMPLETE"), partial);
    }

    /**
     * FQA-34/35(CLI-103, EXT-21): 목록 조회의 공통 정렬·페이지/제한과 total·count, 유형 카탈로그 이름·코드 검색과
     * 법적 분류·지원 상태·기본 활성 필터, 유형별 지원 입력 형식을 실제 CLI로 검증한다(205개 관리 규칙 포함).
     */
    @Test
    void listQueriesSupportSortingPagingSearchAndFilters() throws Exception {
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Stage4-Test-Value7!".getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("synthetic.recovery").toString(), "--yes", "--json"));
        StringBuilder yaml = new StringBuilder("rules:\n");
        for (int i = 0; i < 205; i++) {
            yaml.append(String.format("  - id: QA_LIST_%03d\n    type: CUSTOMER_ID\n    pattern: 'QALIST%03d'\n    priority: %d\n",
                    i, i, i % 7));
        }
        Path rules = dir.resolve("list-rules.yml");
        Files.write(rules, yaml.toString().getBytes(StandardCharsets.UTF_8));
        assertCode(0, run("", "rule", "add", "-f", rules.toString(), "--yes", "--admin-pass-file", pass.toString(), "-j"));
        String all = run("", "rule", "configured", "--kind", "forced", "--admin-pass-file", pass.toString(), "-j").out;
        assertTrue(all.contains("\"total\":205") && all.contains("\"count\":205"), all);
        String page = run("", "rule", "configured", "--kind", "forced", "--sort", "-id", "--limit", "10", "--page", "2",
                "--admin-pass-file", pass.toString(), "-j").out;
        assertTrue(page.contains("\"total\":205") && page.contains("\"count\":10") && page.contains("\"page\":2")
                && page.contains("\"limit\":10"), page);
        assertTrue(page.indexOf("QA_LIST_194") > 0 && page.indexOf("QA_LIST_194") < page.indexOf("QA_LIST_185")
                && !page.contains("QA_LIST_195") && !page.contains("QA_LIST_184"), page);
        String last = run("", "rule", "configured", "--kind", "forced", "--limit", "100", "--page", "3",
                "--admin-pass-file", pass.toString(), "-j").out;
        assertTrue(last.contains("\"count\":5"), last);
        String beyond = run("", "rule", "configured", "--kind", "forced", "--limit", "100", "--page", "9",
                "--admin-pass-file", pass.toString(), "-j").out;
        assertTrue(beyond.contains("\"count\":0") && beyond.contains("\"total\":205"), beyond);
        // 같은 정렬 값(priority)은 원래 순서 유지(안정 정렬)
        String stable = run("", "rule", "configured", "--kind", "forced", "--sort", "priority", "--limit", "3",
                "--admin-pass-file", pass.toString(), "-j").out;
        assertTrue(stable.indexOf("QA_LIST_000") < stable.indexOf("QA_LIST_007")
                && stable.indexOf("QA_LIST_007") < stable.indexOf("QA_LIST_014"), stable);
        assertCode(2, run("", "rule", "configured", "--sort", "nope", "--admin-pass-file", pass.toString(), "-j"));
        assertCode(2, run("", "rule", "configured", "--limit", "0", "--admin-pass-file", pass.toString(), "-j"));
        assertCode(2, run("", "rule", "configured", "--page", "-1", "--admin-pass-file", pass.toString(), "-j"));
        // 내장 규칙 목록·검색
        String builtIn = run("", "rule", "list", "--sort", "id", "--limit", "2", "-j").out;
        assertTrue(builtIn.contains("\"count\":2") && builtIn.contains("\"total\":"), builtIn);
        // 유형 카탈로그 검색·필터·입력 형식
        String email = run("", "type", "list", "--search", "mail", "-j").out;
        assertTrue(email.contains("\"id\":\"EMAIL\""), email);
        String sensitive = run("", "type", "list", "--legal", "sensitive", "--sort", "id", "-j").out;
        assertTrue(sensitive.contains("\"legal\":\"SENSITIVE\"") && !sensitive.contains("\"legal\":\"PERSONAL\""), sensitive);
        String disabled = run("", "type", "list", "--enabled", "false", "-j").out;
        assertFalse(disabled.contains("\"enabled\":true"), disabled);
        String partial = run("", "type", "list", "--status", "partial", "--limit", "1", "-j").out;
        assertTrue(partial.contains("\"count\":1") || partial.contains("\"total\":0"), partial);
        assertCode(2, run("", "type", "list", "--legal", "NOPE", "-j"));
        assertCode(2, run("", "type", "list", "--enabled", "maybe", "-j"));
        String info = run("", "type", "info", "EMAIL", "-j").out;
        assertTrue(info.contains("\"inputFormats\":[\"TEXT\",\"JSON\",\"XML\",\"CSV\",\"TSV\",\"PROPERTIES\",\"YAML\"]"), info);
    }

    private CliTest.Result run(String input, String... args) {
        String[] command = new String[args.length + 2];
        command[0] = "--home";
        command[1] = dir.resolve("jpk-home").toString();
        System.arraycopy(args, 0, command, 2, args.length);
        return CliDataTest.execute(input, command);
    }

    private static void assertCode(int expected, CliTest.Result result) {
        assertEquals(expected, result.code, result.out + result.err);
    }
}
