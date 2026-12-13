package io.javaprivacykit.cli;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.advisor.RuleAdvisor;
import io.javaprivacykit.advisor.RuleSuggestion;
import io.javaprivacykit.advisor.RuleSuggestionRequest;
import io.javaprivacykit.advisor.RuleSuggestionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.internal.i18n.Messages;
import io.javaprivacykit.internal.store.AgentStatus;
import io.javaprivacykit.internal.store.Home;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CLI 계약 회귀(QA31): 출력 실패 종료 코드(M56), 불필요 인자·옵션값 검증(M93), 합성 데이터 옵션(M55), 시뮬레이션 처리 시간(M68),
 * 목록 폭(M25), 명령별 업무 예제(M77), rule check 한도·stdin·상호 배타(M84·M85·M86), 추천 결과(M27·M88),
 * Agent 상태 불완전 표시(M71), doctor 해결 안내(M32), 감사 로그 불일치 거부(M70), 국가별 탐지 제어(M15),
 * verify 정책 revision(M04)을 실제 CLI 진입점으로 확인한다. 모든 값은 합성 값이다.
 */
class CliContractRegressionTest {

    @TempDir
    Path dir;

    private CliTest.Result managed(String stdin, String... args) {
        String[] command = new String[args.length + 2];
        command[0] = "--home";
        command[1] = dir.resolve("jpk-home").toString();
        System.arraycopy(args, 0, command, 2, args.length);
        return CliDataTest.execute(stdin, command);
    }

    private Path init() throws IOException {
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Stage4-Test-Value7!".getBytes(StandardCharsets.UTF_8));
        CliTest.Result r = managed("", "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("synthetic.recovery").toString(), "--yes", "--json");
        assertEquals(0, r.code, r.out + r.err);
        return pass;
    }

    @Test
    void outputWriteFailuresEndWithAFailureCode() {
        // M56: stdout 쓰기·flush 실패는 성공 종료 코드가 아니라 3과 stderr [IO_FAILED]다.
        OutputStream broken = new OutputStream() {
            @Override public void write(int b) throws IOException { throw new IOException("injected"); }
        };
        OutputStream flushBroken = new OutputStream() {
            @Override public void write(int b) { }
            @Override public void flush() throws IOException { throw new IOException("injected"); }
        };
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        assertEquals(3, JpkCli.run(new String[] {"version"}, broken, err));
        assertTrue(new String(err.toByteArray(), StandardCharsets.UTF_8).contains("[IO_FAILED]"));
        assertEquals(3, JpkCli.run(new String[] {"version"}, flushBroken, new ByteArrayOutputStream()));
        assertEquals(3, JpkCli.run(new String[] {"version", "--json"}, broken, new ByteArrayOutputStream()));
        assertEquals(0, JpkCli.run(new String[] {"version"}, new ByteArrayOutputStream(), new ByteArrayOutputStream()));
    }

    @Test
    void extraOperandsAndOptionNamesAsValuesAreRejected() {
        // M93: 도움말 구문에 없는 인자와 등록된 옵션 이름을 값으로 소비하는 입력은 종료 코드 2다.
        for (String[] args : new String[][] {{"format", "list", "qa-extra-operand"}, {"policy", "presets", "qa-extra-operand"},
            {"policy", "show", "qa-extra-operand"}, {"rule", "validators", "qa-extra-operand"}, {"rule", "list", "qa-extra-operand"},
            {"status", "--home", "--quiet"}, {"status", "--home", "--verbose"}}) {
            assertEquals(2, CliTest.run(args).code, String.join(" ", args));
        }
    }

    @Test
    void syntheticGeneratorOptionsAndKindsAreHonored() {
        // M55: 잘못된 --as는 오류, jsonl은 줄마다 JSON 문자열, 같은 seed의 VALID와 INVALID는 다른 값이다.
        assertEquals(2, CliTest.run("test", "generate", "--as", "xml").code);
        CliTest.Result jsonl = CliTest.run("test", "generate", "--seed", "17", "--count", "3", "-t", "PHONE_MOBILE", "--kind", "INVALID", "--as", "jsonl");
        assertEquals(0, jsonl.code, jsonl.err);
        String[] lines = jsonl.out.trim().split("\n");
        assertEquals(3, lines.length);
        for (String line : lines) {
            assertTrue(line.startsWith("\"") && line.endsWith("\""), line);
        }
        String valid = CliTest.run("test", "generate", "--seed", "17", "--count", "3", "-t", "PHONE_MOBILE", "--kind", "VALID", "--as", "jsonl").out;
        assertNotEquals(valid, jsonl.out);
    }

    @Test
    void simulationReportsProcessingTime() {
        // M68: 시뮬레이션 사람용·JSON 출력 모두 처리 시간을 표시한다.
        CliTest.Result json = CliDataTest.execute("phone=010-0000-1234", "sim", "--api", "-j");
        assertTrue(json.out.contains("\"elapsedMillis\""), json.out);
        CliTest.Result text = CliDataTest.execute("phone=010-0000-1234", "--lang", "en", "sim", "--api");
        assertTrue(text.out.contains("Processing time:"), text.out);
    }

    @Test
    void listRowsRespectTheTerminalWidth() {
        // M25: 좁은 터미널 폭에서 표 행과 긴 설명이 지정 폭을 넘지 않는다(한글 2칸 기준).
        for (int columns : new int[] {40, 80}) {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            PrintStream out = new PrintStream(b, true);
            CliOutput.row(out, columns, "PHONE_MOBILE_VERY_LONG_IDENTIFIER", 24,
                    "휴대전화 번호를 업무 정책에 따라 가리고 원문을 남기지 않는 아주 긴 설명 문장입니다 with English words");
            CliOutput.wrapped(out, columns, "규칙 목록의 요약 문장은 터미널 폭을 넘으면 다음 줄로 내려 표시합니다. Summary text wraps as well.");
            out.flush();
            for (String line : new String(b.toByteArray(), StandardCharsets.UTF_8).split("\r?\n")) {
                assertTrue(CliOutput.width(line) <= columns, columns + ": " + line);
            }
        }
    }

    @Test
    void everyCommandPathHasAParsableBusinessExample() {
        // M77: 모든 명령 경로에 복사 가능한 업무 예제가 있고, 예제의 명령 경로와 옵션은 등록부에서 해석된다.
        CommandRegistry registry = Commands.registry();
        List<String> problems = new ArrayList<String>();
        for (String lang : new String[] {"ko", "en"}) {
            Messages m = Messages.of(lang);
            for (CommandSpec c : registry.commands()) {
                List<String[]> paths = new ArrayList<String[]>();
                paths.add(new String[] {c.name});
                if (c.hasSubcommands()) {
                    for (CommandSpec s : c.children()) {
                        paths.add(new String[] {c.name, s.name});
                    }
                }
                for (String[] path : paths) {
                    String key = "cli.example." + String.join(".", path);
                    if (!m.keys().contains(key)) {
                        problems.add(lang + " missing " + key);
                        continue;
                    }
                    String problem = parse(registry, m.get(key), path);
                    if (problem != null) {
                        problems.add(lang + " " + key + ": " + problem);
                    }
                }
            }
        }
        assertTrue(problems.isEmpty(), String.join("\n", problems));
    }

    /** 예제 한 줄을 공백 기준으로 나눠 명령 경로(키의 경로와 같아야 함)와 옵션 이름을 등록부로 확인한다. 문제가 없으면 null */
    private static String parse(CommandRegistry registry, String example, String[] path) {
        List<String> tokens = new ArrayList<String>();
        for (String t : example.trim().split("\\s+")) {
            tokens.add(t);
        }
        int i = 0;
        while (i < tokens.size() && tokens.get(i).startsWith("-")) {
            String global = tokens.get(i++);
            if (option(CommandRegistry.GLOBAL, null, global) == null) {
                return "unknown global option " + global;
            }
            if (takesValue(CommandRegistry.GLOBAL, null, global) && !global.contains("=")) {
                i++;
            }
        }
        if (i >= tokens.size()) {
            return "no command";
        }
        CommandSpec command = registry.resolve(tokens.get(i++));
        if (command == null) {
            return "unknown command";
        }
        if (!command.name.equals(path[0])) {
            return "example runs " + command.name;
        }
        if (command.hasSubcommands() && i < tokens.size() && !tokens.get(i).startsWith("-")) {
            CommandSpec sub = command.subcommand(tokens.get(i));
            if (sub != null) {
                command = sub;
                i++;
            }
        }
        // 하위 명령 키의 예제는 그 하위 명령을 실행해야 한다(그룹 키는 대표 하위 명령 예제를 허용).
        if (path.length > 1 && !command.name.equals(path[1])) {
            return "example runs " + command.name;
        }
        for (; i < tokens.size(); i++) {
            String t = tokens.get(i);
            if (!t.startsWith("-") || t.equals("-")) {
                continue;
            }
            OptionSpec spec = option(command.options, command, t);
            if (spec == null) {
                spec = option(CommandRegistry.GLOBAL, null, t);
            }
            if (spec == null) {
                return "unknown option " + t;
            }
            if (spec.takesValue && !t.contains("=")) {
                i++;
            }
        }
        return null;
    }

    private static OptionSpec option(List<OptionSpec> options, CommandSpec command, String token) {
        if (token.startsWith("--")) {
            String name = token.substring(2);
            int eq = name.indexOf('=');
            if (eq >= 0) {
                name = name.substring(0, eq);
            }
            if (command != null && command.option(name) != null) {
                return command.option(name);
            }
            for (OptionSpec o : options) {
                if (o.matches(name)) {
                    return o;
                }
            }
            return null;
        }
        if (token.length() == 2) {
            if (command != null && command.option(token.charAt(1)) != null) {
                return command.option(token.charAt(1));
            }
            for (OptionSpec o : options) {
                if (o.shortName == token.charAt(1)) {
                    return o;
                }
            }
        }
        return null;
    }

    private static boolean takesValue(List<OptionSpec> options, CommandSpec command, String token) {
        OptionSpec o = option(options, command, token);
        return o != null && o.takesValue;
    }

    @Test
    void ruleCheckReportsLimitsReadsStdinAndRejectsAmbiguousPatterns() throws Exception {
        // M84: 일치가 표시 상한(1000)을 넘으면 불완전(종료 코드 3)이다. 상한 이하는 정확한 위치와 완료다.
        Path many = dir.resolve("many.txt");
        Path few = dir.resolve("few.txt");
        StringBuilder a = new StringBuilder();
        for (int i = 0; i < 1001; i++) {
            a.append('A');
        }
        Files.write(many, a.toString().getBytes(StandardCharsets.UTF_8));
        Files.write(few, a.substring(0, 999).getBytes(StandardCharsets.UTF_8));
        CliTest.Result over = CliTest.run("rule", "check", "--pattern", "A", "-f", many.toString(), "-j");
        assertEquals(3, over.code, over.out);
        assertTrue(over.out.contains("\"truncated\":true") && over.out.contains("\"complete\":false"), over.out);
        CliTest.Result under = CliTest.run("rule", "check", "--pattern", "A", "-f", few.toString(), "-j");
        assertEquals(0, under.code, under.out);
        assertTrue(under.out.contains("\"complete\":true"), under.out);
        // M85: -f를 생략하면 표준 입력을 검사한다.
        CliTest.Result stdin = CliDataTest.execute("ABA", "rule", "check", "--pattern", "A", "-j");
        assertEquals(0, stdin.code, stdin.out + stdin.err);
        assertTrue(stdin.out.contains("\"start\":0") && stdin.out.contains("\"start\":2"), stdin.out);
        // M86: --pattern과 --pattern-file을 함께 지정하면 오류다.
        Path patternFile = dir.resolve("pattern.txt");
        Files.write(patternFile, "A".getBytes(StandardCharsets.UTF_8));
        assertEquals(2, CliTest.run("rule", "check", "--pattern", "A", "--pattern-file", patternFile.toString(), "-f", few.toString()).code);
    }

    @Test
    void suggestionsHandleProtectedValuesAndNeverCopySecretPrefixes() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            // M27: 이미 보호된 선택값도 오류가 아니라 추천 결과(상태)를 돌려준다.
            RuleSuggestionResult protectedValue = RuleAdvisor.suggest(kit, "password=[REDACTED]", "[REDACTED]");
            assertNotNull(protectedValue.status());
            // M88: 비밀번호 선택값의 공통 접두어를 규칙·YAML에 복제하지 않는다. 업무 코드 접두어는 유지할 수 있다.
            RuleSuggestionResult secret = RuleAdvisor.suggest(kit, RuleSuggestionRequest.builder()
                    .value("acct_code=QASECRETCANARY-73192 ok", "QASECRETCANARY-73192")
                    .value("acct_code=QASECRETCANARY-83193 ok", "QASECRETCANARY-83193").type(PrivacyType.PASSWORD).build());
            for (RuleSuggestion s : secret.suggestions()) {
                assertFalse((s.toString() + " " + s.yaml()).contains("QASECRETCA"), s.yaml());
            }
            RuleSuggestionResult business = RuleAdvisor.suggest(kit, RuleSuggestionRequest.builder()
                    .value("사번=EMP-123456 상태=OK", "EMP-123456").value("사번=EMP-654321 상태=OK", "EMP-654321").build());
            assertFalse(business.suggestions().isEmpty());
            boolean keepsPrefix = false;
            for (RuleSuggestion s : business.suggestions()) {
                keepsPrefix |= s.yaml().contains("EMP");
            }
            assertTrue(keepsPrefix, business.toString());
        }
    }

    @Test
    void verifyJsonReportsThePolicyRevision() {
        // M04: CLI verify JSON은 검사에 쓴 정책 revision을 표시한다(protect -j와 대조).
        CliTest.Result verify = CliDataTest.execute("phone=010-****-1234", "verify", "--api", "-j");
        assertTrue(verify.out.contains("\"policyRevision\""), verify.out);
    }

    private String agentState(long now, String configState) {
        return "{\"started\":" + now + ",\"product\":\"0.0.1\",\"savedRevision\":2,\"activeRevision\":1,\"configState\":\""
                + configState + "\",\"coverage\":\"PARTIAL\",\"julFormatters\":1,\"hostId\":\"" + AgentStatus.hostId()
                + "\",\"checked\":" + now + "}";
    }

    @Test
    void agentStatusListingIsCompleteOrMarkedIncomplete() throws Exception {
        // M71: 상한(256개)을 넘는 상태 파일은 PARTIAL·생략 수로 알리고, Hot Reload 대기 상태(PENDING_RELOAD)를 그대로 보여 준다.
        init();
        Home home = Home.resolve(dir.resolve("jpk-home").toString());
        long now = System.currentTimeMillis();
        for (int i = 0; i < 257; i++) {
            Home.writeAtomic(home.path(Home.STATE, "agent-" + (900000000 + i) + "-" + (now + i) + ".json"),
                    agentState(now + i, "PENDING_RELOAD").getBytes(StandardCharsets.UTF_8));
        }
        String status = managed("", "status", "-j").out;
        assertTrue(status.contains("\"agentStatus\":\"PARTIAL\""), status.substring(0, Math.min(400, status.length())));
        assertTrue(status.contains("\"agentsOmitted\":1"));
        assertTrue(status.contains("\"configState\":\"PENDING_RELOAD\""));
        String doctor = managed("", "doctor", "-j").out;
        assertTrue(doctor.contains("AGENT_STATUS_INCOMPLETE"), doctor.substring(0, Math.min(400, doctor.length())));
    }

    @Test
    void doctorExplainsUninitializedHomesAndReportsResourceDelegation() {
        // M32: 초기화 전 홈의 설정 상태 실패에도 해결 방법을 안내하고, 리소스 위임 경계를 표시한다.
        CliTest.Result doctor = managed("", "doctor", "-j");
        assertEquals(0, doctor.code, doctor.err);
        assertTrue(doctor.out.contains("HOME_NOT_INITIALIZED"), doctor.out);
        assertTrue(doctor.out.contains("\"resourceDelegation\":"), doctor.out);
    }

    @Test
    void auditChainMismatchRejectsFurtherAdministration() throws Exception {
        // M70: 감사 로그 삭제·마지막 해시 불일치 상태에서는 관리 변경을 기록 실패(IO_FAILED)로 거부하고 doctor가 FAILED로 알린다.
        Path pass = init();
        Path head = dir.resolve("jpk-home").resolve("state").resolve("audit.head");
        String original = new String(Files.readAllBytes(head), StandardCharsets.US_ASCII);
        String base = original.substring(original.indexOf('\n') + 1);
        StringBuilder fake = new StringBuilder();
        for (int i = 0; i < 64; i++) {
            fake.append('a');
        }
        Files.write(head, (fake + "\n" + base).getBytes(StandardCharsets.US_ASCII));
        CliTest.Result tampered = managed("", "cfg", "set", "detection.contextAfter", "13", "--yes",
                "--admin-pass-file", pass.toString(), "-j");
        assertNotEquals(0, tampered.code);
        assertTrue((tampered.out + tampered.err).contains("IO_FAILED"), tampered.out + tampered.err);
        String doctor = managed("", "doctor", "-j").out;
        assertTrue(doctor.contains("\"audit\":\"FAILED\"") && doctor.contains("AUDIT_FAILED"), doctor);

        Files.write(head, original.getBytes(StandardCharsets.US_ASCII));
        Files.delete(dir.resolve("jpk-home").resolve("audit").resolve("audit.log"));
        CliTest.Result deleted = managed("", "cfg", "set", "detection.contextAfter", "13", "--yes",
                "--admin-pass-file", pass.toString(), "-j");
        assertNotEquals(0, deleted.code);
        assertTrue((deleted.out + deleted.err).contains("IO_FAILED"), deleted.out + deleted.err);
    }

    @Test
    void countryDetectionToggleIsSupported() throws Exception {
        // M15: 국가 단위 탐지 비활성화·활성화(필수 유형은 유지), 알 수 없는 국가는 오류다.
        Path pass = init();
        CliTest.Result off = managed("", "detection", "disable", "country", "KR", "--yes", "--admin-pass-file", pass.toString(), "-j");
        assertEquals(0, off.code, off.out + off.err);
        CliTest.Result on = managed("", "detection", "enable", "country", "KR", "--yes", "--admin-pass-file", pass.toString(), "-j");
        assertEquals(0, on.code, on.out + on.err);
        assertEquals(2, managed("", "detection", "disable", "country", "ZZ", "--yes", "--admin-pass-file", pass.toString(), "-j").code);
    }
}
