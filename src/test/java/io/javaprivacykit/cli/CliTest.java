package io.javaprivacykit.cli;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CLI 계약 검증(CLI-04~06, KR-12, API-07). 프로세스 대신 {@link JpkCli#run}으로 실행한다.
 * 테스트 JVM의 stdout/stderr 인코딩은 build.gradle에서 UTF-8로 고정되어 텍스트도 UTF-8로 읽는다.
 */
class CliTest {

    /** 실행 결과: 종료 코드, stdout, stderr */
    static final class Result {
        final int code;
        final String out;
        final String err;

        Result(int code, String out, String err) {
            this.code = code;
            this.out = out;
            this.err = err;
        }
    }

    static Result run(String... args) {
        return run(false, args);
    }

    private static Result run(boolean terminal, String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = JpkCli.run(args, new ByteArrayInputStream(new byte[0]), out, err, terminal);
        return new Result(code, new String(out.toByteArray(), StandardCharsets.UTF_8),
                new String(err.toByteArray(), StandardCharsets.UTF_8));
    }

    @Test
    void canonicalAndAliasShareTheSamePath() {
        String[][] pairs = {{"version", "ver"}, {"help", "h"}};
        for (String[] p : pairs) {
            Result a = run(p[0]);
            Result b = run(p[1]);
            assertEquals(0, a.code);
            assertEquals(a.out, b.out, "alias output must equal canonical: " + p[1]);
            Result aj = run(p[0], "--json");
            Result bj = run(p[1], "-j");
            assertEquals(aj.out.replace("\"command\":\"" + p[0] + "\"", ""),
                    bj.out.replace("\"command\":\"" + p[0] + "\"", ""));
        }
        assertEquals(run("type", "list").out, run("type", "ls").out);
        assertEquals(run("type", "info", "RRN_KR").out, run("type", "show", "RRN_KR").out);
        assertEquals(run("type").out, run("type", "list").out); // 하위 명령 생략 시 목록(안전한 기본값)
        assertEquals(run("format", "get", "EMAIL", "--json").out, run("fmt", "show", "EMAIL", "-j").out);
        assertEquals(run("test", "generate", "--count", "1", "--json").out,
                run("test", "gen", "--count", "1", "-j").out);
        assertEquals(run("--lang", "en", "h", "cfg", "val").out, run("-l", "en", "config", "validate", "-h").out);
        assertEquals(run("format", "check", "-t", "EMAIL", "--format", "ALL", "-j").out,
                run("fmt", "check", "-t", "EMAIL", "--fmt=ALL", "-j").out);
        assertTrue(run("help").out.contains("validate/val"));
    }

    @Test
    void registryRejectsCollisionsAndResolvesAuthenticationBeforeDispatch() {
        CommandRegistry r = Commands.registry();
        Set<String> seen = new HashSet<String>();
        for (String n : r.allNames()) {
            assertTrue(seen.add(n), "duplicate name " + n);
        }
        CommandSpec dup = new CommandSpec("verx", Collections.singletonList("ver"), Access.OPEN,
                Collections.<OptionSpec>emptyList(), "k", "k", inv -> ExitCode.OK);
        assertThrows(IllegalStateException.class, () -> r.register(dup));
        CommandSpec opt = new CommandSpec("zz", Collections.<String>emptyList(), Access.OPEN,
                Collections.singletonList(new OptionSpec("jsonx", 'j', false, "k")), "k", "k", inv -> ExitCode.OK);
        assertThrows(IllegalStateException.class, () -> r.register(opt));
        // 정식 명령과 별칭이 같은 인증 규칙을 공유하고, 인증 전에는 본 작업이 실행되지 않는다.
        assertEquals(Access.ADMIN, r.resolve("dec").access);
        assertEquals(r.resolve("decrypt"), r.resolve("dec"));
        assertEquals(Access.ADMIN, r.resolve("cfg").subcommand("set").access);
        assertEquals(Access.OPEN, r.resolve("cfg").subcommand("validate").access);
        assertEquals(4, run("dec", "--json").code);
        assertEquals(r.resolve("cfg").subcommand("import"), r.resolve("config").subcommand("imp"));
        assertEquals(4, run("cfg", "imp", "-j").code);
        assertEquals(4, run("config", "import", "--json").code);
    }

    @Test
    void narrowColumnsPreserveCodePointsAndMaskPrivateFormats() throws Exception {
        // 터미널 줄바꿈에 의존하지 않고 논리 행 폭을 직접 계산한다.
        for(int width:new int[]{20,32,48,80}){
            java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream();
            try(java.io.PrintStream out=new java.io.PrintStream(bytes,true,"UTF-8")){
                CliOutput.row(out,width,"가나다라마바사아자차카타파하","123456789012345678901234567890😀 한글 옵션".length(),
                        "123456789012345678901234567890😀 한글 옵션");
            }
            for(String line:bytes.toString("UTF-8").split("\\r?\\n"))assertTrue(CliOutput.width(line)<=width,line);
        }
        assertEquals("KEEP:2,3",DataCommands.displayFormat("KEEP:2,3"));
        assertFalse(DataCommands.displayFormat("REPLACE:sample").contains("sample"));
    }

    @Test
    void helpShowsAliasesAndLanguage() {
        Result ko = run();
        assertEquals(0, ko.code);
        assertTrue(ko.out.contains("version, ver"));
        assertTrue(ko.out.contains("help, h"));
        assertTrue(ko.out.contains("사용법"));
        Result en = run("--lang", "en", "help");
        assertTrue(en.out.contains("Usage"));
        Result cmd = run("ver", "--help");
        assertTrue(cmd.out.contains("version, ver"));
        assertTrue(cmd.out.contains("약어: ver"));
        assertEquals(run("help", "version").out, cmd.out);
    }

    @Test
    void usageErrorsExitWithTwoAndDoNotEchoUnsafeInput() {
        Result unknown = run("detecct");
        assertEquals(2, unknown.code);
        assertTrue(unknown.err.startsWith("[INVALID_ARGUMENT]"));
        assertEquals(2, run("verson").code);
        assertTrue(run("verson").err.contains("'version'"), "suggests the canonical command");
        // 입력 원문처럼 보이는 토큰(공백·한글·기호 포함)은 오류 메시지에 되풀이하지 않는다.
        Result raw = run("홍길동 010-1234-5678");
        assertEquals(2, raw.code);
        assertFalse(raw.err.contains("홍길동"));
        assertFalse(raw.err.contains("010-1234-5678"));
        // FQA-25: 숫자·대소문자가 섞인 비밀 형태 토큰은 옵션·명령·유형 ID 오류에서 숨긴다(식별자 형태와 이름 제안은 유지).
        String secret = "qaSyntheticSecretXYZ9";
        for (String[] args : new String[][] {{"--" + secret}, {secret}, {"protect", "--" + secret}, {"type", "info", secret}}) {
            Result r = run(args);
            assertEquals(2, r.code, String.join(" ", args));
            assertFalse(r.err.contains(secret), r.err);
        }
        assertTrue(run("version", "--nope").err.contains("--nope"), "identifier-shaped options are still shown");
        assertEquals(2, run("version", "--nope").code);
        assertEquals(2, run("version", "-jq").code);
        assertEquals(2, run("--lang").code); // 값 없는 옵션
        assertEquals(2, run("--lang", "fr", "version").code);
        assertEquals(2, run("version", "extra").code);
        assertEquals(2, run("type", "bogus").code);
        assertEquals(2, run("type", "info").code);
        assertEquals(2, run("type", "info", "NO_SUCH_TYPE").code);
        assertEquals(2, run("type", "list", "--group", "nope").code);
        assertEquals(2, run("version", "--json=1").code);
        Result leafTypo = run("cfg", "valdate");
        assertEquals(2, leafTypo.code);
        assertEquals("", leafTypo.out);
        assertTrue(leafTypo.err.contains("config validate"), leafTypo.err);
        Result optionTypo = run("format", "check", "--formt=PRIVATE-INPUT");
        assertEquals(2, optionTypo.code);
        assertTrue(optionTypo.err.contains("'--format'"), optionTypo.err);
        assertFalse(optionTypo.err.contains("PRIVATE-INPUT"));
    }

    @Test
    void terminalSpacingKeepsMachineAndRawOutputByteIdentical() {
        String eol = System.lineSeparator();
        Result terminal = run(true, "ver");
        assertEquals(run("ver").out + eol, terminal.out);
        assertFalse(terminal.out.contains("[OK]"));
        assertEquals(run("ver", "-j").out, run(true, "ver", "-j").out);
        assertEquals(run("ver", "-q").out, run(true, "ver", "-q").out);
        assertEquals(run("cfg", "api-default").out, run(true, "cfg", "api-default").out);
        assertEquals(run("test", "gen", "--count", "1").out, run(true, "test", "gen", "--count", "1").out);
        Result error = run(true, "config", "valdate");
        assertEquals(2, error.code);
        assertTrue(error.err.endsWith("[ERROR] 작업에 실패했습니다." + eol + eol), error.err);
        // 두 기본 YAML 추출은 JAR 원본과 같은 내용(한국어 원본)이며 CLI·Agent 공통 운영 원본에는 agent 영역이 있다(CFG-12)
        String eolOut = run("config", "default").out;
        assertTrue(eolOut.contains("# CLI·Java Agent 공통 운영 기본 YAML(cli-default.yml)"), eolOut);
        assertTrue(eolOut.contains("\nagent:\n") || eolOut.contains(eol + "agent:" + eol), eolOut);
        assertTrue(eolOut.contains("preset: WAS_LOG"), eolOut);
        String api = run("config", "api-default").out;
        assertTrue(api.contains("# 독립 Java API 기본 YAML(api-default.yml)"), api);
        assertFalse(api.contains("agent:"), api);
    }

    @Test
    void jsonEnvelopeIsStableForSuccessAndError() {
        Result ok = run("version", "--json");
        assertEquals(0, ok.code);
        assertTrue(ok.out.startsWith("{\"schema\":\"jpk.cli/1\",\"command\":\"version\",\"ok\":true,\"exitCode\":0,"
                + "\"data\":{\"product\":"));
        assertEquals("", ok.err);
        Result bad = run("type", "info", "NO_SUCH_TYPE", "-j");
        assertEquals(2, bad.code);
        assertTrue(bad.out.startsWith("{\"schema\":\"jpk.cli/1\",\"command\":\"type\",\"ok\":false,\"exitCode\":2,"
                + "\"error\":{\"code\":\"UNSUPPORTED_TYPE\""));
        assertEquals("", bad.err, "JSON mode writes one envelope to stdout only");
    }

    @Test
    void typeCatalogQuery() {
        Result all = run("type", "list", "--json");
        assertEquals(0, all.code);
        assertTrue(all.out.contains("\"count\":137"));
        assertTrue(all.out.contains("\"implemented\":137"));
        Result sensitive = run("type", "list", "--group", "sensitive", "--json");
        assertTrue(sensitive.out.contains("\"count\":24"));
        Result ci = run("type", "info", "CI");
        assertEquals(0, ci.code);
        assertTrue(ci.out.contains("CONNECTING_INFO"));
        assertTrue(ci.out.contains("UNVERIFIED"));
        Result en = run("--lang", "en", "type", "info", "RRN_KR");
        assertTrue(en.out.contains("Resident registration number"));
        Result text = run("type", "list");
        assertTrue(text.out.contains("주민등록번호"));
        assertTrue(text.out.contains("CONTEXT_REQUIRED"));
        assertTrue(run("type", "info", "VEHICLE_PLATE").out.contains("PARTIAL")); // 번호판 일부 형식만 지원(TYPE-03)
    }

    @Test
    void exitCodePriority() {
        // 2 > 4 > 5 > 3 > 1 > 0: 부분 검사(3)는 발견(1)으로 숨기지 않는다.
        assertEquals(ExitCode.PROCESSING, ExitCode.FINDINGS.combine(ExitCode.PROCESSING));
        assertEquals(ExitCode.PROCESSING, ExitCode.PROCESSING.combine(ExitCode.FINDINGS));
        assertEquals(ExitCode.USAGE, ExitCode.AUTH.combine(ExitCode.USAGE));
        assertEquals(ExitCode.AUTH, ExitCode.UNSUPPORTED.combine(ExitCode.AUTH));
        assertEquals(ExitCode.UNSUPPORTED, ExitCode.PROCESSING.combine(ExitCode.UNSUPPORTED));
        assertEquals(ExitCode.FINDINGS, ExitCode.OK.combine(ExitCode.FINDINGS));
        assertEquals(0, ExitCode.OK.code());
        assertEquals(5, ExitCode.UNSUPPORTED.code());
    }
}
