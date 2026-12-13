package io.javaprivacykit.cli;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.i18n.Messages;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.metadata.Version;

import java.io.ByteArrayInputStream;
import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.UnsupportedEncodingException;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * JPK CLI 진입점(JPK-CLI). {@code java -jar java-privacy-kit-<버전>.jar <명령> [옵션]}.
 *
 * <p>처리 순서: 언어·출력 형식 사전 확인 → 인자 해석(등록부 기준, 정식 이름·약어 동일 경로) → 명령 처리 → 종료 코드.
 * 결과는 stdout, 진단·오류는 stderr에 쓴다. {@code --json}이면 성공·오류 모두 stdout에 JSON 봉투 하나만 쓴다(CLI-06).</p>
 */
public final class JpkCli {

    /** JSON 봉투 schema 식별자(CLI-06) */
    static final String SCHEMA = "jpk.cli/1";

    private JpkCli() {
    }

    /**
     * 명령행 진입점. 성공이면 정상 종료하고, 실패면 해당 종료 코드로 끝낸다.
     *
     * @param args 명령행 인자(개인정보·비밀은 인자로 받지 않는다, CLI-03)
     */
    public static void main(String[] args) {
        Console console = CliOutput.terminal();
        if (args.length == 0 && console != null) {
            menu(console);
            return;
        }
        int code = run(args, System.in, System.out, System.err, console != null);
        if (code != 0) {
            System.exit(code);
        }
    }

    /** 번호 선택을 같은 명령 등록부와 인증 경로로 실행한다. */
    private static void menu(Console console) {
        Messages msg = Messages.of(System.getProperty("jpk.lang", "ko"));
        String[][] choices = {{"init"}, {"status"}, {"doctor"}, {"config", "default"}, {"help"}, {"rule", "suggest"}};
        for (;;) {
            console.writer().println(msg.get("menu.title"));
            for (int i = 0; i < choices.length; i++) {
                String label = choices[i].length == 2 && "suggest".equals(choices[i][1])
                        ? msg.get("menu.suggest") : String.join(" ", choices[i]);
                console.writer().println("  " + (i + 1) + "  " + label);
            }
            String value = console.readLine("%s", msg.get("menu.prompt"));
            if (value == null || "0".equals(value.trim())) {
                return;
            }
            String selected = value.trim();
            if (selected.length() == 1 && selected.charAt(0) >= '1'
                    && selected.charAt(0) < '1' + choices.length) {
                run(choices[selected.charAt(0) - '1'], System.in, System.out, System.err, true);
            } else {
                console.writer().println(msg.get("menu.invalid"));
                console.writer().println();
            }
        }
    }

    /**
     * CLI를 실행하고 종료 코드를 돌려준다(테스트·내장 호출용, System.exit 없음).
     *
     * @param args   명령행 인자
     * @param rawOut 결과 출력 바이트 스트림(닫지 않음)
     * @param rawErr 진단 출력 바이트 스트림(닫지 않음)
     * @return 종료 코드
     */
    public static int run(String[] args, OutputStream rawOut, OutputStream rawErr) {
        return run(args, new ByteArrayInputStream(new byte[0]), rawOut, rawErr);
    }

    /**
     * CLI를 실행하고 종료 코드를 돌려준다(데이터 입력 포함).
     *
     * @param args   명령행 인자
     * @param in     데이터 입력(stdin, 닫지 않음)
     * @param rawOut 결과 출력 바이트 스트림(닫지 않음)
     * @param rawErr 진단 출력 바이트 스트림(닫지 않음)
     * @return 종료 코드
     */
    public static int run(String[] args, InputStream in, OutputStream rawOut, OutputStream rawErr) {
        return run(args, in, rawOut, rawErr, false);
    }

    /**
     * 대화형 표시 설정은 실행 진입점만 전달한다. 내장 실행의 바이트 계약은 유지한다.
     * 결과·진단 출력의 쓰기·flush가 실패하면 성공(0)·발견(1) 종료 코드로 보고하지 않고 처리 실패(3)로 알린다(M56).
     */
    static int run(String[] args, InputStream in, OutputStream rawOut, OutputStream rawErr, boolean terminal) {
        WriteTracking out = new WriteTracking(rawOut);
        WriteTracking err = new WriteTracking(rawErr);
        int code = execute(args, in, out, err, terminal);
        if (out.failed() || err.failed()) {
            if (!err.failed()) {
                // 결과 출력이 끊긴 사실을 진단 출력으로 알린다(원문 없음, 언어 독립 오류 코드).
                try {
                    rawErr.write(("[" + ErrorCode.IO_FAILED.name() + "] output write failed"
                            + System.lineSeparator()).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                    rawErr.flush();
                } catch (IOException ignored) {
                    // 진단 출력까지 실패하면 종료 코드로만 알린다.
                }
            }
            return code == ExitCode.OK.code() || code == ExitCode.FINDINGS.code() ? ExitCode.PROCESSING.code() : code;
        }
        return code;
    }

    /**
     * 출력 실패 추적(M56). PrintStream은 IOException을 삼키므로 실제 쓰기·flush 예외를 기록하고, 호출자가 넘긴
     * PrintStream(System.out 등)은 checkError로 오류 상태를 확인한다. 원래 스트림은 닫지 않는다.
     */
    private static final class WriteTracking extends OutputStream {
        private final OutputStream raw;
        private volatile boolean failed;

        WriteTracking(OutputStream raw) {
            this.raw = raw;
        }

        @Override
        public void write(int b) throws IOException {
            try {
                raw.write(b);
            } catch (IOException | RuntimeException e) {
                failed = true;
                throw e;
            }
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            try {
                raw.write(b, off, len);
            } catch (IOException | RuntimeException e) {
                failed = true;
                throw e;
            }
        }

        @Override
        public void flush() throws IOException {
            try {
                raw.flush();
            } catch (IOException | RuntimeException e) {
                failed = true;
                throw e;
            }
        }

        boolean failed() {
            return failed || raw instanceof PrintStream && ((PrintStream) raw).checkError();
        }
    }

    private static int execute(String[] args, InputStream in, OutputStream rawOut, OutputStream rawErr, boolean terminal) {
        CommandRegistry reg = Commands.registry();
        Map<String, String> early = earlyOptions(args, reg);
        String lang = early.get("lang");
        boolean badLang = lang != null && !Messages.KO.equals(lang) && !Messages.EN.equals(lang);
        if (lang == null || badLang) {
            String sys = System.getProperty("jpk.lang");
            lang = Messages.EN.equals(sys) ? Messages.EN : Messages.KO; // 기본 한국어(BASE-07)
        }
        Messages msg = Messages.of(lang);
        boolean json = early.containsKey("json");
        // JSON은 기계 처리용이므로 항상 UTF-8, 사람이 읽는 텍스트는 터미널 문자셋(JCK 관례, 없으면 UTF-8)
        PrintStream out = stream(rawOut, json ? "UTF-8" : terminalCharset("stdout"));
        PrintStream err = stream(rawErr, terminalCharset("stderr"));
        CliOutput screen = new CliOutput(out, err, msg, terminal && !json && !early.containsKey("quiet"));
        String commandName = null;
        try {
            if (badLang) {
                throw CliException.usage("err.badLang");
            }
            Parsed p = parse(args, reg);
            if (p.command == null) {
                // 인자 없음 또는 공통 옵션만: 도움말(비TTY 기준, 대화형 메뉴는 Stage 4)
                return Commands.printHelp(new Invocation(reg.resolve("help"), new ArrayList<String>(), p.options,
                        in, out, err, msg, reg)).code();
            }
            commandName = p.command.name;
            CommandSpec operation = p.command;
            List<String> operands = p.args;
            if (p.command.hasSubcommands()) {
                CommandSpec selected = p.args.isEmpty() ? null : p.command.subcommand(p.args.get(0));
                if (selected == null && !p.args.isEmpty()) {
                    throw subcommandError(p.command, p.args.get(0), msg);
                }
                if (selected != null) {
                    operation = selected;
                    operands = p.args.subList(1, p.args.size());
                }
            }
            if (p.options.containsKey("help")) {
                Invocation inv = new Invocation(p.command, p.args, p.options, in, out, err, msg, reg);
                return Commands.printCommandHelp(inv, p.command, operation).code();
            }
            screen.rawOutput(p.command, operation, p.options);
            if (p.command.hasSubcommands()) {
                if (operation.handler == null) {
                    throw CliException.usage("err.unknownSubcommand", msg.get(p.command.usageKey));
                }
                if (operation != p.command) {
                    for (String option : p.options.keySet()) {
                        if (find(option, null) == null && operation.option(option) == null) {
                            throw optionError("--" + option, operation);
                        }
                    }
                }
            }
            try (Invocation execution = new Invocation(p.command, operands, p.options, in, out, err, msg, reg)) {
                // 별칭과 하위 명령도 동일한 등록 항목을 사용하므로 권한 검사를 건너뛸 수 없다.
                if (operation.access == Access.ADMIN || (operation.requiresInitialization
                        && !(operation.option("api") == DataCommands.API && DataCommands.independent(execution)))) {
                    AdminGate.home(execution);
                }
                if (operation.access == Access.ADMIN) {
                    execution.authenticate();
                }
                ExitCode result = operation.handler.run(execution);
                screen.completed(result, execution);
                return result.code();
            }
        } catch (CliException e) {
            screen.failed("err.cancelled".equals(e.messageKey) || "err.adminCancelled".equals(e.messageKey)
                    || "err.inputEnded".equals(e.messageKey)); // 대화형 입력 종료도 변경 없는 취소로 표시한다(M87).
            return fail(out, err, json, commandName, e.code, e.exit, msg.get(e.messageKey, e.args));
        } catch (PrivacyKitException e) {
            screen.failed(false);
            // 제품 오류: 코드와 안전한 메시지(제품 메시지는 원문을 담지 않는다)
            return fail(out, err, json, commandName, e.code(), DataCommands.exitFor(e.code()),
                    msg.get("err.product", e.getMessage()));
        } catch (RuntimeException e) {
            screen.failed(false);
            // 내부 오류: stack trace·예외 메시지는 원문을 담을 수 있으므로 예외 클래스 이름만 알린다.
            return fail(out, err, json, commandName, ErrorCode.INTERNAL, ExitCode.PROCESSING,
                    msg.get("err.internal", e.getClass().getSimpleName()));
        } finally {
            screen.finish();
            out.flush();
            err.flush();
        }
    }

    /** 오류를 출력하고 종료 코드를 돌려준다. */
    private static int fail(PrintStream out, PrintStream err, boolean json, String command, ErrorCode code,
                            ExitCode exit, String message) {
        if (json) {
            Map<String, Object> env = new LinkedHashMap<String, Object>();
            env.put("schema", SCHEMA);
            env.put("command", command);
            env.put("ok", Boolean.FALSE);
            env.put("exitCode", exit.code());
            Map<String, Object> e = new LinkedHashMap<String, Object>();
            e.put("code", code.name());
            e.put("message", message);
            env.put("error", e);
            out.println(Json.write(env));
        } else {
            // 텍스트 오류: 언어 독립 오류 코드 접두어 + 현재 언어 메시지(BASE-07)
            err.println("[" + code.name() + "] " + message);
        }
        return exit.code();
    }

    /** 해석 결과 */
    static final class Parsed {
        CommandSpec command;
        final List<String> args = new ArrayList<String>();
        final Map<String, String> options = new LinkedHashMap<String, String>();
    }

    /**
     * 인자를 해석한다. 명령 앞에는 공통 옵션만, 명령 뒤에는 공통·명령 전용 옵션을 허용한다.
     * "--" 뒤는 모두 위치 인자다. 짧은 옵션 묶음(-jq)은 명시 오류로 거부한다(CLI-05).
     */
    static Parsed parse(String[] args, CommandRegistry reg) {
        Parsed p = new Parsed();
        boolean endOfOptions = false;
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (!endOfOptions && "--".equals(a)) {
                endOfOptions = true;
            } else if (!endOfOptions && a.startsWith("--") && a.length() > 2) {
                int eq = a.indexOf('=');
                String name = eq > 0 ? a.substring(2, eq) : a.substring(2);
                OptionSpec o = find(name, p.command);
                if (o == null) {
                    throw optionError("--" + name, p.command);
                }
                String value = eq > 0 ? a.substring(eq + 1) : null;
                i = take(p, o, value, args, i);
            } else if (!endOfOptions && a.startsWith("-") && a.length() > 1) {
                if (a.length() > 2) {
                    throw CliException.usage("err.shortBundle");
                }
                OptionSpec o = find(a.charAt(1), p.command);
                if (o == null) {
                    throw CliException.usage("err.unknownOption", safe(a));
                }
                i = take(p, o, null, args, i);
            } else if (p.command == null) {
                CommandSpec c = reg.resolve(a);
                if (c == null) {
                    String hint = reg.suggest(a);
                    throw hint == null ? CliException.usage("err.unknownCommand", safe(a))
                            : CliException.usage("err.unknownCommandHint", safe(a), hint);
                }
                p.command = c;
            } else {
                p.args.add(a);
            }
        }
        return p;
    }

    /** 옵션 값을 꺼내 저장하고 다음 인덱스를 돌려준다. */
    /** 토큰이 현재 명령에서 해석되는 옵션(또는 옵션 끝 표시)인지. 단독 "-"(표준 입력)와 미등록 문자열은 값으로 허용한다. */
    private static boolean registeredOption(String token, CommandSpec command) {
        if ("--".equals(token)) {
            return true;
        }
        if (token.startsWith("--") && token.length() > 2) {
            int eq = token.indexOf('=');
            return find(eq > 0 ? token.substring(2, eq) : token.substring(2), command) != null;
        }
        return token.length() == 2 && token.charAt(0) == '-' && find(token.charAt(1), command) != null;
    }

    private static int take(Parsed p, OptionSpec o, String inlineValue, String[] args, int i) {
        if (o.takesValue) {
            String v = inlineValue;
            if (v == null) {
                // 값 자리에 등록된 다른 옵션이나 옵션 끝 표시(--)가 오면 경로·값으로 조용히 소비하지 않는다(M93).
                // 그런 문자열을 값으로 쓰려면 --이름=값 형식을 사용한다.
                if (i + 1 >= args.length || registeredOption(args[i + 1], p.command)) {
                    throw CliException.usage("err.optionValueMissing", "--" + o.name);
                }
                v = args[++i];
            }
            p.options.put(o.name, v);
        } else {
            if (inlineValue != null) {
                throw CliException.usage("err.optionNoValue", "--" + o.name);
            }
            p.options.put(o.name, "true");
        }
        return i;
    }

    private static OptionSpec find(String longName, CommandSpec cmd) {
        for (OptionSpec g : CommandRegistry.GLOBAL) {
            if (g.matches(longName)) {
                return g;
            }
        }
        return cmd == null ? null : cmd.option(longName);
    }

    private static OptionSpec find(char shortName, CommandSpec cmd) {
        for (OptionSpec g : CommandRegistry.GLOBAL) {
            if (g.shortName == shortName) {
                return g;
            }
        }
        return cmd == null ? null : cmd.option(shortName);
    }

    /** 오류 메시지에 되풀이할 사용자 토큰: 안전한 짧은 식별자만 그대로, 그 밖에는 생략 표시(입력 원문 노출 방지). */
    /**
     * 사용자가 지정한 출력 경로를 후속 명령 안내에 그대로 보여 준다(공백·한글 포함, C05). 제어 문자(줄바꿈 등)는 화면·로그
     * 인젝션을 막기 위해 제거하고, 지나치게 긴 값은 생략한다.
     */
    static String displayPath(String path) {
        if (path == null || path.length() > 1024) {
            return "(...)";
        }
        StringBuilder b = new StringBuilder(path.length());
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (!Character.isISOControl(c)) {
                b.append(c);
            }
        }
        return b.toString();
    }

    /**
     * 오류 메시지에 되돌려 보이는 argv 토큰(미등록 옵션·명령·유형 ID). 식별자 형태만 표시하고 숫자·대소문자가 섞인 토큰과
     * 기호·제어 문자는 "(...)"로 숨긴다(설정 오류 진단과 같은 공통 규칙, FQA-25). 알려진 이름 제안은 그대로 제공한다.
     */
    static String safe(String token) {
        return io.javaprivacykit.internal.text.SafeTokens.token(token);
    }

    static CliException subcommandError(CommandSpec parent, String token, Messages msg) {
        String hint = parent.suggestSubcommand(token);
        return hint == null ? CliException.usage("err.unknownSubcommand", msg.get(parent.usageKey))
                : CliException.usage("err.unknownSubcommandHint", safe(token), parent.name + " " + hint);
    }

    private static CliException optionError(String token, CommandSpec command) {
        String hint = CommandRegistry.suggestOption(token, command);
        return hint == null ? CliException.usage("err.unknownOption", safe(token))
                : CliException.usage("err.unknownOptionHint", safe(token), hint);
    }

    /** 오류 출력에도 언어와 JSON이 적용되도록 값을 소비하는 옵션을 건너뛰며 전역 출력 옵션을 확인한다. */
    private static Map<String, String> earlyOptions(String[] args, CommandRegistry registry) {
        Map<String, String> found = new LinkedHashMap<String, String>();
        CommandSpec command = null;
        for (int i = 0; i < args.length; i++) {
            String token = args[i];
            if ("--".equals(token)) {
                break;
            }
            int equals = token.indexOf('=');
            OptionSpec option = null;
            if (token.startsWith("--")) {
                option = find(token.substring(2, equals < 0 ? token.length() : equals), command);
            } else if (token.length() == 2 && token.charAt(0) == '-') {
                option = find(token.charAt(1), command);
            } else if (command == null) {
                command = registry.resolve(token);
            }
            if (option == null) {
                continue;
            }
            if (option.takesValue) {
                // 실제 파서가 누락으로 판정할 때 다음 출력 옵션을 값으로 삼키지 않는다.
                if (equals < 0 && (i + 1 >= args.length || registeredOption(args[i + 1], command))) continue;
                String value = equals >= 0 ? token.substring(equals + 1) : args[++i];
                if ("lang".equals(option.name)) {
                    found.put(option.name, value);
                }
            } else {
                if ("json".equals(option.name) || "quiet".equals(option.name)) {
                    found.put(option.name, "true");
                }
            }
        }
        return found;
    }

    /**
     * 사람이 읽는 텍스트 출력 문자셋. Java 18+의 stdout.encoding 규칙(콘솔이면 콘솔 문자셋, 아니면 OS native 인코딩)을
     * 모든 Java 버전에 같게 적용한다: stdout.encoding → sun.stdout.encoding(Java 17 이하 콘솔) → native.encoding(Java 17+)
     * → sun.jnu.encoding(Java 8~16의 OS 인코딩) → UTF-8. JVM 기본 문자셋(file.encoding)은 쓰지 않는다.
     */
    static String terminalCharset(String stream) {
        String[] candidates = {System.getProperty(stream + ".encoding"), System.getProperty("sun." + stream + ".encoding"),
            System.getProperty("native.encoding"), System.getProperty("sun.jnu.encoding")};
        for (String n : candidates) {
            try {
                if (n != null && Charset.isSupported(n)) {
                    return n;
                }
            } catch (RuntimeException e) {
                // 잘못된 이름은 다음 후보로 넘어간다
            }
        }
        return "UTF-8";
    }

    private static PrintStream stream(OutputStream raw, String charset) {
        try {
            return new PrintStream(raw, true, charset);
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException("charset unavailable"); // UTF-8·지원 확인된 문자셋만 전달됨
        }
    }

    /** 제품 버전(도움말 표시용) */
    static String productVersion() {
        return Version.current().product();
    }
}
