package io.javaprivacykit.cli;

import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.internal.i18n.Messages;

import java.io.Console;
import java.io.PrintStream;
import java.util.Map;

/** 사람이 읽는 화면의 여백, 상태 및 열 정렬을 관리하고 데이터 출력은 그대로 둔다. */
final class CliOutput {
    private final PrintStream out;
    private final PrintStream err;
    private final Messages messages;
    private final boolean terminal;
    private boolean raw;
    private String status;

    CliOutput(PrintStream out, PrintStream err, Messages messages, boolean terminal) {
        this.out = out;
        this.err = err;
        this.messages = messages;
        this.terminal = terminal;
    }

    static Console terminal() {
        Console console = System.console();
        if (console != null) {
            try {
                // 새 JDK는 비대화형 입력에도 Console 객체를 만들 수 있으므로 터미널 여부를 확인한다.
                return Boolean.TRUE.equals(Console.class.getMethod("isTerminal").invoke(console)) ? console : null;
            } catch (NoSuchMethodException oldJava) {
                return console;
            } catch (ReflectiveOperationException | SecurityException e) {
                return null;
            }
        }
        return null;
    }

    void rawOutput(CommandSpec parent, CommandSpec operation, Map<String, String> options) {
        String path = parent == operation ? parent.name : parent.name + " " + operation.name;
        // 이 경로의 stdout은 본문 또는 파일 형식 그대로 전달해야 한다.
        raw = options.containsKey("output") || "mask".equals(path) || "protect".equals(path)
                || "encrypt".equals(path) || "test generate".equals(path) || "format preview".equals(path)
                || "config default".equals(path) || "config api-default".equals(path) || "config schema".equals(path)
                || "config minimal".equals(path);
    }

    void completed(ExitCode exit, Invocation execution) {
        switch (exit) {
            case OK:
                if (execution.changed) {
                    status = "ok";
                }
                break;
            case FINDINGS: status = "warning"; break;
            case PROCESSING: status = execution.completeness == Completeness.FAILED ? "error" : "partial"; break;
            default: status = "error";
        }
    }

    void failed(boolean cancelled) {
        status = cancelled ? "cancelled" : "error";
    }

    void finish() {
        if (terminal && !raw) {
            PrintStream target = status == null || "ok".equals(status) ? out : err;
            if (status != null) {
                target.println(messages.get("cli.end." + status));
            }
            target.println();
        }
    }

    /** 셸이 전달하는 너비를 사용하며 전달되지 않으면 80열로 표시한다. */
    static int columns() {
        try {
            String width = System.getenv("COLUMNS");
            return width == null ? 80 : Math.max(20, Math.min(200, Integer.parseInt(width)));
        } catch (IllegalArgumentException | SecurityException e) {
            return 80;
        }
    }

    /**
     * 목록 표 폭(M25, CLI-UX-02). 셸이 COLUMNS를 전달하면 그 값을, 대화형 터미널이면 기본 80열을 쓴다.
     * 파이프·파일 출력은 줄바꿈이 없으므로 제한하지 않는다(Integer.MAX_VALUE). 외부 명령으로 폭을 조회하지 않는다.
     */
    static int listColumns() {
        try {
            String width = System.getenv("COLUMNS");
            if (width != null && width.matches("[0-9]{1,4}")) {
                return Math.max(20, Integer.parseInt(width));
            }
        } catch (SecurityException e) {
            // 환경 변수를 읽을 수 없으면 터미널 여부로만 판단한다.
        }
        return System.console() != null ? 80 : Integer.MAX_VALUE;
    }

    static int width(String value) {
        int cells = 0;
        for (int i = 0; i < value.length();) {
            int cp = value.codePointAt(i);
            int category = Character.getType(cp);
            i += Character.charCount(cp);
            if (category == Character.NON_SPACING_MARK || category == Character.ENCLOSING_MARK
                    || category == Character.FORMAT) {
                continue;
            }
            boolean wide = cp >= 0x1100 && (cp <= 0x115f || cp >= 0x2e80 && cp <= 0xa4cf
                    || cp >= 0xac00 && cp <= 0xd7a3 || cp >= 0xf900 && cp <= 0xfaff
                    || cp >= 0xfe30 && cp <= 0xfe6f || cp >= 0xff01 && cp <= 0xff60
                    || cp >= 0xffe0 && cp <= 0xffe6 || cp >= 0x1f300 && cp <= 0x1faff
                    || cp >= 0x20000 && cp <= 0x3fffd);
            cells += wide ? 2 : 1;
        }
        return cells;
    }

    static String pad(String value, int width) {
        StringBuilder result = new StringBuilder(value);
        for (int n = width(value); n < width; n++) {
            result.append(' ');
        }
        return result.append(' ').toString();
    }

    /** 안내 문장을 폭 안에서 단어 단위로 줄바꿈해 출력한다(M25). 폭 안이면 한 줄 그대로 출력한다. */
    static void wrapped(PrintStream out, int columns, String text) {
        // 명령어나 경로 하나가 화면보다 길 때도 코드포인트 중간에서는 나누지 않는다.
        if (width(text)<=columns) { out.println(text); return; }
        StringBuilder line=new StringBuilder();
        int cells=0;
        for (int i=0;i<text.length();) {
            int cp=text.codePointAt(i);
            int end=i+Character.charCount(cp);
            int size=width(text.substring(i,end));
            if (cells+size>columns) {
                int space=line.lastIndexOf(" ");
                if (space>0 && cp!=' ') {
                    out.println(line.substring(0,space));
                    line.delete(0,space+1);
                    cells=width(line.toString());
                } else {
                    out.println(line);
                    line.setLength(0);
                    cells=0;
                }
                if (cp==' ') { i=end; continue; }
            }
            line.appendCodePoint(cp);
            cells+=size;
            i=end;
        }
        if(line.length()>0)out.println(line);
    }

    /** 짧은 설명은 표로, 긴 설명은 별도 행으로 표시한다. */
    static void row(PrintStream out, int columns, String label, int labelWidth, String description) {
        if (width(label) < labelWidth && labelWidth + 3 + width(description) <= columns) {
            out.println("  " + pad(label, labelWidth) + description);
            return;
        }
        wrapped(out,columns,"  "+label);
        wrapped(out,columns,"    "+description);
    }
}
