package io.javaprivacykit.internal.agent;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.UnsupportedEncodingException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.function.Function;
import java.util.function.Consumer;

/**
 * System.out/err 선택적 보호(AGENT-02, 설정 agent.stdio=true일 때만). 표준 출력에 직접 쓰는 문자열을 줄 단위로 모아 공통 보호
 * 엔진을 거친 뒤 원래 스트림에 쓴다. 기본은 꺼져 있다(모든 표준 출력 경로를 바꾸므로 운영자가 명시적으로 켠다).
 *
 * <ul>
 *   <li>완성된 줄만 보호해 출력한다. flush는 원래 장치에 이미 전송된 데이터만 비우며 남은 조각은 유지한다.</li>
 *   <li>64 KiB 초과 및 종료 시 미완성 줄은 전체를 안전 표식으로 대체한다(AGENT-02, IO-03).</li>
 *   <li>문자셋은 원래 스트림의 출력 문자셋(Java 18+ stdout.encoding 규칙과 같은 판단)으로 엄격 해석하고, 해석할 수 없는
 *       바이트(이진 출력 등)는 원문 대신 안전 표식으로 대체한다.</li>
 *   <li>Agent 이전에 표준 스트림을 붙잡은 객체(이미 만들어진 Handler 등)는 원래 스트림을 계속 쓴다 → 그 경로는 각 연동이
 *       담당한다. 프로세스 밖 직접 파일 쓰기·네이티브 출력은 보호하지 않는다(AGENT-07 사각지대).</li>
 * </ul>
 */
final class StdioProtection extends OutputStream {

    private static final int MAX_LINE = 64 * 1024;
    private static final byte[] MARKER = "[JPK:LOG_PROTECTION_FAILED]\n".getBytes(StandardCharsets.US_ASCII);

    private final PrintStream original;
    private final Charset charset;
    private final Function<String, String> protect;
    private final Consumer<String> failure;
    private final ByteArrayOutputStream line = new ByteArrayOutputStream(256);
    private final ThreadLocal<Boolean> busy = new ThreadLocal<Boolean>();
    private boolean tooLong;
    private volatile boolean sinkFailed;

    private StdioProtection(PrintStream original, Charset charset, Function<String, String> protect, Consumer<String> failure) {
        this.original = original;
        this.charset = charset;
        this.protect = protect;
        this.failure = failure;
    }

    /**
     * System.out과 System.err를 보호 스트림으로 바꾼다.
     *
     * @param protect 공통 보호 함수(예외 없이 안전 문자열을 돌려줌)
     * @param failure 안전 대체·출력 오류 집계
     * @param shutdown 최종 상태 저장 전에 종료 처리를 연결
     * @return 설치 결과(INSTALLED 또는 UNSUPPORTED_CHARSET)
     */
    // 감싼 표준 스트림은 JVM 수명 동안 System.out/err로 쓰이므로 여기서 닫지 않는다(닫으면 원래 표준 스트림도 닫힘).
    @SuppressWarnings("resource")
    static String install(Function<String, String> protect, Consumer<String> failure, Consumer<Runnable> shutdown) {
        Charset out = charset("stdout.encoding", "sun.stdout.encoding");
        Charset err = charset("stderr.encoding", "sun.stderr.encoding");
        if (!lineEncoding(out) || !lineEncoding(err)) {
            return "UNSUPPORTED_CHARSET";
        }
        StdioProtection stdout = new StdioProtection(System.out, out, protect, failure);
        StdioProtection stderr = new StdioProtection(System.err, err, protect, failure);
        PrintStream wrappedOut = stdout.wrap();
        PrintStream wrappedErr = stderr.wrap();
        shutdown.accept(() -> {
            stdout.finish();
            stderr.finish();
        });
        System.setOut(wrappedOut);
        System.setErr(wrappedErr);
        return "INSTALLED";
    }

    private static boolean lineEncoding(Charset charset) {
        byte[] encoded = "\r\n".getBytes(charset);
        return encoded.length == 2 && encoded[0] == '\r' && encoded[1] == '\n';
    }

    private PrintStream wrap() {
        try {
            return new PrintStream(this, true, charset.name()) {
                @Override public boolean checkError() {
                    // 외부 PrintStream의 sticky 오류도 보존한다. flush가 감지와 집계를 함께 수행한다.
                    return super.checkError() | StdioProtection.this.sinkFailed;
                }
            };
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException("unsupported standard stream charset", e);
        }
    }

    /** 표준 출력 문자셋: Java 18+ 속성 → 이전 버전 내부 속성 → 콘솔이 아니면 OS native(file.encoding이 아닌 native.encoding) */
    private static Charset charset(String key, String legacy) {
        for (String name : new String[] {System.getProperty(key), System.getProperty(legacy),
            System.getProperty("native.encoding"), System.getProperty("sun.jnu.encoding")}) {
            if (name != null) {
                try {
                    return Charset.forName(name);
                } catch (RuntimeException ignored) {
                    // 다음 후보
                }
            }
        }
        return StandardCharsets.UTF_8;
    }

    @Override
    public synchronized void write(int b) throws IOException {
        b &= 0xff;
        if (b == '\n') {
            if (tooLong) {
                marker("STDIO_LINE_LIMIT");
            } else {
                emit();
            }
        } else if (!tooLong) {
            if (line.size() >= MAX_LINE) {
                line.reset();
                tooLong = true;
            } else {
                line.write(b);
            }
        }
    }

    @Override
    public synchronized void write(byte[] b, int off, int len) throws IOException {
        for (int i = off; i < off + len; i++) {
            write(b[i]);
        }
    }

    @Override
    public synchronized void flush() throws IOException {
        sinkError();
    }

    @Override
    public void close() {
        finish(); // 원래 표준 스트림은 닫지 않는다(JVM 소유).
    }

    private synchronized void finish() {
        if (tooLong || line.size() > 0) {
            marker(tooLong ? "STDIO_LINE_LIMIT" : "STDIO_INCOMPLETE_LINE");
        }
        sinkError();
    }

    /** 원래 스트림이 보고하는 실패 전이를 한 번 집계한다. checkError 자체가 원래 장치를 flush한다. */
    private synchronized boolean sinkError() {
        boolean error = original.checkError();
        if (error && !sinkFailed) { failure.accept("STDIO_OUTPUT_ERROR"); }
        sinkFailed = error;
        return error;
    }

    private void marker(String code) {
        line.reset();
        tooLong = false;
        failure.accept(code);
        original.write(MARKER, 0, MARKER.length);
    }

    private void emit() {
        byte[] bytes = line.toByteArray();
        line.reset();
        if (Boolean.TRUE.equals(busy.get())) {
            marker("STDIO_REENTRY"); // 재진입 데이터는 보호 상태를 확인할 수 없다.
            return;
        }
        busy.set(Boolean.TRUE);
        try {
            String text = charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            boolean crlf = text.endsWith("\r");
            String safe = protect.apply(crlf ? text.substring(0, text.length() - 1) : text);
            ByteBuffer out = charset.newEncoder().onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE).encode(CharBuffer.wrap(safe));
            original.write(out.array(), out.arrayOffset() + out.position(), out.remaining());
            if (crlf) {
                original.write('\r');
            }
            original.write('\n');
        } catch (CharacterCodingException | RuntimeException e) {
            // 해석할 수 없는 바이트는 원문으로 넘기지 않는다
            marker("STDIO_ENCODING_OR_PROTECTION_FAILED");
        } finally {
            busy.remove();
        }
    }
}
