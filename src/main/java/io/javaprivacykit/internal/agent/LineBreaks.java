package io.javaprivacykit.internal.agent;

import java.util.logging.LogRecord;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.IdentityHashMap;

/**
 * 로그 인젝션 중화(EXT-16, AGENT-05, FQA-40): 비신뢰 로그 메시지·문자열 인자 안의 줄바꿈 문자를 보이는 이스케이프로 바꿔
 * 한 이벤트가 여러 행(위조 행)으로 출력되지 않게 한다. Formatter가 만드는 구조적 줄바꿈(이벤트 끝, 머리 행), 예외 스택 출력,
 * 시간·레벨·logger 등 메타데이터는 바꾸지 않는다. 원본 LogRecord는 다른 Handler·업무 코드와 공유되므로 수정하지 않고,
 * 줄바꿈이 있을 때만 사본을 만든다(줄바꿈이 없으면 같은 객체, 추가 할당 없음).
 */
final class LineBreaks {
    private static final int TRACE_DEPTH = 32, TRACE_NODES = 64, TRACE_EDGES = 256;
    private static final int TRACE_FRAMES = 512, TRACE_TEXT = 32 * 1024;
    private static final Method LONG_THREAD_GET = recordMethod("getLongThreadID");
    private static final Method LONG_THREAD_SET = recordMethod("setLongThreadID", long.class);
    private LineBreaks() {
    }

    /** 행을 나누는 문자: CR, LF, NEL(U+0085), 줄 구분자(U+2028), 문단 구분자(U+2029) */
    static boolean breaking(char c) {
        return c == '\r' || c == '\n' || c == '\u0085' || c == ' ' || c == ' ';
    }

    static boolean contains(String s) {
        if (s == null) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            if (breaking(s.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    /** 줄바꿈 문자를 보이는 이스케이프(\r, \n,   등)로 바꾼 문자열. 줄바꿈이 없으면 같은 객체. */
    static String escape(String s) {
        if (!contains(s)) {
            return s;
        }
        StringBuilder b = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\r': b.append("\\r"); break;
                case '\n': b.append("\\n"); break;
                case '\u0085': b.append("\\u0085"); break;
                case ' ': b.append("\\u2028"); break;
                case ' ': b.append("\\u2029"); break;
                default: b.append(c);
            }
        }
        return b.toString();
    }

    /**
     * Formatter에 넘길 레코드. 메시지·문자열의 줄바꿈을 중화하고 업무 객체는 실제 출력 시점에만 평가한다.
     * 사본이 필요 없으면 원본을 그대로 돌려준다. 숫자·날짜 등 다른 인자 형식과 MessageFormat 서식은 그대로 둔다.
     */
    static LogRecord neutral(LogRecord record) {
        String message = record.getMessage();
        // 리소스 번들이 있으면 메시지는 번들 키(신뢰된 서식)이므로 인자만 중화한다.
        boolean bundled = record.getResourceBundle() != null;
        boolean change = !bundled && contains(message);
        Object[] params = record.getParameters();
        Object[] copy = params;
        if (params != null) {
            for (int i = 0; i < params.length; i++) {
                Object p = params[i];
                // 업무 객체는 JUL이 실제로 참조할 때만 평가한다. 서식이 있는 숫자와 날짜는 원래 타입을 유지한다.
                if (p == null || p instanceof Number || p instanceof java.util.Date) continue;
                if (p instanceof String && !contains((String) p)) continue;
                if (copy == params) copy = params.clone();
                final Object value = p;
                copy[i] = p instanceof String ? escape((String) p) : new Object() {
                    @Override public String toString() { return escape(value.toString()); }
                };
                change = true;
            }
        }
        Throwable thrown = record.getThrown();
        Throwable safeThrown = thrown == null ? null : new TraceGraph().neutral(thrown);
        change |= safeThrown != thrown || contains(record.getLoggerName()) || contains(record.getSourceClassName())
                || contains(record.getSourceMethodName());
        if (!change) {
            return record;
        }
        LogRecord out = new LogRecord(record.getLevel(), bundled ? message : escape(message));
        out.setLoggerName(escape(record.getLoggerName()));
        out.setResourceBundle(record.getResourceBundle());
        out.setResourceBundleName(record.getResourceBundleName());
        out.setParameters(copy);
        out.setSequenceNumber(record.getSequenceNumber());
        out.setSourceClassName(escape(record.getSourceClassName()));
        out.setSourceMethodName(escape(record.getSourceMethodName()));
        copyThread(record, out);
        out.setThrown(safeThrown);
        copyTime(record, out);
        return out;
    }

    /** 줄바꿈이 있는 프레임만 이스케이프한 사본으로 바꾼다(M20). 바꿀 프레임이 없으면 같은 배열이다. */
    static StackTraceElement[] safeFrames(StackTraceElement[] frames) {
        StackTraceElement[] out = frames;
        for (int i = 0; i < frames.length; i++) {
            boolean breaks;
            try {
                breaks = contains(frames[i].toString());
            } catch (RuntimeException e) {
                breaks = false;
            }
            if (breaks) {
                if (out == frames) {
                    out = frames.clone();
                }
                out[i] = safeFrame(frames[i]);
            }
        }
        return out;
    }

    /** 프레임 사본: Java 9+는 로더·모듈 이름까지 이스케이프해 유지하고, Java 8은 클래스·메서드·파일·줄 번호를 유지한다. */
    private static StackTraceElement safeFrame(StackTraceElement f) {
        try {
            Class<StackTraceElement> type = StackTraceElement.class;
            String loader = (String) type.getMethod("getClassLoaderName").invoke(f);
            String module = (String) type.getMethod("getModuleName").invoke(f);
            String version = (String) type.getMethod("getModuleVersion").invoke(f);
            return type.getConstructor(String.class, String.class, String.class, String.class, String.class, String.class,
                    int.class).newInstance(escape(loader), escape(module), escape(version), escape(f.getClassName()),
                    escape(f.getMethodName()), escape(f.getFileName()), f.getLineNumber());
        } catch (ReflectiveOperationException | RuntimeException e) {
            return new StackTraceElement(escape(f.getClassName()), escape(f.getMethodName()), escape(f.getFileName()),
                    f.getLineNumber());
        }
    }

    /** 예외 그래프를 정점별로 한 번만 방문하고, 확인하지 못한 가지는 안전한 생략 표식으로 바꾼다(M101, M20). */
    private static final class TraceGraph {
        private static final String OMITTED = "[JPK:LOG_EXCEPTION_OMITTED]";
        private final IdentityHashMap<Throwable, Boolean> visited = new IdentityHashMap<Throwable, Boolean>();
        private int edges = TRACE_EDGES, frames = TRACE_FRAMES, messageText = TRACE_TEXT, frameText = TRACE_TEXT;
        private boolean changed;

        Throwable neutral(Throwable original) {
            Throwable snapshot = copy(original, 0);
            return changed ? snapshot : original;
        }

        private Throwable copy(Throwable original, int depth) {
            if (original == null) { return null; }
            if (--edges < 0 || depth >= TRACE_DEPTH || visited.size() >= TRACE_NODES
                    || visited.put(original, Boolean.TRUE) != null) { return omitted(); }
            String shown = original.toString();
            if (shown == null || shown.length() > messageText) { return omitted(); }
            messageText -= shown.length();
            String safe = escape(shown);
            changed |= safe != shown;
            StackTraceElement[] originalFrames = original.getStackTrace();
            StackTraceElement[] bounded = originalFrames;
            if (originalFrames.length > frames) {
                bounded = Arrays.copyOf(originalFrames, frames);
                changed = true;
            }
            frames -= bounded.length;
            StackTraceElement[] escaped = safeFrames(bounded);
            changed |= escaped != bounded;
            int keep = 0;
            for (StackTraceElement frame : escaped) {
                int length = frame.toString().length();
                if (length > frameText) { changed = true; break; }
                frameText -= length;
                keep++;
            }
            if (keep != escaped.length) { escaped = Arrays.copyOf(escaped, keep); }
            SafeThrowable result = new SafeThrowable(safe, escaped);
            result.initCause(copy(original.getCause(), depth + 1));
            for (Throwable suppressed : original.getSuppressed()) {
                if (edges <= 0 || depth + 1 >= TRACE_DEPTH) { result.addSuppressed(omitted()); break; }
                result.addSuppressed(copy(suppressed, depth + 1));
            }
            return result;
        }

        private SafeThrowable omitted() {
            changed = true;
            return new SafeThrowable(OMITTED, new StackTraceElement[0]);
        }
    }

    /**
     * 표시용 예외 사본: 원래 예외의 표시 문자열(클래스 이름과 메시지)과 스택 프레임의 줄바꿈만 이스케이프하고 프레임 순서·원인·억제 예외 구조는 유지한다.
     * 원본 예외 객체는 바꾸지 않는다(Formatter 출력 전용).
     */
    private static final class SafeThrowable extends Throwable {
        private static final long serialVersionUID = 1L;
        private final String text;

        SafeThrowable(String text, StackTraceElement[] frames) {
            this.text = text;
            setStackTrace(frames);
        }

        @Override public Throwable fillInStackTrace() { return this; }

        @Override
        public String toString() {
            return text;
        }

        @Override
        public String getMessage() {
            return text;
        }
    }

    private static Method recordMethod(String name, Class<?>... parameters) {
        try { return LogRecord.class.getMethod(name, parameters); }
        catch (NoSuchMethodException e) { return null; }
    }

    /** Java 16 이상에서는 LogRecord의 64비트 스레드 ID를 그대로 복사한다. */
    private static void copyThread(LogRecord from, LogRecord to) {
        if (LONG_THREAD_GET != null && LONG_THREAD_SET != null) {
            try { LONG_THREAD_SET.invoke(to, LONG_THREAD_GET.invoke(from)); return; }
            catch (ReflectiveOperationException | RuntimeException e) { /* 이전 호환 경로 */ }
        }
        to.setThreadID(from.getThreadID());
    }

    /** 시각: Java 9+는 Instant(나노초 정밀도)를, Java 8은 밀리초를 복사한다. */
    private static void copyTime(LogRecord from, LogRecord to) {
        try {
            Object instant = LogRecord.class.getMethod("getInstant").invoke(from);
            LogRecord.class.getMethod("setInstant", Class.forName("java.time.Instant")).invoke(to, instant);
        } catch (ReflectiveOperationException | RuntimeException e) {
            to.setMillis(from.getMillis());
        }
    }
}
