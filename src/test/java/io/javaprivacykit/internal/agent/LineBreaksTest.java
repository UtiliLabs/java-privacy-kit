package io.javaprivacykit.internal.agent;

import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Method;
import java.util.logging.Level;
import java.util.logging.LogRecord;

import static org.junit.jupiter.api.Assertions.*;

/** JUL 레코드 원본 불변, 깊은 예외 중화 및 공유 예외 그래프의 크기 한도를 확인한다. */
class LineBreaksTest {
    @Test
    void deepCauseIsEscapedAndThreadIdentityIsNotTruncated() throws Exception {
        LogRecord record = new LogRecord(Level.WARNING, "message\nFORGED_ROW");
        record.setSequenceNumber(71001L);
        Throwable cause = new IllegalArgumentException("deep\nFORGED_CAUSE");
        for (int i = 0; i < 18; i++) { cause = new IllegalStateException("synthetic cause " + i, cause); }
        record.setThrown(cause);
        Method get = null;
        try {
            Method set = LogRecord.class.getMethod("setLongThreadID", long.class);
            get = LogRecord.class.getMethod("getLongThreadID");
            set.invoke(record, 4000000001L);
        } catch (NoSuchMethodException e) {
            record.setThreadID(12345); // Java 8 호환 경로도 같은 사본을 검증한다.
        }
        LogRecord copy = LineBreaks.neutral(record);
        assertNotSame(record, copy);
        assertEquals(record.getSequenceNumber(), copy.getSequenceNumber());
        assertEquals("message\\nFORGED_ROW", copy.getMessage());
        assertTrue(render(copy.getThrown()).contains("deep\\nFORGED_CAUSE"));
        assertFalse(render(copy.getThrown()).contains("\nFORGED_CAUSE"));
        assertSame(cause, record.getThrown());
        if (get != null) { assertEquals(get.invoke(record), get.invoke(copy)); }
        else { assertEquals(record.getThreadID(), copy.getThreadID()); }
    }

    @Test
    void graphCopyDoesNotExpandRepeatedReferencesOrCycles() {
        Throwable[] graph = new Throwable[11];
        for (int i = 0; i < graph.length; i++) {
            graph[i] = new IllegalStateException("synthetic " + i + "\nFORGED_ROW");
            for (int j = 0; j < i; j++) {
                for (int duplicate = 0; duplicate < 4; duplicate++) { graph[i].addSuppressed(graph[j]); }
            }
        }
        graph[0].initCause(graph[10]);
        LogRecord record = new LogRecord(Level.INFO, "synthetic graph");
        record.setThrown(graph[10]);
        String output = render(LineBreaks.neutral(record).getThrown());
        assertTrue(output.contains("[JPK:LOG_EXCEPTION_OMITTED]"));
        assertTrue(output.length() < 50000, "공유 예외는 경로 수만큼 복제하지 않는다");
        assertFalse(output.contains("\nFORGED_ROW"));
        assertSame(graph[10], graph[0].getCause());
    }

    private static String render(Throwable error) {
        StringWriter text = new StringWriter();
        error.printStackTrace(new PrintWriter(text));
        return text.toString();
    }
}
