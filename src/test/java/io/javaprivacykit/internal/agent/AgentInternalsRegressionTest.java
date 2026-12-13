package io.javaprivacykit.internal.agent;

import org.junit.jupiter.api.Test;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.LogRecord;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Agent 내부 회귀(QA31): 동시 운영 통계 키 상한(M23)과 JUL 예외 스택 프레임의 줄바꿈 무력화(M20)를 확인한다.
 * 값은 모두 합성 식별자다.
 */
class AgentInternalsRegressionTest {
    @Test void oversizedFieldsAreReportedWithoutLosingTheEvent() {
        // 한도 초과를 빈 맵 또는 무통보 삭제로 오인하지 않는다.
        List<String> errors=new ArrayList<>();
        Log4j2Adapter adapter=new Log4j2Adapter(s->s,errors::add);
        java.util.Map<String,String> input=new java.util.LinkedHashMap<>();
        for(int i=0;i<257;i++)input.put("key"+i,"ok");
        input.put("key1",new String(new char[65537]));
        java.util.Map<String,String> result=adapter.fields(input);
        assertEquals("ok",result.get("key255"));
        assertEquals(2,errors.size());
        assertEquals(2,java.util.Collections.frequency(result.values(),"[JPK:LOG_PROTECTION_FAILED]"));
    }


    @Test
    void concurrentStatisticsNeverExceedTheKeyLimit() throws Exception {
        // M23: 여러 스레드가 서로 다른 키를 동시에 추가해도 키 수는 256개 + OTHER를 넘지 않고 건수는 잃지 않는다.
        final AgentRuntime.StatCounts counts = new AgentRuntime.StatCounts();
        final int threads = 8;
        final int perThread = 200;
        final CountDownLatch start = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<?>> futures = new ArrayList<Future<?>>();
            for (int t = 0; t < threads; t++) {
                final int id = t;
                futures.add(pool.submit(() -> {
                    start.await();
                    for (int i = 0; i < perThread; i++) {
                        AgentRuntime.count(counts, "QA_KEY_" + id + "_" + i);
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> f : futures) {
                f.get(30, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        assertTrue(counts.map.size() <= 257, "keys=" + counts.map.size());
        assertTrue(counts.map.containsKey("OTHER"));
        long total = 0;
        for (java.util.concurrent.atomic.LongAdder a : counts.map.values()) {
            total += a.sum();
        }
        assertEquals((long) threads * perThread, total);
    }

    @Test
    void julStackFramesCannotForgeLogLines() {
        // M20: 예외 클래스·메서드·파일 이름의 줄바꿈이 출력에서 새 로그 줄을 만들지 않는다(프레임 위치 정보는 유지).
        RuntimeException thrown = new RuntimeException("qa synthetic failure");
        thrown.setStackTrace(new StackTraceElement[] {
            new StackTraceElement("qa.Synthetic\nFORGED-CLASS", "run\r\nFORGED-METHOD", "Synthetic FORGED-FILE.java", 7),
            new StackTraceElement("qa.Plain", "call", "Plain.java", 11)});
        thrown.addSuppressed(new IllegalStateException("suppressed\nFORGED-SUPPRESSED"));
        LogRecord record = new LogRecord(Level.WARNING, "qa message");
        record.setThrown(thrown);
        LogRecord safe = LineBreaks.neutral(record);
        StringWriter w = new StringWriter();
        safe.getThrown().printStackTrace(new PrintWriter(w));
        String printed = w.toString();
        for (String line : printed.split("\r?\n")) {
            assertFalse(line.startsWith("FORGED"), printed);
            assertFalse(line.contains(" ") || line.contains("\r"), printed);
        }
        assertTrue(printed.contains("qa.Plain.call(Plain.java:11)"), printed);
        assertEquals(2, safe.getThrown().getStackTrace().length);
        assertEquals(7, safe.getThrown().getStackTrace()[0].getLineNumber());
    }
}
