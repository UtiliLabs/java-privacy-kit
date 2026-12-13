package io.javaprivacykit.detection;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 성능 회귀 방지(PERF-01/02): 후보 해결·문맥 검색이 입력 크기에 대해 이차 시간으로 돌아가지 않는지 넉넉한 상한으로 확인한다.
 * 승인 성능 수치 판정이 아니며(G-06), 측정값 자체는 별도 성능 보고에 기록한다. 입력은 합성 로그다(KR-11).
 */
class PerformanceGuardTest {

    @Test
    void denseLogsStayNearLinear() {
        StringBuilder b = new StringBuilder();
        int i = 0;
        while (b.length() < 600_000) {
            b.append("2026-11-27 10:00:00 INFO user login phone=010-0000-").append(String.format("%04d", i % 10000))
                    .append(" mail=user").append(i).append("@example.com order ").append(100000 + i).append('\n');
            i++;
        }
        String log = b.toString();
        try (PrivacyKit kit = PrivacyKit.create()) {
            kit.protect(log); // 워밍업
            long t0 = System.nanoTime();
            ProtectionResult r = kit.protect(log);
            long ms = (System.nanoTime() - t0) / 1_000_000;
            assertEquals(Completeness.COMPLETE, r.completeness());
            assertTrue(r.items().size() >= 2 * i, "every phone and mail must be found: " + r.items().size());
            // 이차 시간 회귀(이전 결함: 0.6M자에 수 초~수십 초)를 잡기 위한 상한. 정상 동작은 수백 ms 이하.
            assertTrue(ms < 5_000, "protection took " + ms + " ms for " + log.length() + " chars");
        }
    }
}
