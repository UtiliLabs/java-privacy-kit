package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 탐지기 작업량 회귀: 제한 문맥 창 안에서만 검색하고 실제 검사 위치를 계상해 입력 길이에 비례한다(이름 문맥·SQL 주석·인용 식별자).
 * 시간 측정 대신 결정적인 공통 작업량으로 판정한다.
 */
class ScanCostTest {
    private static long names(String unit, int repeat, int[] found) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < repeat; i++) b.append(unit);
        String s = b.toString();
        WorkLimit w = new WorkLimit(1000000000L);
        SourceText input = new SourceText(s, s.length(), w);
        LexicalIndex index = new LexicalIndex(input, w);
        CandidateSink sink = new CandidateSink(input, w, 1000000);
        long before = w.remaining();
        new KoreanNames().collect(input, index, sink, w);
        found[0] = sink.snapshot().size();
        return before - w.remaining();
    }

    @Test
    void koreanNameContextSearchIsLinearAndCharged() {
        for (String unit : new String[] {"김가람. ", "담당자: 이서준 ", "고객님의 이름은 최민아입니다. "}) {
            int[] small = new int[1], large = new int[1];
            long a = names(unit, 2000, small), b = names(unit, 8000, large);
            assertEquals(small[0] * 4, large[0], unit);
            // 4배 입력의 작업량은 4배(±10%)다. 창 밖 문자열 끝까지의 검색이 있으면 제곱으로 늘어난다.
            assertTrue(b <= a * 4.4 && b >= a * 3.6, unit + " " + a + " -> " + b);
        }
    }

    private static long audit(String unit, int repeat) {
        StringBuilder b = new StringBuilder(unit.startsWith("password") ? "conn=\"" : "");
        for (int i = 0; i < repeat; i++) b.append(unit);
        String s = b.toString();
        WorkLimit w = new WorkLimit(1000000000L);
        SourceText input = new SourceText(s, s.length(), w);
        long before = w.remaining();
        new IndependentAudit().obligations(input, w, 1000000);
        return before - w.remaining();
    }

    /** FQA-05: 닫히지 않은 `${`의 '}' 검색은 행·257자 창 안에서만 계상하며 반복 입력의 독립 감사 작업량은 길이에 비례한다. */
    @Test
    void unclosedPlaceholderSearchIsWindowBounded() {
        // 두 번째·세 번째 단위는 닫히지 않은 감싼 인용("conn=\"…") 안의 키가 행에 반복되는 경우다(행 끝·인용 상태 재사용).
        for (String unit : new String[] {"${A", "password=${A ", "password=${A;pwd=x, "}) {
            long a = audit(unit, 2000), b = audit(unit, 8000);
            assertTrue(b <= a * 4.4, unit + " " + a + " -> " + b);
        }
        // 값 경계 계산 한 번의 비용도 창 크기로 제한된다(닫는 괄호 없는 긴 꼬리).
        StringBuilder tail = new StringBuilder("password=");
        for (int i = 0; i < 20000; i++) tail.append("${A");
        WorkLimit w = new WorkLimit(1000000000L);
        long before = w.remaining();
        ValueBoundary.credential(tail.toString(), 9, (char) 0, w);
        assertTrue(before - w.remaining() < 20000L * 3 * 4, "credential boundary cost " + (before - w.remaining()));
    }

    @Test
    void boundedSearchHelperNeverLeavesItsWindow() {
        WorkLimit w = new WorkLimit(100);
        String s = "abc*/" + new String(new char[5000]).replace('\0', 'x') + "*/";
        assertEquals(3, SyntaxChars.find(s, "*/", 0, 10, w));
        assertEquals(-1, SyntaxChars.find(s, "*/", 6, 60, w));
        assertTrue(w.remaining() >= 100 - 70, "window-bounded search spends at most its window: " + w.remaining());
    }
}
