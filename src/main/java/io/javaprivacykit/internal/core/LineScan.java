package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;


/**
 * 한 요청 문자열의 행 경계·열린 인용 상태·다음 인용 부호 위치를 증분으로 재사용하는 커서(FQA-05, S10).
 * 자격증명 값 경계는 키마다 "같은 행" 범위를 쓰는데, 키마다 행 끝이나 행 시작까지 다시 훑으면 한 행에 키가 많은
 * 입력에서 작업량이 제곱으로 늘어난다. 이 커서는 앞으로 진행하는(단조 증가) 조회에서 이미 훑은 구간을 다시 훑지 않으므로
 * 요청 전체 작업량이 입력 길이에 비례한다. 결과는 매번 처음부터 훑은 값과 같다(캐시는 사실만 재사용하고 의미를 바꾸지 않음).
 * 한 요청·한 문자열·한 스레드에서만 쓴다(상태를 가지므로 공유 금지).
 */
final class LineScan {
    private final String s;
    // 행 끝 캐시: [endFrom, end) 안에는 줄바꿈이 없고 end는 그 행의 끝(줄바꿈 위치 또는 문자열 길이)이다.
    private int endFrom = -1, end = -1;
    // 인용 추적: quotePos 직전까지 처리했을 때 현재 행에서 열린 인용 부호(없으면 0).
    private int quotePos = -1;
    private char open;
    // 다음 부호 캐시(부호별 슬롯): [from, scanned) 안에 그 부호가 없고, found>=0이면 그 위치가 scanned와 같다.
    // 감싼 인용 부호와 자리표시자 닫는 괄호 검색이 번갈아 와도 서로의 확인 구간을 지우지 않도록 부호마다 따로 둔다.
    private static final int SLOTS = 4;
    private final char[] nextChar = new char[SLOTS];
    private final int[] nextFrom = {-1, -1, -1, -1}, nextScanned = new int[SLOTS], nextFound = new int[SLOTS];
    private int victim;

    LineScan(String s) {
        this.s = s;
    }

    /** 조회 대상 문자열(같은 문자열에만 이 커서를 쓴다) */
    String text() {
        return s;
    }

    /** p가 속한 행의 끝(줄바꿈 위치 또는 문자열 길이). 같은 행의 반복 조회는 다시 훑지 않는다. */
    int lineEnd(int p, WorkLimit work) {
        if (endFrom >= 0 && p <= end) {
            if (p >= endFrom) return end;
            // 캐시 구간 앞쪽 조회: p부터 캐시 시작까지만 확인한다(그 사이 줄바꿈이 없으면 같은 행).
            int i = p;
            while (i < endFrom && !newline(s.charAt(i))) { work.spend(1); i++; }
            if (i == endFrom) { endFrom = p; return end; }
            return i;
        }
        int e = p;
        while (e < s.length() && !newline(s.charAt(e))) { work.spend(1); e++; }
        endFrom = p;
        end = e;
        return e;
    }

    /**
     * 키 시작 위치가 같은 행의 열린 인용 문자열 안에 있으면 그 인용 부호, 아니면 0(IndependentAudit.enclosingQuote와 같은 의미).
     * 인용된 키("password": …)의 여는 부호는 키 자신의 부호이므로 그 앞까지만 본다. 역슬래시로 이스케이프된 닫는 부호는 제외한다.
     */
    char enclosingQuote(int keyStart, WorkLimit work) {
        int k = keyStart;
        if (k > 0 && (s.charAt(k - 1) == '"' || s.charAt(k - 1) == '\'')) k--;
        if (quotePos < 0 || k < quotePos) {
            // 처음 조회이거나 뒤로 되돌아간 조회: 그 행의 시작부터 다시 추적한다.
            int ls = k;
            while (ls > 0 && !newline(s.charAt(ls - 1))) { work.spend(1); ls--; }
            quotePos = ls;
            open = 0;
        }
        for (int i = quotePos; i < k; i++) {
            work.spend(1);
            char c = s.charAt(i);
            // 행이 바뀌면 인용 상태는 새로 시작한다(같은 행 안에서만 인용을 추적).
            if (newline(c)) { open = 0; continue; }
            if (open == 0 && (c == '"' || c == '\'')) open = c;
            else if (c == open && SyntaxChars.at(s, i - 1) != '\\') open = 0;
        }
        quotePos = k;
        return open;
    }

    /**
     * [p, limit) 안에서 c의 첫 위치, 없으면 -1. 같은 부호를 앞으로 진행하며 찾을 때 이미 확인한 구간을 다시 훑지 않는다.
     * limit가 호출마다 달라도(행 끝·창 끝) 확인 구간 사실은 그대로 유효하다.
     */
    int next(char c, int p, int limit, WorkLimit work) {
        int k = slot(c);
        if (nextFrom[k] < 0 || p < nextFrom[k] || p > nextScanned[k]) {
            // 확인 구간 밖의 조회: 이 위치부터 새로 확인한다.
            nextFrom[k] = p;
            nextScanned[k] = p;
            nextFound[k] = -1;
        }
        if (nextFound[k] >= 0) return nextFound[k] < limit ? nextFound[k] : -1;
        int i = nextScanned[k];
        while (i < limit && s.charAt(i) != c) { work.spend(1); i++; }
        nextScanned[k] = i;
        if (i < limit) { nextFound[k] = i; return i; }
        return -1;
    }

    /**
     * p의 "${" 자리표시자를 닫는 '}' 위치. 같은 행·limit 앞·256자 창(p+258 미만) 안에서만 찾고 없으면 -1이다.
     * 탐지(FieldStructure·ValueBoundary)와 독립 감사가 같은 창 규칙을 쓴다. 연속된 "${"는 이미 확인한 구간을 다시 훑지 않는다.
     */
    int placeholderClose(int p, int limit, WorkLimit work) {
        int end = Math.min(Math.min(limit, lineEnd(p, work)), p + 258);
        return next('}', p + 2, end, work);
    }

    /** 부호의 캐시 슬롯. 새 부호는 순환으로 슬롯을 받는다(이전 사실은 버려도 결과는 같고 재확인 비용만 든다). */
    private int slot(char c) {
        for (int k = 0; k < SLOTS; k++) if (nextFrom[k] >= 0 && nextChar[k] == c) return k;
        int k = victim;
        victim = (victim + 1) % SLOTS;
        nextChar[k] = c;
        nextFrom[k] = -1;
        return k;
    }

    private static boolean newline(char c) {
        return c == '\r' || c == '\n';
    }
}
