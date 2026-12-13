package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;


/** 원본 HTTP 요청선의 구조적 경계. 탐지기와 독립 감사가 공유하는 객관적 사실만 제공한다. */
final class HttpRequestFacts {
    private HttpRequestFacts() {}
    /** HTTP 요청 줄의 origin-form 대상은 파일 경로가 아니다. 메서드 및 버전 경계를 함께 확인한다. */
    static boolean httpRequestTarget(String s, int a) {
        return httpRequestTargetEnd(s, a, null) >= 0;
    }

    /**
     * 위치가 원문 HTTP 요청 대상 안인지. 요청 대상의 query 구성요소는 원문 구조(&·공백)로 경계를 정하므로,
     * 전체 디코딩 뷰에서 생긴 경계(%20→공백, %26→&)로 다시 판정하지 않는다.
     */
    static boolean insideRequestTarget(String s, int at, WorkLimit budget) {
        return insideTarget(s, at, budget, false);
    }

    /** 출력 시에는 버전을 생략한 요청과 절대 URL의 명확한 질의 값도 구조 문자를 이스케이프한다. */
    static boolean needsUrlEscaping(String s, int at, WorkLimit budget) {
        return insideTarget(s, at, budget, true);
    }

    private static boolean insideTarget(String s, int at, WorkLimit budget, boolean editing) {
        if (at < 0 || at >= s.length()) { return false; }
        int start = at;
        while (start > 0 && at - start <= 8192 && !SyntaxChars.space(s.charAt(start - 1)) && s.charAt(start - 1) != '"' && s.charAt(start - 1) != '\'') {
            if (budget != null) { budget.spend(1); }
            start--;
        }
        int end = httpRequestTargetEnd(s, start, budget);
        // 탐지 및 감사는 기존 HTTP 요청선 경계를 그대로 사용한다.
        if (end > at || !editing) { return end > at; }
        if (at - start > 8192 || !(s.charAt(start) == '/' || s.regionMatches(true, start, "http://", 0, 7)
                || s.regionMatches(true, start, "https://", 0, 8))) { return false; }
        boolean query = false, value = false;
        for (int i = start; i < at; i++) {
            budget.spend(1);
            char c = s.charAt(i);
            if (c == '#') { return false; }
            if (c == '?') { query = true; }
            if (c == '&') { value = false; }
            if (query && c == '=') { value = true; }
        }
        return value;
    }
    /** 키의 ASCII 퍼센트 인코딩(%XX)과 유니코드 이스케이프(역슬래시 u + 16진 4자리)를 해제한다(역할 판정 전용, 값은 원문 그대로 둔다). */
    static String decodeKey(String key) {
        if (key.indexOf('%') < 0 && key.indexOf('\\') < 0) { return key; }
        StringBuilder b = new StringBuilder(key.length());
        for (int i = 0; i < key.length(); i++) {
            char c = key.charAt(i);
            int hi = i + 2 < key.length() ? Character.digit(key.charAt(i + 1), 16) : -1, lo = hi >= 0 ? Character.digit(key.charAt(i + 2), 16) : -1;
            if (c == '%' && hi >= 0 && lo >= 0 && hi < 8) { b.append((char) (hi * 16 + lo)); i += 2; continue; }
            // 키 안의 ASCII 유니코드 이스케이프(password)도 역할 판정용으로 푼다.
            if (c == '\\' && i + 5 < key.length() && key.charAt(i + 1) == 'u') {
                int cp = 0; boolean hex = true;
                for (int k = i + 2; k < i + 6; k++) { int d = Character.digit(key.charAt(k), 16); if (d < 0) { hex = false; break; } cp = cp * 16 + d; }
                if (hex && cp < 128) { b.append((char) cp); i += 5; continue; }
            }
            b.append(c);
        }
        return b.toString();
    }

    static int httpRequestTargetEnd(String s, int a, WorkLimit budget) {
        if (a < 0 || a >= s.length() || s.charAt(a) != '/') { return -1; }
        int m = a - 1;
        if (m < 0 || s.charAt(m) != ' ') { return -1; }
        int end = m;
        while (m > 0 && SyntaxChars.upper(s.charAt(m - 1)) && end - m < 16) { m--; }
        if (m == end || (m > 0 && !SyntaxChars.space(s.charAt(m - 1)) && s.charAt(m - 1) != '"' && s.charAt(m - 1) != '\'')) { return -1; }
        String method = s.substring(m, end);
        if (!(method.equals("GET") || method.equals("POST") || method.equals("HEAD") || method.equals("PUT")
                || method.equals("PATCH") || method.equals("DELETE") || method.equals("OPTIONS") || method.equals("TRACE")
                || method.equals("CONNECT"))) { return -1; }
        int e = a;
        while (e < s.length() && e - a < 8192 && !SyntaxChars.space(s.charAt(e)) && s.charAt(e) != '"') { e++; }
        if (budget != null && !budget.charge(e - a + 1L)) { return -1; }
        if (!s.startsWith(" HTTP/", e)) { return -1; }
        int version = e + 6;
        if (!SyntaxChars.digit(SyntaxChars.at(s, version))) { return -1; }
        version++;
        if (SyntaxChars.at(s, version) == '.') {
            if (!SyntaxChars.digit(SyntaxChars.at(s, ++version))) { return -1; }
            version++;
        }
        char after = SyntaxChars.at(s, version);
        return after == 0 || after == '"' || after == '\'' || SyntaxChars.space(after) ? e : -1;
    }

    /** 원문 요청 대상 안의 query component 종료 위치. 디코딩 후 생긴 공백·따옴표를 구조로 사용하지 않는다. */
    static int requestComponentEnd(String s, int position, int value, WorkLimit budget) {
        int start = position;
        boolean query = false;
        while (start > 0 && position - start <= 8192 && !SyntaxChars.space(s.charAt(start - 1))
                && s.charAt(start - 1) != '"' && s.charAt(start - 1) != '\'') {
            query |= s.charAt(start - 1) == '?';
            start--;
        }
        if (!query || s.charAt(start) != '/') { return -1; }
        int targetEnd = httpRequestTargetEnd(s, start, budget);
        if (targetEnd < 0 || value > targetEnd || !budget.charge(position - start + 1L)) { return -1; }
        int end = value;
        while (end < targetEnd && s.charAt(end) != '&') { end++; }
        return budget.charge(end - value + 1L) ? end : -1;
    }

}
