package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/**
 * 복합 인코딩 컨테이너(S09): 원본 구간 하나를 정해진 인코딩 단계로 디코딩한 논리값, 논리 좌표와 원본 좌표의 대응(인코딩 단위 경계),
 * 보호 후 같은 표기 방식의 재인코딩을 제공한다.
 * <p>지원 단계는 기존 탐지 디코딩과 같다. JSON 문자열 escape는 최대 {@link #MAX_JSON_DEPTH}단계, 단일 단계 혼합 디코딩(URL 퍼센트·XML 참조·
 * 백슬래시 escape), 명시 payload 필드의 정규 Base64(UTF-8 텍스트)만 처리하며 무제한·재귀 일반 디코딩과 새 인코딩은 하지 않는다.
 * 디코딩할 수 없거나 짝 없는 대리 문자가 생기는 구간은 null로 알려 호출자가 안전 실패 계약을 적용하게 한다.</p>
 */
final class EncodedSpan {
    /** Candidate.encodingDepth: 단일 단계 혼합 디코딩(URL 퍼센트·XML 참조·백슬래시 escape) */
    static final int DECODED = -1;
    /** Candidate.encodingDepth: 명시 payload 필드의 정규 Base64(UTF-8 텍스트). 후보의 innerStart/innerEnd가 논리 구간이다. */
    static final int BASE64 = -2;
    /** JSON 문자열 escape 최대 단계(조각 3단계 + 조각 안 문자열 값 1단계) */
    static final int MAX_JSON_DEPTH = 4;

    private final int depth;
    private final String raw, logical;
    /** 단위 u의 원본 시작(상대 좌표)과 논리 시작. 길이는 단위 수+1이며 마지막 원소는 각 문자열 길이다. */
    private final int[] rawAt, logAt;
    /** 단일 단계 혼합 디코딩의 재인코딩 방식(XML 참조가 있으면 XML, 퍼센트가 있으면 URL, 그 밖은 백슬래시) */
    private final boolean xml, url;

    private EncodedSpan(int depth, String raw, String logical, int[] rawAt, int[] logAt, boolean xml, boolean url) {
        this.depth = depth; this.raw = raw; this.logical = logical; this.rawAt = rawAt; this.logAt = logAt; this.xml = xml; this.url = url;
    }

    /**
     * 원본 구간을 지정 단계로 디코딩한다.
     *
     * @param raw 원본 구간
     * @param depth 인코딩 단계(양수: JSON 문자열 escape 단계, {@link #DECODED}, {@link #BASE64})
     * @param work 요청 공통 작업량
     * @return 디코딩 결과. 단계가 0이거나 지원하지 않는 단계, 문법 오류, 짝 없는 대리 문자이면 null
     */
    static EncodedSpan of(String raw, int depth, WorkLimit work) {
        work.spend(raw.length() + 1L);
        if (depth > 0 && depth <= MAX_JSON_DEPTH) return json(raw, depth, work);
        if (depth == DECODED) return decoded(raw, work);
        if (depth == BASE64) return base64(raw, work);
        return null;
    }

    /** @return 디코딩한 논리값 */
    String logical() { return logical; }
    /** @return 인코딩 단계 */
    int depth() { return depth; }

    /** 원본 상대 시작 좌표를 그 좌표를 포함하는 인코딩 단위의 논리 시작으로 바꾼다(단위 중간이면 바깥쪽으로 넓힘). */
    int logicalStart(int rawOffset) {
        if (rawOffset <= 0) return 0;
        if (rawOffset >= raw.length()) return logical.length();
        return logAt[unit(rawOffset)];
    }

    /** 원본 상대 끝 좌표(제외)를 그 직전 문자를 포함하는 인코딩 단위의 논리 끝으로 바꾼다(단위 중간이면 바깥쪽으로 넓힘). */
    int logicalEnd(int rawOffset) {
        if (rawOffset >= raw.length()) return logical.length();
        if (rawOffset <= 0) return 0;
        return logAt[unit(rawOffset - 1) + 1];
    }

    /** 원본 상대 좌표 at을 포함하는 단위 번호(이진 탐색) */
    private int unit(int at) {
        int lo = 0, hi = rawAt.length - 2;
        while (lo < hi) { int mid = (lo + hi + 1) >>> 1; if (rawAt[mid] <= at) lo = mid; else hi = mid - 1; }
        return lo;
    }

    /**
     * 보호한 논리값을 같은 표기 방식으로 다시 쓴다. 길이가 같으면 바뀌지 않은 인코딩 단위의 원본 표기를 그대로 보존하고 바뀐 단위만 인코딩한다.
     *
     * @param after 보호한 논리값
     * @param work 요청 공통 작업량
     * @return 원본 좌표에 쓸 재인코딩 문자열. 같은 표기 방식으로 쓸 수 없으면 null
     */
    String encode(String after, WorkLimit work) {
        work.spend(after.length() + 1L);
        if (after.equals(logical)) return raw;
        if (malformed(after)) return null;
        if (depth == BASE64) return Base64.getEncoder().encodeToString(after.getBytes(StandardCharsets.UTF_8));
        if (after.length() != logical.length()) return chars(after);
        StringBuilder out = new StringBuilder(raw.length() + 8);
        for (int u = 0; u + 1 < rawAt.length; u++) {
            work.spend(1);
            int ls = logAt[u], le = logAt[u + 1];
            // 바뀌지 않은 단위(0글자 연속 행 포함)는 원본 표기를 그대로 두어 정상 데이터의 표기를 보존한다.
            if (after.regionMatches(ls, logical, ls, le - ls)) out.append(raw, rawAt[u], rawAt[u + 1]);
            else { String encoded = chars(after.substring(ls, le)); if (encoded == null) return null; out.append(encoded); }
        }
        return out.toString();
    }

    /** 논리 시작 좌표 li를 그 문자를 만든 인코딩 단위의 원본 상대 시작으로 바꾼다. */
    int rawStart(int li) {
        if (li >= logical.length()) return raw.length();
        if (li <= 0) return 0;
        return rawAt[logicalUnit(li)];
    }

    /** 논리 끝 좌표(제외)를 마지막 문자를 만든 인코딩 단위의 원본 상대 끝으로 바꾼다. */
    int rawEnd(int le) {
        if (le <= 0) return 0;
        if (le >= logical.length()) return raw.length();
        return rawAt[logicalUnit(le - 1) + 1];
    }

    /** 논리 문자 li를 만든 단위 번호(logAt[u] <= li인 가장 큰 u, 이진 탐색) */
    private int logicalUnit(int li) {
        int lo = 0, hi = logAt.length - 2;
        while (lo < hi) { int mid = (lo + hi + 1) >>> 1; if (logAt[mid] <= li) lo = mid; else hi = mid - 1; }
        return lo;
    }

    /** 원본 단위의 논리 문자가 모두 제거(가림)되었으면 원본 단위 전체를 제거 표시한다. */
    void removedUnits(java.util.BitSet logicalRemoved, java.util.BitSet rawRemoved, int base, WorkLimit work) {
        for (int u = 0; u + 1 < rawAt.length; u++) {
            work.spend(1);
            int ls = logAt[u], le = logAt[u + 1];
            if (le > ls && logicalRemoved.nextClearBit(ls) >= le) rawRemoved.set(base + rawAt[u], base + rawAt[u + 1]);
        }
    }

    /** 후보의 논리값(인코딩 후보는 디코딩 값, Base64 후보는 내부 구간). 디코딩할 수 없으면 원문 구간을 그대로 쓴다. */
    static String value(String text, Candidate c, WorkLimit work) {
        String sub = text.substring(c.start, c.end);
        if (c.encodingDepth == 0) return sub;
        EncodedSpan span = of(sub, c.encodingDepth, work);
        if (span == null) return sub;
        if (c.encodingDepth != BASE64) return span.logical;
        if (c.innerStart < 0 || c.innerEnd > span.logical.length()) return sub;
        String inner = span.logical.substring(c.innerStart, c.innerEnd);
        // payload 안에서 다시 인코딩된 값은 그 단계까지 디코딩한 값으로 판정한다.
        EncodedSpan nested = c.innerDepth == 0 ? null : of(inner, c.innerDepth, work);
        return nested == null ? inner : nested.logical;
    }

    /**
     * 컨테이너 단계 container 안에서 단계 depth 후보의 남은 단계. 0 후보·같은 단계는 0(논리값으로 재해석), 더 깊은 JSON 단계는 차이,
     * JSON 컨테이너 안의 단일 단계 혼합 디코딩은 {@link #DECODED}로 남는다.
     */
    static int relative(int depth, int container) {
        if (depth == 0 || depth == container) return 0;
        if (container > 0 && depth > container) return depth - container;
        if (container > 0 && depth == DECODED) return DECODED;
        return 0;
    }

    /** 논리 문자들을 컨테이너 표기 방식으로 인코딩한다. 같은 방식으로 되돌릴 수 없는 문자열이면 null. */
    private String chars(String value) {
        if (depth > 0) return EncodedView.encodeJsonValue(value, depth);
        if (xml) return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&apos;");
        StringBuilder b = new StringBuilder(value.length() + 8);
        if (url) {
            for (byte x : value.getBytes(StandardCharsets.UTF_8)) {
                int c = x & 0xff;
                // 비예약 문자와 가림 문자(*)만 그대로 두고 나머지는 UTF-8 %XX로 쓴다.
                if (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || "-._~*".indexOf(c) >= 0) b.append((char) c);
                else b.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16))).append(Character.toUpperCase(Character.forDigit(c & 15, 16)));
            }
            return b.toString();
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                default:
                    if (c < 0x20) b.append(String.format(java.util.Locale.ROOT, "\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.toString();
    }

    /** JSON 문자열 escape depth단계: 단계마다 단위의 원본 범위를 합성해 최종 논리 문자별 원본 범위를 만든다. */
    private static EncodedSpan json(String raw, int depth, WorkLimit work) {
        String cur = raw;
        int n = raw.length();
        int[] cs = new int[n], ce = new int[n];
        for (int i = 0; i < n; i++) { cs[i] = i; ce[i] = i + 1; }
        for (int layer = 0; layer < depth; layer++) {
            StringBuilder out = new StringBuilder(cur.length());
            int[] ts = new int[cur.length()], te = new int[cur.length()];
            int k = 0;
            for (int i = 0; i < cur.length();) {
                work.spend(1);
                char c = cur.charAt(i);
                int used = 1;
                char d;
                // JSON 문자열 안에서 따옴표·제어 문자는 그대로 올 수 없다(문법 오류는 디코딩 불가).
                if (c == '"' || c < 0x20) return null;
                if (c != '\\') d = c;
                else {
                    if (i + 1 >= cur.length()) return null;
                    char e = cur.charAt(i + 1);
                    used = 2;
                    switch (e) {
                        case '"': d = '"'; break;
                        case '\\': d = '\\'; break;
                        case '/': d = '/'; break;
                        case 'b': d = '\b'; break;
                        case 'f': d = '\f'; break;
                        case 'n': d = '\n'; break;
                        case 'r': d = '\r'; break;
                        case 't': d = '\t'; break;
                        case 'u': {
                            int v = hex(cur, i + 2, 4);
                            if (v < 0) return null;
                            d = (char) v; used = 6; break;
                        }
                        default: return null;
                    }
                }
                out.append(d);
                ts[k] = cs[i]; te[k] = ce[i + used - 1]; k++;
                i += used;
            }
            cur = out.toString(); cs = Arrays.copyOf(ts, k); ce = Arrays.copyOf(te, k);
        }
        if (malformed(cur)) return null;
        int units = cur.length();
        int[] rawAt = new int[units + 1], logAt = new int[units + 1];
        for (int u = 0; u < units; u++) { rawAt[u] = cs[u]; logAt[u] = u; }
        rawAt[units] = raw.length(); logAt[units] = units;
        // 단위는 원본을 빈틈 없이 나눈다(앞 단위 끝 = 다음 단위 시작).
        if (units > 0 && rawAt[0] != 0) return null;
        return new EncodedSpan(depth, raw, cur, rawAt, logAt, false, false);
    }

    /** 단일 단계 혼합 디코딩: 탐지 뷰의 디코딩 단위에 구조 문자 escape(\" \\ \/ 및 그 \\u 표기)를 더해 재인코딩과 대칭이 되게 한다. */
    private static EncodedSpan decoded(String raw, WorkLimit work) {
        int n = raw.length();
        StringBuilder out = new StringBuilder(n);
        int[] rawAt = new int[n + 1], logAt = new int[n + 1];
        int units = 0;
        boolean xml = false, url = false;
        int[] used = new int[1];
        for (int i = 0; i < n;) {
            work.spend(1);
            String d = structural(raw, i, used);
            if (d == null) d = EncodedView.decodeAt(raw, i, used);
            rawAt[units] = i; logAt[units] = out.length(); units++;
            if (d == null) { out.append(raw.charAt(i)); i++; continue; }
            xml |= raw.charAt(i) == '&';
            url |= raw.charAt(i) == '%';
            out.append(d);
            i += used[0];
        }
        rawAt[units] = n; logAt[units] = out.length();
        String logical = out.toString();
        if (malformed(logical)) return null;
        return new EncodedSpan(DECODED, raw, logical, Arrays.copyOf(rawAt, units + 1), Arrays.copyOf(logAt, units + 1), xml, url && !xml);
    }

    /** 백슬래시 구조 문자 escape(\" \\ \/ \\u0022 \\u005c) 하나. 해당하지 않으면 null. */
    private static String structural(String s, int i, int[] used) {
        if (s.charAt(i) != '\\' || i + 1 >= s.length()) return null;
        char e = s.charAt(i + 1);
        if (e == '"' || e == '\\' || e == '/') { used[0] = 2; return String.valueOf(e); }
        if (e == 'u') {
            int v = hex(s, i + 2, 4);
            if (v == '"' || v == '\\') { used[0] = 6; return String.valueOf((char) v); }
        }
        return null;
    }

    /** 정규 Base64(패딩·정규 표기 일치)이며 UTF-8 텍스트인 경우만 논리값으로 연다. */
    private static EncodedSpan base64(String raw, WorkLimit work) {
        byte[] bytes;
        try { bytes = Base64.getDecoder().decode(raw); } catch (IllegalArgumentException e) { return null; }
        try {
            if (!Base64.getEncoder().encodeToString(bytes).equals(raw)) return null;
            String text;
            try {
                text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            } catch (CharacterCodingException e) {
                return null;
            }
            work.spend(text.length());
            return new EncodedSpan(BASE64, raw, text, new int[] {0, raw.length()}, new int[] {0, text.length()}, false, false);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /** 짝이 없는 UTF-16 대리 문자가 있는지(논리값·보호값으로 쓸 수 없는 문자열) */
    static boolean malformed(String v) {
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (Character.isHighSurrogate(c)) { if (i + 1 < v.length() && Character.isLowSurrogate(v.charAt(i + 1))) { i++; continue; } return true; }
            if (Character.isLowSurrogate(c)) return true;
        }
        return false;
    }

    private static int hex(String s, int at, int len) {
        if (at + len > s.length()) return -1;
        int v = 0;
        for (int i = at; i < at + len; i++) { int d = Character.digit(s.charAt(i), 16); if (d < 0) return -1; v = v * 16 + d; }
        return v;
    }
}
