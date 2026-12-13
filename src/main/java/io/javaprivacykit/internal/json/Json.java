package io.javaprivacykit.internal.json;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Iterator;
import java.util.Map;

/**
 * 외부 라이브러리 없는 최소 JSON 작성기(CLI-06 JSON 출력, 이후 보고서 공용). 내부 구현이며 공개 API가 아니다.
 * 지원 값: Map(키 문자열, 입력 순서 유지), Iterable, String, Number, Boolean, Enum, null.
 * 문자열은 RFC 8259 규칙으로 이스케이프하고 U+2028/U+2029도 이스케이프해 스크립트 삽입 위험을 줄인다.
 */
public final class Json {

    private Json() {
    }

    /**
     * 값을 JSON 문자열로 쓴다.
     *
     * @param value 값
     * @return JSON 문자열
     * @throws IllegalArgumentException 지원하지 않는 값 타입(실수로 객체 toString이 출력되지 않게 막음)
     */
    public static String write(Object value) {
        StringBuilder b = new StringBuilder();
        write(b, value, 0);
        return b.toString();
    }

    private static void write(StringBuilder b, Object v, int depth) {
        if (depth > 64) {
            throw new IllegalArgumentException("JSON nesting too deep"); // 순환·과도한 중첩 방지
        }
        if (v == null) {
            b.append("null");
        } else if (v instanceof String) {
            quote(b, (String) v);
        } else if (v instanceof Boolean || v instanceof Integer || v instanceof Long
                || v.getClass() == BigInteger.class || v.getClass() == BigDecimal.class) {
            b.append(v.toString());
        } else if (v instanceof Enum) {
            quote(b, ((Enum<?>) v).name());
        } else if (v instanceof Map) {
            b.append('{');
            Iterator<? extends Map.Entry<?, ?>> it = ((Map<?, ?>) v).entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<?, ?> e = it.next();
                quote(b, String.valueOf(e.getKey()));
                b.append(':');
                write(b, e.getValue(), depth + 1);
                if (it.hasNext()) {
                    b.append(',');
                }
            }
            b.append('}');
        } else if (v instanceof Iterable) {
            b.append('[');
            Iterator<?> it = ((Iterable<?>) v).iterator();
            while (it.hasNext()) {
                write(b, it.next(), depth + 1);
                if (it.hasNext()) {
                    b.append(',');
                }
            }
            b.append(']');
        } else {
            // 의도하지 않은 객체(원문을 담을 수 있는 toString)가 출력되지 않도록 명시 거부
            throw new IllegalArgumentException("unsupported JSON value type: " + v.getClass().getName());
        }
    }

    /** RFC 8259 문자열 이스케이프 */
    static void quote(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                default:
                    if (c < 0x20 || c == '\u2028' || c == '\u2029') {
                        // 제어문자와 줄 구분자는 \\uXXXX로 표기
                        b.append(String.format(java.util.Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        b.append('"');
    }

    // ---------------- 최소 파서(감사 로그 검증 등 내부용) ----------------

    /**
     * JSON 텍스트를 읽는다: 객체는 LinkedHashMap, 배열은 ArrayList, 수는 정확한 10진 표현으로 유지한다.
     * 깊이 64·길이 16M 제한. 오류 메시지에 입력 원문을 넣지 않는다.
     *
     * @throws IllegalArgumentException 문법 오류(위치만 포함)
     */
    public static Object parse(String s) {
        if (s.length() > 16 * 1024 * 1024) {
            throw new IllegalArgumentException("JSON too large");
        }
        int[] pos = {0};
        Object v = value(s, pos, 0);
        skip(s, pos);
        if (pos[0] != s.length()) {
            throw new IllegalArgumentException("trailing data at " + pos[0]);
        }
        return v;
    }

    private static void skip(String s, int[] p) {
        while (p[0] < s.length() && " \t\r\n".indexOf(s.charAt(p[0])) >= 0) {
            p[0]++;
        }
    }

    private static Object value(String s, int[] p, int depth) {
        if (depth > 64) {
            throw new IllegalArgumentException("JSON nesting too deep");
        }
        skip(s, p);
        if (p[0] >= s.length()) {
            throw new IllegalArgumentException("unexpected end");
        }
        char c = s.charAt(p[0]);
        if (c == '{') {
            p[0]++;
            java.util.Map<String, Object> m = new java.util.LinkedHashMap<String, Object>();
            skip(s, p);
            if (p[0] < s.length() && s.charAt(p[0]) == '}') {
                p[0]++;
                return m;
            }
            while (true) {
                skip(s, p);
                if (p[0] >= s.length() || s.charAt(p[0]) != '"') {
                    throw new IllegalArgumentException("expected key at " + p[0]);
                }
                String k = string(s, p);
                skip(s, p);
                expect(s, p, ':');
                if (m.containsKey(k)) {
                    throw new IllegalArgumentException("duplicate key at " + p[0]);
                }
                m.put(k, value(s, p, depth + 1));
                skip(s, p);
                if (p[0] < s.length() && s.charAt(p[0]) == ',') {
                    p[0]++;
                    continue;
                }
                expect(s, p, '}');
                return m;
            }
        }
        if (c == '[') {
            p[0]++;
            java.util.List<Object> l = new java.util.ArrayList<Object>();
            skip(s, p);
            if (p[0] < s.length() && s.charAt(p[0]) == ']') {
                p[0]++;
                return l;
            }
            while (true) {
                l.add(value(s, p, depth + 1));
                skip(s, p);
                if (p[0] < s.length() && s.charAt(p[0]) == ',') {
                    p[0]++;
                    continue;
                }
                expect(s, p, ']');
                return l;
            }
        }
        if (c == '"') {
            return string(s, p);
        }
        if (s.startsWith("true", p[0])) {
            p[0] += 4;
            return Boolean.TRUE;
        }
        if (s.startsWith("false", p[0])) {
            p[0] += 5;
            return Boolean.FALSE;
        }
        if (s.startsWith("null", p[0])) {
            p[0] += 4;
            return null;
        }
        int st = p[0];
        while (p[0] < s.length() && "+-0123456789.eE".indexOf(s.charAt(p[0])) >= 0) {
            p[0]++;
        }
        String num = s.substring(st, p[0]);
        try {
            if (num.length() > 1024) {
                throw new IllegalArgumentException("JSON number exceeds limit");
            }
            if (num.matches("-?(0|[1-9][0-9]*)")) {
                try {
                    return Long.valueOf(num);
                } catch (NumberFormatException e) {
                    return new BigInteger(num);
                }
            }
            if (num.matches("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?")) {
                return new BigDecimal(num);
            }
        } catch (NumberFormatException e) {
            // 아래에서 위치 오류로 보고
        }
        throw new IllegalArgumentException("invalid value at " + st);
    }

    private static void expect(String s, int[] p, char c) {
        if (p[0] >= s.length() || s.charAt(p[0]) != c) {
            throw new IllegalArgumentException("expected '" + c + "' at " + p[0]);
        }
        p[0]++;
    }

    private static String string(String s, int[] p) {
        p[0]++; // 여는 따옴표
        StringBuilder b = new StringBuilder();
        while (p[0] < s.length()) {
            char c = s.charAt(p[0]++);
            if (c == '"') {
                return b.toString();
            }
            if (c < 0x20) {
                throw new IllegalArgumentException("control character in string at " + (p[0] - 1));
            }
            if (c != '\\') {
                b.append(c);
                continue;
            }
            if (p[0] >= s.length()) {
                break;
            }
            char e = s.charAt(p[0]++);
            switch (e) {
                case '"': b.append('"'); break;
                case '\\': b.append('\\'); break;
                case '/': b.append('/'); break;
                case 'b': b.append('\b'); break;
                case 'f': b.append('\f'); break;
                case 'n': b.append('\n'); break;
                case 'r': b.append('\r'); break;
                case 't': b.append('\t'); break;
                case 'u':
                    if (p[0] + 4 > s.length()) {
                        throw new IllegalArgumentException("bad escape at " + p[0]);
                    }
                    try {
                        b.append((char) Integer.parseInt(s.substring(p[0], p[0] + 4), 16));
                    } catch (NumberFormatException ex) {
                        throw new IllegalArgumentException("bad escape at " + p[0]);
                    }
                    p[0] += 4;
                    break;
                default:
                    throw new IllegalArgumentException("bad escape at " + (p[0] - 1));
            }
        }
        throw new IllegalArgumentException("unterminated string");
    }
}
