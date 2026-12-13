package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * 표기가 바뀐 값의 디코딩 뷰(C08, DET-05 제한 인코딩). 원문을 바꾸지 않고 탐지용 디코딩 문자열과 원본 좌표 매핑을 만든다.
 *
 * <p>해석하는 표기(재귀 디코딩 없음, 한 단계만):</p>
 * <ul>
 *   <li>백슬래시 escape: {@code \\uXXXX}, {@code \\n \\t \\r \\b \\f}, 줄 끝 백슬래시 연속 행(다음 줄 앞 공백 포함 제거).
 *       구조를 이루는 {@code \\"}·{@code \\\\}·{@code \\/}와 {@code "}·{@code \\}로 풀리는 {@code \\u}는 그대로 둔다.</li>
 *   <li>URL 퍼센트 인코딩 {@code %XX}(UTF-8 바이트 열 단위, 잘못된 열은 그대로)</li>
 *   <li>XML 숫자 참조 {@code &#NN;}·{@code &#xHH;}와 기본 엔티티(amp, lt, gt, quot, apos)</li>
 * </ul>
 * <p>인코딩 후보가 없으면 뷰를 만들지 않는다(빠른 경로). 보호 단계는 {@link EncodedSpan}이 같은 단위 규칙으로 원본 구간을
 * 논리값으로 열고, 논리 좌표에서 합성한 보호값을 같은 표기 방식으로 다시 쓴다(S09).</p>
 */
public final class EncodedView {

    /** 디코딩 후보에서 유래한 탐지 근거(보호 단계가 원본 구간을 디코딩해 편집하는 표시) */
    public static final String EVIDENCE = "DECODED";

    private final String text;
    private final int[] start;
    private final int[] end;

    private EncodedView(String text, int[] start, int[] end) {
        this.text = text;
        this.start = start;
        this.end = end;
    }

    /**
     * 디코딩 뷰를 만든다.
     *
     * @param in 원문
     * @return 인코딩된 표기가 실제로 있으면 뷰, 없으면 null
     */
    public static EncodedView of(CharSequence in) {
        if (!candidate(in)) {
            return null;
        }
        String s = in.toString();
        int n = s.length();
        StringBuilder b = new StringBuilder(n);
        int[] st = new int[n];
        int[] en = new int[n];
        int k = 0;
        boolean changed = false;
        int i = 0;
        int[] used = new int[1];
        while (i < n) {
            String d = decodeAt(s, i, used);
            if (d == null) {
                st[k] = i;
                en[k] = i + 1;
                b.append(s.charAt(i));
                k++;
                i++;
                continue;
            }
            changed = true;
            for (int j = 0; j < d.length(); j++) {
                if (k >= st.length) {
                    st = java.util.Arrays.copyOf(st, st.length * 2 + 1);
                    en = java.util.Arrays.copyOf(en, en.length * 2 + 1);
                }
                st[k] = i;
                en[k] = i + used[0];
                b.append(d.charAt(j));
                k++;
            }
            i += used[0];
        }
        return changed ? new EncodedView(b.toString(), java.util.Arrays.copyOf(st, k), java.util.Arrays.copyOf(en, k))
                : null;
    }

    /** A bounded escaped JSON fragment; coordinates always refer to the original request. */
    static final class JsonFragment {
        final EncodedView view;
        final int layers;
        JsonFragment(EncodedView view, int layers) { this.view = view; this.layers = layers; }
    }

    static final String JSON_DEPTH = "JSON_ESCAPE_DEPTH_";
    public static final String JSON_NUMBER = "ENCODED_JSON_NUMBER";
    public static final String JSON_UNSAFE_BOUNDARY = "ENCODED_JSON_UNSAFE_BOUNDARY";
    public static final String SQL_LITERAL = "SQL_STRING_LITERAL";
    private static final int MAX_JSON_LAYERS = 3;

    /** Only open an escaped object/array at an actual escaped quotation boundary. */
    static java.util.List<JsonFragment> jsonFragments(String raw, WorkLimit budget) {
        if (raw.indexOf('\\') < 0 || raw.indexOf('{') < 0 && raw.indexOf('[') < 0
                && raw.indexOf("u007b") < 0 && raw.indexOf("u007B") < 0 && raw.indexOf("u005b") < 0 && raw.indexOf("u005B") < 0) return java.util.Collections.emptyList();
        java.util.List<JsonFragment> result = new java.util.ArrayList<JsonFragment>();
        collectJson(raw, null, 0, budget, result);
        return result;
    }

    private static void collectJson(String raw, EncodedView parent, int depth, WorkLimit budget,
                                    java.util.List<JsonFragment> result) {
        for (int i = 0; i < raw.length() && !budget.exceeded(); i++) {
            if (!budget.charge(1)) return;
            int a = i + 1;
            int braceLayers = 0;
            boolean array=raw.charAt(i)=='[';
            if (raw.charAt(i) != '{' && !array) {
                if (raw.charAt(i) != '\\' || i > 0 && raw.charAt(i-1) == '\\') continue;
                int q = i;
                while (q < raw.length() && raw.charAt(q) == '\\' && q - i < 16) q++;
                array=raw.regionMatches(true,q,"u005b",0,5);
                if (!array&&!raw.regionMatches(true,q,"u007b",0,5)) continue;
                int count=q-i; braceLayers=1;
                while(count>1){count/=2;braceLayers++;}
                a=q+5;
            }
            // Skip whitespace represented literally or through the same escaping layers.
            while (a < raw.length()) {
                char c = raw.charAt(a);
                if (c == ' ' || c == '\t' || array&&(c=='{'||c=='[')) {
                    if (!budget.charge(1)) return;
                    a++;
                    continue;
                }
                if (c != '\\') break;
                int w = a;
                while (w < raw.length() && raw.charAt(w) == '\\' && w - a < 16) w++;
                int end = w;
                char next = SyntaxChars.at(raw,w);
                if (next == 't' || next == 'n' || next == 'r') end++;
                else if (raw.regionMatches(true,w,"u0020",0,5)
                        || raw.regionMatches(true,w,"u0009",0,5)
                        || raw.regionMatches(true,w,"u000a",0,5)
                        || raw.regionMatches(true,w,"u000d",0,5)) end += 5;
                else break;
                if (!budget.charge(end - a)) return;
                a = end;
            }
            if (a >= raw.length() || raw.charAt(a) != '\\') continue;
            int q = a;
            while (q < raw.length() && raw.charAt(q) == '\\' && q - a < 16) q++;
            if (!(SyntaxChars.at(raw, q) == '"' || raw.startsWith("u0022", q))) continue;
            int layers = 1, slashes = q - a;
            while (slashes > 1) { slashes /= 2; layers++; }
            layers = Math.max(layers,braceLayers);
            if (depth + layers > MAX_JSON_LAYERS) {
                budget.cutAt(parent == null ? i : parent.originalStart(i), "ENCODED_JSON_DEPTH_LIMIT");
                return;
            }
            EncodedView bounded = readObject(raw,i,parent,layers,budget);
            if (bounded == null) {
                if(!budget.exceeded()) budget.cutAt(parent == null ? i : parent.originalStart(i), "ENCODED_JSON_INCOMPLETE");
                return;
            }
            int close=bounded.text.length();
            int consumed=bounded.originalEnd(close);
            // Syntax validation before an encoded region becomes authoritative for candidate boundaries.
            // Duplicate keys and invalid escaped documents are not silently accepted as complete.
            if (!budget.charge(close * 2L)) return;
            try { io.javaprivacykit.internal.json.Json.parse(bounded.text); }
            catch (IllegalArgumentException invalid) {
                budget.cutAt(parent == null ? i : parent.originalStart(i), "ENCODED_JSON_INCOMPLETE");
                return;
            }
            result.add(new JsonFragment(bounded, depth + layers));
            collectJson(bounded.text, bounded, depth + layers, budget, result);
            if (parent == null) i = consumed - 1;
            else while (i + 1 < raw.length() && parent.originalStart(i + 1) < consumed) i++;
        }
    }

    /** 제한된 순차 디코더. 객체 끝까지 필요한 문자만 읽어 여러 조각이 있는 긴 로그의 반복 suffix 복사를 방지한다. */
    private abstract static class JsonReader {
        int start,end;
        final WorkLimit budget;
        JsonReader(WorkLimit budget){this.budget=budget;}
        abstract int read();
    }
    private static final class RawReader extends JsonReader {
        final String raw; final EncodedView parent; int i;
        RawReader(String raw,int offset,EncodedView parent,WorkLimit budget){super(budget);this.raw=raw;this.i=offset;this.parent=parent;}
        int read(){
            if(i>=raw.length()||raw.charAt(i)=='\r'||raw.charAt(i)=='\n'||!budget.charge(1))return -1;
            start=parent==null?i:parent.originalStart(i);
            int c=raw.charAt(i++);
            end=parent==null?i:parent.originalEnd(i);
            return c;
        }
    }
    private static final class LayerReader extends JsonReader {
        final JsonReader source;
        LayerReader(JsonReader source,WorkLimit budget){super(budget);this.source=source;}
        int read(){
            int c=source.read();
            if(c<0||!budget.charge(1))return -1;
            start=source.start;end=source.end;
            if(c!='\\')return c;
            int e=source.read();
            if(e<0)return -1;
            end=source.end;
            switch(e){
                case '"':case '\\':case '/':return e;
                case 'n':return '\n';case 'r':return '\r';case 't':return '\t';case 'b':return '\b';case 'f':return '\f';
                case 'u':
                    int h=0;
                    for(int i=0;i<4;i++){
                        int d=source.read();
                        if(d<0)return -1;
                        int digit=Character.digit((char)d,16);
                        if(digit<0)return -1;
                        h=h*16+digit;end=source.end;
                    }
                    return h;
                default:return -1;
            }
        }
    }
    private static EncodedView readObject(String raw,int offset,EncodedView parent,int layers,WorkLimit budget){
        JsonReader reader=new RawReader(raw,offset,parent,budget);
        for(int l=0;l<layers;l++)reader=new LayerReader(reader,budget);
        int[] st=new int[64],en=new int[64];
        StringBuilder b=new StringBuilder(64);
        char[] stack=new char[64];int n=0;boolean quoted=false,escape=false;
        for(int c;(c=reader.read())>=0;){
            if(!budget.charge(1))return null;
            int k=b.length();
            if(k==st.length){
                st=java.util.Arrays.copyOf(st,st.length*2);en=java.util.Arrays.copyOf(en,en.length*2);
            }
            st[k]=reader.start;en[k]=reader.end;b.append((char)c);
            if(k==0&&c!='{'&&c!='[')return null;
            if(quoted){
                if(escape)escape=false;
                else if(c=='\\')escape=true;
                else if(c=='"')quoted=false;
                continue;
            }
            if(c=='"'){quoted=true;continue;}
            if(c=='{'||c=='['){if(n==stack.length)return null;stack[n++]=(char)c;}
            else if(c=='}'||c==']'){
                if(n==0||stack[--n]!=(c=='}'?'{':'['))return null;
                if(n==0)return new EncodedView(b.toString(),java.util.Arrays.copyOf(st,b.length()),java.util.Arrays.copyOf(en,b.length()));
            }
        }
        return null;
    }

    /** JSON 문자열 범위 색인. 키와 값의 내용 범위 모두 같은 이스케이프 경계를 갖는다. */
    java.util.List<int[]> jsonStrings(WorkLimit budget) {
        java.util.List<int[]> ranges=new java.util.ArrayList<int[]>();
        for(int i=0;i<text.length();i++) {
            if(!budget.charge(1))break;
            if(text.charAt(i)!='"')continue;
            int a=++i;
            while(i<text.length()&&text.charAt(i)!='"') {
                if(!budget.charge(1))return ranges;
                if(text.charAt(i)=='\\')i++;
                i++;
            }
            if(i<text.length())ranges.add(new int[]{a,i});
        }
        return ranges;
    }
    static boolean withinString(java.util.List<int[]> ranges,int a,int b) {
        int lo=0,hi=ranges.size();
        while(lo<hi){int mid=(lo+hi)>>>1;if(ranges.get(mid)[1]<b)lo=mid+1;else hi=mid;}
        return lo<ranges.size()&&ranges.get(lo)[0]<=a&&ranges.get(lo)[1]>=b;
    }

    static boolean numericScalar(String text,int a,int b,WorkLimit budget){
        int left=a-1,right=b;
        while(left>=0&&SyntaxChars.space(text.charAt(left))){if(!budget.charge(1))return false;left--;}
        while(right<text.length()&&SyntaxChars.space(text.charAt(right))){if(!budget.charge(1))return false;right++;}
        return left>=0&&":,[".indexOf(text.charAt(left))>=0&&right<text.length()&&",]}".indexOf(text.charAt(right))>=0
                && JsonSyntax.numberEnd(text,a,b,budget)==b;
    }

    /** Raw candidate can be retained when it lies in unchanged scalar content, not in escape/structural syntax. */
    boolean unchangedScalar(CharSequence raw,int a,int b,java.util.List<int[]> ranges){
        int lo=java.util.Arrays.binarySearch(start,a), hi=java.util.Arrays.binarySearch(end,b);
        if(lo<0||hi<lo||hi-lo+1!=b-a)return false;
        if(!withinString(ranges,lo,hi+1)) {
            for(int i=lo;i<=hi;i++)if("-+0123456789.eE".indexOf(text.charAt(i))<0)return false;
        }
        for(int i=lo;i<=hi;i++)if(raw.charAt(a+i-lo)!=text.charAt(i))return false;
        return true;
    }

    /** Decode/encode the exact JSON string layers for a protected value, not its containing structure. */
    public static String jsonValue(String raw, int depth) {
        for (int i = 0; i < depth; i++) {
            Object value = io.javaprivacykit.internal.json.Json.parse("\"" + raw + "\"");
            if (!(value instanceof String)) throw new IllegalArgumentException("invalid encoded string");
            raw = (String)value;
        }
        return raw;
    }
    public static String encodeJsonValue(String value, int depth) {
        for (int i = 0; i < depth; i++) {
            String quoted = io.javaprivacykit.internal.json.Json.write(value);
            value = quoted.substring(1, quoted.length() - 1);
        }
        return value;
    }
    public static int jsonDepth(java.util.List<String> evidence) {
        int depth = 0;
        for (int i = 1; i <= MAX_JSON_LAYERS + 1; i++) if (evidence.contains(JSON_DEPTH + i)) depth = i;
        return depth;
    }

    /** 인코딩 후보 문자가 있는지(빠른 경로 판정) */
    private static boolean candidate(CharSequence in) {
        for (int i = 0; i < in.length(); i++) {
            char c = in.charAt(i);
            if (c == '\\' || c == '%' || c == '&') {
                return true;
            }
        }
        return false;
    }

    /** @return 탐지용 디코딩 문자열 */
    public String text() {
        return text;
    }

    /** @return 디코딩 위치 i(포함)의 원본 시작 */
    public int originalStart(int i) {
        return i >= start.length ? (start.length == 0 ? 0 : end[end.length - 1]) : start[i];
    }

    /** @return 디코딩 끝 위치 i(제외)의 원본 끝 */
    public int originalEnd(int i) {
        return i <= 0 ? 0 : end[Math.min(i, end.length) - 1];
    }

    /**
     * 위치 i에서 시작하는 인코딩 표기를 하나 디코딩한다.
     *
     * @param used 소비한 원문 길이를 받는 배열
     * @return 디코딩 문자열, 해당 표기가 아니면 null
     */
    static String decodeAt(String s, int i, int[] used) {
        char c = s.charAt(i);
        if (c == '\\' && i + 1 < s.length()) {
            char e = s.charAt(i + 1);
            switch (e) {
                case 'n': used[0] = 2; return "\n";
                case 't': used[0] = 2; return "\t";
                case 'r': used[0] = 2; return "\r";
                case 'b': used[0] = 2; return "\b";
                case 'f': used[0] = 2; return "\f";
                case 'u': {
                    if (i + 6 > s.length()) {
                        return null;
                    }
                    int v = hex(s, i + 2, 4);
                    if (v < 0 || v == '"' || v == '\\') {
                        return null; // 구조 문자로 풀리는 escape는 그대로 둔다
                    }
                    used[0] = 6;
                    return String.valueOf((char) v);
                }
                case '\n': case '\r': {
                    // 줄 끝 백슬래시 연속 행: 줄바꿈과 다음 줄의 앞 공백을 값에서 제거한다
                    int j = i + 1;
                    if (s.charAt(j) == '\r' && j + 1 < s.length() && s.charAt(j + 1) == '\n') {
                        j++;
                    }
                    j++;
                    while (j < s.length() && (s.charAt(j) == ' ' || s.charAt(j) == '\t' || s.charAt(j) == '\f')) {
                        j++;
                    }
                    used[0] = j - i;
                    return "";
                }
                default: return null;
            }
        }
        if (c == '%') {
            return percentAt(s, i, used);
        }
        if (c == '&') {
            // 최대 참조 길이까지만 탐색한다. '&' 반복 입력에서 전체 suffix를 매번 검색하지 않는다.
            int semi = i + 1;
            int limit = i + Math.min(11, s.length() - i);
            while (semi < limit && s.charAt(semi) != ';') {
                semi++;
            }
            if (semi == limit) {
                return null;
            }
            String ref = s.substring(i + 1, semi);
            String d;
            if (ref.startsWith("#x") || ref.startsWith("#X")) {
                int v = hex(ref, 2, ref.length() - 2);
                d = xmlCharacter(v) ? new String(Character.toChars(v)) : null;
            } else if (ref.startsWith("#") && ref.length() > 1 && ref.length() <= 8 && LiteralSyntax.digits(ref.substring(1))) {
                int v = Integer.parseInt(ref.substring(1));
                d = xmlCharacter(v) ? new String(Character.toChars(v)) : null;
            } else {
                d = "amp".equals(ref) ? "&" : "lt".equals(ref) ? "<" : "gt".equals(ref) ? ">"
                        : "quot".equals(ref) ? "\"" : "apos".equals(ref) ? "'" : null;
            }
            if (d != null) {
                used[0] = semi + 1 - i;
            }
            return d;
        }
        return null;
    }

    /** %XX로 시작하는 UTF-8 바이트 열 하나(문자 1개)를 디코딩한다. 잘못된 열이면 null. */
    private static String percentAt(String s, int i, int[] used) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(4);
        int j = i;
        int first = hex(s, i + 1, 2);
        if (first < 0) {
            return null;
        }
        int expected = first < 0x80 ? 1 : (first & 0xe0) == 0xc0 ? 2 : (first & 0xf0) == 0xe0 ? 3
                : (first & 0xf8) == 0xf0 ? 4 : 0;
        if (expected == 0) {
            return null;
        }
        for (int k = 0; k < expected; k++) {
            if (j >= s.length() || s.charAt(j) != '%') {
                return null;
            }
            int v = hex(s, j + 1, 2);
            if (v < 0) {
                return null;
            }
            bytes.write(v);
            j += 3;
        }
        try {
            String d = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes.toByteArray()))
                    .toString();
            used[0] = j - i;
            return d;
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    /** XML 1.0 문자 범위. 잘못된 참조는 일반 문자열 그대로 유지한다. */
    private static boolean xmlCharacter(int v) {
        return v == 0x9 || v == 0xa || v == 0xd || v >= 0x20 && v <= 0xd7ff
                || v >= 0xe000 && v <= 0xfffd || v >= 0x10000 && v <= 0x10ffff;
    }

    private static int hex(String s, int at, int len) {
        if (len <= 0 || len > 6 || at + len > s.length()) {
            return -1;
        }
        int v = 0;
        for (int i = at; i < at + len; i++) {
            int d = Character.digit(s.charAt(i), 16);
            if (d < 0) {
                return -1;
            }
            v = v * 16 + d;
        }
        return v;
    }
}
