package io.javaprivacykit.internal.text;

import java.util.Arrays;

/**
 * 불변 원문과 제한된 정규화 뷰(전각·분해형 한글·보이지 않는 구분자 정규화). 좌표는 UTF-16 반열린 구간이며 뷰 좌표를 원문 좌표로
 * 되돌린다. 요청 단위 구조 분석 캐시와 분리된 순수 텍스트 기초 요소이므로 값 형태 사실(주소·번호판)과 엔진 원문(SourceText)이
 * 함께 쓴다(M90).
 */
public class NormalizedText {
    private final String original, normalized;
    private final int[] starts, ends;

    /** 원문 길이가 변하지 않는 폭·구분자 변환만 보호 포맷과 공유한다. */
    public static int foldWidth(int cp) {
        if (cp >= 0xFF01 && cp <= 0xFF5E) return cp - 0xFEE0;
        if (cp == 0x3000 || cp == 0x00A0) return ' ';
        if (cp == 0x2010 || cp == 0x2011 || cp == 0x2212) return '-';
        return cp;
    }

    /**
     * 원문을 정규화한다. 문자마다 작업량을 쓰고 최대 길이를 넘거나 고립 대리 문자가 있으면 거부한다.
     *
     * @param value 원문(null이면 빈 문자열)
     * @param maxChars 최대 문자 수
     * @param limit 작업량 한도
     */
    public NormalizedText(CharSequence value, int maxChars, WorkLimit limit) {
        if (value != null && value.length() > maxChars) throw new WorkLimit.Exhausted();
        original = value == null ? "" : value.toString();
        if (original.length() > maxChars) throw new WorkLimit.Exhausted();
        StringBuilder out = new StringBuilder(original.length());
        int[] a = new int[original.length()], b = new int[original.length()];
        for (int i = 0; i < original.length();) {
            limit.spend(1); int cp = original.codePointAt(i), end = i + Character.charCount(cp);
            if (cp >= 0xD800 && cp <= 0xDFFF) throw new IllegalArgumentException("INVALID_UNICODE");
            int n = cp;
            // 분해형 한글(NFD 조합 자모 초성+중성[+종성])은 뷰에서 완성형 음절 하나로 합치고 원문 구간 전체에 대응시킨다(M34).
            if (cp >= 0x1100 && cp <= 0x1112 && end < original.length()) {
                int v = original.charAt(end);
                if (v >= 0x1161 && v <= 0x1175) {
                    int t = end + 1 < original.length() ? original.charAt(end + 1) : 0, tail = t >= 0x11A8 && t <= 0x11C2 ? t - 0x11A7 : 0;
                    n = 0xAC00 + ((cp - 0x1100) * 21 + (v - 0x1161)) * 28 + tail;
                    end += tail > 0 ? 2 : 1;
                    limit.spend(1);
                }
            }
            n = foldWidth(n);
            // 보이지 않는 구분자는 뷰에서만 제거하며 원문 좌표는 보존한다.
            if (cp != 0x200B && cp != 0x200C && cp != 0x200D && cp != 0xFEFF) {
                int at = out.length(); out.appendCodePoint(n);
                for (int j = at; j < out.length(); j++) { a[j] = i; b[j] = end; }
            }
            i = end;
        }
        normalized = out.toString(); starts = Arrays.copyOf(a, out.length()); ends = Arrays.copyOf(b, out.length());
    }

    /** @return 원문 */
    public final String original() { return original; }
    /** @return 정규화 뷰 */
    public final String view() { return normalized; }
    /** @return 뷰 위치 index의 원문 시작 좌표 */
    public final int start(int index) { return starts[index]; }
    /** @return 뷰 끝(배타) 위치의 원문 끝 좌표 */
    public final int end(int exclusive) { return ends[exclusive - 1]; }
    /** @return 원문 index가 UTF-16 대리 쌍 중간이 아니면 true */
    public final boolean boundary(int index) { return index >= 0 && index <= original.length() && (index == 0 || index == original.length() || !Character.isLowSurrogate(original.charAt(index))); }
    @Override
    public String toString() { return "NormalizedText[length=" + original.length() + "]"; }
}
