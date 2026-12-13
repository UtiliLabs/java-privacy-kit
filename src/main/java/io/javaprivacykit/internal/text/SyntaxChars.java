package io.javaprivacykit.internal.text;

/**
 * 탐지용 문자 분류(DET-02 문자 클래스). 정규식 대신 상수 시간 판정만 사용한다.
 */
public final class SyntaxChars {

    private SyntaxChars() {
    }

    /** ASCII 숫자 */
    public static boolean digit(char c) {
        return c >= '0' && c <= '9';
    }

    /** ASCII 영문자 */
    public static boolean letter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    /** ASCII 대문자 */
    public static boolean upper(char c) {
        return c >= 'A' && c <= 'Z';
    }

    /** ASCII 영문자·숫자 */
    public static boolean alnum(char c) {
        return digit(c) || letter(c);
    }

    /** 식별자 문자(영문자·숫자·밑줄) */
    public static boolean word(char c) {
        return alnum(c) || c == '_';
    }

    /** Neutral structural key characters, independent of semantic classification. */
    /** @return 키 이름 문자(단어 문자·하이픈·점·한글) */
    public static boolean keyChar(char c){return word(c)||c=='-'||c=='.'||hangul(c);}

    /** 한글 완성형 음절(가~힣) */
    public static boolean hangul(char c) {
        return c >= '가' && c <= '힣';
    }

    /** Base64/Base64url 문자 */
    public static boolean base64(char c) {
        return alnum(c) || c == '+' || c == '/' || c == '-' || c == '_';
    }

    /** 16진수 문자 */
    public static boolean hex(char c) {
        return digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    /** Standard protection markers used by mask rendering and recognition. */
    public static boolean maskMark(char c) {
        return c == '*' || c == '#' || c == '●' || c == '•';
    }

    /** 공백류(정규화 후 기준) */
    public static boolean space(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    /** ASCII 소문자로 바꾼다(그 밖의 문자는 그대로). */
    public static char lower(char c) {
        return c >= 'A' && c <= 'Z' ? (char) (c + 32) : c;
    }

    /**
     * 제한 구간 [from,to) 안에서만 w의 시작 위치를 찾는다(구간 밖 문자열 끝까지 검색하지 않음). 검사한 위치 수만큼 작업량을 계상한다.
     *
     * @return 찾은 시작 위치(w 전체가 구간 안), 없으면 -1
     */
    /** @return [from, to) 안에서 w의 첫 위치(없으면 -1, 작업량 소비) */
    public static int find(String s, String w, int from, int to, WorkLimit work) {
        int last = Math.min(to, s.length()) - w.length();
        for (int i = Math.max(0, from); i <= last; i++) {
            work.spend(1);
            if (s.startsWith(w, i)) return i;
        }
        return -1;
    }

    /** 제한 구간 [from,to) 안에서만 문자 c의 위치를 찾는다(작업량 계상). 없으면 -1. */
    /** @return [from, to) 안에서 c의 첫 위치(없으면 -1, 작업량 소비) */
    public static int find(String s, char c, int from, int to, WorkLimit work) {
        int last = Math.min(to, s.length());
        for (int i = Math.max(0, from); i < last; i++) {
            work.spend(1);
            if (s.charAt(i) == c) return i;
        }
        return -1;
    }

    /** 위치 i의 문자(범위 밖이면 0) */
    public static char at(CharSequence s, int i) {
        return i >= 0 && i < s.length() ? s.charAt(i) : 0;
    }
}
