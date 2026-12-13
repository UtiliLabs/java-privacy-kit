package io.javaprivacykit.detection;

/**
 * 위치 값의 단위(DET-09, FORCE-02). 문자열 API 결과는 UTF-16 인덱스이며 다른 단위는 명시적으로 변환한다.
 */
public enum OffsetUnit {
    /** Java String/CharSequence 인덱스(UTF-16 코드 단위) */
    UTF16,
    /** Unicode 코드 포인트 */
    CODE_POINT,
    /** 지정 문자셋 인코딩의 바이트 */
    BYTE
}
