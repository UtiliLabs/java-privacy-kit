package io.javaprivacykit.classification;

/**
 * 유형별 주된 탐지 방식(KR-07, KR-12). 실제 탐지기는 여러 근거를 함께 쓸 수 있다.
 */
public enum DetectionMethod {
    /** 형식 + 검증기(날짜·체크섬·구조 해석 등) */
    VALIDATED_PATTERN,
    /** 형식(접두어·문자 구성) 중심 */
    PATTERN,
    /** 형식 + 문맥(키워드·필드명) 결합 */
    PATTERN_CONTEXT,
    /** 문맥(필드명·키워드·구조) 중심의 의미 기반 탐지 */
    CONTEXT,
    /** 사전(성씨·행정구역 등) + 문맥 */
    DICTIONARY_CONTEXT,
    /** 구조(헤더·쿠키·접속 문자열 등) 해석 */
    STRUCTURE,
    /** 기업 정의 형식으로만 탐지(강제 규칙·typed API 필요) */
    EXPLICIT
}
