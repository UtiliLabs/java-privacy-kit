package io.javaprivacykit.protection;

/** 구조 검증에 사용할 입력 형식. AUTO는 명확한 JSON·XML을 인식하고 나머지는 텍스트로 처리한다. */
public enum InputFormat {
    /** 내용으로 형식을 자동 판별 */
    AUTO,
    /** 일반 텍스트 */
    TEXT,
    /** JSON */
    JSON,
    /** XML */
    XML,
    /** CSV(쉼표 구분) */
    CSV,
    /** TSV(탭 구분) */
    TSV,
    /** Java Properties */
    PROPERTIES,
    /** YAML 지원 부분집합 */
    YAML
}
