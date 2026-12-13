package io.javaprivacykit.classification;

/**
 * 유형 지원 상태(JPK-TYPE: 탐지 가능/문맥 필요/직접 지정 전용/미지원). 카탈로그에는 목표 수준과 현재 상태를 함께 둔다.
 * 실제 검증된 탐지기만 {@link #DETECTABLE} 등으로 표시하며 지원을 과장하지 않는다.
 */
public enum SupportStatus {
    /** 필드 없이도 자동 탐지 가능 */
    DETECTABLE,
    /** 문맥(필드명·키워드·구조)이 있어야 신뢰할 수 있게 탐지 */
    CONTEXT_REQUIRED,
    /** 강제 규칙·typed API로 직접 지정해야 처리 */
    EXPLICIT_ONLY,
    /** 일부 형식·경로만 검증됨 */
    PARTIAL,
    /** 지원하지 않음 */
    UNSUPPORTED,
    /** 내장 탐지기가 제공되지 않는 유형(카탈로그 상태 값) */
    NOT_IMPLEMENTED
}
