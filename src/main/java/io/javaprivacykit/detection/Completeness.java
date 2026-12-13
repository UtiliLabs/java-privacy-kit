package io.javaprivacykit.detection;

/**
 * 탐지·보호 처리의 완료 상태(DET-11). "탐지 없음"과 "검사 불완전"을 구분한다.
 * 제한 초과 등으로 검사하지 못한 구간을 원문 그대로 성공 처리하지 않는다.
 */
public enum Completeness {
    /** 빈 입력 */
    EMPTY,
    /** 전체 구간 검사 완료 */
    COMPLETE,
    /** 일부 구간만 검사(작업량·크기 한도 등) */
    PARTIAL,
    /** 정책에 따라 검사 생략 */
    SKIPPED,
    /** 탐지 비활성 상태 */
    DISABLED,
    /** 처리 실패 */
    FAILED,
    /** 지원하지 않는 입력·형식 */
    UNSUPPORTED
}
