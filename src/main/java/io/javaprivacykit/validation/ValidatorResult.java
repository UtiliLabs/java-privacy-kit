package io.javaprivacykit.validation;

/**
 * 후보 값에 대한 검증기 결과(DET-09). 체크섬 통과는 실재·소유권 증명이 아니다.
 */
public enum ValidatorResult {
    /** 검증 통과 */
    PASSED,
    /** 검증 실패 */
    FAILED,
    /** 해당 유형에 검증기가 없거나 적용 대상 아님 */
    NOT_APPLICABLE
}
