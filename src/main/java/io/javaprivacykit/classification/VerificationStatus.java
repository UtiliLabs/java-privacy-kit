package io.javaprivacykit.classification;

/**
 * 법령·근거 항목의 공식 원문 대조 상태(KR-01, KR-13).
 */
public enum VerificationStatus {
    /** 공식 원문과 아직 대조하지 않음 */
    UNVERIFIED,
    /** 공식 원문 대조 완료(대조일 기록) */
    VERIFIED,
    /** 법정 근거가 아님(실무 고위험 분류 등) */
    NOT_APPLICABLE
}
