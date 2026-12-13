package io.javaprivacykit.classification;

/**
 * 제품 위험 등급(KR-13). 법적 분류와 별개로 노출 시 피해 정도를 기준으로 정한다.
 */
public enum RiskLevel {
    /** 노출 시 즉시 중대한 피해(고유식별정보, 인증 비밀 등) */
    CRITICAL,
    /** 높은 위험 */
    HIGH,
    /** 중간 위험 */
    MEDIUM,
    /** 낮은 위험 */
    LOW
}
