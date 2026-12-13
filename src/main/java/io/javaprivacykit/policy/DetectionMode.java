package io.javaprivacykit.policy;

/**
 * 탐지 모드(DET-08). 탐지 민감도가 낮은 모드에서 높은 모드 순서로 선언한다.
 * 점수는 확률이나 보안 보장이 아니다.
 */
public enum DetectionMode {
    /** 오탐 최소화 */
    PRECISION,
    /** 기본 균형 */
    BALANCED,
    /** 미탐 최소화(불확실한 고위험 후보를 보호 우선으로 처리) */
    PROTECTION
}
