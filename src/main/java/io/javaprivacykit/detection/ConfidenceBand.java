package io.javaprivacykit.detection;

/**
 * 탐지 신뢰도 구간(DET-09, DET-102). 확률이 아니라 근거의 강도를 단계로 나타낸다.
 */
public enum ConfidenceBand {
    /** 형식·검증기·문맥 근거가 강함 */
    HIGH,
    /** 일부 근거만 있음 */
    MEDIUM,
    /** 근거가 약함(의심) */
    LOW
}
