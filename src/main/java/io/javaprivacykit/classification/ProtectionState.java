package io.javaprivacykit.classification;

/**
 * 값의 보호 상태 분류(PROT-01). 외형만으로 실제 암호화 여부·비가역성·보안 강도를 판정하지 않는다.
 */
public enum ProtectionState {
    /** 원문 상태 */
    RAW,
    /** 일부 가림 */
    PARTIALLY_MASKED,
    /** 전체 가림 */
    FULLY_MASKED,
    /** 가렸으나 정책 기준 대비 노출이 많음 */
    INSUFFICIENT,
    /** 개인정보로 의심됨(근거 부족) */
    SUSPECTED,
    /** 판단 불가 */
    UNKNOWN,
    /** 해시 형태로 보임(비가역성 보장 아님) */
    HASH_LIKE,
    /** 암호문 형태로 보임(실제 암호화 보장 아님) */
    ENCRYPTED_LIKE,
    /** 토큰 형태로 보임 */
    TOKEN_LIKE
}
