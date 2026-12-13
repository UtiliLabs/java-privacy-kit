package io.javaprivacykit.policy;

/**
 * 탐지 결과에 적용하는 처리 정책(PROT-02).
 * NOTIFY는 원문 없는 로컬 이벤트(카운터·리스너)만 발생시키고, CUSTOM은 개발자 코드가 API로 명시 등록한 경우에만 쓴다.
 */
public enum ProtectionAction {
    /** 탐지만 기록 */
    DETECT,
    /** 허용(필수 보호층은 해제 불가) */
    ALLOW,
    /** 경고 */
    WARN,
    /** 마스킹(포맷에 따른 부분·전체 가림) */
    MASK,
    /** 제거 후 [REDACTED] 등 고정 표식으로 대체 */
    REDACT,
    /** 지정 대체값으로 치환 */
    REPLACE,
    /** 해시(낮은 엔트로피 개인정보에는 기본 사용 금지, PROT-08) */
    HASH,
    /** HMAC-SHA-256 가명 처리 */
    HMAC,
    /** AEAD 암호화 */
    ENCRYPT,
    /** 차단(로그는 안전 이벤트로 대체, 업무 API는 명시 실패) */
    BLOCK,
    /** 원문 없는 로컬 알림 */
    NOTIFY,
    /** 개발자가 API로 등록한 사용자 정의 처리 */
    CUSTOM
}
