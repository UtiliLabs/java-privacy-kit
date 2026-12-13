package io.javaprivacykit.exception;

/**
 * 언어 독립 오류 코드(BASE-07, API-05). CLI JSON 출력·종료 코드 결정과 API 예외에 공통으로 쓴다.
 */
public enum ErrorCode {
    /** 잘못된 인자 */
    INVALID_ARGUMENT,
    /** 잘못된 설정 */
    INVALID_CONFIG,
    /** 알 수 없거나 지원하지 않는 유형 */
    UNSUPPORTED_TYPE,
    /** 입력·작업량·크기 한도 초과 */
    LIMIT_EXCEEDED,
    /** 처리 실패 */
    PROCESSING_FAILED,
    /** 문자셋·인코딩 오류 */
    ENCODING_ERROR,
    /** 관리자 인증 필요 */
    AUTH_REQUIRED,
    /** 관리자 인증 실패 */
    AUTH_FAILED,
    /** 무결성 검증 실패(설정 서명·감사 체인 등) */
    INTEGRITY_FAILED,
    /** 입출력 실패 */
    IO_FAILED,
    /** 지원하지 않는 실행 환경(JDK·Provider 등) */
    UNSUPPORTED_RUNTIME,
    /** 이미 닫힌 객체 사용 */
    CLOSED,
    /** BLOCK 정책으로 처리 차단(업무 API 명시 실패, D-10) */
    POLICY_BLOCKED,
    /** 내부 오류 */
    INTERNAL
}
