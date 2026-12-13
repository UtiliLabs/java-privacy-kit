package io.javaprivacykit.exception;

/**
 * JPK 공개 API의 비검사 예외(API-03, API-05).
 * 메시지에는 오류 코드와 안전한 설명만 넣는다. 입력 원문·정규화 값·비밀값·전체 경로를 넣지 않는다(SEC-03).
 */
public class PrivacyKitException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** 언어 독립 오류 코드 */
    private final ErrorCode code;

    /**
     * 예외를 만든다.
     *
     * @param code        오류 코드(null 불가)
     * @param safeMessage 원문을 포함하지 않는 안전한 설명
     */
    public PrivacyKitException(ErrorCode code, String safeMessage) {
        super(code.name() + ": " + safeMessage);
        this.code = code;
    }

    /**
     * 원인 예외를 연결해 만든다. 원인의 메시지는 그대로 노출하지 않도록 호출자가 안전한 원인만 전달해야 한다.
     *
     * @param code        오류 코드(null 불가)
     * @param safeMessage 원문을 포함하지 않는 안전한 설명
     * @param cause       원인(원문을 담은 예외를 그대로 넘기지 않는다)
     */
    public PrivacyKitException(ErrorCode code, String safeMessage, Throwable cause) {
        super(code.name() + ": " + safeMessage, cause);
        this.code = code;
    }

    /**
     * 오류 코드를 돌려준다.
     *
     * @return 오류 코드
     */
    public ErrorCode code() {
        return code;
    }
}
