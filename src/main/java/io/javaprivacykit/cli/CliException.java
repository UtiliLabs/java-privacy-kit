package io.javaprivacykit.cli;

import io.javaprivacykit.exception.ErrorCode;

/**
 * CLI 처리 중 사용자에게 알릴 오류. 메시지 키와 안전한 인자(명령·옵션 이름 등)만 담고 입력 원문은 담지 않는다.
 */
final class CliException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    final ErrorCode code;
    final ExitCode exit;
    final String messageKey;
    final transient Object[] args;

    CliException(ErrorCode code, ExitCode exit, String messageKey, Object... args) {
        super(code.name() + " " + messageKey);
        this.code = code;
        this.exit = exit;
        this.messageKey = messageKey;
        this.args = args;
    }

    /** 인자 오류(종료 코드 2) */
    static CliException usage(String messageKey, Object... args) {
        return new CliException(ErrorCode.INVALID_ARGUMENT, ExitCode.USAGE, messageKey, args);
    }
}
