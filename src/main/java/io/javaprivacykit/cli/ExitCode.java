package io.javaprivacykit.cli;

/**
 * CLI 종료 코드(CLI-02, CLI-06, D-20). 여러 사유가 겹치면 {@link #combine(ExitCode)}의 우선순위로 하나를 고른다.
 */
public enum ExitCode {
    /** 성공 */
    OK(0, 0),
    /** 발견 정책 실패(예: 보호 대상 발견 시 실패로 처리하는 검사) */
    FINDINGS(1, 1),
    /** 인자·설정 오류 */
    USAGE(2, 5),
    /** 처리 실패 또는 부분 검사 */
    PROCESSING(3, 2),
    /** 관리자 인증 실패 */
    AUTH(4, 4),
    /** 호환성·미지원 */
    UNSUPPORTED(5, 3);

    /** 프로세스 종료 값 */
    private final int code;
    /** 결합 우선순위(클수록 우선): 2 > 4 > 5 > 3 > 1 > 0 */
    private final int priority;

    ExitCode(int code, int priority) {
        this.code = code;
        this.priority = priority;
    }

    /** @return 프로세스 종료 값 */
    public int code() {
        return code;
    }

    /**
     * 두 사유 중 우선순위가 높은 종료 코드를 고른다. 부분 검사(3)를 발견(1)으로 덮어 숨기지 않는다.
     *
     * @param other 다른 종료 사유
     * @return 우선 종료 코드
     */
    public ExitCode combine(ExitCode other) {
        return other.priority > priority ? other : this;
    }
}
