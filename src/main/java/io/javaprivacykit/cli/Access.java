package io.javaprivacykit.cli;

/**
 * 명령 접근 수준(CLI-04, ADM-03, JCK 관례). 인증은 명령 본 처리 전 한 곳에서만 수행한다.
 */
public enum Access {
    /** 인증 불필요(도움말, 버전, 카탈로그 조회, 일반 탐지·마스킹) */
    OPEN,
    /** 최초 설정 전용 */
    SETUP,
    /** 관리자 인증 필요(영구 설정 변경, Import·Export, 복호화 등) */
    ADMIN
}
