package io.javaprivacykit.classification;

/**
 * 국내 법적 분류(KR-01, KR-13). 제품 위험 등급({@link RiskLevel})과 분리해 관리한다.
 * 분류 근거는 카탈로그의 근거 목록으로 확인하며, 공식 원문 대조 전에는 근거 상태가 UNVERIFIED다.
 * 이 분류는 법률 자문이나 준법 보증이 아니다.
 */
public enum LegalCategory {
    /** 고유식별정보(주민등록번호, 여권번호, 운전면허번호, 외국인등록번호) */
    UNIQUE_IDENTIFIER,
    /** 민감정보(사상·신념, 정치적 견해, 노동조합·정당, 건강, 성생활, 유전, 범죄경력, 생체, 인종·민족 등) */
    SENSITIVE,
    /** 개인신용정보 */
    PERSONAL_CREDIT,
    /** 연계정보(CI)·중복가입확인정보(DI) 등 본인확인 정보. 고유식별정보와 별도로 관리한다. */
    CONNECTING_INFO,
    /** 인증정보(비밀번호·인증 비밀 등 안전성 확보조치 대상) */
    AUTHENTICATION_INFO,
    /** 일반 개인정보 */
    PERSONAL,
    /** 다른 정보와 결합하거나 개인과 연결될 때 개인정보가 되는 정보 */
    CONTEXT_DEPENDENT,
    /** 그 자체로는 개인정보가 아닌 정보(기업·시스템 정보 등, 기업 정책으로 보호 가능) */
    NOT_PERSONAL
}
