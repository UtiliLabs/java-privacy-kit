package io.javaprivacykit.classification;

/**
 * 탐지 유형의 업무 그룹(REQUIREMENTS JPK-TYPE, TYPE-04).
 * 그룹 단위 활성화·조회(DET-07, CLI {@code type list --group})에 사용한다.
 */
public enum TypeGroup {
    /** 신원(이름, 주민등록번호, 여권, 면허, 차량 등) */
    IDENTITY,
    /** 연락·위치(전화, 이메일, 주소, 좌표) */
    CONTACT,
    /** 금융(계좌, 카드, IBAN 등) */
    FINANCE,
    /** 조직·업무 식별자(사업자번호, 사번, 고객번호 등) */
    ORGANIZATION,
    /** 인증정보(비밀번호, 토큰, 개인키 등) */
    AUTHENTICATION,
    /** 외부 서비스 접근 비밀(서비스별 토큰) */
    SERVICE_SECRET,
    /** 시스템 정보(IP, 호스트, 접속 문자열 등) */
    SYSTEM,
    /** 민감정보(개인정보 보호법 제23조) */
    SENSITIVE,
    /** 개인신용정보(신용정보법) */
    CREDIT,
    /** 본인확인 정보(CI, DI 등) */
    IDENTITY_VERIFICATION,
    /** 관계·직장·학력·기기·이용내역(KR-06) */
    RELATION_WORK
}
