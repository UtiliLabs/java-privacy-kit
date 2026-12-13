package io.javaprivacykit.spi;

import io.javaprivacykit.classification.PrivacyType;

/**
 * CUSTOM 액션 처리기(PROT-02). 신뢰된 개발자 코드가 {@link io.javaprivacykit.PrivacyKit.Builder#customProtector}로 명시 등록한 경우에만 쓴다
 * (설정 파일에서 임의 클래스를 실행하지 않음). 예외를 던지거나 null을 돌려주면 안전하게 REDACT로 대체한다.
 * 시뮬레이션에서는 호출하지 않는다(SIM-04).
 */
public interface CustomProtector {

    /**
     * 값을 보호한 문자열을 돌려준다.
     *
     * @param type  유형
     * @param value 원래 값(처리 중에만 사용하고 보관·로그 금지)
     * @return 보호된 값(줄바꿈·제어문자 금지)
     */
    String protect(PrivacyType type, String value);
}
