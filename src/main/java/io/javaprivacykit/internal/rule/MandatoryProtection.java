package io.javaprivacykit.internal.rule;
import io.javaprivacykit.classification.*;
/**
 * 카탈로그에 선언된 필수 보호층 판정(유형 사실). 설정·인스턴스와 무관한 순수 판정이므로 정책·탐지 규칙·엔진이 함께 쓰는 하위 계층에 둔다.
 * 관리형 자동 탐지 OFF의 실행 계약(필수 보호층 유지)은 상위 계층 {@code internal.admin.ManagedProtection}이 맡는다(M90).
 */
public final class MandatoryProtection {
    private MandatoryProtection(){}
    /** @return 카탈로그가 필수 보호층으로 선언한 유형이면 true(카탈로그에 없는 유형은 false) */
    public static boolean appliesTo(PrivacyType t){TypeInfo i=TypeCatalog.builtIn().find(t);return i!=null&&i.mandatory();}
    /** @return 필수 보호층 가운데 법적 분류가 인증정보인 유형이면 true */
    public static boolean authentication(PrivacyType t){TypeInfo i=TypeCatalog.builtIn().find(t);return i!=null&&i.mandatory()&&i.legalCategory()==LegalCategory.AUTHENTICATION_INFO;}
}
