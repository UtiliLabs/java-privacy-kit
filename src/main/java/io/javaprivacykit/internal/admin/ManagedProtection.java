package io.javaprivacykit.internal.admin;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeInfo;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.internal.rule.MandatoryProtection;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * 관리형 설정(CLI 홈·Java Agent)의 자동 탐지 OFF 실행 계약: 일반 자동 탐지를 꺼도 필수 보호층 유형의 탐지는 유지한다.
 * 설정 스냅샷(JpkConfig)과 엔진 빌더(PrivacyKit.Builder)를 함께 다루므로 공개 퍼사드 위의 관리 계층에 둔다(M90).
 */
public final class ManagedProtection {
    private ManagedProtection(){}
    /** 설정이 일반 자동 탐지를 요청하는지(detection.enabled·automatic가 모두 false가 아님) */
    public static boolean generalAutomaticRequested(JpkConfig c){return !Boolean.FALSE.equals(c.value("detection.enabled"))&&!Boolean.FALSE.equals(c.value("detection.automatic"));}
    /** 일반 자동 탐지 OFF이면 필수 보호층만 남긴 빌더, 아니면 그대로 반환한다. */
    public static PrivacyKit.Builder retainUnderAutomaticOff(PrivacyKit.Builder b,JpkConfig c){return generalAutomaticRequested(c)?b:mandatoryOnly(b,c);}
    /** 필수 보호층 유형만 자동 탐지하도록 비필수 내장·사용자 정의 유형을 끈 빌더 */
    public static PrivacyKit.Builder mandatoryOnly(PrivacyKit.Builder b,JpkConfig c){
        b.automaticDetection(true);for(TypeInfo i:TypeCatalog.builtIn().all())if(!i.mandatory())b.disable(i.type());
        for(String path:Arrays.asList("patterns","dictionaries","detection.fieldKeys","detection.contextKeywords")){
            Object entries=c.value(path);if(!(entries instanceof List))continue;
            for(Object entry:(List<?>)entries){Object type=entry instanceof Map?((Map<?,?>)entry).get("type"):null;if(type instanceof String){PrivacyType t=PrivacyType.of((String)type);if(!MandatoryProtection.appliesTo(t))b.disable(t);}}
        }return b;
    }
}
