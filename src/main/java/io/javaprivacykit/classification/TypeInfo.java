package io.javaprivacykit.classification;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 유형 카탈로그 항목(TYPE-04, KR-07, KR-12). 불변 객체이며 개인정보 원문을 담지 않는다.
 */
public final class TypeInfo {

    private final PrivacyType type;
    private final TypeGroup group;
    private final LegalCategory legalCategory;
    private final RiskLevel riskLevel;
    private final boolean enabledByDefault;
    private final boolean mandatory;
    private final DetectionMethod detectionMethod;
    private final String defaultFormat;
    private final SupportStatus targetSupport;
    private final SupportStatus supportStatus;
    private final List<String> legalBasis;
    private final String nameKo;
    private final String nameEn;

    TypeInfo(PrivacyType type, TypeGroup group, LegalCategory legalCategory, RiskLevel riskLevel,
             boolean enabledByDefault, boolean mandatory, DetectionMethod detectionMethod, String defaultFormat,
             SupportStatus targetSupport, SupportStatus supportStatus, List<String> legalBasis,
             String nameKo, String nameEn) {
        this.type = type;
        this.group = group;
        this.legalCategory = legalCategory;
        this.riskLevel = riskLevel;
        this.enabledByDefault = enabledByDefault;
        this.mandatory = mandatory;
        this.detectionMethod = detectionMethod;
        this.defaultFormat = defaultFormat;
        this.targetSupport = targetSupport;
        this.supportStatus = supportStatus;
        // 호출자 목록 변경이 카탈로그에 영향을 주지 않도록 복사 후 변경 불가로 감싼다.
        this.legalBasis = Collections.unmodifiableList(new ArrayList<String>(legalBasis));
        this.nameKo = nameKo;
        this.nameEn = nameEn;
    }

    /**
     * 유형을 돌려준다.
     *
     * @return 유형
     */
    public PrivacyType type() {
        return type;
    }

    /**
     * 업무 그룹을 돌려준다.
     *
     * @return 업무 그룹
     */
    public TypeGroup group() {
        return group;
    }

    /**
     * 법적 분류(KR-13)를 돌려준다.
     *
     * @return 법적 분류(KR-13)
     */
    public LegalCategory legalCategory() {
        return legalCategory;
    }

    /**
     * 제품 위험 등급을 돌려준다.
     *
     * @return 제품 위험 등급
     */
    public RiskLevel riskLevel() {
        return riskLevel;
    }

    /**
     * 설치 직후 기본 활성 여부(KR-02).
     *
     * @return 설치 직후 기본 활성 여부(KR-02)
     */
    public boolean enabledByDefault() {
        return enabledByDefault;
    }

    /**
     * 필수 보호층 여부(KR-09: 일반 OFF·API 옵션으로 우회 불가).
     *
     * @return 필수 보호층 여부(KR-09: 일반 OFF·API 옵션으로 우회 불가)
     */
    public boolean mandatory() {
        return mandatory;
    }

    /**
     * 주된 탐지 방식을 돌려준다.
     *
     * @return 주된 탐지 방식
     */
    public DetectionMethod detectionMethod() {
        return detectionMethod;
    }

    /**
     * 기본 보호 포맷 프로파일 ID(FULL, REDACT, LAST4 등)를 돌려준다.
     *
     * @return 기본 보호 포맷 프로파일 ID(FULL, REDACT, LAST4 등)
     */
    public String defaultFormat() {
        return defaultFormat;
    }

    /**
     * 목표 지원 수준을 돌려준다.
     *
     * @return 목표 지원 수준
     */
    public SupportStatus targetSupport() {
        return targetSupport;
    }

    /**
     * 현재 구현·검증 상태를 돌려준다.
     *
     * @return 현재 구현·검증 상태
     */
    public SupportStatus supportStatus() {
        return supportStatus;
    }

    /**
     * 근거 ID 목록을 돌려준다. 근거별 상세 내용은 {@link TypeCatalog#legalBasis(String)}로 조회한다.
     *
     * @return 근거 ID 목록(변경 불가, {@link TypeCatalog#legalBasis(String)}로 상세 조회)
     */
    public List<String> legalBasis() {
        return legalBasis;
    }

    /**
     * 한국어 이름을 돌려준다.
     *
     * @return 한국어 이름
     */
    public String nameKo() {
        return nameKo;
    }

    /**
     * 영어 이름을 돌려준다.
     *
     * @return 영어 이름
     */
    public String nameEn() {
        return nameEn;
    }

    @Override
    public String toString() {
        return "TypeInfo[" + type + ", " + group + ", " + legalCategory + ", " + riskLevel + "]";
    }
}
