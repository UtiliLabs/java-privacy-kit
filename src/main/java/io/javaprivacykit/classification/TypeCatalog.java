package io.javaprivacykit.classification;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 내장 유형 카탈로그(TYPE-04, KR-07, KR-12). JAR 리소스에서 한 번 읽어 만든 불변 객체이며 스레드 안전하다.
 *
 * <p>리소스 형식이 잘못되면 첫 조회 시 {@link PrivacyKitException}({@link ErrorCode#INTERNAL})으로 즉시 실패한다.
 * 잘못된 카탈로그로 조용히 동작하지 않기 위함이다.</p>
 */
public final class TypeCatalog {

    /** 1회 지연 로딩: 리소스 손상은 클래스 초기화 오류가 아니라 매 호출 같은 INTERNAL 제품 예외다. */
    private static final io.javaprivacykit.internal.resource.LoadOnce<TypeCatalog> BUILT_IN = new io.javaprivacykit.internal.resource.LoadOnce<TypeCatalog>(
            TypeCatalogLoader::loadBuiltIn, ErrorCode.INTERNAL);

    private final String version;
    private final Map<PrivacyType, TypeInfo> types;
    private final Map<String, LegalBasis> basis;

    TypeCatalog(String version, List<TypeInfo> types, List<LegalBasis> basis) {
        this.version = version;
        Map<PrivacyType, TypeInfo> t = new LinkedHashMap<PrivacyType, TypeInfo>();
        for (TypeInfo i : types) {
            t.put(i.type(), i);
        }
        Map<String, LegalBasis> b = new LinkedHashMap<String, LegalBasis>();
        for (LegalBasis l : basis) {
            b.put(l.id(), l);
        }
        this.types = Collections.unmodifiableMap(t);
        this.basis = Collections.unmodifiableMap(b);
    }

    /**
     * 내장 카탈로그를 돌려준다.
     *
     * @return 불변 내장 카탈로그
     * @throws PrivacyKitException 내장 리소스가 손상된 경우
     */
    public static TypeCatalog builtIn() {
        return BUILT_IN.get();
    }

    /**
     * 카탈로그 버전(제품 버전과 별개, ARCH-02)을 돌려준다.
     *
     * @return 카탈로그 버전(제품 버전과 별개, ARCH-02)
     */
    public String version() {
        return version;
    }

    /**
     * 전체 유형(카탈로그 순서, 변경 불가)을 돌려준다.
     *
     * @return 전체 유형(카탈로그 순서, 변경 불가)
     */
    public List<TypeInfo> all() {
        return Collections.unmodifiableList(new ArrayList<TypeInfo>(types.values()));
    }

    /**
     * 그룹에 속한 유형을 돌려준다.
     *
     * @param group 그룹
     * @return 해당 그룹 유형(카탈로그 순서)
     */
    public List<TypeInfo> byGroup(TypeGroup group) {
        List<TypeInfo> out = new ArrayList<TypeInfo>();
        for (TypeInfo i : types.values()) {
            if (i.group() == group) {
                out.add(i);
            }
        }
        return Collections.unmodifiableList(out);
    }

    /**
     * 유형을 검색·필터한다(EXT-21, KR-12). 모든 조건은 선택이며 null이면 그 조건을 적용하지 않는다. 결과는 카탈로그 순서다.
     *
     * @param text    이름·코드 부분 검색어(유형 ID, 한국어·영어 이름에 대소문자 무시 포함 여부, 앞뒤 공백 무시). 빈 문자열은 조건 없음
     * @param group   그룹
     * @param legal   법적 분류
     * @param status  현재 지원 상태
     * @param enabled 기본 활성 여부
     * @return 조건을 모두 만족하는 유형(변경 불가)
     */
    public List<TypeInfo> search(String text, TypeGroup group, LegalCategory legal, SupportStatus status, Boolean enabled) {
        String needle = text == null ? "" : text.trim().toLowerCase(java.util.Locale.ROOT);
        List<TypeInfo> out = new ArrayList<TypeInfo>();
        for (TypeInfo i : types.values()) {
            if (group != null && i.group() != group || legal != null && i.legalCategory() != legal
                    || status != null && i.supportStatus() != status || enabled != null && i.enabledByDefault() != enabled) {
                continue;
            }
            if (!needle.isEmpty() && !i.type().id().toLowerCase(java.util.Locale.ROOT).contains(needle)
                    && !i.nameKo().toLowerCase(java.util.Locale.ROOT).contains(needle)
                    && !i.nameEn().toLowerCase(java.util.Locale.ROOT).contains(needle)) {
                continue;
            }
            out.add(i);
        }
        return Collections.unmodifiableList(out);
    }

    /**
     * 유형의 자동 탐지가 적용되는 입력 형식(EXT-21). 자동 탐지 유형은 일반 텍스트와 구조 형식(JSON, XML, CSV, TSV, Properties, YAML)의
     * 값을 같은 엔진으로 검사한다. 기업 정의 형식으로만 탐지하는 유형({@link DetectionMethod#EXPLICIT})은 자동 탐지 입력 형식이 없고
     * 강제 규칙·고정폭 레이아웃·typed API로 지정한 경우에만 처리한다. 고정폭 전문은 모든 유형에서 레이아웃 지정이 필요하다.
     *
     * @param type 유형
     * @return 입력 형식 이름(TEXT, JSON, XML, CSV, TSV, PROPERTIES, YAML) 목록, EXPLICIT 유형은 빈 목록
     * @throws PrivacyKitException 카탈로그에 없는 유형({@link ErrorCode#UNSUPPORTED_TYPE})
     */
    public List<String> inputFormats(PrivacyType type) {
        if (get(type).detectionMethod() == DetectionMethod.EXPLICIT) {
            return Collections.emptyList();
        }
        return Collections.unmodifiableList(java.util.Arrays.asList("TEXT", "JSON", "XML", "CSV", "TSV", "PROPERTIES", "YAML"));
    }

    /**
     * 유형 정보를 찾는다.
     *
     * @param type 유형
     * @return 유형 정보, 없으면 null
     */
    public TypeInfo find(PrivacyType type) {
        return types.get(type);
    }

    /**
     * 유형 정보를 얻는다.
     *
     * @param type 유형
     * @return 유형 정보
     * @throws PrivacyKitException 카탈로그에 없는 유형({@link ErrorCode#UNSUPPORTED_TYPE})
     */
    public TypeInfo get(PrivacyType type) {
        TypeInfo i = types.get(type);
        if (i == null) {
            throw new PrivacyKitException(ErrorCode.UNSUPPORTED_TYPE, "type is not in the catalog: " + type);
        }
        return i;
    }

    /**
     * 근거 항목을 찾는다.
     *
     * @param id 근거 ID
     * @return 근거 항목, 없으면 null
     */
    public LegalBasis legalBasis(String id) {
        return basis.get(id);
    }

    /**
     * 전체 근거 항목(변경 불가)을 돌려준다.
     *
     * @return 전체 근거 항목(변경 불가)
     */
    public List<LegalBasis> legalBases() {
        return Collections.unmodifiableList(new ArrayList<LegalBasis>(basis.values()));
    }
}
