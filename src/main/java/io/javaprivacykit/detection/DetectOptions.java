package io.javaprivacykit.detection;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.DetectionMode;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 호출별 탐지 옵션(API-101: 전역·영구 설정을 바꾸지 않음). 불변이며 with 메서드는 새 객체를 돌려준다.
 * 유형을 좁히는 옵션은 탐지 결과에만 적용된다. 보호 단계의 필수 보호층(KR-09)은 이 옵션으로 해제되지 않는다.
 */
public final class DetectOptions {

    private static final DetectOptions DEFAULTS = new DetectOptions(null, Collections.<PrivacyType>emptySet(), true, null);

    private final DetectionMode mode;
    private final Set<PrivacyType> only;
    private final boolean automatic;
    /** 신뢰된 업무 범위 정보(POL-01/03, null이면 없음) */
    private final io.javaprivacykit.policy.ScopeContext context;

    private DetectOptions(DetectionMode mode, Set<PrivacyType> only, boolean automatic, io.javaprivacykit.policy.ScopeContext context) {
        this.mode = mode;
        this.only = Collections.unmodifiableSet(new LinkedHashSet<PrivacyType>(only));
        this.automatic = automatic;
        this.context = context;
    }

    /**
     * 기본 옵션(엔진 설정 그대로)을 돌려준다.
     *
     * @return 기본 옵션(엔진 설정 그대로)
     */
    public static DetectOptions defaults() {
        return DEFAULTS;
    }

    /**
     * 이번 호출의 탐지 모드를 바꾼다.
     *
     * @param m 모드(null이면 엔진 설정)
     * @return 새 옵션
     */
    public DetectOptions mode(DetectionMode m) {
        return new DetectOptions(m, only, automatic, context);
    }

    /**
     * 이번 호출에서 결과를 지정 유형으로 좁힌다(빈 값이면 전체).
     *
     * @param types 유형
     * @return 새 옵션
     */
    public DetectOptions only(PrivacyType... types) {
        // null 배열·null 항목은 명시 입력 오류다(빈 배열은 전체 유형).
        if (types == null) throw new io.javaprivacykit.exception.PrivacyKitException(io.javaprivacykit.exception.ErrorCode.INVALID_ARGUMENT, "types array required");
        Set<PrivacyType> s = new LinkedHashSet<PrivacyType>();
        for (PrivacyType t : types) {
            if (t == null) throw new io.javaprivacykit.exception.PrivacyKitException(io.javaprivacykit.exception.ErrorCode.INVALID_ARGUMENT, "type must not be null");
            s.add(t);
        }
        return new DetectOptions(mode, s, automatic, context);
    }

    /**
     * 자동 탐지 실행 여부(false여도 활성 강제 규칙은 동작, DET-07).
     *
     * @param on 자동 탐지 실행 여부
     * @return 새 옵션
     */
    public DetectOptions automatic(boolean on) {
        return new DetectOptions(mode, only, on, context);
    }

    /**
     * 모드(null이면 엔진 설정)를 돌려준다.
     *
     * @return 모드(null이면 엔진 설정)
     */
    public DetectionMode mode() {
        return mode;
    }

    /**
     * 결과를 좁힐 유형(비어 있으면 전체)을 돌려준다.
     *
     * @return 결과를 좁힐 유형(비어 있으면 전체)
     */
    public Set<PrivacyType> only() {
        return only;
    }

    /**
     * 자동 탐지 실행 여부를 알려 준다.
     *
     * @return 자동 탐지 실행 여부
     */
    public boolean automatic() {
        return automatic;
    }

    /**
     * 이번 탐지의 신뢰된 업무 범위 정보(국가·애플리케이션·logger 등). 일치하는 업무 범위 정책의 유형 활성·액션·규칙 제외로
     * 탐지한다(보호 {@code ProtectOptions.context}와 같은 선택 규칙, M15). 필수 보호층은 범위와 관계없이 유지된다.
     *
     * @param c 범위 정보(null이면 범위 선택 없음)
     * @return 새 옵션
     */
    public DetectOptions context(io.javaprivacykit.policy.ScopeContext c) {
        return new DetectOptions(mode, only, automatic, c);
    }

    /**
     * 신뢰된 업무 범위 정보(null이면 없음)를 돌려준다.
     *
     * @return 신뢰된 업무 범위 정보(null이면 없음)
     */
    public io.javaprivacykit.policy.ScopeContext context() {
        return context;
    }
}
