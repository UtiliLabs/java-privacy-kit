package io.javaprivacykit.protection;

import io.javaprivacykit.policy.DetectionMode;
import io.javaprivacykit.policy.Policy;

/**
 * 호출별 보호 옵션(API-101: 인스턴스·영구 설정을 바꾸지 않음). 불변.
 */
public final class ProtectOptions {

    private static final ProtectOptions DEFAULTS = new ProtectOptions(null, true, true, null, false, null);

    private final DetectionMode mode;
    private final boolean failClosed;
    private final boolean recheck;
    private final Policy policy;
    private final boolean maskOnly;
    /** 신뢰된 업무 범위 정보(POL-01/03, null이면 없음) */
    private final io.javaprivacykit.policy.ScopeContext context;

    private ProtectOptions(DetectionMode mode, boolean failClosed, boolean recheck, Policy policy, boolean maskOnly,
                           io.javaprivacykit.policy.ScopeContext context) {
        this.mode = mode;
        this.failClosed = failClosed;
        this.recheck = recheck;
        this.policy = policy;
        this.maskOnly = maskOnly;
        this.context = context;
    }

    /**
     * 기본 옵션(실패 시 안전 대체, 보호 후 재검사)을 돌려준다.
     *
     * @return 기본 옵션(실패 시 안전 대체, 보호 후 재검사)
     */
    public static ProtectOptions defaults() {
        return DEFAULTS;
    }

    /**
     *  이번 호출의 탐지 모드 
     *
     * @param m 탐지 모드
     * @return ProtectOptions 결과
     */
    public ProtectOptions mode(DetectionMode m) {
        return new ProtectOptions(m, failClosed, recheck, policy, maskOnly, context);
    }

    /**
     * 검사하지 못한 구간(입력 한도·작업량 초과)을 안전 표식으로 바꿀지(기본 true, POL-05).
     * false로 하면 원문이 남을 수 있으며 결과 경고로 표시한다(명시 선택 필요).
     *
     * @param on 사용 여부
     * @return ProtectOptions 결과
     */
    public ProtectOptions failClosed(boolean on) {
        return new ProtectOptions(mode, on, recheck, policy, maskOnly, context);
    }

    /**
     *  보호 결과에 남은 개인정보를 재검사할지(기본 true, EXT-07) 
     *
     * @param on 사용 여부
     * @return ProtectOptions 결과
     */
    public ProtectOptions recheck(boolean on) {
        return new ProtectOptions(mode, failClosed, on, policy, maskOnly, context);
    }

    /**
     * 이번 호출에만 쓸 정책(비영속). 필수 보호층은 이 정책으로도 해제되지 않는다(KR-09).
     *
     * @param p 정책
     * @return ProtectOptions 결과
     */
    public ProtectOptions policy(Policy p) {
        return new ProtectOptions(mode, failClosed, recheck, p, maskOnly, context);
    }

    /**
     * 마스킹 전용(UX-01, {@link io.javaprivacykit.PrivacyKit#mask(CharSequence)}과 같은 의미): 비가역 마스킹·REDACT·REPLACE만 적용하고
     * HMAC·ENCRYPT·HASH·CUSTOM·BLOCK·NOTIFY는 실행하지 않는다. 필수 보호층과 안전 대체는 그대로다.
     *
     * @param on 사용 여부
     * @return ProtectOptions 결과
     */
    public ProtectOptions maskOnly(boolean on) {
        return new ProtectOptions(mode, failClosed, recheck, policy, on, context);
    }

    /**
     * 모드(null이면 인스턴스 설정)를 돌려준다.
     *
     * @return 모드(null이면 인스턴스 설정)
     */
    public DetectionMode mode() {
        return mode;
    }

    /**
     * 실패 시 안전 대체 여부를 알려 준다.
     *
     * @return 실패 시 안전 대체 여부
     */
    public boolean failClosed() {
        return failClosed;
    }

    /**
     * 재검사 여부를 알려 준다.
     *
     * @return 재검사 여부
     */
    public boolean recheck() {
        return recheck;
    }

    /**
     * 호출 정책(null이면 인스턴스 정책)을 돌려준다.
     *
     * @return 호출 정책(null이면 인스턴스 정책)
     */
    public Policy policy() {
        return policy;
    }

    /**
     * 마스킹 전용 여부를 알려 준다.
     *
     * @return 마스킹 전용 여부
     */
    public boolean maskOnly() {
        return maskOnly;
    }

    /**
     * 이번 호출의 신뢰된 업무 범위 정보(POL-01/03). 인스턴스에 등록한 {@link io.javaprivacykit.policy.PolicyScope} 중 일치하는
     * 범위의 정책을 쓴다. {@link #policy(Policy)}로 호출 정책을 직접 지정하면 그 정책이 우선한다. 입력 문자열 안의 값이 아니라
     * 호출 코드가 알고 있는 실행 위치만 넣는다. 필수 보호층은 범위 정책으로도 해제되지 않는다.
     *
     * @param c 범위 정보(null이면 범위 선택 없음)
     * @return 새 옵션
     */
    public ProtectOptions context(io.javaprivacykit.policy.ScopeContext c) {
        return new ProtectOptions(mode, failClosed, recheck, policy, maskOnly, c);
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
