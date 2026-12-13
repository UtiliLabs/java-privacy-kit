package io.javaprivacykit.internal.rule;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.internal.text.WorkLimit;

/** 공통 작업량 예산과 컴파일된 제외 규칙을 연결하는 내부 접근점(API-14). */
public final class PolicyExclusionAccess {
    private PolicyExclusionAccess() { }

    @FunctionalInterface
    public interface Test<P> {
        boolean matches(P policy, PrivacyType type, String rule, CharSequence value, WorkLimit limit);
    }

    private static volatile Test<?> test;

    /** Policy의 클래스 초기화가 비공개 판정 메서드를 한 번 연결한다. */
    public static synchronized <P> void install(Test<P> callback) {
        if (test == null) { test = callback; }
    }

    @SuppressWarnings("unchecked")
    public static <P> boolean matches(P policy, PrivacyType type, String rule, CharSequence value, WorkLimit limit) {
        return ((Test<P>) test).matches(policy, type, rule, value, limit);
    }
}
