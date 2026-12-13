package io.javaprivacykit;

import io.javaprivacykit.internal.core.Candidate;
import java.util.List;
import java.util.function.UnaryOperator;

/**
 * 시험 전용 결함 주입 도우미: 다른 패키지의 시험이 패키지 전용 빌더 설정(1차 후보 결함 주입)을 쓸 수 있게 한다.
 * 독립 감사·보호 계획·편집 검증은 실제 경로 그대로이며 제품 공개 API를 늘리지 않는다.
 */
public final class PrivacyKitFaults {
    private PrivacyKitFaults() { }

    /** 기본 설정 인스턴스에서 1차 탐지 후보만 fault로 바꾼다. */
    public static PrivacyKit firstPass(UnaryOperator<List<Candidate>> fault) {
        return PrivacyKit.builder().firstPassFault(fault).build();
    }
}
