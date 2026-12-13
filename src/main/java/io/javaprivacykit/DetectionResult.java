package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.Finding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 탐지 결과(DET-09, DET-11, API-02). 불변이며 원문을 담지 않는다. 위치는 입력 문자열 기준 UTF-16 인덱스다.
 * {@link #completeness()}가 {@link Completeness#COMPLETE}가 아니면 "탐지 없음"으로 해석하면 안 된다.
 */
public final class DetectionResult {

    private final List<Finding> findings;
    private final Completeness completeness;
    private final List<String> diagnostics;
    private final int inputLength;
    private final long elapsedNanos;
    private final long policyRevision;

    DetectionResult(List<Finding> findings, Completeness completeness, List<String> diagnostics, int inputLength,
                    long elapsedNanos, long policyRevision) {
        this.findings = Collections.unmodifiableList(new ArrayList<Finding>(findings));
        this.completeness = completeness;
        this.diagnostics = Collections.unmodifiableList(new ArrayList<String>(diagnostics));
        this.inputLength = inputLength;
        this.elapsedNanos = elapsedNanos;
        this.policyRevision = policyRevision;
    }

    /**
     * 탐지 결과 목록(시작 위치 순, 변경 불가)을 돌려준다.
     *
     * @return 탐지 결과 목록(시작 위치 순, 변경 불가)
     */
    public List<Finding> findings() {
        return findings;
    }

    /**
     * 탐지 건수를 돌려준다.
     *
     * @return 탐지 건수
     */
    public int count() {
        return findings.size();
    }

    /**
     * 검사 완료 상태를 돌려준다.
     *
     * @return 검사 완료 상태
     */
    public Completeness completeness() {
        return completeness;
    }

    /**
     * 안전한 진단 코드(원문 없음, 예: INPUT_LIMIT_EXCEEDED)를 돌려준다.
     *
     * @return 안전한 진단 코드(원문 없음, 예: INPUT_LIMIT_EXCEEDED)
     */
    public List<String> diagnostics() {
        return diagnostics;
    }

    /**
     * 입력 길이(문자)를 돌려준다.
     *
     * @return 입력 길이(문자)
     */
    public int inputLength() {
        return inputLength;
    }

    /**
     * 처리 시간(나노초)을 돌려준다.
     *
     * @return 처리 시간(나노초)
     */
    public long elapsedNanos() {
        return elapsedNanos;
    }

    /**
     * 적용 정책 revision을 돌려준다.
     *
     * @return 적용 정책 revision
     */
    public long policyRevision() {
        return policyRevision;
    }

    /**
     * 유형별 건수(입력 순서 유지)를 돌려준다.
     *
     * @return 유형별 건수(입력 순서 유지)
     */
    public Map<PrivacyType, Integer> countsByType() {
        Map<PrivacyType, Integer> m = new LinkedHashMap<PrivacyType, Integer>();
        for (Finding f : findings) {
            Integer c = m.get(f.type());
            m.put(f.type(), c == null ? 1 : c + 1);
        }
        return m;
    }

    /** 원문 없이 건수·상태만 표시한다. */
    @Override
    public String toString() {
        return "DetectionResult[count=" + findings.size() + ", " + completeness + ", rev=" + policyRevision + "]";
    }
}
