package io.javaprivacykit;

import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * typed 유효성 검사 결과(API-01, API-02). 형식·검증기 판정만 담으며 실재·소유권을 증명하지 않는다(TYPE-01).
 */
public final class ValidationResult {

    private final PrivacyType type;
    private final boolean valid;
    private final ValidatorResult validator;
    private final List<String> evidence;

    private final Completeness completeness;
    private final long revision, elapsed;

    /** @return 검사 완료 상태. 형식의 유효성과 구별한다. */
    public Completeness completeness() { return completeness; }
    /** @return 검사한 값의 수 */
    public int count() { return completeness == Completeness.EMPTY ? 0 : 1; }
    /** @return 판정에 사용한 정책 버전 */
    public long policyRevision() { return revision; }
    /** @return 검사 소요 시간(나노초) */
    public long elapsedNanos() { return elapsed; }

    ValidationResult(PrivacyType type, boolean valid, ValidatorResult validator, List<String> evidence,
                     Completeness completeness, long revision, long start) {
        this.completeness = completeness;
        this.revision = revision;
        this.elapsed = System.nanoTime() - start;
        this.type = type;
        this.valid = valid;
        this.validator = validator;
        this.evidence = Collections.unmodifiableList(new ArrayList<String>(evidence));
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
     * 값 전체가 해당 유형 형식으로 인식되면 true.
     *
     * @return 값 전체가 해당 유형 형식으로 인식되면 true
     */
    public boolean valid() {
        return valid;
    }

    /**
     * 검증기 결과(체크섬 등, 없으면 NOT_APPLICABLE)를 돌려준다.
     *
     * @return 검증기 결과(체크섬 등, 없으면 NOT_APPLICABLE)
     */
    public ValidatorResult validator() {
        return validator;
    }

    /**
     * 근거 코드를 돌려준다.
     *
     * @return 근거 코드
     */
    public List<String> evidence() {
        return evidence;
    }

    @Override
    public String toString() {
        return "ValidationResult[" + type + ", valid=" + valid + ", " + validator + "]";
    }
}
