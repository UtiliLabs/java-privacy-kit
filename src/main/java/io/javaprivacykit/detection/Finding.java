package io.javaprivacykit.detection;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.ProtectionState;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.validation.ValidatorResult;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 탐지 결과 한 건(DET-09). 위치·유형·근거만 담고 원문·정규화 값·민감 캡처는 담지 않는다(API-03).
 * 위치는 반열린 구간 [start, end)이며 단위는 {@link #offsetUnit()}이다.
 */
public final class Finding {

    private final String ruleId;
    private final PrivacyType type;
    private final int start;
    private final int end;
    private final OffsetUnit offsetUnit;
    private final ConfidenceBand band;
    private final int score;
    private final List<String> evidence;
    private final ValidatorResult validator;
    private final ProtectionState state;
    private final ProtectionAction action;
    private final long policyRevision;

    /**
     * 탐지 결과를 만든다.
     *
     * @param ruleId         규칙 ID(필수)
     * @param type           유형(필수)
     * @param start          시작 위치(포함, 0 이상)
     * @param end            끝 위치(제외, start 이상)
     * @param offsetUnit     위치 단위(필수)
     * @param band           신뢰도 구간(필수)
     * @param score          근거 점수 0~100(확률 아님)
     * @param evidence       근거 코드 목록(원문 금지, null이면 빈 목록)
     * @param validator      검증기 결과(필수)
     * @param state          보호 상태(필수)
     * @param action         적용 액션(필수)
     * @param policyRevision 적용 정책 revision(0 이상)
     * @throws PrivacyKitException 인자 계약 위반({@link ErrorCode#INVALID_ARGUMENT})
     */
    public Finding(String ruleId, PrivacyType type, int start, int end, OffsetUnit offsetUnit, ConfidenceBand band,
                   int score, List<String> evidence, ValidatorResult validator, ProtectionState state,
                   ProtectionAction action, long policyRevision) {
        // 계약 위반은 위치·유형 같은 비민감 정보만으로 설명한다.
        require(ruleId != null && !ruleId.isEmpty(), "ruleId required");
        require(type != null && offsetUnit != null && band != null && validator != null && state != null
                && action != null, "non-null fields required");
        require(start >= 0 && end >= start, "invalid range");
        require(score >= 0 && score <= 100, "score must be 0..100");
        require(policyRevision >= 0, "policyRevision must be >= 0");
        this.ruleId = ruleId;
        this.type = type;
        this.start = start;
        this.end = end;
        this.offsetUnit = offsetUnit;
        this.band = band;
        this.score = score;
        this.evidence = evidence == null ? Collections.<String>emptyList()
                : Collections.unmodifiableList(new ArrayList<String>(evidence));
        this.validator = validator;
        this.state = state;
        this.action = action;
        this.policyRevision = policyRevision;
    }

    private static void require(boolean ok, String why) {
        if (!ok) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, why);
        }
    }

    /**
     * 규칙 ID를 돌려준다.
     *
     * @return 규칙 ID
     */
    public String ruleId() {
        return ruleId;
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
     * 시작 위치(포함)를 돌려준다.
     *
     * @return 시작 위치(포함)
     */
    public int start() {
        return start;
    }

    /**
     * 끝 위치(제외)를 돌려준다.
     *
     * @return 끝 위치(제외)
     */
    public int end() {
        return end;
    }

    /**
     * 위치 단위를 돌려준다.
     *
     * @return 위치 단위
     */
    public OffsetUnit offsetUnit() {
        return offsetUnit;
    }

    /**
     * 신뢰도 구간을 돌려준다.
     *
     * @return 신뢰도 구간
     */
    public ConfidenceBand band() {
        return band;
    }

    /**
     * 근거 점수(0~100, 확률 아님)를 돌려준다.
     *
     * @return 근거 점수(0~100, 확률 아님)
     */
    public int score() {
        return score;
    }

    /**
     * 근거 코드 목록(변경 불가)을 돌려준다.
     *
     * @return 근거 코드 목록(변경 불가)
     */
    public List<String> evidence() {
        return evidence;
    }

    /**
     * 검증기 결과를 돌려준다.
     *
     * @return 검증기 결과
     */
    public ValidatorResult validator() {
        return validator;
    }

    /**
     * 보호 상태를 돌려준다.
     *
     * @return 보호 상태
     */
    public ProtectionState state() {
        return state;
    }

    /**
     * 적용 액션을 돌려준다.
     *
     * @return 적용 액션
     */
    public ProtectionAction action() {
        return action;
    }

    /**
     * 적용 정책 revision을 돌려준다.
     *
     * @return 적용 정책 revision
     */
    public long policyRevision() {
        return policyRevision;
    }

    /** 원문 없이 위치·유형·근거만 표시한다. */
    @Override
    public String toString() {
        return "Finding[" + type + " " + ruleId + " [" + start + "," + end + ") " + offsetUnit + " " + band
                + " score=" + score + " " + validator + " " + state + " " + action + " rev=" + policyRevision + "]";
    }
}
