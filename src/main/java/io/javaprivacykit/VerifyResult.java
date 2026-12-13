package io.javaprivacykit;

import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.Finding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 보호 상태 검사 결과(verify, API-07): 텍스트에 유효 정책상 보호해야 할 원문 또는 불충분한 부분 가림이 남았는지 확인한다.
 * 원문은 담지 않고 위치·유형·상태만 담는다. 외형 판정이므로 실제 암호화·비가역성을 증명하지 않는다(PROT-01).
 * 검사에 쓴 정책 revision과 처리 시간을 함께 담아 보호 결과와 같은 정책 스냅샷으로 검사했는지 확인할 수 있다(API-06, M04).
 */
public final class VerifyResult {

    private final List<Finding> unprotected;
    private final int protectedCount;
    private final Completeness completeness;
    /** 검사에 쓴 유효 정책의 revision(업무 범위·호출 정책 해석 결과) */
    private final long policyRevision;
    private final long elapsedNanos;

    VerifyResult(List<Finding> unprotected, int protectedCount, Completeness completeness, long policyRevision,
                 long elapsedNanos) {
        this.unprotected = Collections.unmodifiableList(new ArrayList<Finding>(unprotected));
        this.protectedCount = protectedCount;
        this.completeness = completeness;
        this.policyRevision = policyRevision;
        this.elapsedNanos = elapsedNanos;
    }

    /**
     * 보호되지 않은 탐지(유효 정책상 추가 값 변경 필요)를 돌려준다.
     *
     * @return 보호되지 않은 탐지(유효 정책상 추가 값 변경 필요)
     */
    public List<Finding> unprotected() {
        return unprotected;
    }

    /**
     * 이미 보호된 것으로 보이거나 정책상 보호 대상이 아닌 탐지 수를 돌려준다.
     *
     * @return 이미 보호된 것으로 보이거나 정책상 보호 대상이 아닌 탐지 수
     */
    public int protectedCount() {
        return protectedCount;
    }

    /**
     * 검사 완료 상태(PARTIAL이면 미검사 구간 또는 독립 감사 불일치/실패 표식이 있음)를 돌려준다.
     *
     * @return 검사 완료 상태(PARTIAL이면 미검사 구간 또는 독립 감사 불일치/실패 표식이 있음)
     */
    public Completeness completeness() {
        return completeness;
    }

    /**
     * 검사에 쓴 유효 정책의 revision을 돌려준다. 같은 인스턴스·같은 옵션으로 보호한 결과의
     * {@link ProtectionResult#policyRevision()}과 같으면 같은 정책 기준으로 검사한 것이다.
     *
     * @return 검사에 쓴 유효 정책 revision
     */
    public long policyRevision() {
        return policyRevision;
    }

    /**
     * 검사 처리 시간을 돌려준다.
     *
     * @return 처리 시간(나노초)
     */
    public long elapsedNanos() {
        return elapsedNanos;
    }

    /**
     * 미보호 값이 없고 검사가 완전하면 true.
     *
     * @return 미보호 값이 없고 검사가 완전하면 true
     */
    public boolean ok() {
        return unprotected.isEmpty() && (completeness == Completeness.COMPLETE || completeness == Completeness.EMPTY);
    }

    @Override
    public String toString() {
        return "VerifyResult[unprotected=" + unprotected.size() + ", protected=" + protectedCount + ", " + completeness
                + "]";
    }
}
