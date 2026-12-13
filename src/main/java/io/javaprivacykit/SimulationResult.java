package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.ProtectionAction;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 시뮬레이션 결과(SIM-01~05, EXT-04, EXT-06). 실제 보호 엔진과 같은 엔진으로 만들되 NOTIFY·CUSTOM과 실제 암호화를
 * 실행하지 않는다(부작용 없음). 원문은 담지 않는다. 비결정적 처리(암호화)의 미리보기는 실제 결과와 같지 않다.
 */
public final class SimulationResult {

    /** 정책 간 유형별 차이 */
    public static final class Change {
        private final PrivacyType type;
        private final ProtectionAction current;
        private final ProtectionAction candidate;
        private final int count;

        Change(PrivacyType type, ProtectionAction current, ProtectionAction candidate, int count) {
            this.type = type;
            this.current = current;
            this.candidate = candidate;
            this.count = count;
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
         * 현재 정책 액션을 돌려준다.
         *
         * @return 현재 정책 액션
         */
        public ProtectionAction current() {
            return current;
        }

        /**
         * 변경 예정 정책 액션을 돌려준다.
         *
         * @return 변경 예정 정책 액션
         */
        public ProtectionAction candidate() {
            return candidate;
        }

        /**
         * 영향 건수를 돌려준다.
         *
         * @return 영향 건수
         */
        public int count() {
            return count;
        }

        @Override
        public String toString() {
            return type + ": " + current + " -> " + candidate + " (" + count + ")";
        }
    }

    private final DetectionResult detection;
    private final ProtectionResult current;
    private final ProtectionResult candidate;
    private final List<Change> changes;
    private final List<String> conflicts;
    private final long elapsedNanos;

    SimulationResult(DetectionResult detection, ProtectionResult current, ProtectionResult candidate,
                     List<Change> changes, List<String> conflicts, long elapsedNanos) {
        this.detection = detection;
        this.current = current;
        this.candidate = candidate;
        this.changes = Collections.unmodifiableList(new ArrayList<Change>(changes));
        this.conflicts = Collections.unmodifiableList(new ArrayList<String>(conflicts));
        this.elapsedNanos = elapsedNanos;
    }

    /**
     * 탐지 결과(유형·위치·근거·신뢰도)를 돌려준다.
     *
     * @return 탐지 결과(유형·위치·근거·신뢰도)
     */
    public DetectionResult detection() {
        return detection;
    }

    /**
     * 현재 정책 기준 예상 보호 결과를 돌려준다.
     *
     * @return 현재 정책 기준 예상 보호 결과
     */
    public ProtectionResult current() {
        return current;
    }

    /**
     * 변경 예정 정책 기준 예상 보호 결과(비교하지 않았으면 null)를 돌려준다.
     *
     * @return 변경 예정 정책 기준 예상 보호 결과(비교하지 않았으면 null)
     */
    public ProtectionResult candidate() {
        return candidate;
    }

    /**
     * 확실히 보호된 원문 UTF-16 위치의 사본. 차단과 좌표를 확정할 수 없는 대체는 별도 상태로 확인한다.
     *
     * @return 확실히 보호된 원문 UTF-16 위치의 사본. 차단과 좌표를 확정할 수 없는 대체는 별도 상태로 확인한다.
     * @param candidatePolicy 사용 여부
     */
    public java.util.BitSet protectedPositions(boolean candidatePolicy) {
        ProtectionResult result = candidatePolicy ? candidate : current;
        return result == null ? new java.util.BitSet() : result.protectedPositions();
    }

    /**
     * 정책 변경에 따른 유형별 처리 차이를 돌려준다.
     *
     * @return 정책 변경에 따른 유형별 처리 차이
     */
    public List<Change> changes() {
        return changes;
    }

    /**
     * 규칙 충돌 설명(겹친 탐지의 서로 다른 액션 등, 원문 없음)을 돌려준다.
     *
     * @return 규칙 충돌 설명(겹친 탐지의 서로 다른 액션 등, 원문 없음)
     */
    public List<String> conflicts() {
        return conflicts;
    }

    /**
     * 비결정적 처리 포함 여부(미리보기가 실제와 다름).
     *
     * @return 비결정적 처리 포함 여부(미리보기가 실제와 다름)
     */
    public boolean nondeterministic() {
        return current.nondeterministic() || (candidate != null && candidate.nondeterministic());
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
     * 유형별 탐지 건수를 돌려준다.
     *
     * @return 유형별 탐지 건수
     */
    public Map<PrivacyType, Integer> countsByType() {
        return new LinkedHashMap<PrivacyType, Integer>(detection.countsByType());
    }

    @Override
    public String toString() {
        return "SimulationResult[detected=" + detection.count() + ", changes=" + changes.size() + ", conflicts="
                + conflicts.size() + "]";
    }
}
