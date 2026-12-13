package io.javaprivacykit.advisor;

import io.javaprivacykit.ValidationResult;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 규칙 추천 결과(ADV-05·09). 현재 보호 상태, 대상별 결과, 검증한 후보를 담는 불변 객체이며 원문을 포함하지 않는다.
 */
public final class RuleSuggestionResult {

    /** 전체 상태 */
    public enum Status {
        /** 현재 설정이 모든 대상을 요청 수준으로 이미 보호(새 규칙 불필요) */
        ALREADY_PROTECTED,
        /** 첫 후보가 모든 샘플 검증 통과 */
        VERIFIED,
        /** 후보는 있으나 추가 확인 필요 */
        NEEDS_REVIEW,
        /** 근거 있는 후보를 만들 수 없음(추가 샘플·조건 필요) */
        UNAVAILABLE
    }

    /** 대상별 보호 상태 */
    public enum TargetState {
        /** 요청 수준 이상으로 가려짐 */
        PROTECTED,
        /** 일부 문자가 보이거나 요청 유형과 일치하지 않음 */
        PARTIAL,
        /** 가려지지 않음 */
        UNPROTECTED
    }

    /** 대상 하나의 결과(좌표·상태·탐지 유형, 원문 없음) */
    public static final class TargetResult {
        private final int sample;
        private final int start;
        private final int end;
        private final TargetState current;
        private final String detectedType;
        private final String requestedType;
        private final String requestedFormat;
        private final ValidationResult typeValidation;
        private final boolean typeConflict;
        private final int group;

        TargetResult(int sample, int start, int end, TargetState current, String detectedType, int group,
                     String requestedType, String requestedFormat, ValidationResult typeValidation, boolean typeConflict) {
            this.sample = sample;
            this.start = start;
            this.end = end;
            this.current = current;
            this.detectedType = detectedType;
            this.requestedType = requestedType;
            this.requestedFormat = requestedFormat;
            this.typeValidation = typeValidation;
            this.typeConflict = typeConflict;
            this.group = group;
        }

        /**
         * 요청의 샘플 순번(0부터)을 돌려준다.
         *
         * @return 요청의 샘플 순번(0부터)
         */
        public int sample() {
            return sample;
        }

        /**
         * 시작 위치(0-based UTF-16)를 돌려준다.
         *
         * @return 시작 위치(0-based UTF-16)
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
         * 현재 설정의 보호 상태를 돌려준다.
         *
         * @return 현재 설정의 보호 상태
         */
        public TargetState current() {
            return current;
        }

        /**
         * 현재 설정이 이 구간을 탐지한 유형(없으면 null)을 돌려준다.
         *
         * @return 현재 설정이 이 구간을 탐지한 유형(없으면 null)
         */
        public String detectedType() {
            return detectedType;
        }

        /**
         * 명시한 유형 ID(자동이면 null)를 돌려준다.
         *
         * @return 명시한 유형 ID(자동이면 null)
         */
        public String requestedType() { return requestedType; }

        /**
         * 요청 보호 형식을 돌려준다.
         *
         * @return 요청 보호 형식
         */
        public String requestedFormat() { return requestedFormat; }

        /**
         * 선택 또는 탐지된 내장 유형의 단독 값 인식 결과(사용자 정의/불명확 유형은 null). 문맥형 값의 미인식은 보호 불가나 실제 무효를 뜻하지 않는다.
         *
         * @return 선택 또는 탐지된 내장 유형의 단독 값 인식 결과(사용자 정의/불명확 유형은 null).
         * 문맥형 값의 미인식은 보호 불가나 실제 무효를 뜻하지 않는다.
         */
        public ValidationResult typeValidation() { return typeValidation; }

        /**
         * 명시한 형식형 유형과 실제 인식한 다른 형식형 유형이 충돌하면 true.
         *
         * @return 명시한 형식형 유형과 실제 인식한 다른 형식형 유형이 충돌하면 true
         */
        public boolean typeConflict() { return typeConflict; }

        /**
         * 추천 그룹 번호(1부터, 이미 보호된 대상은 0)를 돌려준다.
         *
         * @return 추천 그룹 번호(1부터, 이미 보호된 대상은 0)
         */
        public int group() {
            return group;
        }

        @Override
        public String toString() {
            return "TargetResult[sample=" + sample + "," + start + "-" + end + "," + current + ",group=" + group + "]";
        }
    }

    private final Status status;
    private final long baseRevision;
    private final List<TargetResult> targets;
    private final List<RuleSuggestion> suggestions;
    private final List<String> reasons;

    RuleSuggestionResult(Status status, long baseRevision, List<TargetResult> targets, List<RuleSuggestion> suggestions,
                         List<String> reasons) {
        this.status = status;
        this.baseRevision = baseRevision;
        this.targets = Collections.unmodifiableList(new ArrayList<TargetResult>(targets));
        this.suggestions = Collections.unmodifiableList(new ArrayList<RuleSuggestion>(suggestions));
        this.reasons = Collections.unmodifiableList(new ArrayList<String>(reasons));
    }

    /**
     * 전체 상태를 돌려준다.
     *
     * @return 전체 상태
     */
    public Status status() {
        return status;
    }

    /**
     * 추천 기준 설정의 revision(독립 기본값은 0). 적용 전 기준이 바뀌었으면 다시 추천·검증한다(ADV-12).
     *
     * @return 추천 기준 설정의 revision(독립 기본값은 0). 적용 전 기준이 바뀌었으면 다시 추천·검증한다(ADV-12).
     */
    public long baseRevision() {
        return baseRevision;
    }

    /**
     * 대상별 결과(샘플·위치 순)를 돌려준다.
     *
     * @return 대상별 결과(샘플·위치 순)
     */
    public List<TargetResult> targets() {
        return targets;
    }

    /**
     * 현재 설정으로 이미 보호되는 대상 수를 돌려준다.
     *
     * @return 현재 설정으로 이미 보호되는 대상 수
     */
    public int protectedNow() {
        int n = 0;
        for (TargetResult t : targets) {
            n += t.current == TargetState.PROTECTED ? 1 : 0;
        }
        return n;
    }

    /**
     * 검증한 후보(권장 순, 최대 3개)를 돌려준다.
     *
     * @return 검증한 후보(권장 순, 최대 3개)
     */
    public List<RuleSuggestion> suggestions() {
        return suggestions;
    }

    /**
     * 첫 번째(권장) 후보, 없으면 null을 돌려준다.
     *
     * @return 첫 번째(권장) 후보, 없으면 null
     */
    public RuleSuggestion best() {
        return suggestions.isEmpty() ? null : suggestions.get(0);
    }

    /**
     * 전체 근거·경고 코드를 돌려준다.
     *
     * @return 전체 근거·경고 코드
     */
    public List<String> reasons() {
        return reasons;
    }

    @Override
    public String toString() {
        return "RuleSuggestionResult[" + status + ",targets=" + targets.size() + ",protectedNow=" + protectedNow()
                + ",suggestions=" + suggestions.size() + "]";
    }
}
