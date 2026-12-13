package io.javaprivacykit;

import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.Finding;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.ProtectionAction;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 보호 결과(PROT-10, API-02, EXT-04, EXT-07). 원문은 담지 않으며 보호된 텍스트만 담는다. 불변.
 * {@link #completeness()}가 COMPLETE가 아니거나 {@link #residual()}이 비어 있지 않으면 보호가 완전하지 않을 수 있다.
 */
public final class ProtectionResult {

    /** 탐지 1건에 대한 최종 처리와 근거(원문 없음) */
    public static final class Item {
        private final Finding finding;
        private final ProtectionAction action;
        private final ProtectionAction requested;
        private final String format;
        private final List<String> reasons;
        private final boolean changed;

        Item(Finding finding, ProtectionAction action, String format, List<String> reasons, boolean changed) {
            this(finding, action, action, format, reasons, changed);
        }

        Item(Finding finding, ProtectionAction action, ProtectionAction requested, String format, List<String> reasons, boolean changed) {
            this.finding = finding;
            this.action = action;
            this.requested = requested == null ? action : requested;
            this.format = format;
            this.reasons = Collections.unmodifiableList(new ArrayList<String>(reasons));
            this.changed = changed;
        }

        /**
         * 탐지 결과(입력 기준 위치)를 돌려준다.
         *
         * @return 탐지 결과(입력 기준 위치)
         */
        public Finding finding() {
            return finding;
        }

        /**
         * 실제로 적용된 최종 액션. 키 누락·사용자 보호 함수 실패·안전하지 않은 치환·충돌로 요청 액션 대신 안전 제거([REDACTED])한
         * 항목은 {@link ProtectionAction#REDACT}이며, 그 사유는 {@link #reasons()}에 남는다.
         *
         * @return 최종 적용 액션
         */
        public ProtectionAction action() {
            return action;
        }

        /**
         * 유효 정책이 이 항목에 요청한 액션. 안전 대체가 없으면 {@link #action()}과 같다.
         *
         * @return 요청 액션
         */
        public ProtectionAction requestedAction() {
            return requested;
        }

        /**
         * 적용 포맷 정의(없으면 null)를 돌려준다.
         *
         * @return 적용 포맷 정의(없으면 null)
         */
        public String format() {
            return format;
        }

        /**
         * 결정 사유 코드(MANDATORY_FLOOR, FORCED_RULE, POLICY, DEFAULT, ALREADY_PROTECTED, RULE_EXCLUDED, CONFLICT_REDACT, KEY_MISSING_REDACT, CUSTOM_FAILED_REDACT 등)를 돌려준다.
         *
         * @return 결정 사유 코드(MANDATORY_FLOOR, FORCED_RULE, POLICY, DEFAULT, ALREADY_PROTECTED,
         * RULE_EXCLUDED, CONFLICT_REDACT, KEY_MISSING_REDACT, CUSTOM_FAILED_REDACT 등)
         */
        public List<String> reasons() {
            return reasons;
        }

        /**
         * 출력에서 값이 바뀌었는지 알려 준다.
         *
         * @return 출력에서 값이 바뀌었는지
         */
        public boolean changed() {
            return changed;
        }

        @Override
        public String toString() {
            return "Item[" + finding.type() + " " + action + " " + reasons + (changed ? " changed" : "") + "]";
        }
    }

    private final String text;
    private final List<Item> items;
    private final boolean blocked;
    private final Completeness completeness;
    private final List<String> warnings;
    private final List<Finding> residual;
    private final int notifications;
    private final boolean nondeterministic;
    private final long policyRevision;
    private final long elapsedNanos;
    /** 시뮬레이션에서만 기록한 원문 좌표 보호 범위. 원문 값은 담지 않는다. */
    private final java.util.BitSet protectedPositions;

    ProtectionResult(String text, List<Item> items, boolean blocked, Completeness completeness, List<String> warnings,
                     List<Finding> residual, int notifications, boolean nondeterministic, long policyRevision,
                     long elapsedNanos) {
        this(text, items, blocked, completeness, warnings, residual, notifications, nondeterministic, policyRevision,
                elapsedNanos, null);
    }

    ProtectionResult(String text, List<Item> items, boolean blocked, Completeness completeness, List<String> warnings,
                     List<Finding> residual, int notifications, boolean nondeterministic, long policyRevision,
                     long elapsedNanos, java.util.BitSet protectedPositions) {
        this.text = text;
        this.items = Collections.unmodifiableList(new ArrayList<Item>(items));
        this.blocked = blocked;
        this.completeness = completeness;
        this.warnings = Collections.unmodifiableList(new ArrayList<String>(warnings));
        this.residual = Collections.unmodifiableList(new ArrayList<Finding>(residual));
        this.notifications = notifications;
        this.nondeterministic = nondeterministic;
        this.policyRevision = policyRevision;
        this.elapsedNanos = elapsedNanos;
        this.protectedPositions = protectedPositions;
    }

    java.util.BitSet protectedPositions() {
        return protectedPositions == null ? new java.util.BitSet() : (java.util.BitSet) protectedPositions.clone();
    }

    /**
     * 보호된 텍스트(BLOCK이면 안전 이벤트 문자열)를 돌려준다.
     *
     * @return 보호된 텍스트(BLOCK이면 안전 이벤트 문자열)
     */
    public String text() {
        return text;
    }

    /**
     * 탐지별 처리 결과를 돌려준다.
     *
     * @return 탐지별 처리 결과
     */
    public List<Item> items() {
        return items;
    }

    /**
     * 실제로 값이 바뀐 건수를 돌려준다.
     *
     * @return 실제로 값이 바뀐 건수
     */
    public int changedCount() {
        int n = 0;
        for (Item i : items) {
            n += i.changed() ? 1 : 0;
        }
        return n;
    }

    /**
     * BLOCK 정책 적용 여부(업무 API는 {@link #requireNotBlocked()}로 명시 실패 처리).
     *
     * @return BLOCK 정책 적용 여부(업무 API는 {@link #requireNotBlocked()}로 명시 실패 처리)
     */
    public boolean blocked() {
        return blocked;
    }

    /**
     * BLOCK이면 예외로 실패시킨다(업무 API 명시 실패, D-10).
     *
     * @return this
     * @throws PrivacyKitException BLOCK 적용({@link ErrorCode#POLICY_BLOCKED})
     */
    public ProtectionResult requireNotBlocked() {
        if (blocked) {
            throw new PrivacyKitException(ErrorCode.POLICY_BLOCKED, "blocked by protection policy");
        }
        return this;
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
     * 경고 코드(KEY_MISSING, UNSCANNED_REPLACED, HASH_LOW_ENTROPY_RISK 등, 원문 없음)를 돌려준다.
     *
     * @return 경고 코드(KEY_MISSING, UNSCANNED_REPLACED, HASH_LOW_ENTROPY_RISK 등, 원문 없음)
     */
    public List<String> warnings() {
        return warnings;
    }

    /**
     * 보호 후 재검사에서 남은 탐지(EXT-07, 보호 텍스트 기준 위치)를 돌려준다.
     *
     * @return 보호 후 재검사에서 남은 탐지(EXT-07, 보호 텍스트 기준 위치)
     */
    public List<Finding> residual() {
        return residual;
    }

    /**
     * NOTIFY 이벤트 수를 돌려준다.
     *
     * @return NOTIFY 이벤트 수
     */
    public int notifications() {
        return notifications;
    }

    /**
     * 무작위 암호화 등 실행마다 결과가 달라지는 처리가 포함됐는지 알려 준다.
     *
     * @return 무작위 암호화 등 실행마다 결과가 달라지는 처리가 포함됐는지
     */
    public boolean nondeterministic() {
        return nondeterministic;
    }

    /**
     * 정책 revision을 돌려준다.
     *
     * @return 정책 revision
     */
    public long policyRevision() {
        return policyRevision;
    }

    /**
     * 처리 시간(나노초)을 돌려준다.
     *
     * @return 처리 시간(나노초)
     */
    public long elapsedNanos() {
        return elapsedNanos;
    }

    /** 원문 없이 요약만 표시한다. */
    @Override
    public String toString() {
        return "ProtectionResult[items=" + items.size() + ", changed=" + changedCount() + ", " + completeness
                + (blocked ? ", blocked" : "") + ", residual=" + residual.size() + "]";
    }
}
