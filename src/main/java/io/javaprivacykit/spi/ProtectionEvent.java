package io.javaprivacykit.spi;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.ProtectionAction;

/**
 * NOTIFY·보호 이벤트(PROT-02: 원문 없는 로컬 이벤트). 외부 알림 서비스로 보내지 않는다.
 * 값 원문 대신 유형·규칙·액션·위치·길이만 담는다.
 */
public final class ProtectionEvent {

    private final PrivacyType type;
    private final String ruleId;
    private final ProtectionAction action;
    private final int start;
    private final int length;
    private final long policyRevision;

    /**
     * 이벤트를 만든다. 보호 엔진이 NOTIFY 처리 시 만들며, 리스너 구현을 단위 시험할 때 직접 만들 수도 있다(원문 값은 받지 않는다).
     * 리스너 SPI와 같은 패키지에 두어 공개 퍼사드와 리스너 계약 사이의 순환 의존을 없앤다(M90).
     *
     * @param type 유형(null 불가)
     * @param ruleId 규칙 ID(null 불가)
     * @param action 적용 액션(null 불가)
     * @param start 원문 시작 위치(0 이상)
     * @param length 길이(0 이상)
     * @param rev 정책 revision
     * @throws PrivacyKitException 인자가 null이거나 위치·길이가 음수일 때(INVALID_ARGUMENT)
     */
    public ProtectionEvent(PrivacyType type, String ruleId, ProtectionAction action, int start, int length, long rev) {
        // 공개 생성자이므로 엔진이 만드는 값과 같은 불변 조건을 강제한다.
        if (type == null || ruleId == null || action == null || start < 0 || length < 0) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "event type, rule, action and non-negative range required");
        }
        this.type = type;
        this.ruleId = ruleId;
        this.action = action;
        this.start = start;
        this.length = length;
        this.policyRevision = rev;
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
     * 규칙 ID를 돌려준다.
     *
     * @return 규칙 ID
     */
    public String ruleId() {
        return ruleId;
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
     * 시작 위치(UTF-16)를 돌려준다.
     *
     * @return 시작 위치(UTF-16)
     */
    public int start() {
        return start;
    }

    /**
     * 길이(문자)를 돌려준다.
     *
     * @return 길이(문자)
     */
    public int length() {
        return length;
    }

    /**
     * 정책 revision을 돌려준다.
     *
     * @return 정책 revision
     */
    public long policyRevision() {
        return policyRevision;
    }

    @Override
    public String toString() {
        return "ProtectionEvent[" + type + " " + ruleId + " " + action + " @" + start + "+" + length + "]";
    }
}
