package io.javaprivacykit.policy;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 업무 범위별 정책(POL-01/03, FQA-31). 신뢰된 호출자 범위 정보({@link ScopeContext})가 모든 조건을 만족하면 이 범위의 정책을
 * 인스턴스 정책 대신 쓴다. 정책은 기존 정책 엔진으로 실행되며 필수 보호층은 어떤 범위 정책으로도 해제되지 않는다.
 *
 * <p>조건 일치 규칙: {@code logger}·{@code package}는 같거나 점(.) 경계의 하위 이름, {@code httpPath}·{@code filePath}는 같거나
 * 슬래시(/) 경계의 하위 경로, {@code country}는 대소문자 무시, 그 밖의 차원은 정확히 같은 값이다. 여러 범위가 일치하면 조건 수가
 * 많은 범위, 같으면 일치한 값이 긴 범위, 같으면 먼저 등록한 범위가 선택된다. 불변이며 스레드 안전하다.
 */
public final class PolicyScope {
    private final String id;
    private final Map<String, String> match;
    private final Policy policy;

    /**
     * 업무 범위 정책을 만든다. 호출자가 전달한 범위 정보가 모든 조건을 만족하면 이 범위의 정책을 쓴다.
     *
     * @param id     범위 ID([A-Z][A-Z0-9_]{1,63})
     * @param match  조건(차원 → 값, 1개 이상). 차원 이름은 {@link ScopeContext#DIMENSIONS}
     * @param policy 이 범위에서 쓸 정책
     * @throws PrivacyKitException 잘못된 ID·조건·정책({@link ErrorCode#INVALID_ARGUMENT})
     */
    public PolicyScope(String id, Map<String, String> match, Policy policy) {
        if (id == null || !id.matches("[A-Z][A-Z0-9_]{1,63}")) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "scope id must match [A-Z][A-Z0-9_]{1,63}");
        }
        try {
            if (match == null || match.isEmpty() || policy == null) {
                throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "scope requires at least one condition and a policy: " + id);
            }
            Map<String, String> copy = new LinkedHashMap<String, String>();
            for (Map.Entry<String, String> e : match.entrySet()) {
                copy.put(e.getKey(), ScopeContext.check(e.getKey(), e.getValue()));
            }
            this.id = id;
            this.match = Collections.unmodifiableMap(copy);
        } catch (RuntimeException error) {
            // 외부 Map 구현의 예외에는 원문 조건이 포함될 수 있다.
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "invalid scope conditions");
        }
        this.policy = policy;
    }

    /**
     * 범위 ID를 돌려준다.
     *
     * @return 범위 ID
     */
    public String id() {
        return id;
    }

    /**
     * 조건(변경 불가)을 돌려준다.
     *
     * @return 조건(변경 불가)
     */
    public Map<String, String> match() {
        return match;
    }

    /**
     * 범위 정책을 돌려준다.
     *
     * @return 범위 정책
     */
    public Policy policy() {
        return policy;
    }

    /**
     * 범위 정보가 모든 조건을 만족할 때의 일치 강도(조건 수 × 1,000,000 + 일치 값 길이 합), 만족하지 않으면 -1.
     *
     * @param context 신뢰된 호출자 범위 정보(null이면 일치하지 않음)
     * @return 일치 강도 또는 -1
     */
    public long score(ScopeContext context) {
        if (context == null) {
            return -1;
        }
        long length = 0;
        for (Map.Entry<String, String> e : match.entrySet()) {
            String actual = context.get(e.getKey());
            if (actual == null || !matches(e.getKey(), e.getValue(), actual)) {
                return -1;
            }
            length += e.getValue().length();
        }
        return match.size() * 1_000_000L + length;
    }

    private static boolean matches(String dimension, String expected, String actual) {
        switch (dimension) {
            case "logger":
            case "package":
                return actual.equals(expected) || actual.startsWith(expected + ".");
            case "httpPath":
            case "filePath":
                return actual.equals(expected) || actual.startsWith(expected.endsWith("/") ? expected : expected + "/");
            case "country":
                return actual.equalsIgnoreCase(expected);
            default:
                return actual.equals(expected);
        }
    }

    /**
     * 범위 목록에서 가장 강하게 일치하는 범위.
     *
     * @param scopes  등록 순서의 범위
     * @param context 신뢰된 호출자 범위 정보(null 허용)
     * @return 선택된 범위, 없으면 null
     */
    public static PolicyScope select(List<PolicyScope> scopes, ScopeContext context) {
        PolicyScope best = null;
        long bestScore = -1;
        if (context == null || scopes == null) {
            return null;
        }
        try {
            for (PolicyScope s : scopes) {
                long score = s.score(context);
                // 같은 강도면 먼저 등록한 범위를 유지한다(재현 가능한 선택).
                if (score > bestScore) {
                    best = s;
                    bestScore = score;
                }
            }
            return best;
        } catch (RuntimeException error) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "invalid scope list");
        }
    }

    @Override
    public String toString() {
        return "PolicyScope[" + id + " " + match.keySet() + "]";
    }
}
