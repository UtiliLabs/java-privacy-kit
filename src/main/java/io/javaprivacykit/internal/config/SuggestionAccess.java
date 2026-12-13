package io.javaprivacykit.internal.config;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

/**
 * 규칙 추천(RuleAdvisor.suggest(kit, request))이 보호 인스턴스의 추천 기준을 얻는 내부 접근점(M90).
 *
 * <p>추천은 인스턴스의 설정 스냅샷, 코드로 지정한 옵션의 재적용, 기존 키 재사용이 필요하지만 이 값들은 공개 API가 아니다. 퍼사드
 * 클래스가 초기화될 때 {@link Port} 구현을 한 번 등록하고, 상위 추천 계층은 인스턴스를 넘겨 기준을 조회한다. 타입 매개변수로만
 * 퍼사드·설정 타입을 받으므로 이 패키지는 상위 계층을 참조하지 않는다.</p>
 */
public final class SuggestionAccess {

    private SuggestionAccess() {
    }

    /**
     * 인스턴스별 추천 기준.
     *
     * @param <K> 보호 인스턴스 타입
     * @param <C> 설정 스냅샷 타입
     */
    public interface Port<K, C> {
        /**
         * @param kit 열린 인스턴스
         * @return 인스턴스를 만든 설정 스냅샷(코드 지정 제외)
         * @throws PrivacyKitException 인스턴스가 닫혔을 때
         */
        C source(K kit);

        /**
         * @param kit 열린 인스턴스
         * @param config 후보 설정
         * @return 후보 설정에 인스턴스의 코드 지정·키를 적용한 검증용 인스턴스(호출자가 닫음)
         */
        K candidate(K kit, C config);

        /**
         * @param kit 인스턴스
         * @return 설정 스냅샷만으로 인스턴스를 재현할 수 있으면 true(코드 지정 없음)
         */
        boolean standalone(K kit);
    }

    private static volatile Class<?> kitType;
    private static volatile Port<?, ?> port;

    /**
     * 추천 기준 접근 방법을 등록한다(퍼사드 클래스 초기화 시 한 번). 이미 등록되어 있으면 처음 등록을 유지한다.
     *
     * @param type 인스턴스 타입
     * @param p 접근 방법
     * @param <K> 인스턴스 타입
     * @param <C> 설정 타입
     */
    public static synchronized <K, C> void install(Class<K> type, Port<K, C> p) {
        if (port == null && type != null && p != null) {
            kitType = type;
            port = p;
        }
    }

    /**
     * @param kit 보호 인스턴스
     * @param <K> 인스턴스 타입
     * @param <C> 설정 타입
     * @return 등록된 접근 방법
     * @throws PrivacyKitException kit이 null이거나 등록된 인스턴스 타입이 아닐 때(INVALID_ARGUMENT)
     */
    @SuppressWarnings("unchecked")
    public static <K, C> Port<K, C> port(K kit) {
        Port<?, ?> p = port;
        Class<?> type = kitType;
        // 등록된 퍼사드 인스턴스만 받는다(null·다른 객체는 공개 오류로 거부).
        if (p == null || kit == null || !type.isInstance(kit)) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "protection instance required");
        }
        return (Port<K, C>) p;
    }
}
