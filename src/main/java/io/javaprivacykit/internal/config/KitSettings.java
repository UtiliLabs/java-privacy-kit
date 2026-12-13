package io.javaprivacykit.internal.config;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.DetectionPattern;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.core.RecordLayouts;
import io.javaprivacykit.internal.rule.KeyVault;
import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.policy.DetectionMode;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.PolicyScope;
import io.javaprivacykit.protection.ProtectOptions;

import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 설정 스냅샷(JpkConfig)을 보호 엔진 빌더에 적용하는 내부 계약(M90).
 *
 * <p>설정 패키지는 공개 퍼사드(PrivacyKit)를 참조하지 않고 {@link Target}으로만 값을 넘긴다. 퍼사드 빌더는 {@link Target}을
 * 구현해 설정을 받고, 설정 문서는 파싱 시 {@link Check}에 같은 값을 적용해 빌더와 같은 규칙으로 미리 검증한다. 두 경로가 공유하는
 * 값 검증(문맥 거리·키워드·필드 키·최대 입력·필수 보호층 해제 금지·ID 중복·레이아웃)은 이 클래스의 정적 메서드 한 곳에 둔다.</p>
 *
 * <p>설정 적용 방법은 설정 클래스가 초기화될 때 {@link #install(Class, Applier)}로 한 번 등록한다. 내부 타입이 공개 API 서명에
 * 드러나지 않게 하는 접근점이며, 호출자가 설정 인스턴스를 가지고 있으면 설정 클래스는 이미 초기화된 상태다.</p>
 */
public final class KitSettings {

    /** 문맥 거리 최대값(문자) */
    public static final int MAX_CONTEXT_DISTANCE = 256;
    /** 사용자 필드 키 정규식 최대 개수 */
    public static final int MAX_FIELD_KEYS = 256;
    /** 사용자 탐지 패턴 최대 개수 */
    public static final int MAX_PATTERNS = 256;

    private KitSettings() {
    }

    /** 설정 값이 적용되는 대상. 호출 순서는 설정 적용 순서(탐지 → 정책 → 업무 범위 → 보호 옵션 → 패턴·규칙 → 사전·레이아웃 → 키)다. */
    public interface Target {
        /** @param mode 탐지 모드 */
        void mode(DetectionMode mode);

        /** @param on 일반 자동 탐지 여부 */
        void automaticDetection(boolean on);

        /**
         * @param before 후보 앞 문맥 거리
         * @param after 후보 뒤 문맥 거리
         */
        void contextDistance(int before, int after);

        /** @param chars 최대 입력 문자 수 */
        void maxInputChars(int chars);

        /** @param type 추가로 켤 유형 */
        void enable(PrivacyType type);

        /** @param type 끌 유형(필수 보호층 불가) */
        void disable(PrivacyType type);

        /**
         * @param keyword 문맥 키워드
         * @param type 유형
         */
        void contextKeyword(String keyword, PrivacyType type);

        /**
         * @param keyRegex 필드 키 정규식
         * @param type 유형
         */
        void fieldKey(String keyRegex, PrivacyType type);

        /** @param policy 인스턴스 정책 */
        void policy(Policy policy);

        /** @param scope 업무 범위별 정책 */
        void scope(PolicyScope scope);

        /** @param options 기본 보호 옵션 */
        void protectOptions(ProtectOptions options);

        /** @param pattern 사용자 탐지 패턴 */
        void pattern(DetectionPattern pattern);

        /** @param rule 강제 규칙 */
        void rule(ForcedRule rule);

        /** @param definitions 사용자 사전 정의(교체) */
        void dictionaries(List<Map<String, Object>> definitions);

        /** @param definitions 전문 레이아웃 정의(교체) */
        void layouts(List<Map<String, Object>> definitions);

        /**
         * @param keyId HMAC 키 ID
         * @param key 키 자료(호출 후 호출자가 지운다)
         */
        void hmacKey(String keyId, byte[] key);

        /**
         * @param keyId 암호화 키 ID
         * @param key 키 자료(호출 후 호출자가 지운다)
         */
        void encryptionKey(String keyId, byte[] key);

        /**
         * @param keyId 복호화 키 ID
         * @param key 키 자료(호출 후 호출자가 지운다)
         */
        void decryptionKey(String keyId, byte[] key);
    }

    /**
     * 설정 인스턴스를 대상에 적용하는 방법(설정 패키지가 구현).
     *
     * @param <C> 설정 타입
     */
    public interface Applier<C> {
        /**
         * @param config 설정
         * @param target 적용 대상
         */
        void apply(C config, Target target);
    }

    private static volatile Class<?> configType;
    private static volatile Applier<?> applier;

    /**
     * 설정 적용 방법을 등록한다(설정 클래스 초기화 시 한 번). 이미 등록되어 있으면 처음 등록을 유지한다.
     *
     * @param type 설정 타입
     * @param a 적용 방법
     * @param <C> 설정 타입
     */
    public static synchronized <C> void install(Class<C> type, Applier<C> a) {
        if (applier == null && type != null && a != null) {
            configType = type;
            applier = a;
        }
    }

    /**
     * 설정을 대상에 적용한다.
     *
     * @param config 설정 인스턴스
     * @param target 적용 대상
     * @param <C> 설정 타입
     * @throws PrivacyKitException 적용 방법이 없거나 다른 타입일 때(INTERNAL), 설정 적용 오류(INVALID_CONFIG·IO_FAILED)
     */
    @SuppressWarnings("unchecked")
    public static <C> void apply(C config, Target target) {
        Applier<C> a = (Applier<C>) applier;
        Class<?> type = configType;
        // 등록된 설정 타입의 인스턴스만 받는다(다른 객체를 잘못 넘기면 적용 전에 거부).
        if (a == null || config == null || target == null || !type.isInstance(config)) {
            throw new PrivacyKitException(ErrorCode.INTERNAL, "configuration applier unavailable");
        }
        a.apply(config, target);
    }

    // ------------------------------------------------------------------ 공통 값 검증

    private static void requireArg(boolean ok, String why) {
        if (!ok) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, why);
        }
    }

    /**
     * 문맥 거리 범위(0..256)를 확인한다.
     *
     * @param before 앞 거리
     * @param after 뒤 거리
     */
    public static void contextDistance(int before, int after) {
        requireArg(before >= 0 && before <= MAX_CONTEXT_DISTANCE && after >= 0 && after <= MAX_CONTEXT_DISTANCE,
                "context distance must be 0..256");
    }

    /**
     * 문맥 키워드 길이(2..64)와 유형을 확인한다.
     *
     * @param keyword 키워드
     * @param type 유형
     */
    public static void contextKeyword(String keyword, PrivacyType type) {
        requireArg(keyword != null && keyword.length() >= 2 && keyword.length() <= 64 && type != null,
                "context keyword must be 2..64 chars");
    }

    /**
     * 필드 키 정규식을 안전 정규식으로 컴파일한다.
     *
     * @param keyRegex 정규식
     * @param type 유형
     * @param existing 이미 등록된 개수
     * @return 컴파일된 패턴
     * @throws PrivacyKitException 인자 누락·개수 초과(INVALID_ARGUMENT), 허용되지 않는 정규식(INVALID_CONFIG)
     */
    public static RulePattern fieldKey(String keyRegex, PrivacyType type, int existing) {
        requireArg(keyRegex != null && type != null && existing < MAX_FIELD_KEYS, "key regex and type required");
        try {
            return RulePattern.compile(keyRegex, 0);
        } catch (RulePattern.RegexRejected e) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid field key pattern: " + e.code()
                    + " at " + e.position() + " - " + e.hint());
        }
    }

    /**
     * 최대 입력 문자 수(1 이상)를 확인한다.
     *
     * @param chars 문자 수
     */
    public static void maxInputChars(int chars) {
        requireArg(chars >= 1, "maxInputChars must be >= 1");
    }

    /**
     * 유형을 끌 수 있는지 확인한다. 필수 보호층 유형은 API·설정 어느 경로로도 끌 수 없다.
     *
     * @param type 유형
     * @throws PrivacyKitException 필수 보호층 유형(INVALID_CONFIG)
     */
    public static void disable(PrivacyType type) {
        if (MandatoryProtection.appliesTo(type)) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG,
                    "mandatory protection type cannot be disabled through the API: " + type);
        }
    }

    /**
     * 값이 있고 ID가 중복되지 않았는지 확인한다.
     *
     * @param value 값
     * @param duplicate 같은 ID가 이미 있으면 true
     * @param why 실패 메시지
     */
    public static void unique(Object value, boolean duplicate, String why) {
        requireArg(value != null && !duplicate, why);
    }

    /**
     * 사용자 탐지 패턴을 더 등록할 수 있는지 확인한다.
     *
     * @param existing 이미 등록된 개수
     */
    public static void patternCount(int existing) {
        requireArg(existing < MAX_PATTERNS, "at most 256 detection patterns");
    }

    /**
     * 사전 정의에서 활성 정의의 유형을 읽는다(유형 ID 형식 검증 포함).
     *
     * @param definitions 사전 정의
     * @return 활성 정의 유형(등록 순서)
     */
    public static Set<PrivacyType> dictionaryTypes(List<Map<String, Object>> definitions) {
        Set<PrivacyType> types = new LinkedHashSet<PrivacyType>();
        for (Map<String, Object> definition : definitions) {
            if (!Boolean.FALSE.equals(definition.get("enabled"))) {
                types.add(PrivacyType.of((String) definition.get("type")));
            }
        }
        return types;
    }

    /**
     * 전문 레이아웃 정의를 검증·컴파일한다.
     *
     * @param definitions 레이아웃 정의
     * @return 활성 레이아웃 판정기(활성 정의가 없으면 null)
     */
    public static RecordLayouts layouts(List<Map<String, Object>> definitions) {
        RecordLayouts matcher = definitions.isEmpty() ? null : new RecordLayouts(definitions);
        return matcher == null || matcher.isEmpty() ? null : matcher;
    }

    /**
     * 빌더와 같은 규칙으로 설정 값을 검증만 하는 대상(설정 파싱 시 사용, 엔진을 만들지 않음). 인스턴스마다 ID 중복을 추적한다.
     */
    public static final class Check implements Target {
        private final Set<String> scopes = new HashSet<String>();
        private final Set<String> rules = new HashSet<String>();
        private final Set<String> patterns = new HashSet<String>();
        private int fieldKeys;

        @Override
        public void mode(DetectionMode mode) {
            requireArg(mode != null, "mode required");
        }

        @Override
        public void automaticDetection(boolean on) {
            // 모든 값 허용
        }

        @Override
        public void contextDistance(int before, int after) {
            KitSettings.contextDistance(before, after);
        }

        @Override
        public void maxInputChars(int chars) {
            KitSettings.maxInputChars(chars);
        }

        @Override
        public void enable(PrivacyType type) {
            requireArg(type != null, "type must not be null");
        }

        @Override
        public void disable(PrivacyType type) {
            requireArg(type != null, "type must not be null");
            KitSettings.disable(type);
        }

        @Override
        public void contextKeyword(String keyword, PrivacyType type) {
            KitSettings.contextKeyword(keyword, type);
        }

        @Override
        public void fieldKey(String keyRegex, PrivacyType type) {
            KitSettings.fieldKey(keyRegex, type, fieldKeys);
            fieldKeys++;
        }

        @Override
        public void policy(Policy policy) {
            requireArg(policy != null, "policy required");
        }

        @Override
        public void scope(PolicyScope scope) {
            requireArg(scope != null, "scope required");
            unique(scope, !scopes.add(scope.id()), "duplicate scope id");
        }

        @Override
        public void protectOptions(ProtectOptions options) {
            requireArg(options != null, "options required");
        }

        @Override
        public void pattern(DetectionPattern pattern) {
            unique(pattern, pattern == null || patterns.contains(pattern.id()), "pattern required and id must be unique");
            patternCount(patterns.size());
            patterns.add(pattern.id());
        }

        @Override
        public void rule(ForcedRule rule) {
            unique(rule, rule == null || !rules.add(rule.id()), "rule required and id must be unique");
        }

        @Override
        public void dictionaries(List<Map<String, Object>> definitions) {
            dictionaryTypes(definitions);
        }

        @Override
        public void layouts(List<Map<String, Object>> definitions) {
            KitSettings.layouts(definitions);
        }

        @Override
        public void hmacKey(String keyId, byte[] key) {
            KeyVault.validateKey(keyId, key);
        }

        @Override
        public void encryptionKey(String keyId, byte[] key) {
            KeyVault.validateKey(keyId, key);
        }

        @Override
        public void decryptionKey(String keyId, byte[] key) {
            KeyVault.validateKey(keyId, key);
        }
    }
}
