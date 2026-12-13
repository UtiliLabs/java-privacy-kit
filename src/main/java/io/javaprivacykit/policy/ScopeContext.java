package io.javaprivacykit.policy;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 신뢰된 호출자 업무 범위 정보(POL-01/03, FQA-31). 호출하는 애플리케이션 코드·Agent가 알고 있는 실행 위치(WAS 인스턴스,
 * 애플리케이션, logger, 패키지, 채널, HTTP 경로, 필드, 파일 경로, 업무 코드, 국가)를 담아 {@link PolicyScope} 선택에 쓴다.
 * 보호 대상 입력 문자열 안의 값(예: 로그 본문의 {@code logger=...})은 범위 결정에 쓰지 않는다. 불변이며 스레드 안전하다.
 */
public final class ScopeContext {
    /** 범위 차원 이름(설정 키와 같다) */
    public static final List<String> DIMENSIONS = Collections.unmodifiableList(Arrays.asList("instance", "application", "logger",
            "package", "channel", "httpPath", "field", "filePath", "businessCode", "country"));
    /** 값 최대 길이 */
    static final int MAX_VALUE = 512;
    private static final ScopeContext EMPTY = new ScopeContext(Collections.<String, String>emptyMap());

    private final Map<String, String> values;

    private ScopeContext(Map<String, String> values) {
        this.values = values;
    }

    /**
     * 빈 범위 정보를 돌려준다.
     *
     * @return 빈 범위 정보
     */
    public static ScopeContext empty() {
        return EMPTY;
    }

    /**
     * 새 범위 정보 빌더를 만든다.
     *
     * @return 새 빌더
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * 차원 값.
     *
     * @param dimension {@link #DIMENSIONS}의 이름
     * @return 값, 지정하지 않았으면 null
     */
    public String get(String dimension) {
        return values.get(dimension);
    }

    /**
     * 지정한 차원과 값(변경 불가, 삽입 순서)을 돌려준다.
     *
     * @return 지정한 차원과 값(변경 불가, 삽입 순서)
     */
    public Map<String, String> values() {
        return values;
    }

    /** 차원 이름과 값을 검증한다(제어 문자·과도한 길이·알 수 없는 차원 거부). */
    static String check(String dimension, String value) {
        if (dimension == null || !DIMENSIONS.contains(dimension)) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "unknown scope dimension; use one of " + DIMENSIONS);
        }
        if (value == null || value.isEmpty() || value.length() > MAX_VALUE) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "scope value must be 1.." + MAX_VALUE + " characters: " + dimension);
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) {
                throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "scope value contains control characters: " + dimension);
            }
        }
        return value;
    }

    @Override
    public String toString() {
        // 값은 업무 식별 정보일 수 있으므로 차원 이름만 보인다.
        return "ScopeContext" + values.keySet();
    }

    /** {@link ScopeContext} 빌더(스레드 안전하지 않음) */
    public static final class Builder {
        private final Map<String, String> values = new LinkedHashMap<String, String>();

        private Builder() {
        }

        /**
         * 차원 값을 지정한다.
         *
         * @param dimension {@link #DIMENSIONS}의 이름
         * @param value     값(1~512자, 제어 문자 없음)
         * @return 이 빌더
         * @throws PrivacyKitException 알 수 없는 차원·잘못된 값({@link ErrorCode#INVALID_ARGUMENT})
         */
        public Builder with(String dimension, String value) {
            values.put(dimension, check(dimension, value));
            return this;
        }

        /**
         * WAS·JVM 인스턴스 이름을 지정한다.
         *
         * @param v WAS·JVM 인스턴스 이름
         * @return 이 빌더
         */
        public Builder instance(String v) {
            return with("instance", v);
        }

        /**
         * 애플리케이션(웹 애플리케이션) 이름을 지정한다.
         *
         * @param v 애플리케이션(웹 애플리케이션) 이름
         * @return 이 빌더
         */
        public Builder application(String v) {
            return with("application", v);
        }

        /**
         * logger 이름을 지정한다.
         *
         * @param v logger 이름
         * @return 이 빌더
         */
        public Builder logger(String v) {
            return with("logger", v);
        }

        /**
         * Java 패키지 이름을 지정한다.
         *
         * @param v Java 패키지 이름
         * @return 이 빌더
         */
        public Builder packageName(String v) {
            return with("package", v);
        }

        /**
         * 업무 채널을 지정한다.
         *
         * @param v 업무 채널
         * @return 이 빌더
         */
        public Builder channel(String v) {
            return with("channel", v);
        }

        /**
         * HTTP 요청 경로(질의 문자열 제외)를 지정한다.
         *
         * @param v HTTP 요청 경로(질의 문자열 제외)
         * @return 이 빌더
         */
        public Builder httpPath(String v) {
            return with("httpPath", v);
        }

        /**
         * 업무 필드 이름을 지정한다.
         *
         * @param v 업무 필드 이름
         * @return 이 빌더
         */
        public Builder field(String v) {
            return with("field", v);
        }

        /**
         * 파일 경로를 지정한다.
         *
         * @param v 파일 경로
         * @return 이 빌더
         */
        public Builder filePath(String v) {
            return with("filePath", v);
        }

        /**
         * 업무 코드를 지정한다.
         *
         * @param v 업무 코드
         * @return 이 빌더
         */
        public Builder businessCode(String v) {
            return with("businessCode", v);
        }

        /**
         * 국가 코드를 지정한다.
         *
         * @param v 국가 코드
         * @return 이 빌더
         */
        public Builder country(String v) {
            return with("country", v);
        }

        /**
         * 불변 범위 정보를 돌려준다.
         *
         * @return 불변 범위 정보
         */
        public ScopeContext build() {
            return values.isEmpty() ? EMPTY : new ScopeContext(Collections.unmodifiableMap(new LinkedHashMap<String, String>(values)));
        }
    }
}
