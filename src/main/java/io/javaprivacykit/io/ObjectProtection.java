package io.javaprivacykit.io;

import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.protection.ProtectOptions;
import io.javaprivacykit.spi.DtoAdapter;

import java.lang.reflect.Array;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 객체 입력을 명시적으로 복사하고 공통 구조화 보호 엔진을 실행하는 공개 API. */
public final class ObjectProtection {

    private static final int MAX_NODES = 20_000;
    private static final int MAX_CHARS = 2 * 1024 * 1024;
    private static final int MAX_DEPTH = 32;

    /** 보호된 불변 객체 사본과 결과 진단. 원본 DTO를 다시 만들어 호출하지 않는다. */
    public static final class Result {
        private final Object value;
        private final ProtectionResult protection;

        private Result(Object value, ProtectionResult protection) {
            this.value = value;
            this.protection = protection;
        }

        /**
         * 보호된 Map, List, 스칼라 사본. 차단되었으면 null.
         *
         * @return 보호된 Map, List, 스칼라 사본. 차단되었으면 null
         */
        public Object value() { return value; }

        /**
         * 보호 처리 상태, 정책 revision 및 안전 진단을 돌려준다.
         *
         * @return 보호 처리 상태, 정책 revision 및 안전 진단
         */
        public ProtectionResult protection() { return protection; }
    }

    private ObjectProtection() {
    }

    /**
     * Map, List, 배열 및 표준 스칼라 타입을 복사해서 보호한다.
     * 수는 정수 Long/BigInteger 또는 BigDecimal로 표현한다.
     *
     * @return 원본과 분리된 보호 결과
     * @param kit 보호 엔진
     * @param source 원본
     * @param options 옵션
     */
    public static Result protect(PrivacyKit kit, Object source, ProtectOptions options) {
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        Object snapshot;
        try {
            // 호출자 Map·List·반복자 코드는 콜백 범위에서 읽는다. 그 안에서 같은 인스턴스로 다시 들어오면 거부된다(M59).
            snapshot = io.javaprivacykit.internal.core.CallbackScope.run(kit,
                    () -> copy(source, new IdentityHashMap<Object, Boolean>(), 0, new Budget()));
        } catch (RuntimeException e) {
            // 컨테이너 검증 오류 코드는 보존하되 호출자의 예외 메시지는 반환하지 않는다(API-13, SEC-03).
            throw io.javaprivacykit.internal.core.CallerText.failure(ErrorCode.PROCESSING_FAILED, "object input could not be read", e);
        }
        StructuredInput.Result result = StructuredInput.protect(kit, Json.write(snapshot), InputFormat.JSON, options);
        ProtectionResult protection = result.protection();
        Object output = protection.blocked() ? null
                : copy(Json.parse(protection.text()), new IdentityHashMap<Object, Boolean>(), 0, new Budget());
        return new Result(output, protection);
    }

    /**
     * 호출자가 제공한 DTO 어댑터를 한 번 호출해 필드만 대상으로 보호한다.
     *
     * @return 보호된 불변 필드 맵과 처리 상태
     * @param <T> 대상 형식
     * @param kit 보호 엔진
     * @param dto 대상 객체
     * @param adapter 어댑터
     * @param options 옵션
     */
    public static <T> Result protectDto(PrivacyKit kit, T dto, DtoAdapter<T> adapter, ProtectOptions options) {
        if (adapter == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "explicit DTO adapter is required");
        }
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        Map<String, ?> fields;
        try {
            // DTO 어댑터는 종료·재진입 확인 뒤 콜백 범위에서 한 번만 호출한다(M58, M59).
            fields = io.javaprivacykit.internal.core.CallbackScope.run(kit, () -> adapter.fields(dto));
        } catch (PrivacyKitException e) {
            throw new PrivacyKitException(e.code() == ErrorCode.CLOSED ? ErrorCode.CLOSED : ErrorCode.PROCESSING_FAILED, "DTO adapter failed");
        } catch (RuntimeException e) {
            throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "DTO adapter failed");
        }
        if (fields == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "DTO adapter did not return fields");
        }
        return protect(kit, fields, options);
    }

    private static final class Budget {
        int nodes;
        int chars;

        void text(String value) {
            if (value.length() > MAX_CHARS - chars) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "object input exceeds text limit");
            }
            chars += value.length();
        }
    }

    private static Object copy(Object value, IdentityHashMap<Object, Boolean> active, int depth, Budget budget) {
        if (depth > MAX_DEPTH || ++budget.nodes > MAX_NODES) {
            throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "object input exceeds structure limit");
        }
        if (value == null || value instanceof Boolean || value instanceof Integer || value instanceof Long) {
            return value;
        }
        if (value instanceof String || value instanceof Character || value instanceof char[]) {
            if (value instanceof char[] && ((char[]) value).length > MAX_CHARS - budget.chars) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "object input exceeds text limit");
            }
            String text = value instanceof char[] ? new String((char[]) value) : value.toString();
            budget.text(text);
            return text;
        }
        if (value instanceof Byte || value instanceof Short) {
            return ((Number) value).intValue();
        }
        if (value instanceof Double || value instanceof Float) {
            double number = ((Number) value).doubleValue();
            if (!Double.isFinite(number)) {
                throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "non-finite object number");
            }
            return new BigDecimal(value.toString());
        }
        if (value.getClass() == BigInteger.class || value.getClass() == BigDecimal.class) {
            BigInteger magnitude = value instanceof BigInteger ? (BigInteger) value : ((BigDecimal) value).unscaledValue();
            if (magnitude.bitLength() > 3000) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "object number exceeds limit");
            }
            budget.text(value.toString());
            return value;
        }
        if (active.put(value, Boolean.TRUE) != null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "cyclic object input");
        }
        try {
            if (value instanceof Map) {
                Map<String, Object> fields = new LinkedHashMap<String, Object>();
                for (Map.Entry<?, ?> field : ((Map<?, ?>) value).entrySet()) {
                    if (!(field.getKey() instanceof String)) {
                        throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "object keys must be strings");
                    }
                    String key = (String) field.getKey();
                    budget.text(key);
                    fields.put(key, copy(field.getValue(), active, depth + 1, budget));
                }
                return Collections.unmodifiableMap(fields);
            }
            List<Object> items = new ArrayList<Object>();
            if (value instanceof List) {
                for (Object element : (List<?>) value) {
                    items.add(copy(element, active, depth + 1, budget));
                }
            } else if (value.getClass().isArray()) {
                // Array 접근은 배열 원소에만 사용한다. 임의 객체의 필드나 메서드는 조회하지 않는다.
                for (int i = 0; i < Array.getLength(value); i++) {
                    items.add(copy(Array.get(value, i), active, depth + 1, budget));
                }
            } else {
                throw new PrivacyKitException(ErrorCode.UNSUPPORTED_TYPE, "object type requires an explicit adapter");
            }
            return Collections.unmodifiableList(items);
        } finally {
            active.remove(value);
        }
    }
}
