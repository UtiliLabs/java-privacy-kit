package io.javaprivacykit.internal.store;

import java.util.Map;
import java.util.WeakHashMap;

/**
 * 보호 엔진 인스턴스의 유효 탐지 설정 지문(M16) 등록소. 공개 API를 늘리지 않고 증분 검사 기록·기준선이 같은 규칙 ID·revision에서
 * 규칙 내용이 바뀐 경우를 구분하도록 내부에서 전달한다. 지문은 설정 내용의 SHA-256 요약(16진수)만 담으며 원문 설정·비밀값을
 * 보관하지 않는다. 약한 참조이므로 인스턴스가 해제되면 함께 사라진다.
 */
public final class KitFingerprints {

    private static final Map<Object, Object> FINGERPRINTS = new WeakHashMap<Object, Object>();

    private KitFingerprints() {
    }

    /**
     * 인스턴스의 지문을 기록한다(생성 시 한 번).
     *
     * @param owner 보호 엔진 인스턴스
     * @param fingerprint 유효 설정 요약(16진수)
     */
    public static void put(Object owner, String fingerprint) {
        if (owner == null || fingerprint == null) {
            return;
        }
        synchronized (FINGERPRINTS) {
            FINGERPRINTS.put(owner, fingerprint);
        }
    }

    /**
     * 처음 조회할 때 계산하는 지문을 기록한다(인스턴스 생성 비용을 늘리지 않음). 공급자는 불변 스냅샷만 참조해야 한다.
     *
     * @param owner 보호 엔진 인스턴스
     * @param fingerprint 지문 공급자(한 번만 호출)
     */
    public static void putLazy(Object owner, java.util.function.Supplier<String> fingerprint) {
        if (owner == null || fingerprint == null) {
            return;
        }
        synchronized (FINGERPRINTS) {
            FINGERPRINTS.put(owner, fingerprint);
        }
    }

    /**
     * 정규 설정 문자열의 SHA-256 요약(16진수). 입력 문자열은 보관하지 않는다.
     *
     * @param canonical 정규 설정 문자열
     * @return 64자리 16진수
     */
    public static String digest(CharSequence canonical) {
        try {
            byte[] d = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(canonical.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder b = new StringBuilder(64);
            for (byte x : d) {
                b.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
            }
            return b.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new io.javaprivacykit.exception.PrivacyKitException(io.javaprivacykit.exception.ErrorCode.UNSUPPORTED_RUNTIME, "SHA-256 unavailable");
        }
    }

    /**
     * @param owner 보호 엔진 인스턴스
     * @return 기록된 지문(없으면 빈 문자열: 호출자는 기록 재사용을 하지 않는 안전 방향으로 처리한다)
     */
    public static String of(Object owner) {
        if (owner == null) {
            return "";
        }
        synchronized (FINGERPRINTS) {
            Object value = FINGERPRINTS.get(owner);
            if (value instanceof java.util.function.Supplier) {
                // 지연 계산은 한 번만 하고 결과로 바꿔 둔다.
                value = ((java.util.function.Supplier<?>) value).get();
                FINGERPRINTS.put(owner, value);
            }
            return value == null ? "" : value.toString();
        }
    }
}
