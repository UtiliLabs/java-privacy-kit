package io.javaprivacykit.internal.resource;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import java.util.function.Supplier;

/**
 * 내장 리소스(기본 설정·카탈로그·버전)의 1회 지연 로딩(CFG-18, API-14). 정적 초기화 홀더와 달리 로딩 실패가 JVM 클래스 초기화
 * 오류(ExceptionInInitializerError·NoClassDefFoundError)로 바뀌지 않으며, 같은 실패를 매 호출마다 명시 제품 예외로 다시 알린다.
 * 실패 후 임의 기본값으로 대체하지 않는다. 성공한 값은 불변이며 모든 스레드가 공유한다.
 *
 * @param <T> 로딩 결과 형식
 */
public final class LoadOnce<T> {
    private final Supplier<T> loader;
    private final ErrorCode fallbackCode;
    private volatile T value;
    private volatile PrivacyKitException failure;

    /**
     * @param loader       로딩 함수(실패는 PrivacyKitException 권장)
     * @param fallbackCode 제품 예외가 아닌 실행 오류를 알릴 오류 코드
     */
    public LoadOnce(Supplier<T> loader, ErrorCode fallbackCode) {
        this.loader = loader;
        this.fallbackCode = fallbackCode;
    }

    /** 로딩된 값. 실패했으면 같은 코드·메시지의 새 제품 예외를 던진다. */
    public T get() {
        T v = value;
        if (v != null) return v;
        synchronized (this) {
            if (value != null) return value;
            if (failure != null) throw copy(failure);
            try {
                T loaded = loader.get();
                if (loaded == null) throw new PrivacyKitException(fallbackCode, "built-in resource unavailable");
                value = loaded;
                return loaded;
            } catch (PrivacyKitException e) {
                failure = e;
                throw copy(e);
            } catch (RuntimeException e) {
                failure = new PrivacyKitException(fallbackCode, "built-in resource unavailable (" + e.getClass().getSimpleName() + ")");
                throw copy(failure);
            }
        }
    }

    private static PrivacyKitException copy(PrivacyKitException e) {
        String m = e.getMessage() == null ? "" : e.getMessage();
        String prefix = e.code().name() + ": ";
        return new PrivacyKitException(e.code(), m.startsWith(prefix) ? m.substring(prefix.length()) : m);
    }
}
