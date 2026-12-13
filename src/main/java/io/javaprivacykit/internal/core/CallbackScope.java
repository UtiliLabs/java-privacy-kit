package io.javaprivacykit.internal.core;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.function.Supplier;

/**
 * 사용자 콜백(사용자 보호 함수·NOTIFY 리스너·취소 판정 등) 실행 범위의 공통 재진입 계약(API-13, PERF-03).
 * 콜백 안에서 콜백을 호출한 같은 보호 인스턴스로 다시 들어오면 즉시 제품 예외로 거부하고, 서로 다른 인스턴스 사이의 중첩도
 * 스레드당 {@link #MAX_DEPTH}단계로 제한한다(무한 재귀로 인한 스택 소진을 사전에 차단). 정상 콜백·동시 호출(다른 스레드)·다른 인스턴스의
 * 독립 호출은 영향받지 않는다. 스레드 지역 상태는 콜백이 끝나면 항상 원래대로 복원된다.
 */
public final class CallbackScope {
    private CallbackScope() { }
    /** 스레드당 허용하는 콜백 중첩 단계 */
    public static final int MAX_DEPTH = 4;
    private static final ThreadLocal<Deque<Object>> ACTIVE = new ThreadLocal<Deque<Object>>();

    /** owner의 콜백 안에서 같은 owner로 다시 들어오거나 중첩 한도를 넘으면 거부한다(보호 API 진입 시 호출). */
    public static void checkEntry(Object owner) {
        Deque<Object> active = ACTIVE.get();
        if (active == null || active.isEmpty()) return;
        for (Object o : active) if (o == owner) throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "callback re-entry into the same instance is not allowed");
        if (active.size() >= MAX_DEPTH) throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "callback nesting limit exceeded");
    }

    /**
     * 보호 인스턴스를 받는 보조 API(스트림·구조·객체·파일·검사·연동)의 진입 확인(M58, M59). 빈 입력이라도 종료된 인스턴스는
     * CLOSED로 거부하고, 같은 인스턴스의 콜백 안에서 다시 들어오는 호출을 거부한다. 호출자 콜백보다 먼저 실행해야 한다.
     *
     * @param owner  보호 인스턴스
     * @param closed 인스턴스 종료 여부
     */
    public static void checkOpen(Object owner, boolean closed) {
        if (closed) throw new PrivacyKitException(ErrorCode.CLOSED, "PrivacyKit is closed");
        if (owner != null) checkEntry(owner);
    }

    /** owner의 사용자 콜백을 실행한다. 실행 중에는 같은 owner의 보호 API 재진입이 거부된다. */
    public static <T> T run(Object owner, Supplier<T> callback) {
        Deque<Object> active = ACTIVE.get();
        if (active == null) { active = new ArrayDeque<Object>(); ACTIVE.set(active); }
        if (active.size() >= MAX_DEPTH) throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "callback nesting limit exceeded");
        active.push(owner);
        try {
            return callback.get();
        } finally {
            active.pop();
            if (active.isEmpty()) ACTIVE.remove();
        }
    }

    /** 반환값 없는 콜백 실행 */
    public static void run(Object owner, Runnable callback) {
        run(owner, () -> { callback.run(); return null; });
    }
}
