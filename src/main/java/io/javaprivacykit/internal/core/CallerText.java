package io.javaprivacykit.internal.core;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 공개 API 경계에서 호출자가 제공한 객체(CharSequence·목록)를 읽는 공통 처리(API-13, SEC-03, M08).
 *
 * <p>호출자 구현의 {@code toString()}·{@code length()}·반복자가 던진 예외 메시지에는 입력 원문이 들어 있을 수 있다. 이 클래스는
 * 호출자 코드를 한 번만 실행해 불변 사본을 만들고, 실행 오류는 원문 메시지와 원인 예외 없이 안정 오류 코드로 바꾼다. 같은 요청에서
 * 호출자 객체를 여러 번 읽어 서로 다른 내용을 처리하는 일(검사와 사용 사이 변경)도 막는다.</p>
 */
public final class CallerText {

    private CallerText() {
    }

    /**
     * 호출자 문자열을 한 번 읽어 사본을 만든다.
     *
     * @param input 호출자 입력(null 불가, 호출자가 먼저 확인)
     * @return 입력 사본
     * @throws PrivacyKitException 호출자 구현 오류 또는 null 반환({@link ErrorCode#INVALID_ARGUMENT}, 원문 없음)
     */
    public static String text(CharSequence input) {
        String text;
        try {
            text = input instanceof String ? (String) input : input.toString();
        } catch (RuntimeException e) {
            // PrivacyKitException을 포함해 호출자 코드가 던진 모든 실행 예외는 메시지를 버리고 형식 이름만 남긴다.
            throw unreadable("input text", e);
        }
        if (text == null) {
            throw unreadable("input text", null);
        }
        return text;
    }

    /** 불변 문자열에는 콜백이 없다. 그 외 구현만 인스턴스 재진입 범위에서 읽는다. */
    public static String text(Object owner, CharSequence input) {
        return input instanceof String ? (String) input : CallbackScope.run(owner, () -> text(input));
    }

    /**
     * 호출자 목록을 한 번 순회해 불변 사본을 만든다(배치 입력).
     *
     * @param items 호출자 목록(null 불가)
     * @param maxChars 단일 요청의 문자 예산
     * @param snapshot 항목별 불변 사본 생성기
     * @return 입력 순서의 불변 사본
     */
    public static List<CharSequence> items(List<? extends CharSequence> items, long maxChars,
            java.util.function.Function<CharSequence,CharSequence> snapshot) {
        // 결과 객체도 항목마다 필요하므로 빈 문자열 역시 요청당 후보 수 상한에 포함한다.
        final int limit = 100000;
        List<CharSequence> copy = new ArrayList<>();
        try {
            int expected = items.size();
            if (expected < 0 || expected > limit) throw batchLimit();
            for (CharSequence item : items) {
                if (copy.size() >= expected || Thread.currentThread().isInterrupted()) throw batchLimit();
                // 지연 생성 목록도 큰 원본 객체를 먼저 전부 보관하지 않는다.
                CharSequence value = snapshot.apply(item);
                if (value != null && (maxChars -= value.length()) < 0) throw batchLimit();
                copy.add(value);
            }
            if (copy.size() != expected) throw new IllegalArgumentException();
        } catch (RuntimeException e) {
            throw unreadable("batch inputs", e);
        }
        return Collections.unmodifiableList(copy);
    }

    /**
     * 호출자 코드 실행 오류를 원문 없는 입력 오류로 바꾼다.
     *
     * @param what  읽으려던 대상(고정 문구)
     * @param cause 호출자 예외(null 허용, 메시지·원인은 보존하지 않음)
     * @return 안전한 제품 예외
     */
    public static PrivacyKitException unreadable(String what, RuntimeException cause) {
        return failure(ErrorCode.INVALID_ARGUMENT, what + " could not be read", cause);
    }

    public static PrivacyKitException batchLimit() {
        return new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "batch limit exceeded or interrupted");
    }

    /** 외부 제품 예외는 같은 오류 코드만 유지한다. 메시지와 cause·suppressed는 전파하지 않는다. */
    public static PrivacyKitException failure(ErrorCode fallback, String message, RuntimeException error) {
        ErrorCode code = error instanceof PrivacyKitException ? ((PrivacyKitException) error).code() : fallback;
        return new PrivacyKitException(code, message);
    }

    /** 외부 팩토리와 문자셋 생성도 실제 사용 인스턴스의 재진입 경계에서 수행한다. */
    public static <T> T external(Object owner, java.util.function.Supplier<T> call) {
        try { return CallbackScope.run(owner, call); }
        catch (RuntimeException e) { throw failure(ErrorCode.PROCESSING_FAILED, "external callback failed", e); }
    }

    @FunctionalInterface
    public interface IoCall<T> { T call() throws IOException; }

    /** 호출자가 소유한 입출력 메서드 한 건에만 재진입·실행 예외 경계를 적용한다. */
    public static <T> T io(Object owner, IoCall<T> call) throws IOException {
        try {
            return owner == null ? call.call() : CallbackScope.run(owner, () -> {
                try { return call.call(); }
                catch (IOException e) { throw new java.io.UncheckedIOException(e); }
            });
        } catch (java.io.UncheckedIOException e) {
            // 전달된 checked 예외는 공개 진입점에서 고정 문구로 변환한다.
            throw e.getCause();
        } catch (RuntimeException e) {
            throw failure(ErrorCode.IO_FAILED, "external input or output failed", e);
        }
    }
}
