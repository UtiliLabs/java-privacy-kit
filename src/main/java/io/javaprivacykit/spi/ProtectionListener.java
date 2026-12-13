package io.javaprivacykit.spi;

/**
 * NOTIFY 이벤트 리스너(PROT-02). 개발자가 {@link io.javaprivacykit.PrivacyKit.Builder#listener(ProtectionListener)}로 등록한다.
 * 리스너 예외는 보호 처리를 방해하지 않도록 잡아서 진단 코드로만 남긴다. 시뮬레이션에서는 호출하지 않는다(SIM-04).
 */
public interface ProtectionListener {

    /**
     * 이벤트를 받는다(원문 없음).
     *
     * @param event 이벤트
     */
    void onEvent(ProtectionEvent event);
}
