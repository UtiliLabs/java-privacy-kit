package io.javaprivacykit.internal.store;

import io.javaprivacykit.exception.PrivacyKitException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * 관리 홈 잠금 회귀(QA31 M69): 같은 JVM의 중복 잠금 요청은 채널을 열기 전에 거부되고, 거부된 요청이 기존 보유자의 잠금을
 * 해제하지 않으며, 보유자가 닫은 뒤에만 다시 잠글 수 있음을 확인한다.
 */
class HomeLockRegressionTest {

    @TempDir
    Path dir;

    @Test
    void duplicateLockRequestsDoNotReleaseTheHolder() {
        Home home = Home.resolve(dir.resolve("jpk-home").toString());
        // 같은 홈을 다른 경로 문자열로 지정한 요청도 같은 잠금 키를 쓴다.
        Home alias = Home.resolve(dir.resolve("jpk-home").resolve("state").resolve("..").toString());
        Home.Lock held = home.lock();
        try {
            // 두 번째·다른 경로 문자열 요청은 거부되고, 거부 처리 후에도 보유 상태가 유지되어 다시 거부된다.
            assertThrows(PrivacyKitException.class, home::lock);
            assertThrows(PrivacyKitException.class, alias::lock);
            assertThrows(PrivacyKitException.class, home::lock);
        } finally {
            held.close();
        }
        // 보유자가 해제한 뒤에는 정상적으로 잠글 수 있다.
        Home.Lock again = home.lock();
        try {
            assertThrows(PrivacyKitException.class, home::lock);
            // 감사 잠금은 설정 잠금과 별개 파일이므로 설정 잠금 보유 중에도 얻을 수 있고, 감사 잠금 중복 요청만 거부된다.
            Home.Lock audit = home.auditLock();
            try {
                assertThrows(PrivacyKitException.class, home::auditLock);
            } finally {
                audit.close();
            }
        } finally {
            again.close();
        }
    }
}
