package io.javaprivacykit.internal.admin;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.store.Home;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** 관리자 세션의 수명, 변경 시 무효화 및 복구 코드 일회성을 검증한다(HAND-06). */
class AdminSessionTest {
    @TempDir
    Path temp;

    @Test
    void passwordChangeAndTimeoutRevokeEarlierSessions() {
        Home home = Home.resolve(temp.resolve("home").toString());
        AtomicLong clock = new AtomicLong(1000);
        Admin admin = new Admin(home, millis -> { }, clock::get);
        char[] original = "Synthetic-First9!".toCharArray();
        char[] replacement = "Synthetic-Next9!".toCharArray();
        char[] recovered = "Synthetic-Recover9!".toCharArray();
        try {
            char[] initialRecovery = admin.initialize(original).toCharArray();
            try (Admin.Session prior = admin.authenticate(original);
                 Admin.Session changing = admin.authenticate(original)) {
                char[] fresh = admin.changePassword(changing, replacement).toCharArray();
                // 검증값 세대가 바뀌면 남아 있던 세션과 이전 복구 코드는 사용할 수 없다.
                assertEquals(ErrorCode.AUTH_FAILED,
                        assertThrows(PrivacyKitException.class, () -> prior.sign(new byte[] {1})).code());
                assertEquals(ErrorCode.AUTH_FAILED,
                        assertThrows(PrivacyKitException.class, () -> admin.recover(initialRecovery, recovered)).code());
                try (Admin.Session expiring = admin.authenticate(replacement)) {
                    clock.addAndGet(5 * 60 * 1000L);
                    assertEquals(ErrorCode.AUTH_FAILED,
                            assertThrows(PrivacyKitException.class, () -> expiring.sign(new byte[] {1})).code());
                }
                admin.recover(fresh, recovered);
                assertEquals(ErrorCode.AUTH_FAILED,
                        assertThrows(PrivacyKitException.class, () -> admin.recover(fresh, original)).code());
                Arrays.fill(fresh, '\0');
            } finally {
                Arrays.fill(initialRecovery, '\0');
            }
        } finally {
            Arrays.fill(original, '\0');
            Arrays.fill(replacement, '\0');
            Arrays.fill(recovered, '\0');
        }
    }
}
