package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.ProtectionState;
import io.javaprivacykit.metadata.Version;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.ProtectOptions;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 간편 정적 API 표적 검증(UX-01, API-07): 인스턴스 API와 같은 결과, mask·protect 차이, 호출별 옵션 격리, 동시 호출.
 * 입력은 모두 합성 값이다(KR-11).
 */
class JpkTest {

    private static final String IN = "성명: 홍길동 연락처: 010-0000-1234 메일 user@example.com password=Synthetic-1!";

    @Test
    void facadeMatchesInstanceApi() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertEquals(kit.mask(IN), Jpk.mask(IN));
            assertEquals(kit.protect(IN).text(), Jpk.protect(IN).text());
            assertEquals(kit.detect(IN).count(), Jpk.detect(IN).count());
            assertEquals(kit.mask(PrivacyType.PHONE_MOBILE, "010-0000-1234"),
                    Jpk.mask(PrivacyType.PHONE_MOBILE, "010-0000-1234"));
            assertEquals("010-****-****", Jpk.mask(PrivacyType.PHONE_MOBILE, "010-0000-1234", "MASK_LAST:8"));
            assertTrue(Jpk.validate(PrivacyType.CARD_PAN, "4111111111111111").valid());
            assertEquals(ProtectionState.PARTIALLY_MASKED, Jpk.classify("010-****-1234"));
            assertEquals(Version.current().product(), Jpk.version().product());
        }
        assertEquals("", Jpk.mask((CharSequence) null));
    }

    @Test
    void maskNeverRunsReversibleOrExternalActions() {
        Policy p = Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.ENCRYPT)
                .action(PrivacyType.PHONE_MOBILE, ProtectionAction.HMAC).build();
        byte[] key = new byte[32];
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).encryptionKey("e1", key).hmacKey("h1", key).build()) {
            String masked = kit.mask("메일 user@example.com 연락처 010-0000-1234");
            assertEquals("메일 u***@example.com 연락처 010-****-1234", masked); // 암호화·가명 대신 유형 포맷 마스킹
            String prot = kit.protect("메일 user@example.com 연락처 010-0000-1234").text();
            assertTrue(prot.contains("JPK1:e1:") && prot.contains("PSN:h1:"), "protect applies the policy actions");
        }
        // 호출별 옵션(프리셋)은 그 호출에만 적용
        ProtectOptions strict = ProtectOptions.defaults().policy(Policy.of(Policy.Preset.STRICT));
        assertEquals("메일 ****@*******.***", Jpk.maskText("메일 user@example.com", strict));
        assertEquals("메일 u***@example.com", Jpk.mask("메일 user@example.com"));
    }

    @Test
    void concurrentCallsShareOneImmutableInstance() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            final String expected = Jpk.mask(IN);
            List<Future<String>> fs = new ArrayList<Future<String>>();
            for (int i = 0; i < 200; i++) {
                fs.add(pool.submit(new Callable<String>() {
                    @Override
                    public String call() {
                        return Jpk.mask(IN);
                    }
                }));
            }
            for (Future<String> f : fs) {
                assertEquals(expected, f.get(30, TimeUnit.SECONDS));
            }
        } finally {
            pool.shutdownNow();
        }
    }
}
