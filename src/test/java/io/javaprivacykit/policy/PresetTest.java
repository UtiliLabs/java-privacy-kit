package io.javaprivacykit.policy;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.protection.ProtectOptions;

import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 업무 프리셋 표적 검증(UX-03, POL-01, KR-09): 8종 프리셋의 설명·적용 효과, DEFAULT 대비 차이 조회, 보호 범위 축소 표시,
 * 필수 보호층 유지, Override 우선순위, 권장 모드. 입력은 모두 합성 값이다(KR-11).
 */
class PresetTest {

    private static final String EMAIL = "user@example.com";
    private static final String CARD = "4111 1111 1111 1111";

    private static PrivacyKit kit(Policy.Preset p) {
        return PrivacyKit.builder().policy(Policy.of(p)).build();
    }

    @Test
    void everyPresetHasNamesDescriptionsAndUseCases() {
        assertEquals(8, Policy.Preset.values().length);
        for (Policy.Preset p : Policy.Preset.values()) {
            for (Locale l : new Locale[] {Locale.KOREAN, Locale.ENGLISH}) {
                assertFalse(p.displayName(l).isEmpty(), p + " name");
                assertFalse(p.description(l).isEmpty(), p + " description");
                assertFalse(p.useCase(l).isEmpty(), p + " use case");
            }
        }
        assertEquals("엄격", Policy.Preset.STRICT.displayName(Locale.KOREAN));
        assertEquals(Policy.Preset.DEFAULT, Policy.defaults().preset());
        assertFalse(Policy.Preset.AUDIT.protecting());
        assertTrue(Policy.Preset.STRICT.protecting());
    }

    @Test
    void businessPresetsNeverReduceTheDefaultScope() {
        for (Policy.Preset p : Policy.Preset.values()) {
            for (Policy.Difference d : Policy.of(p).differencesFrom(Policy.defaults())) {
                if (p != Policy.Preset.AUDIT) {
                    assertFalse(d.reduction(), p + " must not reduce protection: " + d);
                } else {
                    // AUDIT의 축소는 비필수 유형에서만, 차이 조회로 드러난다
                    assertFalse(TypeCatalog.builtIn().get(d.type()).mandatory(), "mandatory reduced: " + d);
                }
            }
        }
        assertTrue(Policy.defaults().differencesFrom(Policy.defaults()).isEmpty());
        assertFalse(Policy.of(Policy.Preset.AUDIT).differencesFrom(null).isEmpty());
    }

    @Test
    void financeAndWasLogStrengthen() {
        try (PrivacyKit kit = kit(Policy.Preset.FINANCE)) {
            assertEquals("입금 계좌 ***-***-****** (테스트은행)", kit.protect("입금 계좌 123-456-789012 (테스트은행)").text());
            assertTrue(kit.enabledTypes().contains(PrivacyType.TRANSACTION_ID));
            assertTrue(kit.policy().strengthenedTypes().contains(PrivacyType.SALARY));
        }
        try (PrivacyKit kit = kit(Policy.Preset.WAS_LOG)) {
            assertTrue(kit.enabledTypes().contains(PrivacyType.FILE_PATH));
            assertEquals("open /****/******/*.***", kit.protect("open /home/tester/a.log").text());
            assertTrue(kit.policy().strengthenedTypes().contains(PrivacyType.PASSWORD));
        }
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertFalse(kit.enabledTypes().contains(PrivacyType.FILE_PATH)); // DEFAULT는 옵트인 유형을 켜지 않음
        }
    }

    @Test
    void auditDetectsButKeepsMandatoryProtection() {
        try (PrivacyKit kit = kit(Policy.Preset.AUDIT)) {
            String in = "메일 " + EMAIL + " 카드 " + CARD + " password=Synthetic-1!";
            ProtectionResult r = kit.protect(in);
            assertEquals("메일 " + EMAIL + " 카드 41** **** **** **11 password=[REDACTED]", r.text());
            assertEquals(3, kit.detect(in).count());
        }
    }

    @Test
    void strictUsesProtectionModeAndFullMasking() {
        try (PrivacyKit kit = kit(Policy.Preset.STRICT)) {
            assertEquals(DetectionMode.PROTECTION, kit.mode());
            assertEquals("성명: *** 연락처: ***-****-****", kit.protect("성명: 홍길동 연락처: 010-0000-1234").text());
            assertEquals("****@*******.*** password=[REDACTED]", kit.protect(EMAIL + " password=Synthetic-1!").text());
            assertTrue(kit.enabledTypes().contains(PrivacyType.FILE_PATH));
        }
        // 명시한 모드가 프리셋 권장 모드보다 우선
        try (PrivacyKit kit = PrivacyKit.builder().policy(Policy.of(Policy.Preset.STRICT)).mode(DetectionMode.BALANCED)
                .build()) {
            assertEquals(DetectionMode.BALANCED, kit.mode());
        }
    }

    @Test
    void presetValuesCanBeOverridden() {
        Policy p = Policy.builder().preset(Policy.Preset.FINANCE).format(PrivacyType.BANK_ACCOUNT, "KEEP_LAST:4")
                .build();
        try (PrivacyKit kit = PrivacyKit.builder().policy(p).build()) {
            assertEquals("입금 계좌 ***-***-**9012 (테스트은행)", kit.protect("입금 계좌 123-456-789012 (테스트은행)").text());
        }
        assertEquals(ErrorCode.INVALID_CONFIG, assertThrows(PrivacyKitException.class,
                () -> Policy.builder().preset(Policy.Preset.HR).preset(Policy.Preset.MEDICAL)).code());
        assertEquals(ErrorCode.INVALID_CONFIG, assertThrows(PrivacyKitException.class,
                () -> Policy.builder().action(PrivacyType.EMAIL, ProtectionAction.MASK).preset(Policy.Preset.HR)).code());
    }

    @Test
    void perCallPolicyUsesItsOwnPresetScope() {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String in = "open /home/tester/a.log";
            assertEquals(in, kit.protect(in).text());
            ProtectOptions o = ProtectOptions.defaults().policy(Policy.of(Policy.Preset.WAS_LOG));
            assertEquals("open /****/******/*.***", kit.protect(in, o).text()); // 이 호출에만 적용
            assertEquals(in, kit.protect(in).text());
        }
    }
}
