package io.javaprivacykit.io;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** DTO의 명시적 필드와 복합 객체 보호의 불변성·숫자 표현·순환 경계를 검증한다. */
class ObjectProtectionTest {

    @Test
    void supportedValuesAreCopiedAndDecimalsStayExact() {
        Map<String, Object> source = new LinkedHashMap<String, Object>();
        BigDecimal amount = new BigDecimal("0.12345678901234567890123456789");
        String secret = "Object-Fixture-Canary!";
        source.put("amount", amount);
        source.put("password", secret);
        source.put("list", new int[] {1, 2, 3});
        try (PrivacyKit kit = PrivacyKit.create()) {
            ObjectProtection.Result result = ObjectProtection.protect(kit, source, null);
            Map<?, ?> copy = (Map<?, ?>) result.value();
            assertEquals(amount, copy.get("amount"));
            assertNotEquals(secret, copy.get("password"));
            assertEquals(secret, source.get("password"));
            assertThrows(UnsupportedOperationException.class, copy::clear);
            assertEquals(3, ((List<?>) copy.get("list")).size());

            ObjectProtection.Result dto = ObjectProtection.protectDto(kit, secret,
                    value -> Collections.singletonMap("password", value), null);
            assertNotEquals(secret, ((Map<?, ?>) dto.value()).get("password"));
        }
    }

    @Test
    void cyclicObjectsAndUnregisteredDtoAreRejected() {
        List<Object> cyclic = new ArrayList<Object>();
        cyclic.add(cyclic);
        try (PrivacyKit kit = PrivacyKit.create()) {
            assertEquals(ErrorCode.INVALID_ARGUMENT, assertThrows(PrivacyKitException.class,
                    () -> ObjectProtection.protect(kit, cyclic, null)).code());
            assertEquals(ErrorCode.UNSUPPORTED_TYPE, assertThrows(PrivacyKitException.class,
                    () -> ObjectProtection.protect(kit, new Object(), null)).code());
        }
    }
}
