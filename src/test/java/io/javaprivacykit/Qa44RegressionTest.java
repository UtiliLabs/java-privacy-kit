package io.javaprivacykit;

import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** 운영 입력의 경계, 감사 일치, 사용자 객체 거부 후 복구를 확인한다. */
class Qa44RegressionTest {
    @Test void quotedAndStructuredBoundaries() {
        try (PrivacyKit k = PrivacyKit.create()) {
            for (String input : Arrays.asList("status=KEEP VIRTUAL_ACCOUNT=\"000-123456-7890\" job=DONE",
                    "status=KEEP authorization=\"Bearer DUMMY_44444444\" job=DONE",
                    "status=KEEP password=\"Demo444!\". job=DONE")) {
                ProtectionResult r = k.protect(input);
                assertEquals("COMPLETE", r.completeness().name());
                assertTrue(r.text().startsWith("status=KEEP "));
                assertTrue(r.text().endsWith(input.substring(input.lastIndexOf('"'))));
                assertNotEquals(input,r.text());
            }
            String json = "{\"salary\":\"412만원\",\"status\":\"KEEP\"}";
            assertEquals("{\"salary\":\"*****\",\"status\":\"KEEP\"}", k.protect(json).text());
            String bad = "state=\"KEEP password=\"Sample44!\" job=DONE";
            assertFalse(k.protect(bad).text().contains("Sample44!"));
            assertFalse(k.verify(bad).ok());
            assertFalse(k.verify(k.protect(bad).text()).ok());
            assertFalse(k.verify("INSERT INTO t(password) VALUES ('Example44!'));").ok());
        }
    }

    @Test void boundedExternalInput() {
        Map<String,Object> profile = new LinkedHashMap<>();
        profile.put("id","TEST_PROFILE");
        profile.put("overrides", profile);
        JpkConfig config = JpkConfig.defaults();
        assertThrows(PrivacyKitException.class, () -> config.withEntry(JpkConfig.Section.PROFILES, profile));
        try (PrivacyKit k = PrivacyKit.create()) {
            List<String> large = Collections.nCopies(16000000,"");
            assertEquals(ErrorCode.LIMIT_EXCEEDED, assertThrows(PrivacyKitException.class, () -> k.detectBatch(large)).code());
            assertEquals(ErrorCode.LIMIT_EXCEEDED, assertThrows(PrivacyKitException.class, () -> k.protectBatch(large)).code());
            assertEquals(2, k.detectBatch(Arrays.asList("ok",null)).size());
        }
    }

    @Test void personalContextAndPunctuation() {
        try (PrivacyKit k = PrivacyKit.create()) {
            assertEquals("우울증 상담 제도를 설명한다.",k.protect("우울증 상담 제도를 설명한다.").text());
            assertEquals("기업의 부채는 518만원이다.",k.protect("기업의 부채는 518만원이다.").text());
            assertFalse(k.protect("회원의 부채는 518만원이다.").text().contains("518"));
            assertFalse(k.protect("The employee's religion is Buddhism.").text().contains("Buddhism"));
            assertFalse(k.protect("주소: 192.0.2.222.").text().contains("192.0.2.222"));
        }
    }
}
