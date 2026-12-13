package io.javaprivacykit.detection;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import org.junit.jupiter.api.Test;
import java.util.Random;
import java.util.Base64;
import static org.junit.jupiter.api.Assertions.*;

/** Synthetic boundary fixtures: exact UTF-16 coordinates and normal suffix preservation. */
class DetectionBoundaryTest {
    private static PrivacyKit kit() { return PrivacyKit.builder().policy(Policy.of(Policy.Preset.WAS_LOG)).build(); }
    private static boolean span(PrivacyKit k, String s, PrivacyType t, int a, int b) {
        for (Finding f : k.detect(s).findings()) if (f.type() == t && f.start() == a && f.end() == b) return true;
        return false;
    }
    @Test void internationalPhoneAndInvalidDomesticGrouping() {
        try (PrivacyKit k = kit()) {
            String s = "+82 10 0000 1234 17";
            assertTrue(span(k,s,PrivacyType.PHONE_MOBILE,0,16));
            assertEquals("+82 10 **** 1234 17",k.protect(s).text());
            assertEquals("0100-000-1234",k.protect("0100-000-1234").text());
        }
    }
    @Test void sameSpanDisambiguationRetainsMandatoryAndCustomPolicy() {
        try (PrivacyKit k = kit()) {
            String s="주민번호=000229-3000003";
            assertTrue(span(k,s,PrivacyType.RRN_KR,5,19));
            assertFalse(span(k,s,PrivacyType.CORPORATE_REG_KR,5,19));
            assertTrue(span(k,"000229-3000003",PrivacyType.CORPORATE_REG_KR,0,14));
            assertTrue(span(k,"법인번호=000229-3000003",PrivacyType.RRN_KR,5,19));
        }
        try (PrivacyKit k=PrivacyKit.builder().policy(Policy.builder().preset(Policy.Preset.WAS_LOG).action(PrivacyType.CORPORATE_REG_KR,ProtectionAction.BLOCK).build()).build()) {
            assertTrue(span(k,"주민번호=000229-3000003",PrivacyType.CORPORATE_REG_KR,5,19));
        }
    }
    @Test void completeConcatenationAndNormalIdentifier() {
        try (PrivacyKit k=kit()) {
            String s="010000012344111111111111111";
            assertTrue(span(k,s,PrivacyType.PHONE_MOBILE,0,11));
            assertTrue(span(k,s,PrivacyType.CARD_PAN,11,27));
            assertEquals("010****123441************11",k.protect(s).text());
            assertEquals("order="+s,k.protect("order="+s).text());
            assertEquals("999999999999999999999999999",k.protect("999999999999999999999999999").text());
        }
    }
    @Test void contextualIdentifiersDoNotCrossSentenceBoundaries() {
        Random r=new Random(32024);
        byte[] d=new byte[48], c=new byte[64]; r.nextBytes(d); r.nextBytes(c);
        String di=Base64.getEncoder().encodeToString(d), ci=Base64.getEncoder().encodeToString(c);
        try (PrivacyKit k=kit()) {
            String s="중복가입확인정보 "+di;
            assertTrue(span(k,s,PrivacyType.DI,9,s.length()));
            assertFalse(k.protect(s).text().contains(di));
            s="연계정보 "+ci;
            assertTrue(span(k,s,PrivacyType.CI,5,s.length()));
            assertFalse(k.protect(s).text().contains(ci));
            s="연계정보 확인 완료. payload="+ci;
            assertEquals(s,k.protect(s).text());
            assertEquals(di,k.protect(di).text());
        }
    }
    @Test void encodedPayloadIsNotAFilePathButExplicitPathStillIs() {
        byte[] bytes=new byte[64]; new Random(4518).nextBytes(bytes); bytes[0]=(byte)255;
        String payload=Base64.getEncoder().encodeToString(bytes);
        try (PrivacyKit k=kit()) {
            assertEquals("payload="+payload,k.protect("payload="+payload).text());
            assertTrue(span(k,"path=/home/tester/a.log",PrivacyType.FILE_PATH,5,23));
        }
    }

}
