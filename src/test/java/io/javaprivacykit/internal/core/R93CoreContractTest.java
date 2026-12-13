package io.javaprivacykit.internal.core;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.protection.ProtectOptions;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import java.util.Base64;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** Added during source development; execution is deferred to the independent verification phase. */
class R93CoreContractTest {
    @Test void disabledIsNotComplete(){
        try(PrivacyKit k=PrivacyKit.builder().automaticDetection(false).build()){
            assertEquals(Completeness.DISABLED,k.detect("password=synthetic").completeness());
            assertEquals(Completeness.DISABLED,k.protect("password=synthetic").completeness());
        }
    }
    @Test void explicitPayloadIsProtectedWithoutTreatingOrdinaryBase64AsASecret(){
        String encoded=Base64.getEncoder().encodeToString("password=QA!Synthetic".getBytes(StandardCharsets.UTF_8));
        try(PrivacyKit k=PrivacyKit.create()){
            // S09: 명시 payload의 정규 Base64는 디코딩 논리값에서 정책대로 보호한 뒤 같은 표기(Base64)로 다시 쓴다(전체 제거로 대체하지 않음).
            String protectedPayload=Base64.getEncoder().encodeToString("password=[REDACTED]".getBytes(StandardCharsets.UTF_8));
            String out=k.protect("payload="+encoded+" status=OK",ProtectOptions.defaults().recheck(false)).text();
            assertEquals("payload="+protectedPayload+" status=OK",out);
            String decoded=new String(Base64.getDecoder().decode(out.substring(8,out.indexOf(' '))),StandardCharsets.UTF_8);
            assertEquals("password=[REDACTED]",decoded);
            assertFalse(decoded.contains("QA!Synthetic")||out.contains(encoded));
        }
    }
    @Test void configuredCardPolicyIsCheckedAgainstOutput(){
        try(PrivacyKit k=PrivacyKit.builder().policy(Policy.builder().format(PrivacyType.CARD_PAN,"KEEP:2,2").build()).build()){
            assertTrue(k.verify("cardNumber=41************11").ok());
            assertFalse(k.verify("cardNumber=4111********1111").ok());
        }
    }
    @Test void independentFailureMarkersCannotBecomeSuccess(){
        try(PrivacyKit k=PrivacyKit.create()){
            assertFalse(k.verify("[JPK:PROTECTION_INCOMPLETE]").ok());
            assertEquals(Completeness.PARTIAL,k.protect("[JPK:PROTECTION_INCOMPLETE]").completeness());
        }
    }
    @Test void boundedVariableTargetCanSatisfyTrailingCondition(){
        ForcedRule rule=ForcedRule.builder("QA_RANGE").type(PrivacyType.INTERNAL_CODE).anchor("ref=")
            .targetRange(2,6,ForcedRule.CharClass.DIGIT).expect("34").action(ProtectionAction.REDACT).build();
        try(PrivacyKit k=PrivacyKit.builder().automaticDetection(false).rule(rule).build()){
            assertEquals("ref=[REDACTED]34",k.protect("ref=1234").text());
        }
    }
}
