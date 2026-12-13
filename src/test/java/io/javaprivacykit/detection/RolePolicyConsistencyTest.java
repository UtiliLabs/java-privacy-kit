package io.javaprivacykit.detection;

import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.internal.core.AuditProbe;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.ProtectOptions;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** Original-coordinate roles and shared policy decisions. Synthetic values only. */
class RolePolicyConsistencyTest {
    @Test void roleGrammarAndIndependentCoverage(){
        String value="Qz!synthetic; 82한글";
        for(String input:new String[]{"Set your password to \""+value+"\".",
                "The password which was supplied for the account was ‘"+value+"’.",
                "“"+value+"” is the current password for the operator.",
                "로그인 비밀번호를 \""+value+"\"으로 변경했습니다.",
                "\""+value+"\"이라는 값이 임시 접속 암호입니다."}){
            int a=input.indexOf(value),b=a+value.length();
            assertFalse(AuditProbe.covered(input,Policy.defaults(),new WorkLimit(100000),null,(t,x,y)->false));
            assertTrue(AuditProbe.covered(input,Policy.defaults(),new WorkLimit(100000),null,(t,x,y)->t==PrivacyType.PASSWORD&&x==a&&y==b));
            try(PrivacyKit kit=PrivacyKit.create()){
                assertTrue(kit.detect(input).findings().stream().anyMatch(f->f.type()==PrivacyType.PASSWORD&&f.start()==a&&f.end()==b));
                assertEquals(input.replace(value,"[REDACTED]"),kit.protect(input,ProtectOptions.defaults().recheck(false)).text());
                assertFalse(kit.verify(input).ok());
            }
        }
    }
    @Test void normalRoleTextRemainsUnchanged(){
        try(PrivacyKit kit=PrivacyKit.create()){
            for(String text:new String[]{"The password policy was changed; task QZ-READY completed.","Set your password to continue.","Change your password to access the portal.","The password that was used is required.","비밀번호를 재설정합니다.","UPDATE qa SET password = :pw WHERE id = 7"}){
                assertEquals(text,kit.protect(text).text());
            }
        }
    }
    @Test void incompleteAndUnmaskedSecretStates(){
        try(PrivacyKit kit=PrivacyKit.create()){
            assertFalse(kit.verify("[JPK:PROTECTION_INCOMPLETE]").ok());
            assertFalse(kit.verify("[JPK:UNSCANNED]").ok());
            assertFalse(kit.verify("Set your password to \"***\".").ok());
            assertFalse(kit.verify("Set your password to \"not*protected\".").ok());
            assertTrue(kit.verify("Set your password to \"[REDACTED]\".").ok());
        }
    }
    @Test void partialMaskMustMeetPolicy(){
        try(PrivacyKit kit=PrivacyKit.create()){
            assertFalse(kit.verify("cardNumber=4242-****-4242-4242").ok());
            assertTrue(kit.verify("cardNumber=42**-****-****-**42").ok());
            assertEquals("cardNumber=42**-****-****-**42",kit.protect("cardNumber=4242-****-4242-4242").text());
        }
    }
    @Test void rulePolicyAgreement(){
        PrivacyType t=PrivacyType.of("QA_POLICY_TEST");
        for(ProtectionAction action:new ProtectionAction[]{ProtectionAction.DETECT,ProtectionAction.REDACT,ProtectionAction.REPLACE,ProtectionAction.MASK,ProtectionAction.BLOCK,ProtectionAction.HASH,ProtectionAction.HMAC,ProtectionAction.ENCRYPT,ProtectionAction.CUSTOM,ProtectionAction.NOTIFY}){
            DetectionPattern p=DetectionPattern.builder("QA34").type(t).pattern("QZCODE[0-9]{6}").action(action).build();
            Policy policy=Policy.builder().action(t,ProtectionAction.DETECT).build();
            try(PrivacyKit kit=PrivacyKit.builder().policy(policy).pattern(p).build()){
                String text="QZCODE583920";
                assertEquals(action,kit.detect(text).findings().get(0).action());
                assertEquals(Policy.modifying(action),!kit.verify(text).ok());
                // 규칙이 요청한 액션은 requestedAction()으로 보존된다. 키·사용자 보호 함수가 없어 안전 제거된 항목의
                // 최종 적용 액션 action()은 REDACT이고 사유가 함께 남는다(ProtectionResult.Item 공개 계약).
                io.javaprivacykit.ProtectionResult.Item item=kit.protect(text).items().get(0);
                assertEquals(action,item.requestedAction());
                boolean keyMissing=action==ProtectionAction.HMAC||action==ProtectionAction.ENCRYPT;
                boolean substituted=keyMissing||action==ProtectionAction.CUSTOM;
                assertEquals(substituted?ProtectionAction.REDACT:action,item.action());
                if(substituted)assertTrue(item.reasons().contains(keyMissing?"KEY_MISSING_REDACT":"SAFE_REDACT"),item.reasons().toString());
            }
        }
    }
}
