package io.javaprivacykit.internal.engine;

import io.javaprivacykit.*;
import io.javaprivacykit.internal.core.AuditProbe;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.protection.ProtectOptions;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** 원문 값 열거 감사의 독립성 및 경계 검증. 합성 인증값만 사용한다. */
class CredentialValueAuditTest {
    @Test void independentlyRejectsMissingAndPartialEdits(){
        String v="Jq!synthetic83";
        for(String s:new String[]{"The operator chose \""+v+"\" as the temporary password.",
                "The administrator assigned '"+v+"' to the login password.",
                "The password supplied during recovery is ‘"+v+"’.",
                v+" is the initial password for QA.",
                "비밀번호가 \""+v+"\"로 재설정되었습니다.",
                "테스트 password was assigned \""+v+"\" during setup."}){
            int a=s.indexOf(v),b=a+v.length();
            // No detection engine is invoked. Simulate missing, truncated, and displaced edits.
            assertFalse(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(100000),null,(t,x,y)->false),s);
            assertFalse(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(100000),null,(t,x,y)->x>=a+1&&y<=b),s);
            assertFalse(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(100000),null,(t,x,y)->x==a&&y==b-1),s);
            assertTrue(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(100000),null,(t,x,y)->t==PrivacyType.PASSWORD&&x==a&&y==b),s);
            try(PrivacyKit k=PrivacyKit.create()){
                assertFalse(k.verify(s).ok(),s);
                String out=k.protect(s,ProtectOptions.defaults().recheck(false)).text();
                assertEquals(s.replace(v,"[REDACTED]"),out,s);
                assertTrue(k.verify(out).ok(),s);
            }
        }
        assertFalse(AuditProbe.covered("The password was assigned \"Jq!synthetic83\".",Policy.defaults(),new WorkLimit(1),null,(t,x,y)->true));
    }
    @Test void normalValuesAndCteRemainUnchanged(){
        try(PrivacyKit k=PrivacyKit.create()){
            for(String s:new String[]{"The password field is optional for account recovery.","Set your password to continue.",
                    "The password was not assigned.","비밀번호를 설정하는 방법을 안내합니다.",
                    "WITH q AS (SELECT id FROM jobs) UPDATE users SET password=(SELECT NULL FROM q)",
                    "WITH RECURSIVE q AS (SELECT id FROM jobs), r AS (SELECT id FROM q)\nUPDATE users SET password=(SELECT NULL FROM r)"}){
                assertEquals(s,k.protect(s).text(),s);
                assertTrue(k.verify(s).ok(),s);
            }
            String s="WITH q AS (SELECT id FROM jobs) UPDATE users SET password=(SELECT 'Jq!synthetic83' FROM q)";
            assertEquals(s.replace("Jq!synthetic83","[REDACTED]"),k.protect(s).text());
        }
    }
    @Test void semanticRoleEdgesAndIndependentFaultInjection(){
        String v="Jq!synthetic94";
        String[] yes={
            "Use \""+v+"\" for the login password.",
            "The credential (password) holds \""+v+"\".",
            "Access was restored with the temporary password “"+v+"”.",
            "Which password did the operator use? It was \""+v+"\".",
            "운영자는 \""+v+"\"로 비밀번호를 바꾸었다.",
            "이번에 발급받은 암호 값은 \""+v+"\"입니다.",
            "QA 담당자는 password를 \""+v+"\"로 지정했다.",
            "The technician replaced the password with \""+v+"\"."};
        try(PrivacyKit k=PrivacyKit.create()){
            for(String x:yes){
                int a=x.indexOf(v),b=a+v.length();
                assertFalse(AuditProbe.covered(x,Policy.defaults(),new WorkLimit(100000),null,(t,u,w)->false),x);
                assertFalse(AuditProbe.covered(x,Policy.defaults(),new WorkLimit(100000),null,(t,u,w)->u==a&&w==b-1),x);
                assertTrue(AuditProbe.covered(x,Policy.defaults(),new WorkLimit(100000),null,(t,u,w)->t==PrivacyType.PASSWORD&&u==a&&w==b),x);
                assertFalse(k.verify(x).ok(),x);
                String protectedText=k.protect(x,ProtectOptions.defaults().recheck(false)).text();
                assertEquals(x.replace(v,"[REDACTED]"),protectedText,x);
                assertTrue(k.verify(protectedText).ok(),x);
            }
            for(String x:new String[]{
                "The password is stored in \""+v+"\" for recovery.",
                "The passphrase was used to open \""+v+"\".",
                "The password is used to unlock \""+v+"\".",
                "The operator never entered \""+v+"\" as the password.",
                "UPDATE jobs SET password=CAST(:pw AS VARCHAR(96)) WHERE ref='"+v+"'",
                "암호 관리 정책에 따라 \""+v+"\" 작업을 확인했다."}){
                assertEquals(x,k.protect(x).text(),x);
                assertTrue(k.verify(x).ok(),x);
            }
            String call="신한은행 점검 완료 / 콜백 번호 010-0000-1977 / READY";
            assertEquals(call.replace("010-0000-1977","010-****-1977"),k.protect(call).text());
        }
    }
    /** 인용·숫자·기호가 없는 평문 값도 역할 관계가 명시되면 탐지와 독립 감사가 각각 값으로 판정한다(중간 QA-03). */
    @Test void plainNaturalLanguageCredentialsAreJudgedIndependently(){
        String[][] yes={{"The customer used apple as the password.","apple"},{"고객의 비밀번호는 사과입니다.","사과"},
            {"고객이 사과를 비밀번호로 설정했습니다.","사과"},{"Our team picked lantern for the login password today.","lantern"}};
        try(PrivacyKit k=PrivacyKit.create()){
            for(String[] y:yes){String s=y[0],v=y[1];int a=s.indexOf(v),b=a+v.length();
                // 탐지 엔진을 실행하지 않는 감사 단독 판정: 편집 없음·부분 편집은 미보호, 정확한 편집만 보호(최초 의미 판정 누락 결함주입)
                assertFalse(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(100000),null,(t,x,z)->false),s);
                assertFalse(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(100000),null,(t,x,z)->x==a&&z==b-1),s);
                assertTrue(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(100000),null,(t,x,z)->t==PrivacyType.PASSWORD&&x==a&&z==b),s);
                ProtectionResult r=k.protect(s);
                assertEquals(s.substring(0,a)+"[REDACTED]"+s.substring(b),r.text(),s);
                assertEquals(io.javaprivacykit.detection.Completeness.COMPLETE,r.completeness(),s);
                assertTrue(k.detect(s).findings().stream().anyMatch(f->f.type()==PrivacyType.PASSWORD&&f.start()==a&&f.end()==b),s);
                assertFalse(k.verify(s).ok(),s);assertTrue(k.verify(r.text()).ok(),s);
            }
            // 부정·조언·상태·속성·범주·목적 표현은 값이 아니다.
            for(String s:new String[]{"Set your password to ordinary.","We did not use apple as the password.","He used email as the password reset channel.",
                    "비밀번호는 필수입니다.","비밀번호는 변경대상입니다.","생일을 비밀번호로 사용하지 마세요.","비밀번호는 영문과 숫자 조합입니다.",
                    "The password was changed.","You should never use apple as the password."}){
                assertEquals(s,k.protect(s).text(),s);
                assertTrue(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(100000),null,(t,x,z)->false),s);
            }
        }
    }
}
