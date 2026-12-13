package io.javaprivacykit.detection;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.internal.core.AuditProbe;
import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.io.StructuredInput;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.ProtectOptions;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** 합성 비밀값과 구조 보존 계약의 독립 검증 회귀. */
class CredentialSafetyTest {
    @Test void punctuationOnlyIsNotRedaction() {
        try (PrivacyKit k=PrivacyKit.create()) {
            String input="{\"password\":\"***\"}";
            assertEquals("{\"password\":\"[REDACTED]\"}",k.protect(input,ProtectOptions.defaults().recheck(false)).text());
            assertEquals("{\"password\":\"[REDACTED]\"}",k.protect("{\"password\":\"[REDACTED]\"}").text());
        }
    }
    @Test void independentCoverageAndBudget() {
        String s="{\"password\":\"abc\",\"count\":7}";
        assertFalse(AuditProbe.coveredJson(s,Policy.defaults(),new WorkLimit(10000),(t,a,b)->false));
        assertTrue(AuditProbe.coveredJson(s,Policy.defaults(),new WorkLimit(10000),(t,a,b)->t==PrivacyType.PASSWORD&&s.substring(a,b).equals("abc")));
        assertFalse(AuditProbe.coveredJson(s,Policy.defaults(),new WorkLimit(1),(t,a,b)->true));
        assertTrue(AuditProbe.coveredJson("{\"password\":\"[REDACTED]\"}",Policy.defaults(),new WorkLimit(10000),(t,a,b)->false));
        assertFalse(AuditProbe.coveredJson("{\"pass\\u0077ord\":\"a\\u0062c\"}",Policy.defaults(),new WorkLimit(10000),(t,a,b)->false));
    }
    @Test void numericJsonCompatiblePolicy() {
        Policy p=Policy.builder().action(PrivacyType.CREDIT_SCORE,ProtectionAction.REPLACE).format(PrivacyType.CREDIT_SCORE,"REPLACE:0")
                .action(PrivacyType.INCOME,ProtectionAction.REPLACE).format(PrivacyType.INCOME,"REPLACE:0").build();
        try (PrivacyKit k=PrivacyKit.builder().policy(p).build()) {
            StructuredInput.Result r=StructuredInput.protect(k,"{\"creditScore\":785,\"annualIncome\":58000000,\"count\":7}",InputFormat.JSON,null);
            assertTrue(r.structurePreserved());
            assertEquals("{\"creditScore\":0,\"annualIncome\":0,\"count\":7}",r.protection().text());
        }
    }
    /** 최초 탐지와 독립인 JSON 숫자 및 명시 식별번호 경계 확인. */
    @Test void highRiskExplicitScalarAudit(){
        for(String s:new String[]{"{\"otp\":482913}","{\"rrn\":\"900101-1234568\"}","{\"cardNumber\":\"4111111111111111\"}","{\"accountNo\":\"123456789012\"}"}){
            assertFalse(AuditProbe.coveredJson(s,Policy.defaults(),new WorkLimit(10000),(t,a,b)->false));
            assertTrue(AuditProbe.coveredJson(s,Policy.defaults(),new WorkLimit(10000),(t,a,b)->b>a));
        }
        assertTrue(AuditProbe.coveredJson("{\"password\":\"abc\"}",Policy.defaults(),new WorkLimit(10000),java.util.Collections.<PrivacyType>emptySet(),(t,a,b)->false));
    }
    @Test void independentXmlLeafAudit(){
        String s="<doc><password>abc&amp;def</password><count>7</count></doc>";
        assertFalse(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(10000),null,(t,a,b)->false));
        assertTrue(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(10000),null,(t,a,b)->t==PrivacyType.PASSWORD&&s.substring(a,b).equals("abc&amp;def")));
        assertTrue(AuditProbe.covered("<doc><!-- <password>abc</password> --><count>7</count></doc>",Policy.defaults(),new WorkLimit(10000),null,(t,a,b)->false));
        try(PrivacyKit k=PrivacyKit.create()){
            assertEquals("<doc><password>[REDACTED]</password><count>7</count></doc>",k.protect(s,ProtectOptions.defaults().recheck(false)).text());
        }
    }
    @Test void independentCoverageExpandedPaths(){
        Policy policy=Policy.of(Policy.Preset.WAS_LOG);
        String v="Synth!A9";
        for(String text:new String[]{"<r password=\""+v+"\"/>","<r><password><v><![CDATA["+v+"]]></v></password></r>","password="+v,"UPDATE qa SET password='"+v+"'","비밀번호는 \""+v+"\"입니다.","The user supplied password '"+v+"' during login.","Authorization: Bearer "+v,"Cookie: sessionId="+v}){
            assertFalse(AuditProbe.covered(text,policy,new WorkLimit(100000),null,(t,a,b)->false),text);
            String value=text.startsWith("Cookie:")?"sessionId="+v:v;
            assertTrue(AuditProbe.covered(text,policy,new WorkLimit(100000),null,(t,a,b)->text.substring(a,b).equals(value)),text);
            try(PrivacyKit k=PrivacyKit.builder().policy(policy).build()){
                assertEquals(text.replace(value,"[REDACTED]"),k.protect(text,ProtectOptions.defaults().recheck(false)).text());
            }
        }
        for(InputFormat format:new InputFormat[]{InputFormat.YAML,InputFormat.CSV,InputFormat.TSV}){
            String text=format==InputFormat.YAML?"password:\n  - \""+v+"\"\n":format==InputFormat.CSV?"password,status\n"+v+",OK\n":"password\tstatus\n"+v+"\tOK\n";
            assertFalse(AuditProbe.covered(text,policy,new WorkLimit(100000),null,format,(t,a,b)->false));
            assertTrue(AuditProbe.covered(text,policy,new WorkLimit(100000),null,format,(t,a,b)->text.substring(a,b).equals(v)));
        }
        for(String text:new String[]{"900101-1234568","4242424242424242"}){
            assertFalse(AuditProbe.covered(text,policy,new WorkLimit(100000),null,(t,a,b)->false));
            assertTrue(AuditProbe.covered(text,policy,new WorkLimit(100000),null,(t,a,b)->a==0&&b==text.length()));
        }
    }
}
