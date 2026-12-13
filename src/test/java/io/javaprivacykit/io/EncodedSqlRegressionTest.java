package io.javaprivacykit.io;

import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.ProtectOptions;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** 합성 이스케이프 JSON·SQL 구문·문맥 관계 및 숫자 경계 회귀. */
class EncodedSqlRegressionTest {
    private static PrivacyKit kit() {return PrivacyKit.builder().policy(Policy.of(Policy.Preset.WAS_LOG)).build();}
    private static void exact(PrivacyKit k, String input, String raw, String expected, PrivacyType type) {
        int start=input.indexOf(raw);
        assertTrue(start>=0);
        assertTrue(k.detect(input).findings().stream().anyMatch(f->f.type().equals(type)&&f.start()==start&&f.end()==start+raw.length()),input);
        ProtectionResult result=k.protect(input);
        assertEquals(expected,result.text());
        assertEquals(Completeness.COMPLETE,result.completeness());
        assertTrue(result.residual().isEmpty());
    }
    @Test void encodedObjectAndNestedStringCoordinates() {
        try(PrivacyKit k=kit()) {
            String escaped="{\\\"password\\\":\\\"Synth!Q7\\\",\\\"status\\\":200}";
            exact(k,"payload="+escaped,"Synth!Q7","payload="+escaped.replace("Synth!Q7","[REDACTED]"),PrivacyType.PASSWORD);
            String outer="{\"payload\":\""+escaped+"\"}";
            exact(k,outer,"Synth!Q7",outer.replace("Synth!Q7","[REDACTED]"),PrivacyType.PASSWORD);
            assertEquals(outer.replace("Synth!Q7","[REDACTED]"),StructuredInput.protect(k,outer,InputFormat.JSON,null).protection().text());
            String deep="{\"payload\":\"{\\\"nested\\\":\\\"{\\\\\\\"password\\\\\\\":\\\\\\\"Synth!Q7\\\\\\\"}\\\"}\"}";
            exact(k,deep,"Synth!Q7",deep.replace("Synth!Q7","[REDACTED]"),PrivacyType.PASSWORD);
            String unicode="payload={\\u0022password\\u0022:\\u0022Synth!Q7\\u0022}";
            exact(k,unicode,"Synth!Q7",unicode.replace("Synth!Q7","[REDACTED]"),PrivacyType.PASSWORD);
            String escapedValue="{\"payload\":\"{\\\"\\u0070assword\\\":\\\"\\u0053ynth!Q7\\\"}\"}";
            exact(k,escapedValue,"\\u0053ynth!Q7",escapedValue.replace("\\u0053ynth!Q7","[REDACTED]"),PrivacyType.PASSWORD);
            String quoted="{\"payload\":\"{\\\"password\\\":\\\"Synth\\\\\\\"Q7\\\"}\"}";
            exact(k,quoted,"Synth\\\\\\\"Q7",quoted.replace("Synth\\\\\\\"Q7","[REDACTED]"),PrivacyType.PASSWORD);
        }
    }
    @Test void encodedWhitespaceAndUnicodeBraceCoordinates() {
        try(PrivacyKit k=kit()) {
            for(String text:new String[]{"payload={\\t\\\"password\\\":\\\"Synth!Q7\\\"}",
                    "payload=\\u007b\\u0020\\u0022password\\u0022:\\u0022Synth!Q7\\u0022\\u007d",
                    "payload={\\u0009\\\"password\\\":\\\"Synth!Q7\\\"}"}) {
                exact(k,text,"Synth!Q7",text.replace("Synth!Q7","[REDACTED]"),PrivacyType.PASSWORD);
            }
        }
    }
    @Test void sqlSyntaxAndActualLiteralsAreDifferent() {
        try(PrivacyKit k=kit()) {
            for(String value:new String[]{"?",":password","#{password}","#{password,jdbcType=VARCHAR}","NULL","null","${ENV_PASSWORD}"}) {
                String text="UPDATE users SET password = "+value+" WHERE id = 3";
                assertEquals(text,k.protect(text).text(),text);
            }
            for(String raw:new String[]{"NULL","?",":password","#{password}","${ENV_PASSWORD}","abc''def"}) {
                String text="UPDATE users SET password = '"+raw+"' WHERE id = 3";
                exact(k,text,raw,"UPDATE users SET password = '[REDACTED]' WHERE id = 3",PrivacyType.PASSWORD);
            }
            for(String raw:new String[]{"?","NULL",":password"})exact(k,"password="+raw,raw,"password=[REDACTED]",PrivacyType.PASSWORD);
            for(String field:new String[]{"password","apiKey","otp","clientSecret"}) {
                String text=field+"=${ENV_SECRET} status=OK";
                assertEquals(text,k.protect(text).text());
            }
            exact(k,"apiKey=${ENV_KEY}suffix","${ENV_KEY}suffix","apiKey=[REDACTED]",PrivacyType.API_KEY);
        }
    }
    @Test void nestedCustomCannotExposePartialValueWhenRecheckDisabled() {
        Policy p=Policy.builder().action(PrivacyType.PASSWORD,ProtectionAction.CUSTOM).build();
        try(PrivacyKit k=PrivacyKit.builder().policy(p).customProtector(PrivacyType.PASSWORD,(t,v)->v.substring(0,1)).build()) {
            String input="{\"payload\":\"{\\\"password\\\":\\\"Synth!Q7\\\"}\"}";
            ProtectionResult out=k.protect(input,ProtectOptions.defaults().recheck(false));
            assertFalse(out.text().contains("Synth!Q7"));
            assertTrue(out.text().contains("[REDACTED]")||out.completeness()==Completeness.PARTIAL);
        }
    }
    @Test void personalLoanRequiresOwnerAndKeepsUnrelatedValues() {
        try(PrivacyKit k=kit()) {
            for(String s:new String[]{"고객의 대출금액은 62,500,000원입니다.","The customer's loan amount is $62,500.","고객의 loan amount is $62,500."}) {
                String v=s.contains("$")?"$62,500":"62,500,000";
                int a=s.indexOf(v);
                assertTrue(k.detect(s).findings().stream().anyMatch(f->f.type()==PrivacyType.LOAN_AMOUNT&&f.start()==a&&f.end()==a+v.length()),s);
                assertFalse(k.protect(s).text().contains(v),s);
            }
            for(String s:new String[]{"대출금액은 62,500,000원입니다.","The company's loan amount is $62,500.","고객 조회 완료. 시스템 대출 금액은 62,500,000원입니다."}) assertEquals(s,k.protect(s).text());
        }
    }
    @Test void numericScalarReplacementKeepsJsonGrammar() {
        Policy p=Policy.builder().action(PrivacyType.INCOME,ProtectionAction.REPLACE).format(PrivacyType.INCOME,"REPLACE:0").build();
        try(PrivacyKit k=PrivacyKit.builder().policy(p).build()) {
            for(String n:new String[]{"-1234","1234.50","1.23e5"}) {
                assertEquals("{\"annualIncome\":0}",StructuredInput.protect(k,"{\"annualIncome\":"+n+"}",InputFormat.JSON,null).protection().text());
            }
        }
    }
    /** SQL 비값 토큰과 실제 리터럴을 같은 문맥에서 대조한다. */
    @Test void sqlPredicatesFunctionsAndComments(){
        try(PrivacyKit k=kit()){
            for(String sql:new String[]{"UPDATE qa SET password=$1, email=$2 WHERE id=$3",
                    "SELECT password FROM qa WHERE password IS NULL",
                    "SELECT password FROM qa WHERE password IS TRUE",
                    "SELECT password FROM qa WHERE password=COALESCE(:pw,password)",
                    "SELECT password FROM qa WHERE password=CAST(:pw AS VARCHAR(64))",
                    "UPDATE qa SET password=@pw WHERE id=3",
                    "SELECT id FROM qa -- password is required; count=42"}){
                assertEquals(sql,k.protect(sql).text(),sql);
                String mix="INFO contactEmail=qa@example.invalid | "+sql;
                assertEquals("INFO contactEmail=q*@example.invalid | "+sql,k.protect(mix).text(),sql);
            }
            for(String input:new String[]{"SELECT password FROM qa WHERE password is 'NULL'",
                    "SELECT password FROM qa -- password is 'NULL'",
                    "UPDATE qa SET password=COALESCE(:pw,'NULL') WHERE id=3",
                    "UPDATE qa SET password=CAST('NULL' AS VARCHAR(64))"})
                exact(k,input,"NULL",input.replace("NULL","[REDACTED]"),PrivacyType.PASSWORD);
            exact(k,"password=$1","$1","password=[REDACTED]",PrivacyType.PASSWORD);
            exact(k,"UPDATE qa SET password=CAST(1234 AS VARCHAR(64))","1234","UPDATE qa SET password=CAST([REDACTED] AS VARCHAR(64))",PrivacyType.PASSWORD);
        }
    }
    @Test void ownerIdentifierAndCorporateFinancialContrast(){
        try(PrivacyKit k=kit()){
            String s="The customer qa@example.invalid has a loan amount of $62500.";
            int start=s.indexOf("$62500");
            assertTrue(k.detect(s).findings().stream().anyMatch(f->f.type()==PrivacyType.LOAN_AMOUNT&&f.start()==start&&f.end()==start+6));
            assertEquals("The customer q*@example.invalid has a loan amount of $*****.",k.protect(s).text());
            for(String t:new String[]{"Corporate treasury consolidated outstanding loan balance $62500; reporting date 2026-10-03.","The company has an outstanding balance of $62500."})assertEquals(t,k.protect(t).text());
        }
    }
    @Test void sqlContinuationAndNestedCaseValueRoles(){
        try(PrivacyKit k=kit()){
            for(String text:new String[]{"UPDATE qa\nSET password=$1::text,email=$2\nWHERE id=$3",
                "UPDATE qa SET password=CASE WHEN active=1 THEN CAST(:pw AS VARCHAR(64)) ELSE password END",
                "UPDATE qa SET password=CASE WHEN CASE WHEN active=1 THEN 1 ELSE 0 END=1 THEN :pw ELSE password END",
                "UPDATE qa SET password=CASE WHEN active=1 THEN $1::varchar(64) ELSE password END"}){
                assertEquals(text,k.protect(text).text(),text);
                assertTrue(k.detect(text).findings().isEmpty(),text);
                assertEquals(Completeness.COMPLETE,k.protect(text).completeness());
            }
            for(String value:new String[]{"CASE WHEN active=1 THEN 'Synth!A9' ELSE :pw END", "CASE WHEN active=1 THEN :pw ELSE 'Synth!A9' END", "'Synth!A9'::text"}){
                String text="UPDATE qa SET password="+value+" WHERE id=17";
                exact(k,text,"Synth!A9",text.replace("Synth!A9","[REDACTED]"),PrivacyType.PASSWORD);
            }
            String mixed="UPDATE qa\nSET password=$1\nWHERE id=$2\nINFO password=Synth!A9 status=200";
            exact(k,mixed,"Synth!A9",mixed.replace("Synth!A9","[REDACTED]"),PrivacyType.PASSWORD);
        }
    }
    @Test void explicitQuotedPasswordRole(){
        try(PrivacyKit k=kit()){
            for(String text:new String[]{"인증에 실패했습니다. 비밀번호는 \"Synth!A9\"입니다.","The user supplied password \"Synth!A9\" during login.","User supplied the password 'Synth!A9' after challenge."})
                exact(k,text,"Synth!A9",text.replace("Synth!A9","[REDACTED]"),PrivacyType.PASSWORD);
            for(String text:new String[]{"비밀번호는 필수 항목입니다.","The password is required."})assertEquals(text,k.protect(text).text());
        }
    }
}
