package io.javaprivacykit;

import io.javaprivacykit.advisor.RuleAdvisor;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.internal.core.AuditProbe;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.simulation.SyntheticData;
import io.javaprivacykit.advisor.RuleSuggestionRequest;
import org.junit.jupiter.api.Test;
import java.util.List;
import java.util.Locale;
import static org.junit.jupiter.api.Assertions.*;

/** 승인된 정규식 생성, 추천 설명, 인증 역할과 유효 액션의 회귀 검증. */
class RegexCompletionTest {
    @Test void generatedValuesAreBoundedAndReproducible() {
        String p="(?<prefix>M)-[0-9]{4,8}";
        List<String> positive=SyntheticData.seed(92).regex(p,30,12,SyntheticData.Kind.VALID);
        assertEquals(positive,SyntheticData.seed(92).regex(p,30,12,SyntheticData.Kind.VALID));
        for(String v:positive)assertTrue(v.matches(p)&&v.length()<=12);
        for(String v:SyntheticData.seed(3).regex(p,30,12,SyntheticData.Kind.NEGATIVE))assertFalse(v.matches(p));
        List<String> bounds=SyntheticData.seed(9).regex("[가-힣]{2,4}",4,4,SyntheticData.Kind.BOUNDARY);
        for(String v:bounds)assertTrue(v.matches("[가-힣]{2,4}"));
        assertEquals(2,bounds.get(0).length());assertEquals(4,bounds.get(1).length());
        assertThrows(RuntimeException.class,()->SyntheticData.seed(1).regex("(a)\\1",1,8,SyntheticData.Kind.VALID));
        assertThrows(RuntimeException.class,()->SyntheticData.seed(1).regex("a{20}",1,4,SyntheticData.Kind.VALID));
        assertThrows(RuntimeException.class,()->SyntheticData.seed(1).regex("a",10000,4096,SyntheticData.Kind.VALID));
    }
    @Test void rolesAndIndependentAudit() {
        String[] input={"For this test, the user chose \"Qa!new9832\" as the password.","The password assigned to the operator is \"Qa!new9832\".","\"Qa!new9832\"을 로그인 비밀번호로 지정했습니다."};
        Policy p=Policy.of(Policy.Preset.WAS_LOG);
        try(PrivacyKit k=PrivacyKit.builder().policy(p).build()) {
            for(String s:input){assertEquals(s.replace("Qa!new9832","[REDACTED]"),k.protect(s).text());
                assertFalse(AuditProbe.covered(s,p,new WorkLimit(100000),null,(t,a,b)->false));}
            assertEquals("The password assigned to the operator is required.",k.protect("The password assigned to the operator is required.").text());
        }
    }
    @Test void sqlAndAction() {
        try(PrivacyKit k=PrivacyKit.create()) {
            String s="UPDATE qa SET password = (SELECT CAST($1 AS varchar(40))) WHERE id = 71";
            assertEquals(s,k.protect(s).text());
        }
        for(String format:new String[]{"REDACT","DETECT_ONLY","REPLACE:MASKED"})try(PrivacyKit k=PrivacyKit.builder(JpkConfig.parse("policy:\n  formats:\n    EMAIL: '"+format+"'\n")).build()) {
            assertEquals(k.policy().effectiveAction(PrivacyType.EMAIL,null),k.detect("qa.person@example.invalid").findings().get(0).action());
        }
    }
    @Test void explanationDoesNotCopyLiteral() {
        List<String> info=RulePattern.compile("(?<id>M)-[0-9]{4,8}$",0).explain(true);
        assertTrue(info.toString().contains("4..8"));assertTrue(info.toString().contains("캡처 그룹 1"));
        assertFalse(RulePattern.compile("PrivateValue",0).explain(false).toString().contains("PrivateValue"));
        try(PrivacyKit k=PrivacyKit.create()){
            RuleAdvisor.suggest(k, RuleSuggestionRequest.builder().marked("INFO member=[[M-12345678]]").marked("INFO member=[[M-87654321]]").negative("INFO status=OK").build()).suggestions().forEach(s->assertFalse(s.regexExplanations(Locale.KOREAN).toString().contains("12345678")));
        }
    }
}
