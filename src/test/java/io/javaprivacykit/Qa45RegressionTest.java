package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.io.StructuredInput;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.InputFormat;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** 보호 대상의 실제 좌표, 독립 감사와 인접 업무 필드 보존을 함께 검증한다. */
class Qa45RegressionTest {
    @Test void customVariants(){
        PrivacyType type=PrivacyType.of("QA45_VALUE");
        Policy policy=Policy.builder().action(type,ProtectionAction.CUSTOM).build();
        for(String raw:new String[]{"a!","!b","é!","ß","e\u0301!","ﬃ"}){
            ForcedRule rule=ForcedRule.builder("QA45_VALUE").type(type).anchor("ref=")
                    .pattern(Pattern.quote(raw)+"(?= )").action(ProtectionAction.CUSTOM).build();
            String upper=raw.toUpperCase(Locale.ROOT);
            for(String value:new String[]{upper,raw.endsWith("!")||raw.startsWith("!")?"prefix"+upper+"suffix":"["+upper+"]",Base64.getEncoder().encodeToString(upper.getBytes(StandardCharsets.UTF_8)),
                    java.text.Normalizer.normalize(upper,java.text.Normalizer.Form.NFC),"MASSIVE"}){
                boolean safe=value.equals("MASSIVE");
                String output="QXZ["+value+"]QXZ";
                try(PrivacyKit k=PrivacyKit.builder().policy(policy).rule(rule).customProtector(type,(t,v)->output).build()){
                    for(boolean check:new boolean[]{true,false}){
                        ProtectionResult r=k.protect("ref="+raw+" status=KEEP",k.defaultOptions().recheck(check));
                        assertEquals(safe?Completeness.COMPLETE:Completeness.PARTIAL,r.completeness(),raw+"/"+output);
                        assertEquals("ref="+(safe?output:"[REDACTED]")+" status=KEEP",r.text(),raw+"/"+output);
                        if(!safe)assertFalse(r.warnings().isEmpty());
                    }
                }
            }
        }
    }

    @Test void attributedValues(){
        try(PrivacyKit k=PrivacyKit.create()){
            for(String[] pair:new String[][]{
                    {"The patient's religion is not Buddhism.","Buddhism"},
                    {"The patient's religious affiliation is Buddhism.","Buddhism"},
                    {"The religion of the patient is Buddhism.","Buddhism"},
                    {"The patient's diagnosis is asthma.","asthma"},
                    {"The customer's balance is currently USD 432.00.","432.00"},
                    {"The customer's balance is 432USD.","432"},
                    {"The patient denies having asthma.","asthma"},
                    {"환자의 종교는 불교가 아니다.","불교"},
                    {"환자의 religion is not Buddhism.","Buddhism"},
                    {"The employee’s political opinion is not ExampleView.","ExampleView"},
                    {"고객의 현재 잔액은 432만원이다.","432만"},
                    {"The customer's balance is 432 USD.","432"},
                    {"The customer's current balance is 432 USD.","432"},
                    {"The customer's outstanding debt is 432 USD.","432"},
                    {"The borrower’s remaining balance is 1,234.50 USD.","1,234.50"},
                    {"고객의 current debt is 234 USD.","234"}}){
                String input=pair[0]+" status=KEEP";int a=input.indexOf(pair[1]),b=a+pair[1].length();
                assertTrue(k.detect(input).findings().stream().anyMatch(f->f.start()==a&&f.end()==b),input);
                ProtectionResult r=k.protect(input);
                assertEquals(Completeness.COMPLETE,r.completeness(),input+r.warnings());
                assertFalse(r.text().contains(pair[1]),input);
                assertTrue(r.text().startsWith(input.substring(0,a))&&r.text().endsWith(input.substring(b)),r.text());
            }
            for(String s:new String[]{"기업의 현재 잔액은 432만원이다.","The company's outstanding debt is 432 USD.",
                    "The company's current balance is 432 USD.","Buddhism is a religion.","Asthma is a disease.",
                    "The patient reads about asthma.","The patient has read about asthma.","The patient's religion is not disclosed.","The patient's religion is not."})
                assertEquals(s,k.protect(s).text(),s);
        }
    }

    @Test void envelopes(){
        try(PrivacyKit k=PrivacyKit.create()){
            for(String newline:new String[]{"\n","\r\n","\\n","\\r\\n"}){
                String block="-----BEGIN CERTIFICATE-----"+newline+"QUJDRA=="+newline+"-----END CERTIFICATE-----"+newline;
                String s="status=KEEP PUBLIC_CERTIFICATE=\""+block+block+"\" job=DONE";
                ProtectionResult r=k.protect(s);
                assertEquals(Completeness.COMPLETE,r.completeness(),r.warnings().toString());
                assertEquals(s,r.text());
            }
            for(String db:new String[]{"Server=sample;Database=demo;User Id=sample;Password=SYN_PASS_8357",
                    "Password={demo;example};Server=sample","Server=demo;Pwd=synth;Encrypt=true"}){
                String s="status=KEEP "+db+"; job=DONE";
                ProtectionResult r=k.protect(s);
                assertEquals(Completeness.COMPLETE,r.completeness(),s+r.warnings());
                assertEquals("status=KEEP [REDACTED]; job=DONE",r.text(),s);
            }
        }
    }

    @Test void xmlIntegrity(){
        try(PrivacyKit k=PrivacyKit.create()){
            for(String data:new String[]{"x]]>y","&#x+41;","\ufffe","&#0;","&#xD800;","&#-1;","&#x110000;"}){
                String xml="<root><password>QaProof!982</password><ok>"+data+"</ok></root>";
                assertThrows(PrivacyKitException.class,()->StructuredInput.protect(k,xml,InputFormat.XML,null));
                for(String input:new String[]{xml,"INFO "+xml+" status=KEEP"}){
                    assertNotEquals(Completeness.COMPLETE,k.detect(input).completeness(),input);
                    ProtectionResult r=k.protect(input);
                    assertNotEquals(Completeness.COMPLETE,r.completeness(),input);
                    assertFalse(r.text().contains("QaProof!982"));
                }
            }
            for(String data:new String[]{"&#65;","&amp;","&#x1F600;","<![CDATA[a&b]]>"}){
                String xml="<root><password>QaProof!982</password><ok>"+data+"</ok></root>";
                ProtectionResult r=k.protect(xml);
                assertEquals(Completeness.COMPLETE,r.completeness(),data+r.warnings());
                assertTrue(r.text().contains(data));
                assertFalse(r.text().contains("QaProof!982"));
            }
        }
    }
}
