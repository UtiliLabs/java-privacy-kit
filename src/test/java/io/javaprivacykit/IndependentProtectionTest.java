package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.ProtectionState;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.internal.core.Candidate;
import io.javaprivacykit.internal.core.CoverageIndex;
import io.javaprivacykit.internal.core.EditPlan;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.ProtectOptions;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.Collections;
import java.util.List;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 결함 주입은 실제 보호 진입점(PrivacyKit.protect)에서 1차 탐지 후보만 의도적으로 누락·변조하고, 독립 감사·계획·편집 검증은
 * 신규 엔진 실제 경로를 그대로 사용한다(구형 엔진 시험의 단언·기대값 이관).
 */
class IndependentProtectionTest {
    /** 1차 후보를 바꾸는 결함 주입 인스턴스(정책 지정) */
    private static PrivacyKit faulty(Policy policy,UnaryOperator<List<Candidate>> fault){
        return PrivacyKit.builder().policy(policy).firstPassFault(fault).build();
    }
    @Test void missingPasswordCandidateRecoversThroughTheRealPlan(){
        String value="QA!RecoverySynthetic63",source="password="+value;
        try(PrivacyKit kit=faulty(Policy.defaults(),found->Collections.<Candidate>emptyList())){
            ProtectionResult result=kit.protect(source,ProtectOptions.defaults().recheck(false));
            assertEquals("password=[REDACTED]",result.text());
            assertEquals(Completeness.COMPLETE,result.completeness());
            assertEquals(1,result.items().size());
        }
        try(PrivacyKit kit=PrivacyKit.create()){assertTrue(kit.verify("password=[REDACTED]").ok());}
    }
    @Test void outputAuditCannotBeDisabledByOrdinaryRecheckOption(){
        // A replacement from another type introduces a previously absent high-risk value.
        ForcedRule r=ForcedRule.builder("TEST_AUDIT").type(PrivacyType.INTERNAL_CODE).anchor("TAG:")
                .target(4,ForcedRule.CharClass.DIGIT).action(ProtectionAction.REPLACE)
                .format("REPLACE:password=QA!OutputSynthetic83").build();
        try(PrivacyKit kit=PrivacyKit.builder().rule(r).build()){
            ProtectionResult result=kit.protect("TAG:1234",ProtectOptions.defaults().recheck(false));
            assertEquals(Completeness.PARTIAL,result.completeness());
            assertFalse(result.text().contains("QA!OutputSynthetic83"));
            assertTrue(result.warnings().contains("INDEPENDENT_OUTPUT_AUDIT_FAILED"));
        }
    }
    /** 1차 후보를 주어진 결함 후보 하나(또는 없음)로 바꿔 실제 보호 경로를 실행한다. */
    private static ProtectionResult protectWithFault(String source,Policy policy,Candidate finding){
        try(PrivacyKit kit=faulty(policy,found->finding==null?Collections.<Candidate>emptyList():Collections.singletonList(finding))){
            return kit.protect(source,ProtectOptions.defaults().recheck(false));
        }
    }
    /** 결함 후보. 신규 엔진 후보는 보호 상태 주장을 갖지 않으므로 state는 실제 편집 결과로만 판정된다. */
    private static Candidate fault(PrivacyType t,String rule,int a,int b,ProtectionState state){
        return new Candidate(a,b,t,rule,Candidate.Origin.FORMAT,100,0,ValidatorResult.PASSED,ProtectionAction.MASK,null);
    }
    @Test void missingWrongTypeAndTruncatedCardEditsFailClosed(){
        String value="4111111111111111",source="cardNumber="+value;
        int a=source.indexOf(value),b=source.length();
        for(Candidate candidate:new Candidate[]{null,fault(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.pattern",a,b,ProtectionState.RAW),
                fault(PrivacyType.CARD_PAN,"CARD_PAN.luhn",a,b-1,ProtectionState.RAW)}){
            ProtectionResult r=protectWithFault(source,Policy.defaults(),candidate);
            assertEquals(Completeness.PARTIAL,r.completeness());
            assertFalse(r.text().contains(value));
        }
        // False FULLY_MASKED evidence must be rejected; a correctly re-executed edit is a valid recovery.
        ProtectionResult repaired=protectWithFault(source,Policy.defaults(),fault(PrivacyType.CARD_PAN,"CARD_PAN.luhn",a,b,ProtectionState.FULLY_MASKED));
        assertEquals(Completeness.COMPLETE,repaired.completeness());
        assertFalse(repaired.text().contains(value));
    }
    @Test void embeddedStrongNumberAuditDoesNotDependOnDetector(){
        for(String raw:new String[]{"4242424242424242","4111-1111-1111-1111","900101-1234568"}){
            String source="INFO received ["+raw+"] successfully";
            ProtectionResult r=protectWithFault(source,Policy.defaults(),null);
            assertEquals(Completeness.PARTIAL,r.completeness());
            assertFalse(r.text().contains(raw));
            try(PrivacyKit k=PrivacyKit.create()){
                assertFalse(k.verify(source).ok());
                assertEquals(Completeness.COMPLETE,k.protect(source).completeness());
            }
        }
        String normal="order=4242424242424242";
        try(PrivacyKit k=PrivacyKit.create()){
            assertEquals(normal,k.protect(normal).text());
        }
    }
    /** S06: 최초 탐지가 놓친 비밀번호 외 감사 의무도 실제 편집 계획으로 복구하되, 탐지 누락은 부분 완료로 알리고 정상 구간은 보존한다. */
    @Test void missedNonPasswordObligationIsRecoveredWithoutWholeOutputRemoval(){
        String raw="4242424242424242",source="INFO received ["+raw+"] successfully";
        ProtectionResult r=protectWithFault(source,Policy.defaults(),null);
        assertEquals(Completeness.PARTIAL,r.completeness());
        assertTrue(r.warnings().contains("INDEPENDENT_AUDIT_RECOVERED"),r.warnings().toString());
        assertFalse(r.text().contains(raw));
        assertTrue(r.text().startsWith("INFO received [")&&r.text().endsWith("] successfully"),r.text());
        assertEquals(1,r.items().size());
    }
    @Test void independentPolicyRejectsWeakerMaskEvenWithCompleteCandidate(){
        String value="4111111111111111",source="cardNumber="+value;
        Policy p=Policy.builder().format(PrivacyType.CARD_PAN,"ALL").ruleFormat("CARD_PAN.luhn","KEEP_LAST:4").build();
        ProtectionResult r=protectWithFault(source,p,fault(PrivacyType.CARD_PAN,"CARD_PAN.luhn",source.indexOf(value),source.length(),ProtectionState.RAW));
        assertEquals(Completeness.PARTIAL,r.completeness());
        assertFalse(r.text().contains("1111"));
    }
    @Test void partialOrMissingMaskCannotBeAttestedByChangedFlag(){
        String raw="4111111111111111";
        assertTrue(maskEffect(raw,"41************11","KEEP:2,2",PrivacyType.CARD_PAN));
        assertTrue(maskEffect(raw,"****************","KEEP:2,2",PrivacyType.CARD_PAN));
        assertFalse(maskEffect(raw,"41****1111111111","KEEP:2,2",PrivacyType.CARD_PAN));
        assertFalse(maskEffect(raw,"4122222222222211","KEEP:2,2",PrivacyType.CARD_PAN));
    }
    /** 편집 결과가 포맷이 요구하는 모든 위치를 가리는지(변경 여부 플래그가 아닌 위치 증거, MaskPlan.covers) */
    private static boolean maskEffect(String raw,String actual,String format,PrivacyType type){
        return MaskPlan.compile(format,type).covers(type,raw,actual,new WorkLimit(100000));
    }
    @Test void protectionUsesOneImmutableInputSnapshot(){
        final String raw="password=QA!SnapshotSynthetic93";
        final int[] reads={0};
        CharSequence changing=new CharSequence(){
            public int length(){return raw.length();}
            public char charAt(int i){return raw.charAt(i);}
            public CharSequence subSequence(int a,int b){return raw.substring(a,b);}
            public String toString(){return ++reads[0]==1?raw:"ordinary";}
        };
        try(PrivacyKit k=PrivacyKit.create()){
            ProtectionResult r=k.protect(changing);
            assertEquals(1,reads[0]);
            assertEquals("password=[REDACTED]",r.text());
            assertEquals(Completeness.COMPLETE,r.completeness());
        }
    }
    @Test void falselyMaskedCandidateCannotSuppressActualProtection(){
        String source="홍길동";
        Candidate altered=fault(PrivacyType.NAME_KR,"NAME_KR.field",0,source.length(),ProtectionState.FULLY_MASKED);
        // 이미 보호됐는지는 후보의 주장이 아니라 실제 값 외형으로만 판정한다.
        assertFalse(ProtectionMarks.classify(source)==ProtectionState.FULLY_MASKED);
        ProtectionResult result=protectWithFault(source,Policy.defaults(),altered);
        assertFalse(result.text().contains(source));
        assertEquals(Completeness.COMPLETE,result.completeness());
        assertTrue(ProtectionMarks.classify("***")==ProtectionState.FULLY_MASKED);
    }
    @Test void failureMarkersCannotBecomeCompleteOnSecondPass(){
        try(PrivacyKit k=PrivacyKit.create()){
            for(String marker:new String[]{"[JPK:PROTECTION_INCOMPLETE]","[JPK:UNSCANNED]"}){
                assertFalse(k.verify(marker).ok());
                assertEquals(Completeness.PARTIAL,k.protect(marker).completeness());
            }
        }
    }
    @Test void coverageIndexQueriesDoNotRescanDisjointFindings(){
        java.util.List<Candidate> findings=new java.util.ArrayList<Candidate>();
        for(int i=0;i<2000;i++)findings.add(fault(PrivacyType.CARD_PAN,"CARD_PAN.test",i*20,i*20+16,ProtectionState.RAW));
        WorkLimit build=new WorkLimit(5000);
        CoverageIndex index=new CoverageIndex(findings,build);
        assertTrue(index.complete());
        WorkLimit queries=new WorkLimit(2000);
        for(int i=0;i<100;i++)assertTrue(index.contains(PrivacyType.CARD_PAN,i*20+1,i*20+15,queries));
        assertFalse(index.contains(PrivacyType.CARD_PAN,1,17,queries));
        assertFalse(queries.exceeded());assertTrue(2000-queries.remaining()<2000);
        assertFalse(index.contains(PrivacyType.CARD_PAN,1,15,new WorkLimit(1)));
    }
    @Test void independentRedactionDutyCannotBeSatisfiedByMaskCandidate(){
        String value="4111111111111111",source="cardNumber="+value;
        Policy p=Policy.builder().ruleAction("CARD_PAN.field",ProtectionAction.REDACT).ruleFormat("CARD_PAN.field","REDACT:REMOVED").ruleFormat("CARD_PAN.luhn","ALL").build();
        ProtectionResult result=protectWithFault(source,p,fault(PrivacyType.CARD_PAN,"CARD_PAN.luhn",source.indexOf(value),source.length(),ProtectionState.RAW));
        assertEquals(Completeness.PARTIAL,result.completeness());
        assertFalse(result.text().contains(value));
    }
    @Test void recoveryOverlapIndexScalesWithDisjointOriginalFindings(){
        StringBuilder text=new StringBuilder();final java.util.List<Candidate> original=new java.util.ArrayList<Candidate>();
        for(int i=0;i<2000;i++){int a=text.length();text.append("item").append(i).append(' ');original.add(fault(PrivacyType.INTERNAL_CODE,"INTERNAL_CODE.test",a,text.length()-1,ProtectionState.RAW));}
        for(int i=0;i<100;i++)text.append("\npassword=QaSynthetic!").append(i);
        String source=text.toString();
        // 1차 후보를 서로 겹치지 않는 2000개 원래 후보로 바꿔도 감사 비밀번호 100개가 작업량 안에서 모두 복구되어야 한다.
        try(PrivacyKit kit=faulty(Policy.defaults(),found->original)){
            ProtectionResult result=kit.protect(source,ProtectOptions.defaults().recheck(false));
            int recovered=0;for(ProtectionResult.Item item:result.items())if(item.finding().type().equals(PrivacyType.PASSWORD))recovered++;
            assertEquals(100,recovered);
            assertFalse(result.warnings().contains("WORK_LIMIT"));
            assertFalse(result.text().contains("QaSynthetic!"));
        }
    }
    @Test void editTraceRejectsOmittedMutatedAndMisplacedEdits(){
        String source="start:abcdef;tail", output="start:***;tail";
        EditPlan.Edit e=new EditPlan.Edit(6,12,"***");
        java.util.List<EditPlan.Edit> planned=Collections.singletonList(e);
        EditPlan.Trace trace=new EditPlan.Trace();
        assertFalse(trace.verify(source,source,planned,new WorkLimit(1000)));
        trace.record(e,6,9);
        assertTrue(trace.verify(source,output,planned,new WorkLimit(1000)));
        assertNotNull(trace.containing(6,9,new WorkLimit(10)));
        for(String corrupted:new String[]{"start:abc;tail","start:***;FAIL","wrong:***;tail","start:***;tail!"}){
            assertFalse(trace.verify(source,corrupted,planned,new WorkLimit(1000)));
            assertNull(trace.containing(6,9,new WorkLimit(10)));
        }
        assertFalse(trace.verify(source,output,planned,new WorkLimit(1)));
        EditPlan.Trace wrong=new EditPlan.Trace();wrong.record(e,7,10);
        assertFalse(wrong.verify(source,output,planned,new WorkLimit(1000)));
        assertFalse(EditPlan.validPlan(java.util.Arrays.asList(e,new EditPlan.Edit(10,13,"x")),source.length(),new WorkLimit(1000)));
    }
    @Test void traceIndexesVerifiedOutputWithoutRepeatedLinearScans(){
        StringBuilder source=new StringBuilder(),output=new StringBuilder();
        java.util.List<EditPlan.Edit> plans=new java.util.ArrayList<EditPlan.Edit>();
        EditPlan.Trace trace=new EditPlan.Trace();
        for(int i=0;i<2000;i++){
            int a=source.length(),b=output.length();source.append("ab ");output.append("* ");
            EditPlan.Edit e=new EditPlan.Edit(a,a+2,"*");plans.add(e);trace.record(e,b,b+1);
        }
        assertTrue(trace.verify(source.toString(),output.toString(),plans,new WorkLimit(10000)));
        WorkLimit budget=new WorkLimit(1500);
        for(int i=0;i<100;i++)assertNotNull(trace.containing(i*2,i*2+1,budget));
        assertFalse(budget.exceeded());
    }
}
