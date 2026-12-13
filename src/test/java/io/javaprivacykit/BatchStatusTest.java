package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.DetectOptions;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.protection.ProtectOptions;
import org.junit.jupiter.api.Test;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;

/** 독립 배치와 상태 조회의 순서, 항목별 한도, 원본 불변 및 인스턴스 격리를 확인한다. */
class BatchStatusTest {
    @Test void orderedBatchUsesSingleItemContract(){
        StringBuilder source=new StringBuilder("password=QA!BatchOnly12");
        List<CharSequence> input=Arrays.<CharSequence>asList("",null,"010-0000-2412",source,"normal job OK");
        try(PrivacyKit k=PrivacyKit.create()){
            List<DetectionResult> d=k.detectBatch(input);
            List<ProtectionResult> p=k.protectBatch(input,ProtectOptions.defaults().recheck(false));
            assertEquals(5,d.size());assertEquals(5,p.size());
            for(int i=0;i<input.size();i++){
                DetectionResult one=k.detect(input.get(i));
                assertEquals(one.count(),d.get(i).count());assertEquals(one.completeness(),d.get(i).completeness());
                assertEquals(k.protect(input.get(i),ProtectOptions.defaults().recheck(false)).text(),p.get(i).text());
                assertEquals(one.policyRevision(),d.get(i).policyRevision());
            }
            assertEquals("password=[REDACTED]",p.get(3).text());
            assertEquals("password=QA!BatchOnly12",source.toString());
            assertEquals(Completeness.EMPTY,d.get(1).completeness());
            assertThrows(UnsupportedOperationException.class,()->d.clear());
            assertThrows(UnsupportedOperationException.class,()->p.clear());
            assertTrue(k.detectBatch(Collections.<CharSequence>emptyList(),null).isEmpty());
            assertTrue(k.protectBatch(Collections.<CharSequence>emptyList()).isEmpty());
            assertThrows(PrivacyKitException.class,()->k.detectBatch(null));
            assertThrows(PrivacyKitException.class,()->k.protectBatch(null));
            assertEquals(1,k.detectBatch(input,DetectOptions.defaults()).get(3).count());
        }
    }
    @Test void statusSnapshotAndConcurrentBatchIsolation() throws Exception {
        PrivacyKit a=PrivacyKit.create();
        PrivacyKit b=PrivacyKit.builder().automaticDetection(false).policy(Policy.of(Policy.Preset.STRICT)).build();
        ExecutorService e=Executors.newFixedThreadPool(4);
        try{
            RuntimeStatus s=a.status(),off=b.status();
            assertFalse(s.closed());assertTrue(s.automaticDetection());assertFalse(off.automaticDetection());
            assertEquals(a.mode(),s.mode());assertEquals(a.policy().revision(),s.policyRevision());
            assertEquals(a.enabledTypes().size(),s.enabledTypeCount());assertEquals(a.patterns().size(),s.patternCount());assertEquals(a.rules().size(),s.forcedRuleCount());
            assertTrue(s.maxInputChars()>0);assertTrue(s.budgetPerChar()>0);assertEquals("0.1.0",s.version().product());
            assertNotNull(s.toString());
            java.util.ArrayList<Future<?>> futures=new java.util.ArrayList<Future<?>>();
            for(int i=0;i<80;i++){futures.add(e.submit(()->{
                List<String> x=Arrays.asList("password=QA!BatchOnly12","normal job OK");
                assertEquals("password=[REDACTED]",a.protectBatch(x).get(0).text());
                assertEquals(x.get(0),b.protectBatch(x).get(0).text());
                assertEquals(PrivacyType.PASSWORD,a.detectBatch(x).get(0).findings().get(0).type());
                assertTrue(b.detectBatch(x).get(0).findings().isEmpty());
            }));}
            for(Future<?> f:futures)f.get(20,TimeUnit.SECONDS);
            a.close();assertTrue(a.status().closed());assertFalse(s.closed());assertFalse(b.status().closed());
            assertThrows(PrivacyKitException.class,()->a.detectBatch(Collections.<String>emptyList()));
            assertThrows(PrivacyKitException.class,()->a.protectBatch(Collections.<String>emptyList()));
        } finally {e.shutdownNow();a.close();b.close();}
    }
}
