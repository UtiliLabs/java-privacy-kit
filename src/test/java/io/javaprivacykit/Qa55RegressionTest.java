package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.cli.JpkCli;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.io.StructuredInput;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.scan.FileScanner;
import io.javaprivacykit.scan.ScanOptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.ByteArrayOutputStream;
import java.nio.charset.*;
import java.nio.file.*;
import static org.junit.jupiter.api.Assertions.*;

/** 자연어 값의 경계와 외부 입력·설정·CLI 오류 처리의 공통 계약을 확인한다. */
class Qa55RegressionTest {
    @Test void phrasesAndAmounts() {
        try(PrivacyKit k=PrivacyKit.create()){
            for(String[] sample:new String[][]{
                    {"The patient's diagnosis is ","type 2 diabetes","."},
                    {"The patient's religion is ","Buddhism and Hinduism","."},
                    {"환자의 종교는 \"","동방 정교회","\"이다."},
                    {"환자의 병명은 ","만성 신장 질환","이다."},
                    {"The customer's credit history is ","synthetic late payment","."},
                    {"The customer's balance is −","432.50"," USD."},
                    {"고객의 입금은 마이너스 ","6384.75","원이다."}}){
                String suffix=sample[2]+" status=KEEP";
                String s=sample[0]+sample[1]+suffix;
                ProtectionResult r=k.protect(s);
                assertEquals(Completeness.COMPLETE,r.completeness(),s);
                assertTrue(k.detect(s).findings().stream().anyMatch(f->f.start()==sample[0].length()
                        &&f.end()==s.length()-suffix.length()),s);
                assertTrue(r.text().startsWith(sample[0])&&r.text().endsWith(suffix),r.text());
                assertTrue(k.verify(r.text()).ok(),r.text());
            }
            // 잘못된 부분 편집을 독립 잔존 검사에서 허용하지 않는다.
            assertFalse(k.verify("The patient's religion is ***** Catholicism.").ok());
            assertFalse(k.verify("환자의 병명은 ** 신장 질환이다.").ok());
            for(String s:new String[]{"The company's balance is -432 USD.","기업의 보험 계약은 가상 계약이다."})
                assertEquals(s,k.protect(s).text());
        }
    }

    @Test void compatibleCustom() {
        PrivacyType type=PrivacyType.of("QA_CUSTOM");
        ForcedRule rule=ForcedRule.builder("QA_VALUE").type(type).pattern("v=(ABC!)")
                .targetGroup("1").action(ProtectionAction.CUSTOM).build();
        for(String output:new String[]{"ＡＢＣ！","ＱＵＪＤＩＱ＝＝","ＰＲＯＴＥＣＴＥＤ"}){
            boolean safe=output.equals("ＰＲＯＴＥＣＴＥＤ");
            try(PrivacyKit k=PrivacyKit.builder().automaticDetection(false).rule(rule).customProtector(type,(t,v)->output).build()){
                for(boolean check:new boolean[]{true,false}){
                    ProtectionResult r=k.protect("v=ABC! status=KEEP",k.defaultOptions().recheck(check));
                    assertEquals("v="+(safe?output:"[REDACTED]")+" status=KEEP",r.text());
                    assertEquals(safe?Completeness.COMPLETE:Completeness.PARTIAL,r.completeness());
                    assertEquals(!safe,r.warnings().contains("CUSTOM_PROTECTOR_UNSAFE"));
                }
            }
        }
    }

    @Test void missingOption() throws Exception {
        for(String key:new String[]{"--lang","--home"})for(String flag:new String[]{"-j","--json"}){
            ByteArrayOutputStream out=new ByteArrayOutputStream(),err=new ByteArrayOutputStream();
            assertEquals(2,JpkCli.run(new String[]{"version",key,flag},out,err));
            assertEquals(0,err.size());
            String message=out.toString("UTF-8");
            assertTrue(message.contains("\"ok\":false")&&message.contains(key),message);
        }
    }

    @Test void collectionDepth(){
        try(PrivacyKit k=PrivacyKit.create()){
            for(String leaf:new String[]{"- a: x","a: [x]"}){
                for(int depth:new int[]{32,33}){
                    StringBuilder b=new StringBuilder();String indent="";
                    for(int i=2;i<depth;i++){b.append(indent).append("a:\n");indent+="  ";}
                    String s=b.append(indent).append(leaf).append('\n').toString();
                    if(depth==32){Yaml.parse(s);continue;}
                    assertEquals("TOO_DEEP",assertThrows(Yaml.YamlError.class,()->Yaml.parse(s)).code());
                    assertThrows(PrivacyKitException.class,()->StructuredInput.protect(k,s,InputFormat.YAML,null));
                }
            }
        }
    }

    @Test void cancelledScan(@TempDir Path root)throws Exception{
        Path input=Files.createDirectory(root.resolve("logs"));
        for(int i=0;i<5;i++)Files.write(input.resolve(i+".log"),"ordinary".getBytes(StandardCharsets.UTF_8));
        try(PrivacyKit k=PrivacyKit.create()){
            // 재진입을 거부하고 취소가 발생한 파일부터 이어서 검사한다.
            Charset charset=new Charset("QA-Cancel",new String[0]){
                int calls;
                public boolean contains(Charset c){return false;}
                public CharsetEncoder newEncoder(){return StandardCharsets.UTF_8.newEncoder();}
                public CharsetDecoder newDecoder(){
                    assertEquals(ErrorCode.PROCESSING_FAILED,assertThrows(PrivacyKitException.class,()->k.detect("ordinary")).code());
                    if(++calls==3)Thread.currentThread().interrupt();
                    return StandardCharsets.UTF_8.newDecoder();
                }
            };
            ScanOptions o=ScanOptions.defaults().recursive(true).charset(charset).checkpoint(root.resolve("checkpoint"));
            try{
                assertEquals(Completeness.PARTIAL,FileScanner.scan(k,input,o).completeness());
                assertTrue(Thread.currentThread().isInterrupted());
            }finally{Thread.interrupted();}
            assertEquals(3,FileScanner.scan(k,input,o).scanned());
            assertEquals(0,FileScanner.scan(k,input,o).scanned());
        }
    }
}
