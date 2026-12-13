package io.javaprivacykit.detection;

import io.javaprivacykit.DetectionResult;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;

/** 자유 로그의 형식 필드와 접미 문구 경계를 UTF-16 원문 좌표로 검증한다. */
class LogFieldBoundaryTest {
    private static Stream<Arguments> fields() {
        String mail="sample@example.com", phone="010-0000-1234", card="4111 1111 1111 1111";
        return Stream.of(
            Arguments.of("연락 주소: ","qa@example.invalid"," 로 부탁합니다.",PrivacyType.EMAIL),
            Arguments.of("address=","qa@example.invalid"," thanks",PrivacyType.EMAIL),
            Arguments.of("이메일 주소: ","qa@example.invalid"," 확인",PrivacyType.EMAIL),
                Arguments.of("😀 email＝","ｓａｍｐｌｅ＠ｅｘａｍｐｌｅ．ｃｏｍ","　완료",PrivacyType.EMAIL),
                Arguments.of("email=","sam\u200Bple@example.com","\u00a0ok",PrivacyType.EMAIL),
                Arguments.of("phone=","０１０‑００００‑１２３４","　ok",PrivacyType.PHONE_MOBILE),
                Arguments.of("email=",mail," end",PrivacyType.EMAIL),
                Arguments.of("email: ",mail," and done",PrivacyType.EMAIL),
                Arguments.of("email=",mail," 처리완료",PrivacyType.EMAIL),
                Arguments.of("😀 email=",mail," success",PrivacyType.EMAIL),
                Arguments.of("phone=",phone," end",PrivacyType.PHONE_MOBILE),
                Arguments.of("phone: ",phone," 확인완료",PrivacyType.PHONE_MOBILE),
                Arguments.of("email=",mail,"; end",PrivacyType.EMAIL),
                Arguments.of("email=\"",mail,"\" end",PrivacyType.EMAIL),
                Arguments.of("",mail," end",PrivacyType.EMAIL),
                Arguments.of("email=",mail," status=KEEP",PrivacyType.EMAIL),
                Arguments.of("",phone," end",PrivacyType.PHONE_MOBILE),
                Arguments.of("phone=",phone," status=KEEP",PrivacyType.PHONE_MOBILE),
                Arguments.of("card=",card," end",PrivacyType.CARD_PAN),
                Arguments.of("card=",card," status=KEEP",PrivacyType.CARD_PAN),
                Arguments.of("",card," end",PrivacyType.CARD_PAN),
                Arguments.of("phone=","02 1234 5678"," 확인",PrivacyType.PHONE_LANDLINE),
                Arguments.of("address=","192.0.2.42"," done",PrivacyType.IPV4),
            Arguments.of("ip=","192.0.2.42"," done",PrivacyType.IPV4));
    }

    @org.junit.jupiter.api.Test
    void compoundCoordinatesAndMail(){
        try(PrivacyKit kit=PrivacyKit.create()){
            for(String[] parts:new String[][]{{"coordinates=","37.1234,127.0000",""},{"INFO coords=","37.1234,127.0000"," | status=OK"},{"좌표=","37.1234, 127.0000","; status=OK"},{"😀 latLon=","-37.1234 , +127.0000",", status=OK"},{"coordinates=\"","37.1234,127.0000","\""},{"{\"coords\":\"","37.1234,127.0000","\"}"}}){
                String line=String.join("",parts);
                ProtectionResult result=kit.protect(line);
                assertEquals(Completeness.COMPLETE,result.completeness(),line);
                assertEquals(parts[0]+parts[1].replaceAll("[0-9]","*")+parts[2],result.text(),line);
            }
            for(String broken:new String[]{"coords=37.1234, 127.0.00","coords=37.12.34, 127.0000","coords=37.1234, "})
                assertNotEquals(Completeness.COMPLETE,kit.protect(broken).completeness(),broken);
            assertEquals("coords=**.****, status=OK",kit.protect("coords=37.1234, status=OK").text());
            // 고정·신규 시드로 접두부와 후행 요청 문구가 원문 그대로 남는지 비교한다.
            for(long seed:new long[]{417L,System.nanoTime()}){
                java.util.Random random=new java.util.Random(seed);
                for(int i=0;i<100;i++){
                    String mail="qa"+random.nextInt(1000000)+"@example.invalid";
                    String before=i%2==0?"연락 주소: ":"address=";
                    String after=i%3==0?" 로 부탁합니다.":" please confirm.";
                    assertEquals(before+"q"+mail.substring(1,mail.indexOf('@')).replaceAll(".","*")+"@example.invalid"+after,kit.protect(before+mail+after).text(),"seed="+seed+" i="+i);
                }
            }
        }
    }

    @ParameterizedTest
    @MethodSource("fields")
    void freeText(String before,String value,String after,PrivacyType type) {
        String input=before+value+after;
        try(PrivacyKit kit=PrivacyKit.create()){
            DetectionResult d=kit.detect(input);
            assertEquals(Completeness.COMPLETE,d.completeness());
            assertEquals(1,d.findings().size(),d.findings().toString());
            Finding f=d.findings().get(0);
            assertEquals(type,f.type());
            assertEquals(before.length(),f.start());
            assertEquals(before.length()+value.length(),f.end());
            // 전화번호는 별도 체크섬 검증기가 없으므로 기존 검증 상태를 유지한다.
            assertEquals(type==PrivacyType.PHONE_MOBILE||type==PrivacyType.PHONE_LANDLINE
                    ?ValidatorResult.NOT_APPLICABLE:ValidatorResult.PASSED,f.validator());
            ProtectionResult result=kit.protect(input);
            assertEquals(Completeness.COMPLETE,result.completeness(),result.warnings().toString());
            assertTrue(result.text().startsWith(before)&&result.text().endsWith(after),result.text());
            assertFalse(result.text().contains(value));
            if(type==PrivacyType.PHONE_MOBILE&&value.startsWith("０"))assertEquals(before+"０１０‑****‑１２３４"+after,result.text());
        if(type==PrivacyType.PHONE_MOBILE&&value.startsWith("0"))assertEquals(before+"010-****-1234"+after,result.text());
        }
    }
}
