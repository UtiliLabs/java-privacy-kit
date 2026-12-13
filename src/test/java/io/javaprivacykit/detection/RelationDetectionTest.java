package io.javaprivacykit.detection;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.ProtectOptions;
import org.junit.jupiter.api.Test;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import static org.junit.jupiter.api.Assertions.*;

/** 한국어·영어·혼합 문맥과 사용자 제공 합성 로그의 고정 회귀. */
class RelationDetectionTest {
    private static PrivacyKit kit() {return PrivacyKit.builder().policy(Policy.of(Policy.Preset.WAS_LOG)).build();}
    private static void span(PrivacyKit k,String s,String value,PrivacyType type) {
        int a=s.indexOf(value); assertTrue(a>=0);
        assertTrue(k.detect(s).findings().stream().anyMatch(f->f.type().equals(type)&&f.start()==a&&f.end()==a+value.length()),type.id());
        assertFalse(k.protect(s).text().contains(value),type.id());
    }
    @Test void koreanRelations() {try(PrivacyKit k=kit()){
        span(k,"신용점수는 785점입니다.","785",PrivacyType.CREDIT_SCORE);
        span(k,"연간 소득은 37,840,000원입니다.","37,840,000",PrivacyType.INCOME);
        span(k,"지난해 62,500,000원을 벌었으며 현재 87,000,000원을 빌린 상태입니다.","62,500,000",PrivacyType.INCOME);
        span(k,"현재 87,000,000원을 빌린 상태입니다.","87,000,000",PrivacyType.LOAN_AMOUNT);
        span(k,"2,350,000원을 37일째 갚지 못했습니다.","2,350,000",PrivacyType.DELINQUENCY);
        span(k,"김민준(900101-1234568)님에게","김민준",PrivacyType.NAME_KR);
        span(k,"(031) 000-5678로 안내합니다.","(031) 000-5678",PrivacyType.PHONE_LANDLINE);
        span(k,"123456789012에서 850,000원을 출금하지 못했습니다.","123456789012",PrivacyType.BANK_ACCOUNT);
        span(k,"인증번호 482913이 일치하지 않습니다.","482913",PrivacyType.OTP);
        span(k,"SampleOnly!2026을 입력하여 접속하였으나 인증에 실패했습니다.","SampleOnly!2026",PrivacyType.PASSWORD);
        span(k,"이도윤(9203151234567)의 정보를 확인","9203151234567",PrivacyType.RRN_KR);
        span(k,"사용자가 TestOnly!2026을 입력하여 192.0.2.135에서 접속했으나 인증에 실패했습니다.","TestOnly!2026",PrivacyType.PASSWORD);
        span(k,"3333-00-1234567에서 850,000원씩 납부합니다.","3333-00-1234567",PrivacyType.BANK_ACCOUNT);
        span(k,"이체 실패 sender=임현우, fromAccount=110-123-456789","임현우",PrivacyType.NAME_KR);
        span(k,"businessNo=123-45-67890, representative=문지호","문지호",PrivacyType.NAME_KR);
        span(k,"0510001234로 확인 전화를 요청합니다.","0510001234",PrivacyType.PHONE_LANDLINE);
        assertEquals("example.com을 입력하여 접속했습니다.",k.protect("example.com을 입력하여 접속했습니다.").text());
        assertEquals("게임 점수는 785점입니다.",k.protect("게임 점수는 785점입니다.").text());
        assertEquals("고객 변경 이벤트 처리 실패",k.protect("고객 변경 이벤트 처리 실패").text());
    }}
    @Test void englishAndMixedRelations() {try(PrivacyKit k=kit()){
        span(k,"The customer earned $62,500 last year.","$62,500",PrivacyType.INCOME);
        span(k,"$25,000 was borrowed by the customer.","$25,000",PrivacyType.LOAN_AMOUNT);
        span(k,"The credit score was 765 points.","765",PrivacyType.CREDIT_SCORE);
        span(k,"His credit score dropped to 612 points.","612",PrivacyType.CREDIT_SCORE);
        span(k,"A customer named Alice Morgan called.","Alice Morgan",PrivacyType.NAME_INTL);
        span(k,"She lives at 123 Maple Street Apt 4B.","123 Maple Street Apt 4B",PrivacyType.ADDRESS_INTL);
        span(k,"The customer was born on 1992-07-15.","1992-07-15",PrivacyType.DOB);
        span(k,"고객 credit score was 735 points.","735",PrivacyType.CREDIT_SCORE);
        span(k,"Duplicate entry '110123456789' for key 'UK_ACCOUNT_NO'","110123456789",PrivacyType.BANK_ACCOUNT);
        for(String s:new String[]{"She never borrowed $25,000.","The game score was 765 points.","The server resides at 123 Maple Street.","The company earned $62,500.","Duplicate entry '110123456789' for key 'UK_ORDER_ID'"})assertEquals(s,k.protect(s).text());
    }}
    @Test void financialRolesAndSentenceBoundaries(){try(PrivacyKit k=kit()){
        span(k,"카드 4111-1111-1111-1111로 74,000원 결제를 요청합니다.","74,000",PrivacyType.PAYMENT);
        span(k,"이체 실패 fromAccount=110-123-456789, amount=2870000","2870000",PrivacyType.REMITTANCE);
        span(k,"123456789012에서 95,000원을 출금합니다.","95,000",PrivacyType.WITHDRAWAL);
        span(k,"고객 account에서 124,000원씩 납부합니다.","124,000",PrivacyType.REPAYMENT);
        span(k,"The card was charged $148.20 today.","$148.20",PrivacyType.PAYMENT);
        span(k,"고객 typed password Demo!86209.","Demo!86209",PrivacyType.PASSWORD);
        assertTrue(k.protect("고객 typed password Demo!86209.").text().endsWith("."));
        assertEquals("INFO status=500, amount=450000, count=82",k.protect("INFO status=500, amount=450000, count=82").text());
        assertEquals("작업 시간 51분, 총 7회 완료",k.protect("작업 시간 51분, 총 7회 완료").text());
    }}
    @Test void mandatoryCustomCannotReturnRawValueWithoutRecheck(){
        Policy p=Policy.builder().action(PrivacyType.PASSWORD,ProtectionAction.CUSTOM).build();
        try(PrivacyKit k=PrivacyKit.builder().policy(p).customProtector(PrivacyType.PASSWORD,(t,v)->v).build()){
            ProtectionResult r=k.protect("password=SyntheticOnly!2026",ProtectOptions.defaults().recheck(false));
            assertFalse(r.text().contains("SyntheticOnly!2026"));
        }
    }
    /** 원본 30개 이벤트의 수치뿐 아니라 유형·좌표·보호 결과 및 정상 필드의 보존을 고정 검증한다. */
    private java.util.List<String> fixture(String name) throws Exception {
        java.util.List<String> lines=new java.util.ArrayList<String>();
        try(BufferedReader r=new BufferedReader(new InputStreamReader(getClass().getResourceAsStream("/io/javaprivacykit/fixtures/"+name),StandardCharsets.UTF_8))){
            String s; while((s=r.readLine())!=null)lines.add(s);
        }
        return lines;
    }
    private static java.util.List<String> events(java.util.List<String> lines){
        java.util.List<String> out=new java.util.ArrayList<String>();StringBuilder event=new StringBuilder();
        for(String s:lines){
            if(s.matches("^\\d{4}-\\d{2}-\\d{2} .*")&&event.length()>0){out.add(event.toString());event.setLength(0);}
            if(event.length()>0)event.append('\n');event.append(s);
        }
        if(event.length()>0)out.add(event.toString());return out;
    }
    @Test void originalWasFixtureIsReadAndProcessed() throws Exception {
        java.util.List<String> lines=fixture("was-mixed-30-events.log");
        java.util.List<String> inputs=events(lines), expected=events(fixture("was-mixed-30-protected.log"));
        java.util.List<String> labels=fixture("was-mixed-30-labels.tsv");
        assertEquals(79,lines.size());assertEquals(30,inputs.size());assertEquals(30,expected.size());assertEquals(148,labels.size());
        Policy.Builder legacy=Policy.builder().preset(Policy.Preset.WAS_LOG);
        for(PrivacyType type:new PrivacyType[]{PrivacyType.BANK_ACCOUNT,PrivacyType.CARD_PAN,PrivacyType.IBAN,PrivacyType.VIRTUAL_ACCOUNT,PrivacyType.SECURITIES_ACCOUNT}) legacy.format(type,"KEEP_LAST:4");
        for(PrivacyType type:new PrivacyType[]{PrivacyType.VIN,PrivacyType.PAYMENT_ID,PrivacyType.BUSINESS_REG_KR,PrivacyType.EMPLOYEE_ID,PrivacyType.CUSTOMER_ID,PrivacyType.MEMBER_ID,PrivacyType.CONTRACT_ID,PrivacyType.TRANSACTION_ID,PrivacyType.INTERNAL_CODE,PrivacyType.STUDENT_ID,PrivacyType.ALT_CUSTOMER_ID}) legacy.format(type,"ALL");
        try(PrivacyKit k=PrivacyKit.builder().policy(legacy.build()).build()){
            java.util.List<ProtectionResult> results=new java.util.ArrayList<ProtectionResult>();
            for(int i=0;i<inputs.size();i++){
                ProtectionResult r=k.protect(inputs.get(i));results.add(r);
                assertEquals(Completeness.COMPLETE,r.completeness(),"event "+(i+1));
                assertTrue(r.residual().isEmpty(),"event "+(i+1));
                assertEquals(expected.get(i),r.text(),"event "+(i+1));
            }
            for(String row:labels){String[] v=row.split("\\t");int event=Integer.parseInt(v[0])-1;
                int start=Integer.parseInt(v[2]),end=Integer.parseInt(v[3]);String t=v[1];
                ProtectionResult r=results.get(event);
                assertTrue(k.detect(inputs.get(event)).findings().stream().anyMatch(f->f.type().id().equals(t)&&f.start()==start&&f.end()==end),row);
                assertTrue(r.items().stream().anyMatch(f->f.finding().start()<=start&&f.finding().end()>=end&&f.changed()),row);
            }
        }
    }
    @Test void currentDefaultWasFixtureIsReadAndProcessed() throws Exception {
        java.util.List<String> inputs=events(fixture("was-mixed-30-events.log"));
        java.util.List<String> expected=events(fixture("was-mixed-30-protected-default.log"));
        java.util.List<String> labels=fixture("was-mixed-30-labels.tsv");
        assertEquals(30,inputs.size());assertEquals(30,expected.size());assertEquals(148,labels.size());
        try(PrivacyKit k=kit()){
            for(int i=0;i<inputs.size();i++){
                ProtectionResult r=k.protect(inputs.get(i));
                assertEquals(Completeness.COMPLETE,r.completeness(),"event "+(i+1));
                assertTrue(r.residual().isEmpty(),"event "+(i+1));
                assertEquals(expected.get(i),r.text(),"event "+(i+1));
            }
            for(String row:labels){String[] v=row.split("\\t");int i=Integer.parseInt(v[0])-1;
                int a=Integer.parseInt(v[2]),b=Integer.parseInt(v[3]);String type=v[1];
                assertTrue(k.detect(inputs.get(i)).findings().stream().anyMatch(f->f.type().id().equals(type)&&f.start()==a&&f.end()==b),row);
            }
        }
    }
    /** 독립 재현에서 확인된 비밀·의미 관계·부정/기업 주체를 검증한다. */
    @Test void independentRelationRegressions(){try(PrivacyKit k=kit()){
        span(k,"The customer typed password \"SampleOnly!2026\".","SampleOnly!2026",PrivacyType.PASSWORD);
        span(k,"The customer entered password abc","abc",PrivacyType.PASSWORD);
        span(k,"The customer entered password 한글암호123!","한글암호123!",PrivacyType.PASSWORD);
        span(k,"The customer said the password was secret123.","secret123",PrivacyType.PASSWORD);
        span(k,"고객의 credit score는 785점입니다.","785",PrivacyType.CREDIT_SCORE);
        span(k,"785점의 신용점수로 평가되었습니다.","785",PrivacyType.CREDIT_SCORE);
        span(k,"고객은 1억 2천만원을 빌렸습니다.","1억 2천만",PrivacyType.LOAN_AMOUNT);
        span(k,"bank account 01012345678","01012345678",PrivacyType.BANK_ACCOUNT);
        for(String s:new String[]{"The company reportedly earned $62,500.","지난해 회사는 62,500,000원을 벌었습니다.","고객이 apple123을 입력하여 로그인 화면을 열었습니다."})assertEquals(s,k.protect(s).text());
        // 기존 구조화 API는 숫자 마스크가 JSON 타입/문법을 바꾸면 성공으로 반환하지 않는다.
        assertThrows(io.javaprivacykit.exception.PrivacyKitException.class,()->io.javaprivacykit.io.StructuredInput.protect(k,"{\"creditScore\":785,\"annualIncome\":58000000}",io.javaprivacykit.protection.InputFormat.JSON,null));
    }}
    @Test void mixedBareSubjectRole(){try(PrivacyKit k=kit()){
        assertEquals("회사 earned $52,700 last year.",k.protect("회사 earned $52,700 last year.").text());
        assertEquals("법인 reportedly earned $42,100.",k.protect("법인 reportedly earned $42,100.").text());
        span(k,"회사 직원 earned $28,700.","$28,700",PrivacyType.INCOME);
        span(k,"고객 earned $31,700.","$31,700",PrivacyType.INCOME);
    }}
    @Test void directSecretBoundaryAndStatus(){try(PrivacyKit k=kit()){
        span(k,"The customer entered password is today.","is",PrivacyType.PASSWORD);
        assertEquals("The customer entered password [REDACTED] today.",k.protect("The customer entered password is today.").text());
        span(k,"The customer provided password “가 x”.","가 x",PrivacyType.PASSWORD);
        assertEquals("The password was changed.",k.protect("The password was changed.").text());
    }}
    @Test void mandatoryCustomCannotReturnPartialSecret(){
        Policy p=Policy.builder().action(PrivacyType.PASSWORD,ProtectionAction.CUSTOM).build();
        try(PrivacyKit k=PrivacyKit.builder().policy(p).customProtector(PrivacyType.PASSWORD,(t,v)->v.substring(0,3)).build()){
            ProtectionResult r=k.protect("password=SyntheticOnly!2026",ProtectOptions.defaults().recheck(false));
            assertEquals("password=[REDACTED]",r.text());assertEquals(Completeness.PARTIAL,r.completeness());
        }
    }
    /** 값의 이전/이후 관계, 축약 단위, 주체 수식어 및 문장 경계를 실제 보호 결과와 함께 확인한다. */
    @Test void transitionsAndRoles(){try(PrivacyKit k=kit()){
        String ko="고객의 신용점수가 785점에서 810점으로 올랐습니다.";
        span(k,ko,"785",PrivacyType.CREDIT_SCORE);span(k,ko,"810",PrivacyType.CREDIT_SCORE);
        assertEquals("고객의 신용점수가 ***점에서 ***점으로 올랐습니다.",k.protect(ko).text());
        span(k,"고객의 연봉은 5천만원입니다.","5천만",PrivacyType.SALARY);
        span(k,"고객은 비밀번호로 한글암호123!을 사용합니다.","한글암호123!",PrivacyType.PASSWORD);
        span(k,"The employee at the company earned $62,500.","$62,500",PrivacyType.INCOME);
        span(k,"The customer entered the OTP 482913.","482913",PrivacyType.OTP);
        span(k,"The user's password is: secret123.","secret123",PrivacyType.PASSWORD);
        span(k,"The customer has an outstanding balance of $2,345.","$2,345",PrivacyType.BALANCE);
        String en="The customer's credit score improved from 650 to 780.";
        span(k,en,"650",PrivacyType.CREDIT_SCORE);span(k,en,"780",PrivacyType.CREDIT_SCORE);
        span(k,"The customer was born on March 15, 1990.","March 15, 1990",PrivacyType.DOB);
        assertEquals("The customer entered password [REDACTED], status=200",k.protect("The customer entered password abc, status=200").text());
        for(String s:new String[]{"카드 조회 완료. 시스템 처리 금액 123,456원 결제","The company earned $62,500.","The customer was born on February 30, 1990.","고객은 비밀번호로 로그인합니다."})assertEquals(s,k.protect(s).text());
    }}
    /** 명시 역할이 약한 형식 후보보다 우선하되 사용자 보호 효과를 없애지 않는다. */
    @Test void directRoleCompetition(){try(PrivacyKit k=kit()){
        String s="bank account 01012345678";
        span(k,s,"01012345678",PrivacyType.BANK_ACCOUNT);
        assertFalse(k.detect(s).findings().stream().anyMatch(f->f.type()==PrivacyType.PHONE_MOBILE));
        assertEquals("bank account 01*******78",k.protect(s).text());
        assertFalse(k.detect("fax=02-0000-1111").findings().stream().anyMatch(f->f.type()==PrivacyType.PHONE_LANDLINE));
    }
        Policy p=Policy.builder().action(PrivacyType.PHONE_MOBILE,ProtectionAction.BLOCK).build();
        try(PrivacyKit k=PrivacyKit.builder().policy(p).build()){
            String s="bank account 01012345678";
            assertTrue(k.detect(s).findings().stream().anyMatch(f->f.type()==PrivacyType.PHONE_MOBILE));
            assertTrue(k.protect(s).blocked());
        }
    }
    /** 자연어 없는 단독·복합 형식 경로를 검증한다. 정상 업무 키의 긴 숫자는 보존한다. */
    @Test void formatOnlyInputs(){try(PrivacyKit k=kit()){
        span(k,"010-0000-1234|4111-1111-1111-1111|qa@example.invalid","010-0000-1234",PrivacyType.PHONE_MOBILE);
        span(k,"010-0000-1234|4111-1111-1111-1111|qa@example.invalid","4111-1111-1111-1111",PrivacyType.CARD_PAN);
        span(k,"010-0000-1234|4111-1111-1111-1111|qa@example.invalid","qa@example.invalid",PrivacyType.EMAIL);
        assertEquals("transactionId=202611290001234567",k.protect("transactionId=202611290001234567").text());
        span(k,"GET /p?phone=010-0000-1234&status=200 HTTP/1.1","010-0000-1234",PrivacyType.PHONE_MOBILE);
    }}
    @Test void quotedValuesUseSharedRelationBinding(){try(PrivacyKit k=kit()){
        span(k,"The customer's annual salary is \"$57,400\".","$57,400",PrivacyType.SALARY);
        span(k,"고객의 신용점수는 ‘713’입니다.","713",PrivacyType.CREDIT_SCORE);
        span(k,"A customer named \"Alice Morgan\" called.","Alice Morgan",PrivacyType.NAME_INTL);
        assertEquals("The company earned \"$57,400\".",k.protect("The company earned \"$57,400\".").text());
    }}
}
