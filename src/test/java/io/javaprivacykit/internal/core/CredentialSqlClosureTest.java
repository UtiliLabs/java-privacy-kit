package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.protection.ProtectOptions;
import org.junit.jupiter.api.Test;
import java.util.ArrayList;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/**
 * 합성 인증값의 절 관계, 1차 의미 후보 결함 주입 및 SQL 컬럼-튜플 대응을 신규 엔진에서 검증한다(구형 시험 단언·기대값 이관).
 * 독립 감사 판정은 IndependentAudit 의무 전체가 주어진 보호 구간으로 덮이는지로 확인한다.
 */
class CredentialSqlClosureTest {
    /** 보호 구간 판정 함수(유형, 시작, 끝) */
    interface Coverage { boolean covers(PrivacyType type,int a,int b); }
    /** 1차 후보와 독립인 원문 감사 의무가 하나 이상 있고 모두 판정 함수로 덮이는지 */
    static boolean auditCovered(String source,Coverage coverage){
        WorkLimit work=new WorkLimit(1_000_000L);
        List<Candidate> duties=new IndependentAudit().obligations(new SourceText(source,1<<20,work,io.javaprivacykit.protection.InputFormat.AUTO),work,100000);
        for(Candidate c:duties)if(!coverage.covers(c.type,c.start,c.end))return false;
        return true;
    }
    /** 1차 관계(의미) 후보를 모두 잃은 인스턴스: 독립 감사·복구만으로 보호해야 한다. */
    static PrivacyKit withoutRelations(){
        return io.javaprivacykit.PrivacyKitFaults.firstPass(found->{List<Candidate> kept=new ArrayList<Candidate>();for(Candidate c:found)if(c.origin!=Candidate.Origin.RELATION)kept.add(c);return kept;});
    }
    @Test void credentialFramesSurviveMissingSemanticTags(){
        String v="QA!ClosureOnly21";
        String[] cases={"The passphrase was renewed; its successor is '"+v+"'.",
                "\""+v+"\" functions as the password.","We adopted '"+v+"' for the passphrase.",
                "'"+v+"'이라는 문자열이 접속 암호에 해당한다.","현재 사용하는 비밀번호는 다름 아닌 '"+v+"'이다.",
                "운영 password로 채택된 값은 '"+v+"'입니다."};
        try(PrivacyKit k=PrivacyKit.create()){
            for(String s:cases){
                int a=s.indexOf(v),b=a+v.length();
                // 1차 의미 후보가 없어도(결함 주입) 실제 보호 결과는 같아야 한다.
                try(PrivacyKit faulty=withoutRelations()){ProtectionResult f=faulty.protect(s,ProtectOptions.defaults().recheck(false));assertEquals(s.replace(v,"[REDACTED]"),f.text(),s);assertEquals(Completeness.COMPLETE,f.completeness(),s);}
                assertFalse(auditCovered(s,(t,x,y)->false),s);
                assertFalse(auditCovered(s,(t,x,y)->x==a&&y==b-1),s);
                assertTrue(auditCovered(s,(t,x,y)->t==PrivacyType.PASSWORD&&x==a&&y==b),s);
                assertFalse(k.verify(s).ok(),s);
                ProtectionResult p=k.protect(s,ProtectOptions.defaults().recheck(false));
                assertEquals(s.replace(v,"[REDACTED]"),p.text(),s);assertEquals(Completeness.COMPLETE,p.completeness());
                assertTrue(k.verify(p.text()).ok());
            }
            for(String s:new String[]{"The password was renewed; its ticket reference is '"+v+"'.",
                    "The password was renewed. Its replacement is stored in '"+v+"'.",
                    "We rejected '"+v+"' as a password.","비밀번호 변경 안내 문서 제목은 '"+v+"'이다."}){
                assertEquals(s,k.protect(s).text(),s);assertTrue(k.verify(s).ok(),s);
            }
        }
    }
    @Test void insertColumnMappingAndIndependentCoverage(){
        String v="QA!ClosureOnly31",w="QA!ClosureOnly32";
        String[] cases={"QA-EVENT-17 INSERT INTO qa (status,password) VALUES ('OK','"+v+"')",
                "INSERT INTO qa (status,password) VALUES ('OK','"+v+"')",
                "INSERT INTO qa (\"password\",status)\nVALUES\n('"+v+"','OK'),\n('"+w+"','READY');",
                "INSERT INTO qa (`password`,status) VALUES (COALESCE(:pw,'"+v+"'),'READY')",
                "INSERT INTO qa (password,status) VALUES (CASE WHEN active=1 THEN '"+v+"' ELSE :pw END,'READY')",
                "WITH q AS (SELECT 1 FROM qa) INSERT INTO qa (password,status) VALUES (CAST('"+v+"' AS VARCHAR(64)),'READY')",
                "INSERT INTO qa (password,status) VALUES ('"+v+"'::text,'READY')"};
        try(PrivacyKit k=PrivacyKit.create()){
            for(String s:cases){
                int a=s.indexOf(v),b=a+v.length();
                assertFalse(auditCovered(s,(t,x,y)->false),s);
                assertFalse(auditCovered(s,(t,x,y)->x==a&&y==b-1),s);
                assertFalse(k.verify(s).ok(),s);
                ProtectionResult p=k.protect(s,ProtectOptions.defaults().recheck(false));
                assertEquals(s.replace(v,"[REDACTED]").replace(w,"[REDACTED]"),p.text(),s);
                assertEquals(Completeness.COMPLETE,p.completeness());assertTrue(k.verify(p.text()).ok(),s);
            }
            for(String s:new String[]{"INSERT INTO qa (password,status) VALUES ($1,'READY'),(:pw,'OK');",
                    "INSERT INTO qa (password,status) VALUES (NULL,'READY');",
                    "INSERT INTO qa (password,status) VALUES (CAST(:pw AS VARCHAR(64)),'READY');",
                    "INSERT INTO qa (password,status) VALUES (CASE WHEN status='"+v+"' THEN :pw ELSE NULL END,'READY');"}){
                assertEquals(s,k.protect(s).text(),s);assertTrue(k.verify(s).ok(),s);
            }
            String s="INSERT INTO qa (password,status) VALUES ('"+v+"'";
            ProtectionResult p=k.protect(s);assertFalse(p.text().contains(v));assertEquals(Completeness.PARTIAL,p.completeness());
        }
    }
    @Test void sqlWithLogPrefixDoesNotLoseExpressionValues(){
        String v="QA!Synthetic729";
        String[] inputs={"QA-EVENT-42 UPDATE qa SET password=COALESCE(:pw,'"+v+"') WHERE id=7",
                "QA-EVENT-42 UPDATE qa SET password=CASE WHEN active=1 THEN '"+v+"' ELSE :pw END WHERE id=7",
                "QA-EVENT-42 SELECT * FROM qa WHERE password=CAST('"+v+"' AS VARCHAR(32))"};
        try(PrivacyKit k=PrivacyKit.create()){
            for(String in:inputs){
                int a=in.indexOf(v),b=a+v.length();
                assertFalse(auditCovered(in,(t,x,y)->false));
                assertTrue(auditCovered(in,(t,x,y)->t==PrivacyType.PASSWORD&&x==a&&y==b));
                assertFalse(k.verify(in).ok());
                ProtectionResult p=k.protect(in,ProtectOptions.defaults().recheck(false));
                assertEquals(in.replace(v,"[REDACTED]"),p.text());assertEquals(Completeness.COMPLETE,p.completeness());
                assertTrue(k.verify(p.text()).ok());
            }
            String plain="INFO update password="+v;
            assertEquals("INFO update password=[REDACTED]",k.protect(plain).text());
        }
    }
    @Test void unsupportedSensitiveInsertExpressionCannotPassIndependentAudit(){
        String value="QA!UnresolvedSynthetic47";
        try(PrivacyKit k=PrivacyKit.create()){
            for(String expression:new String[]{"CUSTOM_TRANSFORM('"+value+"', :suffix)", "COALESCE(:pw, CUSTOM_TRANSFORM('"+value+"', :suffix))"}){
                String input="INSERT INTO qa (password,status) VALUES ("+expression+",'READY')";
                assertFalse(k.verify(input).ok(),input);
                ProtectionResult result=k.protect(input,ProtectOptions.defaults().recheck(false));
                assertEquals(Completeness.PARTIAL,result.completeness(),input);
                assertFalse(result.text().contains(value),input);
            }
            String normal="INSERT INTO qa (status,password) VALUES (CONCAT('READY',:suffix),:pw)";
            assertEquals(normal,k.protect(normal).text());assertTrue(k.verify(normal).ok());
        }
    }
    @Test void sharedValueExpressionsAcrossInsertAndAssignment(){
        String v="QA!SharedSynthetic74";
        try(PrivacyKit k=PrivacyKit.create()){
            for(String expr:new String[]{"CONCAT('"+v+"',:suffix)","'"+v+"' || :suffix","CASE WHEN active=1 THEN CONCAT('"+v+"',:suffix) ELSE :pw END","(SELECT CAST('"+v+"' AS VARCHAR(32)) FROM qa WHERE id=42)"}){
                for(String input:new String[]{"INSERT INTO qa (password,status) VALUES ("+expr+",'READY')","UPDATE qa SET password="+expr+" WHERE id=7"}){
                    ProtectionResult result=k.protect(input,ProtectOptions.defaults().recheck(false));
                    assertEquals(input.replace(v,"[REDACTED]"),result.text(),input);
                    assertEquals(Completeness.COMPLETE,result.completeness(),input);
                    assertTrue(k.verify(result.text()).ok(),input);
                }
            }
            String unsupported="UPDATE qa SET password=CUSTOM_TRANSFORM('"+v+"',:pw) WHERE id=7";
            assertFalse(k.verify(unsupported).ok());assertFalse(k.protect(unsupported).text().contains(v));
        }
    }
    @Test void quotedSqlRolesAndSelectProjectionAuditWithoutCandidates(){
        String v="QA!QuotedProjection63";
        try(PrivacyKit k=PrivacyKit.create()){
            for(String input:new String[]{"UPDATE qa SET \"password\"=CONCAT('"+v+"',:pw) WHERE id=7", "UPDATE qa SET [password]=CONCAT('"+v+"',:pw) WHERE id=7", "UPDATE qa SET `password`='"+v+"' WHERE id=7", "INSERT INTO qa (status,password) SELECT 'READY',CONCAT('"+v+"',:pw) FROM qa WHERE id=42"}){
                int a=input.indexOf(v),b=a+v.length();
                assertFalse(auditCovered(input,(t,x,y)->false),input);
                assertTrue(auditCovered(input,(t,x,y)->t==PrivacyType.PASSWORD&&x==a&&y==b),input);
                ProtectionResult result=k.protect(input,ProtectOptions.defaults().recheck(false));
                assertEquals(input.replace(v,"[REDACTED]"),result.text(),input);assertEquals(Completeness.COMPLETE,result.completeness(),input);
            }
            String broken="UPDATE qa SET password='"+v;
            assertFalse(k.verify(broken).ok());assertFalse(k.protect(broken).text().contains(v));assertEquals(Completeness.PARTIAL,k.protect(broken).completeness());
            String plain="INSERT INTO qa (status,password) SELECT 'READY',:pw FROM qa WHERE id=42";
            assertEquals(plain,k.protect(plain).text());assertTrue(k.verify(plain).ok());
        }
    }
    @Test void mandatorySqlFieldsUseCatalogRatherThanCredentialSubset(){
        String value="SyntheticHealthState";
        try(PrivacyKit k=PrivacyKit.create()){
            for(String source:new String[]{"INSERT INTO qa (healthInfo,status) VALUES ('"+value+"','OK')",
                    "UPDATE qa SET healthInfo='"+value+"' WHERE id=7",
                    "SELECT * FROM qa WHERE healthInfo='"+value+"'",
                    "ＩＮＳＥＲＴ INTO qa (healthInfo,status) VALUES ('"+value+"','OK')"}){
                int a=source.indexOf(value),b=a+value.length();
                assertFalse(auditCovered(source,(t,x,y)->false),source);
                assertTrue(auditCovered(source,(t,x,y)->t==PrivacyType.HEALTH_INFO&&x==a&&y==b),source);
                assertFalse(k.verify(source).ok());
                ProtectionResult result=k.protect(source,ProtectOptions.defaults().recheck(false));
                assertFalse(result.text().contains(value),source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
            }
        }
    }
    @Test void nonInsertSqlDoesNotTokenizeOrRescanEveryNestedKeyword(){
        StringBuilder source=new StringBuilder("SELECT id FROM qa WHERE id IN (");
        for(int i=0;i<200;i++)source.append("SELECT id FROM qa UNION ALL ");
        source.append("SELECT id FROM qa)");
        // 중첩 키워드가 많은 비 INSERT SQL도 선형 작업량으로 구역·토큰을 만들고, 독립 SQL 감사는 키워드마다 재스캔하지 않는다.
        WorkLimit budget=new WorkLimit(30L*source.length());
        SourceText input=new SourceText(source.toString(),1<<20,budget);
        List<SqlRegions.Region> regions=input.sqlRegions(budget);
        assertFalse(budget.exceeded());
        long before=budget.remaining();
        for(SqlRegions.Region r:regions)assertTrue(SqlTupleAudit.covered(source.substring(r.start,r.end),budget,(t,a,b)->false));
        assertFalse(budget.exceeded());assertTrue(before-budget.remaining()<=30L*source.length());
    }
    @Test void predicateValueFactsPreserveSqlBoundariesAndIndependentDuties(){
        String v="SyntheticSqlPredicate73",w="SyntheticSqlPredicate74";
        try(PrivacyKit k=PrivacyKit.create()){
            for(String source:new String[]{"SELECT * FROM qa WHERE password IN ('"+v+"','"+w+"') AND status='READY'",
                    "SELECT * FROM qa WHERE [password] BETWEEN '"+v+"' AND '"+w+"' AND status='READY'",
                    "SELECT * FROM qa /* comment; WHERE skipped */ WHERE password LIKE '"+v+"' AND status='READY'"}){
                assertFalse(auditCovered(source,(t,a,b)->false),source);
                assertTrue(auditCovered(source,(t,a,b)->t==PrivacyType.PASSWORD&&(source.substring(a,b).equals(v)||source.substring(a,b).equals(w))),source);
                ProtectionResult r=k.protect(source,ProtectOptions.defaults().recheck(false));
                assertEquals(source.replace(v,"[REDACTED]").replace(w,"[REDACTED]"),r.text(),source);
                assertEquals(Completeness.COMPLETE,r.completeness(),source);assertTrue(k.verify(r.text()).ok());
            }
            String safe="SELECT * FROM qa WHERE password IN (:pw1,:pw2) AND status LIKE 'READY'";
            assertEquals(safe,k.protect(safe).text());assertTrue(k.verify(safe).ok());
            String bad="SELECT * FROM qa WHERE password IN ('"+v+"'";
            assertFalse(k.verify(bad).ok());assertFalse(k.protect(bad).text().contains(v));
        }
    }
    @Test void postgresDollarQuotesPreserveDelimitersAndAuditIndependently(){
        String v="SyntheticDollarSecret77",w="SyntheticDollarSecret78";
        try(PrivacyKit k=PrivacyKit.create()){
            for(String source:new String[]{
                    "UPDATE qa SET password=$$"+v+"$$ WHERE status='READY'",
                    "INSERT INTO qa (password,status) VALUES ($tag$"+v+"$tag$,'READY')",
                    "SELECT * FROM qa WHERE password IN ($$"+v+"$$,$tag$"+w+"$tag$) AND status='READY'",
                    "SELECT * FROM qa WHERE $tag$"+v+"$tag$ = password AND status='READY'",
                    "SELECT * FROM qa WHERE password=$tag$"+v+";--|\n"+w+"$tag$ AND status='READY'",
                    "SELECT CASE WHEN password=$$"+v+"$$ THEN 1 ELSE 0 END FROM qa",
                    "SELECT CASE WHEN password=CONCAT($$"+v+"$$,$tag$"+w+"$tag$) THEN 1 ELSE 0 END FROM qa",
                    "INSERT INTO qa (password,status) SELECT $$"+v+"$$,$$READY$$ UNION ALL SELECT $tag$"+w+"$tag$,$$READY$$"}){
                assertFalse(SqlTupleAudit.covered(source,new WorkLimit(100000),(t,a,b)->false),source);
                assertFalse(k.verify(source).ok(),source);
                ProtectionResult r=k.protect(source,ProtectOptions.defaults().recheck(false));
                String expected=source.replace(v+";--|\n"+w,"[REDACTED]").replace(v,"[REDACTED]").replace(w,"[REDACTED]");
                assertEquals(expected,r.text(),source);assertEquals(Completeness.COMPLETE,r.completeness(),source);
                assertTrue(k.verify(r.text()).ok(),source);
            }
            for(String source:new String[]{"UPDATE qa SET password=$1 WHERE status=$2", "INSERT INTO qa (password,status) VALUES (${pw},$$READY$$)","SELECT * FROM qa WHERE password=:pw AND status=$tag$READY$tag$"}){
                assertEquals(source,k.protect(source).text(),source);assertTrue(k.verify(source).ok(),source);
            }
            String bad="UPDATE qa SET password=$tag$"+v;
            assertFalse(k.verify(bad).ok());assertFalse(k.protect(bad).text().contains(v));
        }
    }
}
