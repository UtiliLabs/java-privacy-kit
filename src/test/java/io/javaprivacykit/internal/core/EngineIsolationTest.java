package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.Finding;
import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.policy.Policy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** 신규 엔진의 공통 원문 사실·독립 감사·후보 경쟁·작업량 분리 회귀(구 엔진 시험 이관, 단언 불변). */
class EngineIsolationTest {
    /** 감사 대상 유형 설정(전체 내장 유형 활성) */
    private static AuditProbe.Config config(){return new AuditProbe.Config();}
    /** 시험 후보(형식 출처·근거 없음): 구 시험의 (유형, 규칙, 시작, 끝, 점수) 순서를 유지한다. */
    private static Candidate cand(PrivacyType type,String rule,int start,int end,int score){
        return new Candidate(start,end,type,rule,Candidate.Origin.FORMAT,score,0,io.javaprivacykit.validation.ValidatorResult.NOT_APPLICABLE,null,null);
    }
    /** 정책 판정(전체 내장 유형, BALANCED) */
    private static PolicyDecisions decisions(Policy p,String raw){return PolicyDecisions.of(p,raw);}
    /** 후보 해결(경쟁 포함) 결과를 공개 탐지 결과로 변환한다. raw가 없으면 구간 길이의 중립 원문을 사용한다. 예산 소진 시 확정 결과는 없다. */
    private static List<Finding> resolve(List<Candidate> cs,Policy p,String raw,WorkLimit work){
        String text=raw;
        if(text==null){int n=0;for(Candidate c:cs)n=Math.max(n,c.end);StringBuilder b=new StringBuilder();for(int i=0;i<n;i++)b.append('0');text=b.toString();}
        List<Finding> out=new ArrayList<Finding>();
        try{for(CandidateResolver.Group g:new CandidateResolver().resolve(cs,decisions(p,text),work))for(CandidateResolver.Selection sel:g.members)out.add(sel.finding(text,p.revision()));}
        catch(WorkLimit.Exhausted e){return Collections.emptyList();}
        return out;
    }
    private static List<Finding> resolve(List<Candidate> cs,Policy p){return resolve(cs,p,null,new WorkLimit(1000000));}
    /** 단일 탐지기만 실행한다(다른 탐지기 후보는 seed로만 주입). */
    private static List<Candidate> detect(Detector d,String raw,InputFormat format,List<Candidate> seed){
        WorkLimit work=new WorkLimit(1000000);SourceText input=new SourceText(raw,Math.max(1,raw.length()),work,format);
        CandidateSink sink=new CandidateSink(input,work,10000);for(Candidate c:seed)sink.add(c);
        d.collect(input,new LexicalIndex(input,work),sink,work);return sink.snapshot();
    }
    private static List<Candidate> detect(Detector d,String raw){return detect(d,raw,InputFormat.TEXT,Collections.<Candidate>emptyList());}
    /** 1차 필드 탐지기 */
    private static Detector fields(){return new FieldEvidence(new FieldStructure(),new RoleDictionary(Collections.<String,PrivacyType>emptyMap()));}
    @Test void plateGrammarSharesCoordinatesAndChecksRawObligations(){
        AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            String[][] cases={{"12가1234","12가****"},{"123허 1234","123허 ****"},
                {"서울 12바1234","서울 12바****"},{"서울 관악 가 1234","서울 관악 가 ****"},
                {"서울관악가1234","서울관악가****"},{"서울 관악 차-1234","서울 관악 차-****"},
                {"1가2 1234","1가2 ****"},{"1가21234","1가2****"},
                {"９나２　１２３４","９나２　****"},{"１２가３４５６","１２가****"},
                {"12 - 가 - 1234","12 - 가 - ****"}};
            for(String[] pair:cases)for(String prefix:new String[]{"차량번호=","plate=","이륜차번호="}){
                String suffix=" status=OK\r\nnext=normal",raw=prefix+pair[0]+suffix;
                int a=prefix.length(),b=a+pair[0].length();
                assertTrue(kit.detect(raw).findings().stream().anyMatch(f->f.type()==PrivacyType.VEHICLE_PLATE&&f.start()==a&&f.end()==b),raw);
                assertEquals(prefix+pair[1]+suffix,kit.protect(raw).text(),raw);
                AuditProbe.Report report=AuditProbe.inspect(raw,Policy.defaults(),req,req.budget(raw.length()),cfg.enabledTypes,InputFormat.TEXT);
                assertTrue(report.complete,raw);
                assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.VEHICLE_PLATE&&o.start==a&&o.end==b),raw);
                assertFalse(report.covered(req.budget(raw.length()),(t,x,y)->false),raw);
                assertFalse(kit.verify(raw).ok(),raw);
                assertTrue(kit.verify(prefix+pair[1]+suffix).ok(),raw);
            }
            for(String negative:new String[]{"서울 사람이 가 1234","1가2 12345","0가2 1234","1가0 1234","x1가21234","서울 관악 가\n1234"})
                assertEquals(negative,kit.protect(negative).text(),negative);
            assertEquals("plate=서울 관악 가 ****",kit.protect("plate=서울 관악 가 12**").text());
            assertEquals("event 1가2 **** done",kit.protect("event 1가2 12** done").text());
            assertEquals("** ***-***",kit.mask(PrivacyType.VEHICLE_PLATE,"외교 123-456"));
            assertEquals("１２가****",kit.mask(PrivacyType.VEHICLE_PLATE,"１２가３４５６"));
        }
    }

    @Test void quotedCookiePairsKeepFullListAndSingleEnvelope(){
        AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            for(String key:new String[]{"Cookie: ","Set-Cookie: ","cookie="})for(String quote:new String[]{"\"","'"}){
                for(String value:new String[]{quote+"alpha=QaSynthetic"+quote+"; beta=QaOther",
                        quote+"[REDACTED]"+quote+"; beta=QaOther","alpha=QaSynthetic; "+quote+"beta=QaOther"+quote,
                        quote+"alpha=QaSynthetic"+quote+"; "+quote+"beta=QaOther"+quote}){
                    String tail=" status=OK\r\nnext=normal",raw=key+value+tail;
                    AuditProbe.Report report=AuditProbe.inspect(raw,Policy.defaults(),req,req.budget(raw.length()),cfg.enabledTypes,InputFormat.TEXT);
                    assertTrue(report.complete,raw);
                    assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.COOKIE&&o.start==key.length()&&o.end==key.length()+value.length()),raw);
                    assertFalse(report.covered(req.budget(raw.length()),(t,a,b)->b<key.length()+value.length()),raw);
                    assertFalse(kit.verify(raw).ok(),raw);
                    assertEquals(key+"[REDACTED]"+tail,kit.protect(raw).text(),raw);
                    assertTrue(kit.verify(key+"[REDACTED]"+tail).ok(),raw);
                }
                assertEquals(key+quote+"[REDACTED]"+quote+" status=OK",kit.protect(key+quote+"alpha=QaSynthetic"+quote+" status=OK").text());
            }
        }
    }
    @Test void passportShapeContextAndBusinessRolesStaySeparate(){
        AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            for(String role:new String[]{"passport ","passport number is ","passport number was ","여권번호 ","여권번호는 "})
                for(String value:new String[]{"M00001234","M123A4567","m00001234","m123a4567"}){
                    String raw=role+value;
                    AuditProbe.Report report=AuditProbe.inspect(raw,Policy.defaults(),req,req.budget(raw.length()),cfg.enabledTypes,InputFormat.TEXT);
                    assertTrue(report.complete,raw);
                    assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSPORT&&o.start==role.length()&&o.end==raw.length()),raw);
                    assertFalse(report.covered(req.budget(raw.length()),(t,a,b)->false),raw);
                    assertEquals(role+"*********",kit.protect(raw).text(),raw);
                    assertFalse(kit.verify(raw).ok(),raw);
                    assertTrue(kit.verify(role+"*********").ok(),raw);
                }
            for(String separator:new String[]{" and order="," and order ","\n"}){
                String prefix="passport M123A4567",tail=separator+"M123A4568";
                assertEquals("passport *********"+tail,kit.protect(prefix+tail).text(),prefix+tail);
            }
            assertEquals("order placed passport number is *********",kit.protect("order placed passport number is M123A4567").text());
            assertEquals("order=M123A4567",kit.protect("order=M123A4567").text());
            assertEquals("m123a4567",kit.protect("m123a4567").text());
        }
    }
    @Test void exactDbCredentialAliasesAreNotLostUnderNamespaces(){
        AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            for(String key:new String[]{"dbcredential","dbcredentials","database.credentials","dbpass","dbpwd","databasepassword","datasource.password","jdbc.password"})
                for(String prefix:new String[]{"","app.","service.config."}){
                    String field=prefix+key,raw=field+"=QaSynthetic";
                    AuditProbe.Report report=AuditProbe.inspect(raw,Policy.defaults(),req,req.budget(raw.length()),cfg.enabledTypes,InputFormat.TEXT);
                    assertTrue(report.complete,raw);
                    assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.DB_CREDENTIAL&&o.start==field.length()+1&&o.end==raw.length()),raw);
                    assertFalse(report.covered(req.budget(raw.length()),(t,a,b)->false),raw);
                    assertTrue(kit.detect(raw).findings().stream().anyMatch(f->f.type()==PrivacyType.DB_CREDENTIAL&&f.start()==field.length()+1&&f.end()==raw.length()),raw);
                    assertEquals(field+"=[REDACTED]",kit.protect(raw).text(),raw);
                    assertFalse(kit.verify(raw).ok(),raw);
                    assertTrue(kit.verify(field+"=[REDACTED]").ok(),raw);
                }
            assertEquals("app.database.name=normal",kit.protect("app.database.name=normal").text());
        }
    }

    @Test void connectionPairsUseOrderIndependentWholeRunAndIndependentAudit(){
        String[] targets={"Server=db01","Data Source = db01","User Id=synthetic"};
        String[] passwords={"Password=QaSynthetic1","pWd = QaSynthetic2","Password={Qa;Synth}}etic}","Password=\"Qa;Synth\"\"etic\"","Password='Qa;Synth''etic'","Password=[REDACTED]"};
        AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            for(String target:targets)for(String password:passwords)for(boolean reversed:new boolean[]{false,true}){
                String value=reversed?password+"; "+target:target+"; "+password;
                for(String prefix:new String[]{"event ","connectionString="}){
                    String tail=" status=OK\r\nnext=normal";String source=prefix+value+tail;
                    int a=prefix.length(),b=a+value.length();
                    AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
                    assertTrue(report.complete,source);
                    assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.CONNECTION_STRING&&o.start==a&&o.end==b),source);
                    assertFalse(report.covered(request.budget(source.length()),(t,x,y)->t!=PrivacyType.CONNECTION_STRING||y-x<value.length()),source);
                    assertFalse(kit.verify(source).ok(),source);
                    assertEquals(prefix+"[REDACTED]"+tail,kit.protect(source).text(),source);
                    assertTrue(kit.verify(prefix+"[REDACTED]"+tail).ok(),source);
                }
            }
            assertEquals("Password=[REDACTED];retry=3",kit.protect("Password=QaSynthetic;retry=3").text());
            assertEquals("Server=db01;Database=app",kit.protect("Server=db01;Database=app").text());
            assertEquals("connectionString=\"[REDACTED]\" status=OK",kit.protect("connectionString=\"Server=db01;Password=QaSynthetic\" status=OK").text());
        }
    }

    @Test void cookieListsKeepAllPairsWithinIndependentProtectionBoundary(){
        String[] values={"alpha=QaSynthetic1; beta=QaSynthetic2", "alpha=\"Qa;Synth\"; beta=QaSynthetic2",
                "[REDACTED]; beta=QaSynthetic2", "alpha=QaSynthetic1; beta=[REDACTED]",
                "alpha=Qa&Syntax; beta=QaSynthetic2", "alpha=Qa|'()<>Syntax; beta=QaSynthetic2", "alpha=QaSynthetic1; Path=/; HttpOnly; Secure",
                "alpha=QaSynthetic1; Expires=Wed, 09 Jun 2027 10:18:14 GMT; beta=QaSynthetic2"};
        AuditProbe.Config cfg=config();
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            for(String key:new String[]{"Cookie: ","Set-Cookie: ","cookie="})for(String value:values){
                String tail=" status=OK\r\nnext=normal";
                String source=key+value+tail;
                AuditProbe.Request request=new AuditProbe.Request(cfg,null);
                AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
                assertTrue(report.complete,source);
                assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.COOKIE&&o.start==key.length()&&o.end==key.length()+value.length()),source);
                assertFalse(report.covered(request.budget(source.length()),(t,a,b)->false),source);
                assertFalse(report.covered(request.budget(source.length()),(t,a,b)->b<=key.length()+value.length()-1),source);
                assertFalse(kit.verify(source).ok(),source);
                assertEquals(key+"[REDACTED]"+tail,kit.protect(source).text(),source);
                assertTrue(kit.verify(key+"[REDACTED]"+tail).ok(),source);
            }
        }
    }

    @Test void certificateChainRequiresWholeRunAndPreservesIndependentPublicBlocks(){
        String cert="-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----";
        String key="-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----";
        String other=cert.replace("Q0VSVA==","Q0VSVDE=");
        AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            for(String value:new String[]{cert+"\n"+other+"\n"+key,key+"\n"+cert+"\n"+other,cert+"\n"+key+"\n"+other,cert+"\n"+other+"\n"+key+"\n"+key}){
                String prefix="event normal\n",suffix="\nnext normal\n"+other;
                String source=prefix+value+suffix;
                int a=prefix.length(),b=a+value.length();
                AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
                assertTrue(report.complete,source);
                assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.CERTIFICATE&&o.start==a&&o.end==b),source);
                assertFalse(report.covered(request.budget(source.length()),(t,x,y)->t!=PrivacyType.CERTIFICATE||y-x<value.length()),source);
                assertEquals(prefix+"[REDACTED]"+suffix,kit.protect(source).text(),source);
                assertTrue(kit.verify(prefix+"[REDACTED]"+suffix).ok(),source);
                assertEquals(a,PemFacts.streamBoundary(new StringBuilder(source),a+value.indexOf("\n-----BEGIN",1)+1),source);
            }
            assertEquals(cert+"\n"+other,kit.protect(cert+"\n"+other).text());
        }
    }

    @Test void certificateBundleDoesNotRequireTokenCandidates(){
        String certificate="-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----";
        String key="-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----";
        for(String s:new String[]{certificate+"\n"+key,key+"\n"+certificate}){
            // 형식 토큰 탐지기를 의도적으로 생략한다. PEM 구조 사실만으로 두 블록 묶음을 설명한다.
            List<Candidate> out=detect(new PemEvidence(),s);
            assertTrue(out.stream().anyMatch(x->x.type==PrivacyType.CERTIFICATE&&x.start==0&&x.end==s.length()));
            WorkLimit work=new WorkLimit(1000000);
            List<PemFacts.Block> blocks=new PemFacts().scan(new SourceText(s,s.length(),work),work);
            assertEquals(2,blocks.size());
            assertThrows(UnsupportedOperationException.class,()->blocks.clear());
        }
    }
    @Test void streamPemBoundaryUsesMatchingLabelsAndBundleFacts(){
        String prefix="normal log\n";
        String key="-----BEGIN PRIVATE KEY-----\nSyntheticKeyValue\n";
        String wrongEnd="-----END CERTIFICATE-----\n";
        String correctEnd="-----END PRIVATE KEY-----\n";
        StringBuilder incomplete=new StringBuilder(prefix+key+wrongEnd+"MoreSyntheticValue\n");
        assertEquals(prefix.length(),PemFacts.streamBoundary(incomplete,incomplete.length()));
        StringBuilder closed=new StringBuilder(incomplete).append(correctEnd).append("normal tail\n");
        assertEquals(prefix.length(),PemFacts.streamBoundary(closed,incomplete.length()));
        assertEquals(closed.length(),PemFacts.streamBoundary(closed,closed.length()));
        String certificate="-----BEGIN CERTIFICATE-----\nSyntheticCert\n-----END CERTIFICATE-----\n";
        StringBuilder bundle=new StringBuilder(prefix+certificate+key+correctEnd);
        assertEquals(prefix.length(),PemFacts.streamBoundary(bundle,prefix.length()+certificate.length()));
    }
    @Test void independentAuditRunsWhenDetectionIsExhaustedAndCandidatesAreMissing(){
        String value="QaIsolated!8xM";
        String s="password="+value;
        int a=s.indexOf(value),b=s.length();
        // 최초 탐지 예산이 소진되어 후보가 없어도 독립 감사는 분리된 예산으로 원문 의무를 확인한다.
        WorkLimit used=new WorkLimit(1);assertThrows(WorkLimit.Exhausted.class,()->used.charge(2));
        AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        WorkLimit audit=request.budget(s.length());
        assertTrue(used.exceeded());assertFalse(audit.exceeded());
        assertFalse(AuditProbe.covered(s,Policy.defaults(),audit,cfg.enabledTypes,InputFormat.TEXT,(t,x,y)->false));
        assertFalse(AuditProbe.covered(s,Policy.defaults(),request.budget(s.length()),cfg.enabledTypes,InputFormat.TEXT,(t,x,y)->x==a&&y==b-1));
        assertTrue(AuditProbe.covered(s,Policy.defaults(),request.budget(s.length()),cfg.enabledTypes,InputFormat.TEXT,(t,x,y)->t==PrivacyType.PASSWORD&&x==a&&y==b));
        assertFalse(AuditProbe.covered(s,Policy.defaults(),new WorkLimit(1),cfg.enabledTypes,InputFormat.TEXT,(t,x,y)->true));
        // 엔진 경로: 최초 후보가 모두 누락되어도 독립 감사 의무로 비밀값이 보호되거나 실패 상태가 된다.
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKitFaults.firstPass(list->new ArrayList<Candidate>())){
            io.javaprivacykit.ProtectionResult r=kit.protect(s);
            assertFalse(r.text().contains(value));
        }
    }
    @Test void normalizedIdentityAuditRetainsOriginalCoordinatesWithoutCandidates(){
        for(String value:new String[]{"４２４２４２４２４２４２４２４２","4242\u200b4242\u200b42424242"}){
            String source="log ["+value+"]";
            int start=source.indexOf(value),end=start+value.length();
            AuditProbe.Config cfg=config();
            AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete);
            assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.CARD_PAN&&o.start==start&&o.end==end));
        }
    }
    @Test void independentIdentityAuditDoesNotMergeAdjacentNumericFields(){
        String card="4242424242424242";
        for(String source:new String[]{"event "+card+" 100", "event 100 "+card, "event "+card+" "+card}){
            AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);
            for(int a=source.indexOf(card);a>=0;a=source.indexOf(card,a+card.length())){
                final int start=a;
                assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.CARD_PAN&&o.start==start&&o.end==start+card.length()),source);
            }
        }
    }
    @Test void independentIdentityAuditProvesFormattedAndConcatenatedBoundaries(){
        String card="4242424242424242", formatted="4242 4242 4242 4242", phone="01012345678";
        AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        for(String source:new String[]{"event 100 "+formatted,"event "+formatted+" 100", "event "+card+card,
                "event "+phone+card,"event "+card+phone}){
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);
            String value=source.contains(formatted)?formatted:card;
            int start=source.indexOf(value);
            assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.CARD_PAN&&o.start==start&&o.end==start+value.length()),source);
            assertFalse(report.covered(request.budget(source.length()),(t,x,y)->false));
        }
        for(String source:new String[]{"event 999"+card+"999", "event orderid="+card+card}){
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);
            assertFalse(report.obligations.stream().anyMatch(o->o.type==PrivacyType.CARD_PAN),source);
        }
    }
    @Test void normalizedCredentialAuditRetainsOriginalCoordinatesWithoutCandidates(){
        for(String prefix:new String[]{"Ｂｅａｒｅｒ ","Bea\u200brer "}){
            String value="Synthetic\u200bToken9X82Q";
            String source="event "+prefix+value+"; status=ok";
            int a=source.indexOf(value),b=a+value.length();
            AuditProbe.Config cfg=config();
            AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete);
            assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.BEARER_TOKEN&&o.start==a&&o.end==b));
            assertFalse(report.covered(request.budget(source.length()),(t,x,y)->false));
        }
    }
    @Test void independentAssignmentRelationsCoverReverseAndRecipientForms(){
        String value="QA!AssignmentSynthetic72";
        for(String source:new String[]{"The operator chose \""+value+"\" as the password.",
                "The password allocated to the operator is \""+value+"\".",
                "\""+value+"\"을 로그인 비밀번호로 지정했습니다."}){
            AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report r=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            int a=source.indexOf(value);assertTrue(r.complete);
            assertTrue(r.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==a+value.length()),source);
        }
    }
    @Test void onlyCompleteRawCoordinateFactsAreShared(){
        String raw="password is \"QA!SharedSynthetic91\"";
        WorkLimit work=new WorkLimit(100000);
        SourceText facts=new SourceText(raw,raw.length(),work);
        // 완전한 원문 사실: 정규화 뷰가 원문과 같고 인용 경계가 닫혀 있다.
        assertTrue(facts.view().equals(facts.original()));
        int q=raw.indexOf('"');assertTrue(QuoteBoundary.closed(raw,QuoteBoundary.end(raw,q+1,raw.length(),'"',work),raw.length(),'"'));
        // 같은 요청의 탐지·감사는 같은 원문 사실 인스턴스(구조 사실 캐시)를 공유한다.
        assertTrue(facts.sqlRegions(work)==facts.sqlRegions(work));
        assertTrue(facts.structuredValues(work)==facts.structuredValues(work));
        AuditProbe.Request shared=new AuditProbe.Request(config(),facts),fresh=new AuditProbe.Request(config(),null);
        assertEquals(AuditProbe.inspect(raw,Policy.defaults(),fresh,fresh.budget(raw.length()),config().enabledTypes,InputFormat.AUTO).obligations,
                AuditProbe.inspect(raw,Policy.defaults(),shared,shared.budget(raw.length()),config().enabledTypes,InputFormat.AUTO).obligations);
        // 정규화된 입력은 원문과 다른 뷰를 가지며 같은 요청 안에서만 재사용된다.
        SourceText transformed=new SourceText(raw+"１",raw.length()+1,new WorkLimit(100000));
        assertFalse(transformed.view().equals(transformed.original()));
        assertTrue(transformed.view()==transformed.view());
        LexicalIndex index=new LexicalIndex(facts,work);
        assertThrows(UnsupportedOperationException.class,()->index.tokens().clear());
        assertFalse(index.tokens()==new LexicalIndex(new SourceText(raw+"!",raw.length()+1,work),work).tokens());
        // 예산이 부족하면 부분 사실을 만들지 않는다.
        assertThrows(WorkLimit.Exhausted.class,()->new SourceText(raw,raw.length(),new WorkLimit(1)));
    }
    @Test void competingValidatedIdentityFormatsDoNotEraseProtectionDuties(){
        String source="event [4901011000341]"; // synthetic dual-format fixture, not a real record
        AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
        assertTrue(report.complete);
        int a=source.indexOf('[')+1,b=source.indexOf(']');
        assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.RRN_KR&&o.start==a&&o.end==b));
        assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.CARD_PAN&&o.start==a&&o.end==b));
        assertFalse(report.covered(request.budget(source.length()),(t,x,y)->t==PrivacyType.CARD_PAN));
    }
    @Test void delimitedFactsRemainImmutableButAuditReconstructsOriginal(){
        String raw="user,password\r\noperator,\"QA!Synthetic,\nValue91\"\r\n";
        AuditProbe.Config cfg=config();WorkLimit work=new WorkLimit(100000);
        DelimitedStructure.Table table=DelimitedStructure.read(raw,',',work);
        assertTrue(table.complete);assertEquals(2,table.rows.size());
        assertThrows(UnsupportedOperationException.class,()->table.rows.clear());
        SourceText facts=new SourceText(raw,raw.length(),work,InputFormat.CSV);
        assertThrows(UnsupportedOperationException.class,()->facts.structuredValues(work).clear());
        AuditProbe.Request request=new AuditProbe.Request(cfg,facts);
        AuditProbe.Report report=AuditProbe.inspect(raw,Policy.defaults(),request,request.budget(raw.length()),cfg.enabledTypes,InputFormat.CSV);
        assertTrue(report.complete);assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==raw.indexOf("QA!")&&o.end==raw.lastIndexOf('"')));
        AuditProbe.Request noFacts=new AuditProbe.Request(cfg,null);
        assertEquals(report.obligations,AuditProbe.inspect(raw,Policy.defaults(),noFacts,noFacts.budget(raw.length()),cfg.enabledTypes,InputFormat.CSV).obligations);
        assertFalse(AuditProbe.inspect(raw+"x",Policy.defaults(),request,request.budget(raw.length()+1),cfg.enabledTypes,InputFormat.CSV).complete);
        String broken="user,password\noperator,\"unfinished";
        assertFalse(DelimitedStructure.read(broken,',',new WorkLimit(100000)).complete);
        AuditProbe.Request incomplete=new AuditProbe.Request(cfg,null);
        assertFalse(AuditProbe.inspect(broken,Policy.defaults(),incomplete,incomplete.budget(broken.length()),cfg.enabledTypes,InputFormat.CSV).complete);
    }
    @Test void independentPlainCredentialAuditUsesEntireValueAndOriginalCoordinates(){
        String[][] cases={
            {"INFO password=", "QA!alpha second phrase", " status=OK"},
            {"INFO dbpassword=", "[QA!alpha, next]suffix", " result=200"},
            {"INFO client_secret=", "${QA_ENV} actualSuffix", " status=OK"},
            {"INFO ｐａｓｓｗｏｒｄ=", "QA!a\u200blpha tail", " status=OK"},
            {"INFO pass\u200bword=", "QA!independent value", " status=OK"}
        };
        PrivacyType[] types={PrivacyType.PASSWORD,PrivacyType.DB_CREDENTIAL,PrivacyType.CLIENT_SECRET,PrivacyType.PASSWORD,PrivacyType.PASSWORD};
        for(int j=0;j<cases.length;j++){
            String[] c=cases[j];String source=c[0]+c[1]+c[2];
            AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report r=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            final int a=c[0].length(),b=a+c[1].length();final PrivacyType type=types[j];
            assertTrue(r.complete,source);
            assertTrue(r.obligations.stream().anyMatch(o->o.type==type&&o.start==a&&o.end==b),source);
            assertFalse(r.covered(request.budget(source.length()),(t,x,y)->y<b));
        }
    }
    @Test void independentStructuredCredentialRolesDoNotDependOnInitialCandidates(){
        String value="QA!StructuredSynthetic87";
        String[][] cases={{"{\"dbpassword\":\"",value,"\"}"},{"{\"authorization\":\"Bearer ",value,"\"}"},
            {"<r dbpassword=\"",value,"\"/>"},{"dbpassword,status\n",value,",OK\n"},
            {"INSERT INTO qa(dbpassword,status) VALUES ('",value,"','READY')"},
            {"dbpassword: ",value,"\n"}};
        PrivacyType[] types={PrivacyType.DB_CREDENTIAL,PrivacyType.AUTH_HEADER,PrivacyType.DB_CREDENTIAL,PrivacyType.DB_CREDENTIAL,PrivacyType.DB_CREDENTIAL,PrivacyType.DB_CREDENTIAL};
        InputFormat[] formats={InputFormat.JSON,InputFormat.JSON,InputFormat.XML,InputFormat.CSV,InputFormat.TEXT,InputFormat.YAML};
        for(int j=0;j<cases.length;j++){
            String[] c=cases[j];String source=c[0]+c[1]+c[2];final PrivacyType type=types[j];
            AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report r=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,formats[j]);
            final int a=c[0].length(),b=a+value.length();assertTrue(r.complete,source);
            assertTrue(r.obligations.stream().anyMatch(o->o.type==type&&o.start==a&&o.end==b),source);
            assertFalse(r.covered(request.budget(source.length()),(t,x,y)->false));
        }
    }
    @Test void independentlyAuditedHttpQueryRetainsRawTargetBoundary(){
        String value="QA%20Synthetic%26Data";
        for(String key:new String[]{"password","pass%77ord","%70assword"}){
            String prefix="INFO \"GET /api/login?mode=check&"+key+"=";
            String source=prefix+value+" HTTP/1.1\" 200";
            AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report r=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(r.complete);
            assertTrue(r.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==prefix.length()&&o.end==prefix.length()+value.length()),source);
        }
    }
    @Test void competitionDoesNotDependOnTypePairOrCandidateOrder(){
        String value="01000001234";
        for(boolean reverse:new boolean[]{false,true}){
            List<Candidate> cs=new ArrayList<Candidate>();
            Candidate explicit=cand(PrivacyType.BANK_ACCOUNT,"BANK_ACCOUNT.test",0,value.length(),95).evidence("FIELD_NAME");
            Candidate shape=cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.test",0,value.length(),80).evidence("FORMAT");
            cs.add(explicit);cs.add(shape);if(reverse)Collections.reverse(cs);
            CandidateCompetition.resolve(cs,value,decisions(Policy.defaults(),value),new WorkLimit(1000));
            assertEquals(1,cs.size());assertEquals(PrivacyType.BANK_ACCOUNT,cs.get(0).type);
            cs.clear();cs.add(explicit);cs.add(shape.evidence("FIELD_NAME"));
            CandidateCompetition.resolve(cs,value,decisions(Policy.defaults(),value),new WorkLimit(1000));
            assertEquals(2,cs.size());
        }
    }
    @Test void resolverRetainsDifferentRuleEffectsAndConfiguredContainedCandidates(){
        List<Candidate> cs=new ArrayList<Candidate>();
        cs.add(cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.pattern",0,11,95));
        cs.add(cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.field",0,11,95));
        Policy rule=Policy.builder().rulePriority("PHONE_MOBILE.field",10).build();
        assertEquals(2,resolve(cs,rule).size());
        cs.clear();
        cs.add(cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.pattern",0,15,95));
        cs.add(cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.field",2,13,95));
        Policy typed=Policy.builder().format(PrivacyType.PHONE_MOBILE,"MASK_FIRST:6").build();
        assertEquals(2,resolve(cs,typed).size());
    }
    @Test void resolverDoesNotModifyOriginalEvidenceAndTieOrderIsStable(){
        for(boolean reverse:new boolean[]{false,true}){
            List<Candidate> cs=new ArrayList<Candidate>();
            Candidate a=cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.a",0,11,90).evidence("A");
            Candidate b=cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.b",0,11,90).evidence("B");
            cs.add(a);cs.add(b);if(reverse)Collections.reverse(cs);
            List<Finding> result=resolve(cs,Policy.defaults());
            assertEquals(1,result.size());assertEquals("PHONE_MOBILE.a",result.get(0).ruleId());
            assertEquals(1,a.evidence.size());assertEquals(1,b.evidence.size());
        }
    }
    @Test void sensitiveJsonParentAuditEnumeratesLeavesWithoutDetection(){
        String source="{\"password\":{\"ordinary\":[\"QA!NestedSynthetic19\",{\"value\":\"QA!NestedSynthetic20\"},true,null]},\"status\":\"OK\"}";
        AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.JSON);
        assertTrue(report.complete);
        for(String value:new String[]{"QA!NestedSynthetic19","QA!NestedSynthetic20"}){
            int a=source.indexOf(value),b=a+value.length();
            assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==b));
        }
        assertEquals(2,report.obligations.size());
        assertFalse(report.covered(request.budget(source.length()),(t,a,b)->false));
        assertFalse(report.covered(request.budget(source.length()),(t,a,b)->a==source.indexOf("QA!NestedSynthetic19")));
        String broken="{\"password\":[\"QA!NestedSynthetic19\",}";
        assertFalse(AuditProbe.inspect(broken,Policy.defaults(),request,request.budget(broken.length()),cfg.enabledTypes,InputFormat.JSON).complete);
    }
    @Test void authenticationSchemeWhitespaceCannotHideRawCredential(){
        String value="SyntheticToken8QX91";
        for(String gap:new String[]{" ","   ","\t"," \t "}){
            String source="event Bearer"+gap+value+"; result=OK";
            int a=source.indexOf(value),b=a+value.length();
            AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete);
            assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.BEARER_TOKEN&&o.start==a&&o.end==b));
            assertFalse(report.covered(request.budget(source.length()),(t,x,y)->false));
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                assertFalse(kit.protect(source).text().contains(value));
                assertTrue(kit.protect(source).text().contains("Bearer"+gap));
            }
        }
    }
    @Test void xmlParentAndChildDutiesSurviveNeutralFactReuseAndCandidateOmission(){
        String value="QA!XMLAncestorSynthetic41";
        String source="<root><password><apiKey>"+value+"</apiKey></password><status>OK</status></root>";
        int a=source.indexOf(value),b=a+value.length();
        WorkLimit work=new WorkLimit(1000000);
        XmlStructure xml=XmlStructure.read(source,work);
        assertNotNull(xml);
        assertThrows(UnsupportedOperationException.class,()->xml.scalars.clear());
        AuditProbe.Config cfg=config();
        AuditProbe.Request req=new AuditProbe.Request(cfg,new SourceText(source,source.length(),work,InputFormat.XML));
        AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),cfg.enabledTypes,InputFormat.XML);
        assertTrue(report.complete);
        assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==b));
        assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.API_KEY&&o.start==a&&o.end==b));
        assertFalse(report.covered(req.budget(source.length()),(t,x,y)->t==PrivacyType.API_KEY));
        List<Candidate> candidates=detect(fields(),source,InputFormat.XML,Collections.<Candidate>emptyList());
        assertTrue(candidates.stream().anyMatch(k->k.type==PrivacyType.PASSWORD&&k.start==a&&k.end==b));
        assertTrue(candidates.stream().anyMatch(k->k.type==PrivacyType.API_KEY&&k.start==a&&k.end==b));
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            io.javaprivacykit.io.StructuredInput.Result result=io.javaprivacykit.io.StructuredInput.protect(kit,source,InputFormat.XML,null);
            assertTrue(result.structurePreserved());assertFalse(result.protection().text().contains(value));
            assertTrue(result.protection().text().contains("<status>OK</status>"));
        }
    }
    @Test void malformedSensitiveXmlCannotPassCandidateFreeAudit(){
        for(String source:new String[]{"<password><unknown>QA!Synthetic</wrong></password>","<password>QA!Synthetic", "<password><![CDATA[QA!Synthetic", "<password attr=\"QA!Synthetic"}){
            AuditProbe.Request req=new AuditProbe.Request(config(),null);
            for(InputFormat format:new InputFormat[]{InputFormat.XML,InputFormat.TEXT}){
                AuditProbe.Report r=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),config().enabledTypes,format);
                assertFalse(r.complete,source);
                assertFalse(r.covered(req.budget(source.length()),(t,a,b)->true));
            }
        }
        assertEquals(InputFormat.XML,StructuredFields.format(new SourceText("<root/>",7,new WorkLimit(1000),InputFormat.XML)));
    }
    @Test void containedMaskMustActuallyCoverInnerRequiredPositions(){
        String source="4242424242424242424";
        Candidate outer=cand(PrivacyType.CARD_PAN,"CARD_PAN.luhn",0,19,90);
        Candidate inner=cand(PrivacyType.CARD_PAN,"CARD_PAN.luhn",6,19,90);
        List<Candidate> candidates=new ArrayList<Candidate>();candidates.add(outer);candidates.add(inner);
        assertEquals(1,CandidateCompetition.contained(candidates,source,decisions(Policy.defaults(),source),new WorkLimit(100000)).size());
        // A recognised PLATE_SERIAL shape hides its four serial digits, so the earlier
        // invalid inner span (safe full-mask fallback) must survive even when wholly contained.
        String plate="123가1234";
        Candidate widePlate=cand(PrivacyType.VEHICLE_PLATE,"VEHICLE_PLATE.pattern",0,plate.length(),90);
        Candidate earlyPlate=cand(PrivacyType.VEHICLE_PLATE,"VEHICLE_PLATE.pattern",0,4,90);
        List<Candidate> plates=new ArrayList<Candidate>();plates.add(widePlate);plates.add(earlyPlate);
        assertEquals(2,CandidateCompetition.contained(plates,plate,decisions(Policy.defaults(),plate),new WorkLimit(100000)).size());
        // An ambiguous outer value is completely masked, which really covers the inner requirement.
        assertEquals(1,CandidateCompetition.contained(plates,"12345678",decisions(Policy.defaults(),"12345678"),new WorkLimit(100000)).size());
        // Explicit inner policy, even if the wider candidate geometrically covers it, cannot be discarded.
        Policy typed=Policy.builder().format(PrivacyType.CARD_PAN,"ALL").build();
        assertEquals(2,CandidateCompetition.contained(candidates,source,decisions(typed,source),new WorkLimit(100000)).size());
    }
    @Test void competitionDoesNotMutateOriginalCandidates(){
        String value="01000001234";
        Candidate selected=cand(PrivacyType.BANK_ACCOUNT,"BANK_ACCOUNT.test",0,value.length(),95).evidence("FIELD_NAME");
        Candidate other=cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.test",0,value.length(),80).evidence("FORMAT");
        List<Candidate> candidates=new ArrayList<Candidate>();candidates.add(selected);candidates.add(other);
        CandidateCompetition.resolve(candidates,value,decisions(Policy.defaults(),value),new WorkLimit(100000));
        assertEquals(1,candidates.size());assertTrue(candidates.get(0).evidence.contains("EXPLICIT_TYPE_DISAMBIGUATION"));
        assertFalse(selected.evidence.contains("EXPLICIT_TYPE_DISAMBIGUATION"));
    }
    @Test void independentPropertiesAuditUsesLogicalRecordsAndNotPrimaryCandidates(){
        String secret="QA!PropertiesSynthetic61";
        for(String nl:new String[]{"\n","\r\n","\r"})for(String key:new String[]{"password","pass\\u0077ord","app.password","pass\\"+nl+"  word"}){
            String source=key+"  "+secret+" \\"+nl+"  "+secret+nl+"status=OK"+nl;
            PropertiesStructure properties=PropertiesStructure.read(source,new WorkLimit(1000000));
            assertTrue(properties.complete);
            assertThrows(UnsupportedOperationException.class,()->properties.entries.clear());
            AuditProbe.Request req=new AuditProbe.Request(config(),new SourceText(source,source.length(),new WorkLimit(1000000),InputFormat.PROPERTIES));
            AuditProbe.Report r=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),config().enabledTypes,InputFormat.PROPERTIES);
            int a=source.indexOf(secret),b=source.lastIndexOf(secret)+secret.length();
            assertTrue(r.complete,source);assertTrue(r.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==b),source);
            assertFalse(r.covered(req.budget(source.length()),(t,x,y)->y<=a+secret.length()));
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                io.javaprivacykit.ProtectionResult out=io.javaprivacykit.io.StructuredInput.protect(kit,source,InputFormat.PROPERTIES,null).protection();
                assertEquals(Completeness.COMPLETE,out.completeness());assertFalse(out.text().contains(secret));assertTrue(out.text().endsWith("status=OK"+nl));
            }
        }
    }
    @Test void ownerEvidenceUsesOriginalValuesNotEarlierCandidates(){
        String raw="customer qa@example.invalid has a loan amount of $62500";
        WorkLimit budget=new WorkLimit(100000);
        int a=raw.indexOf("qa@"),b=raw.indexOf(" has");
        OwnerEvidence index=new OwnerEvidence(raw,budget);
        assertEquals(b,index.identifierAt(a,b,true));
        long before=budget.remaining();
        for(int i=0;i<100;i++)assertEquals(b,index.identifierAt(a,b,true));
        assertTrue(before-budget.remaining()<=100);
        assertTrue(index.endingAt(b,0));assertFalse(index.endingAt(b,a+1));
        // 숫자·토큰 형식 탐지기를 의도적으로 생략하고 관계 탐지기만 실행한다.
        List<Candidate> actual=detect(new ContextRelations(),raw);
        assertTrue(actual.stream().anyMatch(x->x.type==PrivacyType.LOAN_AMOUNT&&x.start==raw.indexOf('$')));
        String fake="unrelated project has a loan amount of $62500";
        // 앞선 후보(위조 이름 후보)를 주입해도 관계 탐지는 원문만 사용한다.
        actual=detect(new ContextRelations(),fake,InputFormat.TEXT,Collections.singletonList(cand(PrivacyType.NAME_INTL,"NAME_INTL.field",0,17,100)));
        assertFalse(actual.stream().anyMatch(x->x.type==PrivacyType.LOAN_AMOUNT));
    }
    @Test void ownerEvidenceRequiresBoundariesAndPersonalSubject(){
        for(String raw:new String[]{"customer qa@example.invalid has a loan amount of $62500",
                "고객(010-1234-5678)의 대출금액은 62500원입니다", "qa@example.invalid's loan amount is $62500",
                "고객 홍길동님의 대출금액은 62500원입니다", "customer named Alice Example's loan amount is $62500"}){
            List<Candidate> actual=detect(new ContextRelations(),raw);
            assertTrue(actual.stream().anyMatch(x->x.type==PrivacyType.LOAN_AMOUNT),raw);
        }
        for(String raw:new String[]{"company qa@example.invalid has a loan amount of $62500",
                "customer qa@invalid has a loan amount of $62500", "customer 010-1234-56789 has a loan amount of $62500",
                "customer account review has a loan amount of $62500", "Project Report's loan amount is $62500"}){
            List<Candidate> actual=detect(new ContextRelations(),raw);
            assertFalse(actual.stream().anyMatch(x->x.type==PrivacyType.LOAN_AMOUNT),raw);
        }
    }
    @Test void dictionaryValidationDoesNotNeedOrTrustDetectorCandidates(){
        String good="4242 4242 4242 4242",bad="4242 4242 4242 4243";
        java.util.Map<String,Object> dictionary=new java.util.LinkedHashMap<String,Object>();
        dictionary.put("id","QA_VALIDATED");dictionary.put("type","CARD_PAN");dictionary.put("matchMode","EXACT");
        dictionary.put("entries",java.util.Arrays.asList(good,bad));
        ConfiguredEvidence index=new ConfiguredEvidence(Collections.<String,java.util.Set<String>>emptyMap(),Collections.<Object[]>emptyList(),Collections.singletonList(dictionary),64,64);
        List<Candidate> candidates=detect(index,good);
        assertEquals(1,candidates.size());assertEquals(PrivacyType.CARD_PAN,candidates.get(0).type);
        assertEquals(io.javaprivacykit.validation.ValidatorResult.PASSED,candidates.get(0).validation);
        candidates=detect(index,bad,InputFormat.TEXT,Collections.singletonList(cand(PrivacyType.CARD_PAN,"injected",0,bad.length(),95).validator(io.javaprivacykit.validation.ValidatorResult.PASSED)));
        assertEquals(1,candidates.size());assertEquals("injected",candidates.get(0).ruleId);
    }
    @Test void validatedDictionaryFormatsHavePositiveAndNegativeExamplesForEveryCatalogType(){
        String jwt="eyJhbGciOiJIUzI1NiJ9.e30.c2ln";
        String pem="-----BEGIN PRIVATE KEY-----U1lOVEhFVElD-----END PRIVATE KEY-----";
        String ssh="-----BEGIN OPENSSH PRIVATE KEY-----U1lOVEhFVElD-----END OPENSSH PRIVATE KEY-----";
        String cert="-----BEGIN CERTIFICATE-----U1lOVEhFVElD-----END CERTIFICATE-----";
        String[][] cases={
            {"RRN_KR","000101-3000000","001301-3000000"},
            {"FOREIGN_REG_KR","000101-7000000","000101-3000000"},
            {"CARD_PAN","4242424242424242","4242424242424243"},
            {"IBAN","GB82WEST12345698765432","GB83WEST12345698765432"},
            {"BUSINESS_REG_KR","000-00-00000","000-00-00001"},
            {"CORPORATE_REG_KR","000000-0000000","000000-0000001"},
            {"BASIC_AUTH","cWE6c3ludGhldGlj","c3ludGhldGlj"},
            {"JWT",jwt,"eyJhbGciOiJIUzI1NiJ9..c2ln"},
            {"SSH_PRIVATE_KEY",ssh,pem},
            {"PEM_PRIVATE_KEY",pem,ssh},
            {"CERTIFICATE",cert+" "+pem,cert},
            {"PUBLIC_CERTIFICATE",cert,pem},
            {"SERVICE_TOKEN","AKIAIOSFODNN7EXAMPLE","AKIAshort"},
            {"IPV4","192.0.2.1","192.0.2.1."},
            {"IPV6","2001:db8::192.0.2.1","1:192.0.2.1"},
            {"MAC","00:1A:2B:3C:4D:5E","00:1A-2B:3C:4D:5E"},
            {"JDBC_URL","jdbc:h2:mem:synthetic","jdbc:invalid"},
            {"URI_USERINFO","https://qa:synthetic@example.invalid","https://qa@example.invalid"}
        };
        java.util.Set<PrivacyType> checked=new java.util.HashSet<PrivacyType>();
        for(String[] row:cases){PrivacyType type=PrivacyType.of(row[0]);checked.add(type);
            for(int i=1;i<=2;i++){
                String raw=row[i];int a=type==PrivacyType.URI_USERINFO?raw.indexOf("://")+3:0;
                int b=type==PrivacyType.URI_USERINFO?raw.indexOf('@'):raw.length();
                assertEquals(i==1,ValidatedValue.matches(raw,type,a,b,new WorkLimit(100000)),row[0]+" sample "+i);
            }
        }
        for(io.javaprivacykit.classification.TypeInfo info:io.javaprivacykit.classification.TypeCatalog.builtIn().all())
            if(info.detectionMethod()==io.javaprivacykit.classification.DetectionMethod.VALIDATED_PATTERN)assertTrue(checked.contains(info.type()),info.type().id());
    }
    @Test void competitionUsesEffectivePolicyAndAllowsOptionalBudget(){
        String raw="01000001234";
        List<Candidate> candidates=new ArrayList<Candidate>();
        candidates.add(cand(PrivacyType.BANK_ACCOUNT,"BANK_ACCOUNT.test",0,raw.length(),95).evidence("FIELD_NAME"));
        candidates.add(cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.test",0,raw.length(),80).evidence("FORMAT"));
        CandidateCompetition.resolve(candidates,raw,decisions(Policy.defaults(),raw),null);
        assertEquals(1,candidates.size());assertEquals(PrivacyType.BANK_ACCOUNT,candidates.get(0).type);
    }
    @Test void competitionPreservesRawEvidenceAgainstProtectedOrInvalidWinner(){
        String raw="01000001234";
        for(io.javaprivacykit.classification.ProtectionState state:new io.javaprivacykit.classification.ProtectionState[]{io.javaprivacykit.classification.ProtectionState.FULLY_MASKED,io.javaprivacykit.classification.ProtectionState.UNKNOWN}){
            List<Candidate> candidates=new ArrayList<Candidate>();
            candidates.add(cand(PrivacyType.BANK_ACCOUNT,"BANK_ACCOUNT.test",0,raw.length(),95).evidence("FIELD_NAME").state(state));
            candidates.add(cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.test",0,raw.length(),80).evidence("FORMAT"));
            CandidateCompetition.resolve(candidates,raw,decisions(Policy.defaults(),raw),new WorkLimit(100000));
            assertEquals(2,candidates.size());
        }
        List<Candidate> candidates=new ArrayList<Candidate>();
        candidates.add(cand(PrivacyType.BANK_ACCOUNT,"BANK_ACCOUNT.test",0,raw.length(),95).evidence("FIELD_NAME").validator(io.javaprivacykit.validation.ValidatorResult.FAILED));
        candidates.add(cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.test",0,raw.length(),80).evidence("FORMAT"));
        CandidateCompetition.resolve(candidates,raw,decisions(Policy.defaults(),raw),new WorkLimit(100000));
        assertEquals(2,candidates.size());
    }
    @Test void scopedCompetitionRequiresMatchingRoleAndRespectsExplicitProtection(){
        String raw="0212345678";
        for(boolean reverse:new boolean[]{false,true})for(boolean matched:new boolean[]{false,true})for(boolean explicit:new boolean[]{false,true}){
            List<Candidate> candidates=new ArrayList<Candidate>();
            candidates.add(cand(PrivacyType.BANK_ACCOUNT,"BANK_ACCOUNT.context",0,raw.length(),70)
                    .evidence("INDIRECT_ROLE_CONTEXT").evidence("CONTEXT_BOUND_TO_OTHER_ROLE").evidence("REFUTED_FIELD_ROLE:FAX"));
            candidates.add(cand(PrivacyType.FAX,"FAX.field",0,raw.length(),80).evidence("FIELD_NAME").evidence("BOUND_FIELD_ROLE:FAX"));
            candidates.add(cand(PrivacyType.PHONE_LANDLINE,"PHONE_LANDLINE.pattern",0,raw.length(),80)
                    .evidence("ROLE_FORMAT_VALIDATED").evidence("FORMATTED_FIELD_ROLE:"+(matched?"FAX":"PHONE")));
            if(reverse)Collections.reverse(candidates);
            Policy.Builder builder=Policy.builder().format(PrivacyType.BANK_ACCOUNT,"MASK_FIRST:6");
            if(explicit)builder.action(PrivacyType.BANK_ACCOUNT,io.javaprivacykit.policy.ProtectionAction.BLOCK);
            CandidateCompetition.resolve(candidates,raw,decisions(builder.build(),raw),new WorkLimit(100000));
            assertEquals(!matched||explicit,candidates.stream().anyMatch(k->k.type==PrivacyType.BANK_ACCOUNT));
        }
    }
    @Test void competitionBudgetExhaustionDoesNotCommitPartialRejections(){
        String raw="01000001234";
        List<Candidate> candidates=new ArrayList<Candidate>();
        candidates.add(cand(PrivacyType.BANK_ACCOUNT,"BANK_ACCOUNT.test",0,raw.length(),95).evidence("FIELD_NAME"));
        candidates.add(cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.test",0,raw.length(),80).evidence("FORMAT"));
        List<Candidate> before=new ArrayList<Candidate>(candidates);
        WorkLimit budget=new WorkLimit(49);
        CandidateCompetition.resolve(candidates,raw,decisions(Policy.defaults(),raw),budget);
        assertTrue(budget.exceeded());assertEquals(before,candidates);
    }
    @Test void quoteCoordinatesDoNotEscapePhysicalLineBoundary(){
        String raw="\"synthetic\\\nstatus=OK\"";
        WorkLimit budget=new WorkLimit(1000);
        int end=QuoteBoundary.end(raw,1,raw.length(),'"',budget);
        assertEquals(raw.indexOf('\n'),end);
        assertFalse(QuoteBoundary.closed(raw,end,raw.length(),'"'));
        String escaped="“synthetic\\”value”";
        int last=QuoteBoundary.end(escaped,1,escaped.length(),'”',new WorkLimit(1000));
        assertEquals(escaped.length()-1,last);
        assertTrue(QuoteBoundary.closed(escaped,last,escaped.length(),'”'));
        // 예산 소진은 닫는 좌표를 만들지 않는다(요청 중단 신호로 전파).
        WorkLimit tiny=new WorkLimit(1);int cut;
        try{cut=QuoteBoundary.end(escaped,1,escaped.length(),'”',tiny);}catch(WorkLimit.Exhausted e){cut=-1;}
        assertEquals(-1,cut);assertTrue(tiny.exceeded());
    }
    @Test void independentNormalizedNaturalLanguageRolesRetainRawCoordinates(){
        String value="Synthetic\u200bRole!92";
        for(String source:new String[]{"The ｐａｓｓｗｏｒｄ is \""+value+"\".","Set your pass\u200bword to \""+value+"\".","비밀\u200b번호가 \""+value+"\"로 재설정되었습니다."}){
            int a=source.indexOf(value),b=a+value.length();
            AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);
            assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==b),source);
            assertFalse(report.covered(request.budget(source.length()),(t,x,y)->false),source);
        }
    }
    @Test void incompleteSensitiveJsonStringIsNotACompleteIndependentInspection(){
        for(String source:new String[]{"{\"password\":", "{\"password\":\"SyntheticUnclosed!92", "{\"password\":\"Synthetic\\\nstatus=OK\"}"}){
            AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.JSON);
            assertFalse(report.complete,source);
            assertFalse(report.covered(request.budget(source.length()),(t,a,b)->true));
        }
    }
    @Test void independentNumericCredentialRoleDoesNotDependOnDetection(){
        for(String source:new String[]{"The verification code is 583701.","테스트 인증번호는 583701 입니다.","received the OTP 583701; status=OK"}){
            int a=source.indexOf("583701"),b=a+6;
            AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);
            assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.OTP&&o.start==a&&o.end==b),source);
            assertFalse(report.covered(request.budget(source.length()),(t,x,y)->false),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                assertFalse(kit.verify(source).ok(),source);
                assertFalse(kit.protect(source).text().contains("583701"),source);
            }
        }
        for(String source:new String[]{"status code is 583701","verification code was not 583701","verification code is 583701.21"}){
            AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);assertFalse(report.obligations.stream().anyMatch(o->o.type==PrivacyType.OTP),source);
        }
    }
    @Test void compositionalPasswordRelationsAndMarkerSuffix(){
        String secret="QA!SyntheticRework62";
        for(String source:new String[]{"The operator chose their temporary password to "+secret,
                "The password allocated to the operator is "+secret,
                "The operator entered the current password [REDACTED]"+secret}){
            String actual=source.contains("[REDACTED]")?"[REDACTED]"+secret:secret;
            AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
            AuditProbe.Report r=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            int a=source.indexOf(actual);assertTrue(r.complete,source);
            assertTrue(r.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==a+actual.length()),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                assertFalse(kit.protect(source).text().contains(secret),source);
            }
        }
    }
    @Test void nestedJsonFactsAreImmutableAndPreserveScalarOffsets(){
        String s="{\"password\":{\"items\":[\"QA!Nested62\",17]}}";
        java.util.Map<Integer,JsonStructure.Container> facts=JsonStructure.read(s,0,new WorkLimit(100000),true);
        assertEquals(3,facts.size());
        JsonStructure.Container root=facts.get(0),nested=facts.get(s.indexOf('['));
        assertEquals(2,root.scalars.size());assertEquals(2,nested.scalars.size());
        assertTrue(root.scalars.get(0)==nested.scalars.get(0));
        assertEquals("QA!Nested62",s.substring(root.scalars.get(0).start,root.scalars.get(0).end));
        assertThrows(UnsupportedOperationException.class,()->root.scalars.clear());
        java.util.Map<Integer,JsonStructure.Container> cut;
        try{cut=JsonStructure.read(s.substring(0,s.length()-1),0,new WorkLimit(100000),true);}catch(WorkLimit.Exhausted e){cut=Collections.emptyMap();}
        assertTrue(cut.isEmpty());
    }
    @Test void explicitJsonFactsAndIndependentNonCredentialFields(){
        String raw="{\"disease\":\"synthetic diagnosis\",\"nested\":{\"creditScore\":785}}";
        JsonStructure.Document facts=JsonStructure.document(raw,0,new WorkLimit(100000),true);
        assertNotNull(facts);assertEquals(raw.length(),facts.end);assertEquals(3,facts.members.size());
        JsonStructure.Member member=facts.members.get(raw.indexOf(':'));
        assertEquals("disease",raw.substring(member.keyStart,member.keyEnd).replace("\"",""));
        assertEquals("synthetic diagnosis",raw.substring(member.scalars.get(0).start,member.scalars.get(0).end));
        assertThrows(UnsupportedOperationException.class,()->facts.members.clear());
        assertFalse(AuditProbe.inspect(raw+" trailing",Policy.defaults(),null,new WorkLimit(100000),config().enabledTypes,InputFormat.JSON).complete);
        AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,new SourceText(raw,raw.length(),new WorkLimit(100000),InputFormat.JSON));
        AuditProbe.Report report=AuditProbe.inspect(raw,Policy.defaults(),req,req.budget(raw.length()),cfg.enabledTypes,InputFormat.JSON);
        assertTrue(report.complete);
        assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.DISEASE&&o.start==raw.indexOf("synthetic diagnosis")));
        assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.CREDIT_SCORE&&o.start==raw.indexOf("785")));
        assertFalse(report.covered(req.budget(raw.length()),(t,a,b)->false));
    }
    @Test void numericCredentialTransitionsAndIbanRemainIndependent(){
        String[] texts={"The card PIN changed from 1234 to 9876", "The card security code is 321", "The verification code changed from 123456 to 654321", "event [GB82WEST12345698765432]"};
        PrivacyType[] types={PrivacyType.PIN,PrivacyType.CVV,PrivacyType.OTP,PrivacyType.IBAN};
        String[][] values={{"1234","9876"},{"321"},{"123456","654321"},{"GB82WEST12345698765432"}};
        AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
        for(int i=0;i<texts.length;i++){
            String raw=texts[i];final PrivacyType type=types[i];
            AuditProbe.Report report=AuditProbe.inspect(raw,Policy.defaults(),req,req.budget(raw.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,raw);
            for(String v:values[i]){int a=raw.indexOf(v);assertTrue(report.obligations.stream().anyMatch(o->o.type==type&&o.start==a&&o.end==a+v.length()),raw);}
        }
    }
    @Test void mergingSameSpanPreservesIndependentValidatorEvidence(){
        List<Candidate> candidates=new ArrayList<Candidate>();
        candidates.add(cand(PrivacyType.CARD_PAN,"CARD_PAN.field",0,16,100));
        candidates.add(cand(PrivacyType.CARD_PAN,"CARD_PAN.luhn",0,16,95).validator(io.javaprivacykit.validation.ValidatorResult.PASSED).evidence("LUHN"));
        List<Finding> result=resolve(candidates,Policy.defaults());
        assertEquals(1,result.size());assertEquals(io.javaprivacykit.validation.ValidatorResult.PASSED,result.get(0).validator());
    }
    @Test void phoneListEvidenceIsIndependentOfCandidateOrderAndPreservesChain(){
        String raw="010-2345-6789, 010-3456-7890, 0212345678, 0223456789, 0234567890";
        PhoneLists lists=new PhoneLists(raw,new WorkLimit(1000000));
        // 뒤쪽을 먼저 요청해도 앞서 후보가 생성되었다고 가정하지 않는다.
        assertTrue(lists.supports(raw.indexOf("0234567890")));
        assertTrue(lists.supports(raw.indexOf("0212345678")));
        List<Candidate> out=detect(new FormatEvidence(),raw);
        for(String v:new String[]{"0212345678","0223456789","0234567890"}){
            int a=raw.indexOf(v);assertTrue(out.stream().anyMatch(k->k.start==a&&k.type==PrivacyType.PHONE_LANDLINE&&k.evidence.contains("PHONE_LIST_RELATION")),v);
        }
        String fake="12345, 67890, 0212345678";
        List<Candidate> forged=new ArrayList<Candidate>();
        forged.add(cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.pattern",0,5,100));
        forged.add(cand(PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.pattern",7,12,100));
        forged=detect(new FormatEvidence(),fake,InputFormat.TEXT,forged);
        assertFalse(forged.stream().anyMatch(k->k.start==14&&k.evidence.contains("PHONE_LIST_RELATION")));
        assertFalse(new PhoneLists(fake,new WorkLimit(1000000)).supports(fake.indexOf("0212345678")));
    }
    @Test void allCatalogPairsPreserveAmbiguityExplicitIntentAndProtectionEffect() throws Exception {
        // 카탈로그별 실제 시험값을 사용하되 인위적인 후보 주입으로 경쟁 구조만 검증한다.
        java.util.Map<PrivacyType,String> examples=new java.util.LinkedHashMap<PrivacyType,String>();
        try(java.io.BufferedReader reader=new java.io.BufferedReader(new java.io.InputStreamReader(
                EngineIsolationTest.class.getResourceAsStream("/target-137-typed-oracle.tsv"),java.nio.charset.StandardCharsets.UTF_8))){
            reader.readLine();String line;
            while((line=reader.readLine())!=null){String[] row=line.split("\t",-1);examples.put(PrivacyType.of(row[0]),new String(java.util.Base64.getDecoder().decode(row[2]),java.nio.charset.StandardCharsets.UTF_8));}
        }
        assertEquals(137,examples.size());
        Policy policy=Policy.defaults();int pairs=0;
        for(PrivacyType strong:examples.keySet())for(PrivacyType weak:examples.keySet()){
            if(strong.equals(weak))continue;
            String raw=examples.get(strong),label=strong.id()+"/"+weak.id();
            Candidate a=cand(strong,strong.id()+".matrix",0,raw.length(),90).evidence("FIELD_NAME").validator(io.javaprivacykit.validation.ValidatorResult.PASSED);
            Candidate b=cand(weak,weak.id()+".matrix",0,raw.length(),90).evidence("FORMAT");
            List<Candidate> forward=new ArrayList<Candidate>(java.util.Arrays.asList(a,b));
            List<Candidate> backward=new ArrayList<Candidate>(java.util.Arrays.asList(b,a));
            WorkLimit first=new WorkLimit(100000),second=new WorkLimit(100000);
            List<Finding> one=resolve(forward,policy,raw,first),two=resolve(backward,policy,raw,second);
            assertFalse(first.exceeded(),label);assertFalse(second.exceeded(),label);
            assertEquals(one.size(),two.size(),label);
            for(int i=0;i<one.size();i++){
                assertEquals(one.get(i).type(),two.get(i).type(),label);assertEquals(one.get(i).action(),two.get(i).action(),label);
                assertEquals(one.get(i).evidence(),two.get(i).evidence(),label);
            }
            assertTrue(one.stream().anyMatch(f->f.type().equals(strong)),label);
            if(one.stream().noneMatch(f->f.type().equals(weak))){
                assertFalse(io.javaprivacykit.classification.TypeCatalog.builtIn().find(weak).mandatory(),label);
                PolicyDecisions effective=decisions(policy,raw);
                io.javaprivacykit.policy.ProtectionAction required=effective.action(b);
                if(Policy.modifying(required)){
                    io.javaprivacykit.policy.ProtectionAction selected=effective.action(a);
                    assertEquals(io.javaprivacykit.policy.ProtectionAction.MASK,selected,label);
                    String preferred=MaskPlan.compile(effective.format(a),strong).apply(raw,strong),alternative=MaskPlan.compile(effective.format(b),weak).apply(raw,weak);
                    assertEquals(raw.length(),preferred.length(),label);assertEquals(raw.length(),alternative.length(),label);
                    for(int i=0;i<raw.length();i++)if(alternative.charAt(i)!=raw.charAt(i))assertEquals(alternative.charAt(i),preferred.charAt(i),label);
                }
            }
            // 동률과 명시 규칙은 유형별 특별 조합 없이 보존한다.
            Candidate tie=b.moved(b.start,b.end).evidence("FIELD_NAME");
            assertEquals(2,resolve(java.util.Arrays.asList(a,tie),policy,raw,new WorkLimit(100000)).size(),label);
            Candidate explicit=b.moved(b.start,b.end).forced().action(io.javaprivacykit.policy.ProtectionAction.BLOCK);
            List<Finding> preserved=resolve(java.util.Arrays.asList(a,explicit),policy,raw,new WorkLimit(100000));
            assertTrue(preserved.stream().anyMatch(f->f.type().equals(weak)&&f.action()==io.javaprivacykit.policy.ProtectionAction.BLOCK),label);
            pairs++;
        }
        assertEquals(137*136,pairs);
    }
    @Test void certificateBundleAuditIndependentlyRequiresFullBundle(){
        String cert="-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----";
        String key="-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----";
        AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        for(String source:new String[]{cert+"\n"+key,key+"\n"+cert}){
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete);
            assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.CERTIFICATE&&o.start==0&&o.end==source.length()));
            assertFalse(report.covered(request.budget(source.length()),(t,a,b)->t!=PrivacyType.CERTIFICATE));
        }
        AuditProbe.Report standalone=AuditProbe.inspect(cert,Policy.defaults(),request,request.budget(cert.length()),cfg.enabledTypes,InputFormat.TEXT);
        assertTrue(standalone.complete);assertFalse(standalone.obligations.stream().anyMatch(o->o.type==PrivacyType.CERTIFICATE));
    }
    @Test void embeddedJsonUsesCommonFactsAndIndependentMandatoryRoles(){
        String value="QA synthetic diagnosis";
        String raw="INFO payload={\"medicalHistory\":{\"detail\":\""+value+"\"},\"status\":\"OK\"} done";
        AuditProbe.Config cfg=config();
        int start=raw.indexOf('{');
        JsonStructure.Document facts=JsonStructure.document(raw,start,new WorkLimit(1000000),false);
        assertNotNull(facts);assertEquals(3,facts.members.size());
        assertThrows(UnsupportedOperationException.class,()->facts.members.clear());
        AuditProbe.Request req=new AuditProbe.Request(cfg,null);
        AuditProbe.Report r=AuditProbe.inspect(raw,Policy.defaults(),req,req.budget(raw.length()),cfg.enabledTypes,InputFormat.TEXT);
        assertTrue(r.complete);
        int a=raw.indexOf(value),b=a+value.length();
        assertTrue(r.obligations.stream().anyMatch(o->o.type==PrivacyType.MEDICAL_HISTORY&&o.start==a&&o.end==b));
        assertFalse(r.covered(req.budget(raw.length()),(t,x,y)->false));
        List<Candidate> candidates=detect(fields(),raw);
        assertTrue(candidates.stream().anyMatch(o->o.type==PrivacyType.MEDICAL_HISTORY&&o.start==a&&o.end==b));
    }
    @Test void independentStructuredAuditNormalizesOnlyRoleKey(){
        String value="QA synthetic clinical history";
        String raw="{\"ｍｅｄｉｃａｌＨｉｓｔｏｒｙ\":\""+value+"\"}";
        AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
        AuditProbe.Report r=AuditProbe.inspect(raw,Policy.defaults(),req,req.budget(raw.length()),cfg.enabledTypes,InputFormat.JSON);
        int a=raw.indexOf(value);assertTrue(r.complete);
        assertTrue(r.obligations.stream().anyMatch(o->o.type==PrivacyType.MEDICAL_HISTORY&&o.start==a&&o.end==a+value.length()));
    }
    @Test void embeddedJsonArrayUsesOneCompleteStructuralModel(){
        String value="QA synthetic array clinical history";
        String fragment="[42,[{\"medicalHistory\":\""+value+"\"}],{\"status\":\"OK\"}]";
        String raw="INFO payload="+fragment+" done";
        AuditProbe.Config cfg=config();
        int start=raw.indexOf(fragment),a=raw.indexOf(value),b=a+value.length();
        JsonStructure.Document facts=JsonStructure.document(raw,start,new WorkLimit(1000000),false);
        assertNotNull(facts);assertEquals(start+fragment.length(),facts.containers.get(start).end);
        assertEquals(2,facts.members.size());
        AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        AuditProbe.Report report=AuditProbe.inspect(raw,Policy.defaults(),request,request.budget(raw.length()),cfg.enabledTypes,InputFormat.TEXT);
        assertTrue(report.complete);
        assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.MEDICAL_HISTORY&&o.start==a&&o.end==b));
        assertFalse(report.covered(request.budget(raw.length()),(t,x,y)->false));
    }
    @Test void brokenMandatoryJsonFieldCannotPassWithoutIndependentDuty(){
        AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        String value="QA synthetic incomplete clinical history";
        for(String raw:new String[]{"INFO payload={\"medicalHistory\":\""+value+"\"", "INFO payload={\"medicalHistory\":\""+value}){
            int a=raw.indexOf(value),b=a+value.length();
            AuditProbe.Report report=AuditProbe.inspect(raw,Policy.defaults(),request,request.budget(raw.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(!report.complete||report.obligations.stream().anyMatch(o->o.type==PrivacyType.MEDICAL_HISTORY&&o.start==a&&o.end==b));
            assertFalse(report.covered(request.budget(raw.length()),(t,x,y)->false));
        }
    }
    @Test void delimitedAuditReconstructsRawRowsWithoutPrimaryTable(){
        AuditProbe.Config cfg=config();
        for(char delimiter:new char[]{',','\t'}){
            InputFormat format=delimiter==','?InputFormat.CSV:InputFormat.TSV;
            String secret="QA first\r\nQA second \"\" synthetic";
            String raw="\r\nstatus"+delimiter+"medicalHistory\r\nOK"+delimiter+"\""+secret+"\"\r\n\r\nOK"+delimiter;
            int a=raw.indexOf(secret),b=a+secret.length();
            AuditProbe.Request req=new AuditProbe.Request(cfg,null);
            AuditProbe.Report r=AuditProbe.inspect(raw,Policy.defaults(),req,req.budget(raw.length()),cfg.enabledTypes,format);
            assertTrue(r.complete);
            assertTrue(r.obligations.stream().anyMatch(o->o.type==PrivacyType.MEDICAL_HISTORY&&o.start==a&&o.end==b));
            assertFalse(r.covered(req.budget(raw.length()),(t,x,y)->false));
            for(String invalid:new String[]{raw+"\"bad",raw+delimiter+"extra",raw+"\r\nmissing-column"}){
                assertFalse(AuditProbe.inspect(invalid,Policy.defaults(),req,req.budget(invalid.length()),cfg.enabledTypes,format).complete);
            }
        }
    }
    @Test void embeddedXmlAndExplicitXmlHaveSameMandatoryRoleCoverage(){
        AuditProbe.Config cfg=config();AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        String value="QA synthetic clinical history";
        String fragment="<ns:medicalHistory><detail>"+value+"</detail></ns:medicalHistory>";
        for(InputFormat format:new InputFormat[]{InputFormat.TEXT,InputFormat.XML}){
            String raw=format==InputFormat.TEXT?"INFO "+fragment+" done":fragment;
            int a=raw.indexOf(value),b=a+value.length();
            AuditProbe.Report r=AuditProbe.inspect(raw,Policy.defaults(),request,request.budget(raw.length()),cfg.enabledTypes,format);
            assertTrue(r.complete);
            assertTrue(r.obligations.stream().anyMatch(o->o.type==PrivacyType.MEDICAL_HISTORY&&o.start==a&&o.end==b));
            assertFalse(r.covered(request.budget(raw.length()),(t,x,y)->false));
        }
    }
    @Test void conflictingValidationCannotSuppressAnotherTypeInAnyOrder(){
        String raw="0212345678";
        Candidate passed=cand(PrivacyType.BANK_ACCOUNT,"BANK_ACCOUNT.field",0,raw.length(),80)
                .evidence("FIELD_NAME").validator(io.javaprivacykit.validation.ValidatorResult.PASSED);
        Candidate failed=cand(PrivacyType.BANK_ACCOUNT,"BANK_ACCOUNT.pattern",0,raw.length(),95)
                .validator(io.javaprivacykit.validation.ValidatorResult.FAILED);
        Candidate phone=cand(PrivacyType.PHONE_LANDLINE,"PHONE_LANDLINE.pattern",0,raw.length(),80);
        List<Candidate> all=java.util.Arrays.asList(passed,failed,phone);
        for(int i=0;i<3;i++)for(int j=0;j<3;j++){
            if(i==j)continue;
            List<Candidate> order=java.util.Arrays.asList(all.get(i),all.get(j),all.get(3-i-j));
            List<Finding> result=resolve(order,Policy.defaults(),raw,new WorkLimit(100000));
            assertEquals(2,result.size());
            assertTrue(result.stream().anyMatch(f->f.type()==PrivacyType.PHONE_LANDLINE));
            assertTrue(result.stream().anyMatch(f->f.type()==PrivacyType.BANK_ACCOUNT&&f.evidence().contains("VALIDATION_CONFLICT")));
        }
        assertFalse(passed.evidence.contains("VALIDATION_CONFLICT"));
        assertFalse(failed.evidence.contains("VALIDATION_CONFLICT"));
    }
    @Test void explicitlyIncompleteInputFactsCannotYieldCompleteDetection(){
        String raw="{\"status\":\"OK\"} trailing";
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            io.javaprivacykit.DetectionResult result=kit.detect(RequestText.of(raw,InputFormat.JSON));
            assertEquals(Completeness.PARTIAL,result.completeness());
            assertTrue(result.diagnostics().contains("INPUT_STRUCTURE_INCOMPLETE"));
        }
    }
    @Test void yamlAuditIndependentlyEnumeratesNestedSequenceAndLiteralRoles(){
        String a="SyntheticYamlA91",b="SyntheticYamlB92",c="SyntheticYamlC93";
        String source="password:\r\n- value: '"+a+"'\r\n  nested: [\""+b+"\", null]\r\n- value: |-\r\n    "+c+"\r\nstatus: OK\r\n";
        AuditProbe.Config cfg=config();
        assertTrue(YamlStructure.read(source,new WorkLimit(100000)).complete);
        AuditProbe.Request request=new AuditProbe.Request(cfg,new SourceText(source,source.length(),new WorkLimit(100000),InputFormat.YAML));
        AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.YAML);
        assertTrue(report.complete);
        for(String v:new String[]{a,b,c}){int start=source.indexOf(v);assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==start&&o.end==start+v.length()),v);}
        assertFalse(report.obligations.stream().anyMatch(o->o.start>=source.indexOf("status: OK")));
        AuditProbe.Request noFacts=new AuditProbe.Request(cfg,null);
        assertEquals(report.obligations,AuditProbe.inspect(source,Policy.defaults(),noFacts,noFacts.budget(source.length()),cfg.enabledTypes,InputFormat.YAML).obligations);
        assertFalse(report.covered(request.budget(source.length()),(t,x,y)->x!=source.indexOf(b)));
    }
    @Test void damagedJsonExplicitScalarCannotDisappearFromIndependentAudit(){
        for(String source:new String[]{"INFO {\"password\":unquotedSecret}","INFO {\"password\":123abc}","INFO {\"password\":123"}){
            AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertFalse(report.covered(req.budget(source.length()),(t,a,b)->false),source);
        }
    }
    @Test void escapedJsonArrayCoordinatesAndOuterBoundary(){
        String raw="payload=[{\\\"password\\\":\\\"SyntheticEscaped91\\\"}]";
        WorkLimit budget=new WorkLimit(100000);
        List<EncodedView.JsonFragment> fragments=EncodedView.jsonFragments(raw,budget);
        assertEquals(1,fragments.size());assertEquals('[',fragments.get(0).view.text().charAt(0));
        assertEquals(raw.indexOf('['),fragments.get(0).view.originalStart(0));
        assertEquals(raw.length(),fragments.get(0).view.originalEnd(fragments.get(0).view.text().length()));
        AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
        AuditProbe.Report report=AuditProbe.inspect(raw,Policy.defaults(),req,req.budget(raw.length()),cfg.enabledTypes,InputFormat.TEXT);
        int a=raw.indexOf("SyntheticEscaped91");assertTrue(report.complete);
        assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==a+"SyntheticEscaped91".length()));
        String broken=raw.substring(0,raw.length()-1);assertFalse(AuditProbe.inspect(broken,Policy.defaults(),req,req.budget(broken.length()),cfg.enabledTypes,InputFormat.TEXT).complete);
    }
    @Test void independentPlainMandatoryFieldsWithoutDetection(){
        String[] keys={"medicalHistory", "creditScore", "[patientId]", "religion", "insuranceId", "loanAmount"};
        String[] values={"synthetic history", "783", "PAT-QA-19", "synthetic belief", "INS-QA-29", "34567"};
        PrivacyType[] types={PrivacyType.MEDICAL_HISTORY,PrivacyType.CREDIT_SCORE,PrivacyType.PATIENT_ID,PrivacyType.RELIGION,PrivacyType.INSURANCE_ID,PrivacyType.LOAN_AMOUNT};
        AuditProbe.Config cfg=config();
        for(int i=0;i<keys.length;i++){
            final PrivacyType type=types[i];
            String source="INFO "+keys[i]+(i==0||i==3?": ":"=")+values[i]+" status=OK";
            int a=source.indexOf(values[i]),b=a+values[i].length();
            AuditProbe.Request req=new AuditProbe.Request(cfg,null);
            AuditProbe.Report r=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(r.complete,source);
            assertTrue(r.obligations.stream().anyMatch(o->o.type==type&&o.start==a&&o.end==b),source);
            assertFalse(r.obligations.stream().anyMatch(o->o.start>=source.indexOf("status=")),source);
        }
    }
    @Test void rawInsertTupleWitnessDoesNotUseSqlFactsOrCandidates(){
        String source="INFO [INSERT INTO qa ([medicalHistory], \"password\", status) VALUES "
                +"('synthetic history', 'QA''independent91', 'OK'), (/*note*/ 'history 2', 'QA!second92', 'READY')]";
        List<String> duties=new ArrayList<String>();
        WorkLimit budget=new WorkLimit(1000000);
        assertTrue(AuditProbe.sqlCovered(source,budget,(t,a,b)->{duties.add(t.id()+":"+source.substring(a,b));return true;}));
        assertEquals(java.util.Arrays.asList("MEDICAL_HISTORY:synthetic history","PASSWORD:QA''independent91","MEDICAL_HISTORY:history 2","PASSWORD:QA!second92"),duties);
        assertFalse(AuditProbe.sqlCovered(source,new WorkLimit(1000000),(t,a,b)->t!=PrivacyType.PASSWORD));
        assertFalse(AuditProbe.sqlCovered("INSERT INTO qa(password,status) VALUES ('synthetic')",new WorkLimit(1000000),(t,a,b)->true));
        assertFalse(AuditProbe.sqlCovered(source,new WorkLimit(3),(t,a,b)->true));
    }
    @Test void sqlComparisonOperatorsUseSharedValueFactsAndOriginalColumnRole(){
        String value="SyntheticCompareHistory91";
        for(String op:new String[]{"!=","<>","<",">","<=",">="}){
            String source="SELECT id FROM qa t WHERE t.medicalHistory "+op+" '"+value+"' AND status != 'READY'";
            int a=source.indexOf(value),b=a+value.length();
            AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);
            assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.MEDICAL_HISTORY&&o.start==a&&o.end==b),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                assertTrue(kit.detect(source).findings().stream().anyMatch(f->f.type()==PrivacyType.MEDICAL_HISTORY&&f.start()==a&&f.end()==b),source);
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertFalse(result.text().contains(value),source);
                assertTrue(result.text().endsWith(" AND status != 'READY'"),source);
            }
        }
    }
    @Test void rawSqlComplexResultWitnessesWithoutSharedModel(){
        String a="SyntheticResultA72",b="SyntheticResultB72";
        String[] inputs={
                "INSERT INTO qa(password,status) VALUES (CASE WHEN state='NORMAL' THEN CAST('"+a+"' AS varchar(80)) ELSE CONCAT(:pw,'"+b+"') END,'READY')",
                "INSERT INTO qa(password,status) VALUES (CONVERT(varchar(80),'"+a+"') || (SELECT '"+b+"' FROM qa WHERE id=72),'READY')",
                "INSERT INTO qa(password,status) SELECT '"+a+"'::varchar(80) AS pw,'READY' FROM qa WHERE id=72 UNION ALL SELECT COALESCE(:pw,'"+b+"'),'DONE' FROM qa"};
        for(String source:inputs){
            List<String> duties=new ArrayList<String>();
            assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->{duties.add(t.id()+":"+source.substring(x,y));return true;}),source);
            assertEquals(java.util.Arrays.asList("PASSWORD:"+a,"PASSWORD:"+b),duties,source);
            assertFalse(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->!source.substring(x,y).equals(b)),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertEquals(source.replace(a,"[REDACTED]").replace(b,"[REDACTED]"),result.text(),source);
            }
        }
        String unknown="INSERT INTO qa(password) VALUES (CUSTOM_FUNCTION('"+a+"'))";
        assertFalse(AuditProbe.sqlCovered(unknown,new WorkLimit(100000),(t,x,y)->true));
        String safe="INSERT INTO qa(password) VALUES (CASE WHEN status='NORMAL' THEN CAST(:pw AS varchar(80)) ELSE NULL END)";
        assertTrue(AuditProbe.sqlCovered(safe,new WorkLimit(100000),(t,x,y)->false));
    }
    @Test void rawSqlClauseWitnessesWithoutSharedModel(){
        String a="SyntheticClauseA72",b="SyntheticClauseB72";
        String[] inputs={
                "UPDATE qa SET password=CASE WHEN state='NORMAL' THEN CAST('"+a+"' AS varchar(80)) ELSE :pw END WHERE qa.password <> '"+b+"'",
                "SELECT id FROM qa WHERE [password] BETWEEN '"+a+"' AND '"+b+"' AND status='NORMAL'",
                "SELECT id FROM qa WHERE qa.password IN (CONCAT('"+a+"',:pw),'"+b+"') AND status='NORMAL'",
                "UPDATE qa SET password=COALESCE(#{password,jdbcType=VARCHAR},'"+a+"') WHERE password LIKE '"+b+"'"};
        for(String source:inputs){
            List<String> duties=new ArrayList<String>();
            assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->{duties.add(t.id()+":"+source.substring(x,y));return true;}),source);
            assertEquals(java.util.Arrays.asList("PASSWORD:"+a,"PASSWORD:"+b),duties,source);
            assertFalse(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->!source.substring(x,y).equals(b)),source);
        }
        String safe="UPDATE qa SET password=#{password,jdbcType=VARCHAR} WHERE id=3";
        assertTrue(AuditProbe.sqlCovered(safe,new WorkLimit(100000),(t,x,y)->false));
    }
    @Test void nestedSqlSetBranchesAndConvertStyleHaveCorrectValueRoles(){
        String a="SyntheticNestedA72",b="SyntheticNestedB72";
        for(String source:new String[]{"INSERT INTO qa(password) VALUES ((SELECT CONVERT(varchar(80),'"+a+"',1) FROM qa UNION ALL SELECT '"+b+"' FROM qa))",
                "UPDATE qa SET password=(SELECT '"+a+"' FROM qa UNION ALL SELECT '"+b+"' FROM qa) WHERE id=72"}){
            List<String> duties=new ArrayList<String>();
            assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->{duties.add(source.substring(x,y));return true;}),source);
            assertEquals(java.util.Arrays.asList(a,b),duties,source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                assertTrue(kit.detect(source).findings().stream().anyMatch(f->f.start()==source.indexOf(b)&&f.type()==PrivacyType.PASSWORD),source);
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertEquals(source.replace(a,"[REDACTED]").replace(b,"[REDACTED]"),result.text(),source);
            }
        }
    }
    @Test void explicitCredentialTransitionBindsBothValuesIndependently(){
        String old="SyntheticFormerA72",next="SyntheticCurrentB72";
        String[] inputs={"The password was rotated from '"+old+"' to '"+next+"'.",
                "We changed the passphrase from '"+old+"' to '"+next+"'.",
                "비밀번호를 '"+old+"'에서 '"+next+"'로 변경했습니다."};
        for(String source:inputs){
            AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);
            for(String v:new String[]{old,next}){
                int a=source.indexOf(v),b=a+v.length();
                assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==b),source);
                assertFalse(report.covered(req.budget(source.length()),(t,x,y)->x!=a),source);
            }
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                for(String v:new String[]{old,next})assertTrue(kit.detect(source).findings().stream().anyMatch(f->f.type()==PrivacyType.PASSWORD&&f.start()==source.indexOf(v)&&f.end()==source.indexOf(v)+v.length()),source);
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertEquals(source.replace(old,"[REDACTED]").replace(next,"[REDACTED]"),result.text(),source);
                assertTrue(kit.verify(result.text()).ok(),source);
            }
        }
        String example="The password policy changed from '"+old+"' to '"+next+"'.";
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            assertEquals(example,kit.protect(example).text());
        }
    }
    @Test void normalizedSqlAuditKeepsOriginalComplexValueCoordinates(){
        String value="Synthetic\u200bNormalized72";
        String source="ＩＮＳＥＲＴ INTO qa(password) SELECT CONCAT('"+value+"',:pw) FROM qa";
        AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
        AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
        int a=source.indexOf(value),b=a+value.length();
        assertTrue(report.complete,source);
        assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==b),source);
        assertFalse(report.covered(req.budget(source.length()),(t,x,y)->x!=a),source);
    }
    @Test void nestedSqlPredicatesDoNotInheritProjectionRoles(){
        String result="SyntheticProjection73", filter="SyntheticFilter73";
        String[] sources={
                "INSERT INTO qa(password) SELECT '"+result+"' FROM qa WHERE password='"+filter+"'",
                "INSERT INTO qa(password) VALUES ((SELECT '"+result+"' FROM qa WHERE password='"+filter+"'))",
                "WITH recent AS (SELECT id FROM qa WHERE password='"+filter+"') SELECT id FROM recent WHERE password='"+result+"'",
                "SELECT (SELECT id FROM qa WHERE password='"+filter+"') FROM qa WHERE password='"+result+"'",
                "SELECT id FROM qa WHERE EXISTS (SELECT id FROM qa WHERE password='"+filter+"') AND password='"+result+"'",
                "SELECT id FROM qa WHERE password NOT IN ('"+filter+"','"+result+"')",
                "SELECT id FROM qa WHERE password NOT BETWEEN '"+filter+"' AND '"+result+"'",
                "SELECT id FROM qa WHERE password NOT LIKE '"+filter+"' AND password <> '"+result+"'",
                "SELECT id FROM qa WHERE EXISTS (SELECT id FROM qa WHERE password='"+filter+"' UNION SELECT id FROM qa WHERE password='"+result+"')"};
        for(String source:sources){
            java.util.Set<String> duties=new java.util.HashSet<String>();
            assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->{duties.add(t.id()+":"+source.substring(x,y));return true;}),source);
            assertEquals(new java.util.HashSet<String>(java.util.Arrays.asList("PASSWORD:"+result,"PASSWORD:"+filter)),duties,source);
            for(String v:new String[]{result,filter})assertFalse(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->!source.substring(x,y).equals(v)),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                io.javaprivacykit.ProtectionResult protectedResult=kit.protect(source);
                assertEquals(Completeness.COMPLETE,protectedResult.completeness(),source);
                assertEquals(source.replace(result,"[REDACTED]").replace(filter,"[REDACTED]"),protectedResult.text(),source);
                assertFalse(kit.verify(source).ok(),source);
                assertTrue(kit.verify(protectedResult.text()).ok(),source);
            }
        }
    }
    @Test void unquotedDirectionalCredentialTransitionsUseWholeValues(){
        String old="FormerSynthetic73",next="CurrentSynthetic73";
        for(String source:new String[]{"The password was rotated from "+old+" to "+next+".",
                "We changed the passphrase from '"+old+"' to "+next+".",
                "비밀번호를 "+old+"에서 "+next+"로 변경했습니다."}){
            AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);
            for(String v:new String[]{old,next})assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==source.indexOf(v)&&o.end==source.indexOf(v)+v.length()),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                for(String v:new String[]{old,next})assertTrue(kit.detect(source).findings().stream().anyMatch(f->f.type()==PrivacyType.PASSWORD&&f.start()==source.indexOf(v)&&f.end()==source.indexOf(v)+v.length()),source);
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertEquals(source.replace(old,"[REDACTED]").replace(next,"[REDACTED]"),result.text(),source);
                assertFalse(kit.verify(source.replace(old,"[REDACTED]")).ok(),source);
                assertFalse(kit.verify(source.replace(next,"[REDACTED]")).ok(),source);
            }
        }
        String policy="The password policy changed from "+old+" to "+next+".";
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){assertEquals(policy,kit.protect(policy).text());}
    }
    @Test void directionalValuesPreserveInternalSymbolsAndMixedScript(){
        String old="예전!Synthetic74@A",next="새값#Synthetic74_B";
        for(String source:new String[]{"The password was rotated from "+old+" to "+next+".",
                "We changed the passphrase from '"+old+"' to "+next+".",
                "비밀번호를 "+old+"에서 "+next+"로 변경했습니다."}){
            AuditProbe.Config cfg=config();AuditProbe.Request req=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);
            for(String v:new String[]{old,next}){
                int a=source.indexOf(v),b=a+v.length();
                assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==b),source);
                assertFalse(report.covered(req.budget(source.length()),(t,x,y)->x!=a),source);
            }
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                for(String v:new String[]{old,next})assertTrue(kit.detect(source).findings().stream().anyMatch(f->f.type()==PrivacyType.PASSWORD&&f.start()==source.indexOf(v)&&f.end()==source.indexOf(v)+v.length()),source);
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertEquals(source.replace(old,"[REDACTED]").replace(next,"[REDACTED]"),result.text(),source);
                assertFalse(kit.verify(source.replace(old,"[REDACTED]")).ok(),source);
                assertFalse(kit.verify(source.replace(next,"[REDACTED]")).ok(),source);
                assertTrue(kit.verify(result.text()).ok(),source);
            }
        }
        for(String safe:new String[]{"The password policy changed from "+old+" to "+next+".","The password was not changed from "+old+" to "+next+"."}){
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){assertEquals(safe,kit.protect(safe).text(),safe);}
        }
    }

    @Test void nestedSqlInNonSensitiveResultSlotsStillRequiresIndependentFilterProtection(){
        String a="SyntheticOuter74",b="SyntheticFilter74";
        String[] inputs={"INSERT INTO qa(id,password) VALUES ((SELECT id FROM qa WHERE password='"+b+"'),'"+a+"')",
                "INSERT INTO qa(id,password) SELECT (SELECT id FROM qa WHERE password='"+b+"'),'"+a+"' FROM qa"};
        for(String source:inputs){
            java.util.Set<String> duties=new java.util.HashSet<String>();
            assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->{duties.add(t.id()+":"+source.substring(x,y));return true;}),source);
            assertEquals(new java.util.HashSet<String>(java.util.Arrays.asList("PASSWORD:"+a,"PASSWORD:"+b)),duties,source);
            assertFalse(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->!source.substring(x,y).equals(b)),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertEquals(source.replace(a,"[REDACTED]").replace(b,"[REDACTED]"),result.text(),source);
                assertFalse(kit.verify(source.replace(a,"[REDACTED]")).ok(),source);
            }
        }
    }

    @Test void casePredicateUsesItsOwnSensitiveRoleInsteadOfResultRole(){
        String a="SyntheticCaseOld74",b="SyntheticCaseNew74";
        String[] inputs={"UPDATE qa SET password=CASE WHEN password='"+a+"' AND state='NORMAL' THEN '"+b+"' ELSE :pw END",
                "INSERT INTO qa(id,password) VALUES (CASE WHEN password='"+a+"' THEN 1 ELSE 0 END,'"+b+"')"};
        for(String source:inputs){
            java.util.Set<String> duties=new java.util.HashSet<String>();
            assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->{duties.add(t.id()+":"+source.substring(x,y));return true;}),source);
            assertEquals(new java.util.HashSet<String>(java.util.Arrays.asList("PASSWORD:"+a,"PASSWORD:"+b)),duties,source);
            assertFalse(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->!source.substring(x,y).equals(a)),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertEquals(source.replace(a,"[REDACTED]").replace(b,"[REDACTED]"),result.text(),source);
            }
        }
    }

    @Test void reverseSqlExpressionsShareValueFactsButAuditIndependently(){
        String a="SyntheticReverseA75",b="SyntheticReverseB75";
        String[] statements={
                "SELECT id FROM qa WHERE '"+a+"' = password AND '"+b+"' <> qa.[password]",
                "SELECT id FROM qa WHERE CONCAT('"+a+"','"+b+"') = password",
                "SELECT id FROM qa WHERE '"+a+"'||'"+b+"' = password",
                "SELECT id FROM qa WHERE CAST('"+a+"' AS VARCHAR(32)) = password OR '"+b+"' = password",
                "SELECT id FROM qa WHERE 'NORMAL' = status AND ('"+a+"' != password OR '"+b+"' <= password)",
                "SELECT id FROM qa WHERE password='"+a+"' AND '"+b+"' = password"
        };
        for(String source:statements){
            java.util.Set<String> duties=new java.util.HashSet<String>();
            assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->{duties.add(t.id()+":"+source.substring(x,y));return true;}),source);
            assertEquals(new java.util.HashSet<String>(java.util.Arrays.asList("PASSWORD:"+a,"PASSWORD:"+b)),duties,source);
            for(String value:new String[]{a,b})assertFalse(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->!source.substring(x,y).equals(value)),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                for(String value:new String[]{a,b})assertTrue(kit.detect(source).findings().stream().anyMatch(f->f.type()==PrivacyType.PASSWORD&&f.start()==source.indexOf(value)&&f.end()==source.indexOf(value)+value.length()),source);
                String expected=source.replace(a,"[REDACTED]").replace(b,"[REDACTED]");
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertEquals(expected,result.text(),source);
                assertFalse(kit.verify(source.replace(a,"[REDACTED]")).ok(),source);
                assertFalse(kit.verify(source.replace(b,"[REDACTED]")).ok(),source);
                assertTrue(kit.verify(expected).ok(),source);
            }
        }
        for(String source:new String[]{"SELECT id FROM qa WHERE 'NORMAL' = status","SELECT id FROM qa WHERE id = password","SELECT id FROM qa WHERE :pw = password"}){
            assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->false),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){assertEquals(source,kit.protect(source).text(),source);assertTrue(kit.verify(source).ok(),source);}
        }
        String numeric="SELECT id FROM qa WHERE 7351 = pin";
        assertFalse(AuditProbe.sqlCovered(numeric,new WorkLimit(100000),(t,x,y)->false));
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            assertFalse(kit.verify(numeric).ok());assertEquals(numeric.replace("7351","[REDACTED]"),kit.protect(numeric).text());
        }
    }

    @Test void explicitDirectionalLetterValuesDoNotRequireDigitsOrSymbols(){
        String[][] cases={{"The password was changed from sunflower to marigold.","sunflower","marigold"},
                {"비밀번호를 해바라기에서 금잔화로 변경했습니다.","해바라기","금잔화"},
                {"We rotated the passphrase from 해바라기 to marigold.","해바라기","marigold"}};
        AuditProbe.Config cfg=config();
        for(String[] row:cases){String source=row[0],a=row[1],b=row[2];
            AuditProbe.Request req=new AuditProbe.Request(cfg,null);
            AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),req,req.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
            assertTrue(report.complete,source);
            for(String v:new String[]{a,b}){int start=source.indexOf(v);assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==start&&o.end==start+v.length()),source);assertFalse(report.covered(req.budget(source.length()),(t,x,y)->x!=start),source);}
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                for(String v:new String[]{a,b})assertTrue(kit.detect(source).findings().stream().anyMatch(f->f.type()==PrivacyType.PASSWORD&&f.start()==source.indexOf(v)&&f.end()==source.indexOf(v)+v.length()),source);
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertEquals(source.replace(a,"[REDACTED]").replace(b,"[REDACTED]"),result.text(),source);
                assertFalse(kit.verify(source.replace(a,"[REDACTED]")).ok(),source);
                assertFalse(kit.verify(source.replace(b,"[REDACTED]")).ok(),source);
                assertTrue(kit.verify(result.text()).ok(),source);
            }
        }
        for(String source:new String[]{"The password policy changed from weak to strong.","The password was not changed from sunflower to marigold.","비밀번호 정책을 해바라기에서 금잔화로 변경했습니다."}){
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){assertEquals(source,kit.protect(source).text(),source);assertTrue(kit.verify(source).ok(),source);}
        }
    }

    @Test void independentSqlConditionScopesDoNotDependOnProjectionSensitivityOrPhysicalLine(){
        String v="SyntheticScope75";
        String[] inputs={
                "UPDATE qa SET status='NORMAL',\n password='"+v+"'",
                "SELECT id\nFROM qa\nWHERE password='"+v+"'",
                "SELECT id FROM qa WHERE id=1 AND\n password='"+v+"'",
                "SELECT id FROM qa WHERE id=1 AND\r\n '"+v+"'=password",
                "SELECT CASE WHEN password='"+v+"' THEN 1 ELSE 0 END FROM qa",
                "SELECT CASE WHEN '"+v+"'=password THEN 1 ELSE 0 END FROM qa",
                "INSERT INTO qa(id) VALUES (CASE WHEN '"+v+"'=password THEN 1 ELSE 0 END)",
                "INSERT INTO qa(id) VALUES ((SELECT id FROM qa WHERE password='"+v+"'))"
        };
        for(String source:inputs){
            java.util.Set<String> duties=new java.util.HashSet<String>();
            assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->{duties.add(t.id()+":"+source.substring(x,y));return true;}),source);
            assertEquals(java.util.Collections.singleton("PASSWORD:"+v),duties,source);
            assertFalse(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->false),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
                assertTrue(kit.detect(source).findings().stream().anyMatch(f->f.type()==PrivacyType.PASSWORD&&f.start()==source.indexOf(v)&&f.end()==source.indexOf(v)+v.length()),source);
                io.javaprivacykit.ProtectionResult result=kit.protect(source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertEquals(source.replace(v,"[REDACTED]"),result.text(),source);
                assertFalse(kit.verify(source).ok(),source);assertTrue(kit.verify(result.text()).ok(),source);
            }
        }
        for(String source:new String[]{"SELECT id FROM qa WHERE status='NORMAL'\nINFO message=READY","INSERT INTO qa(id,status) VALUES (1,'READY')","SELECT CASE WHEN 'NORMAL'=status THEN 1 ELSE 0 END FROM qa"}){
            assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->false),source);
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){assertEquals(source,kit.protect(source).text(),source);assertTrue(kit.verify(source).ok(),source);}
        }
    }

    /** 물리 행 주석이 SQL 구역을 끊거나 독립 감사 의무를 제거하지 않는지 검사한다. */
    @Test void sqlLineCommentsPreserveContinuationAndIndependentCoverage(){
        String a="SyntheticCommentA76",b="SyntheticCommentB76";
        String[] cases={
                "SELECT id FROM qa WHERE id=1 -- comment\n AND password IN ('"+a+"','"+b+"')",
                "SELECT id FROM qa WHERE id=1 AND -- comment\n password IN ('"+a+"','"+b+"')",
                "SELECT id FROM qa WHERE id=1 -- comment\n -- note\n AND password IN ('"+a+"','"+b+"')",
                "SELECT id FROM qa WHERE id=1 -- comment\n\n AND password IN ('"+a+"','"+b+"')",
                "SELECT id FROM qa WHERE id=1\n -- note\n AND password IN ('"+a+"','"+b+"')",
                "SELECT id FROM qa WHERE password='"+a+"' -- comment\r\n AND password='"+b+"'",
                "SELECT id FROM qa WHERE id=1 -- note\n AND '"+a+"'=password -- note\n OR '"+b+"'=password",
                "UPDATE qa SET status='READY', -- note\n password=CONCAT('"+a+"','"+b+"')"};
        for(String source:cases) assertIndependentSqlProtection(source,a,b);
        String safe="SELECT id FROM qa WHERE id=1 -- password is required\nINFO message=READY";
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            assertEquals(safe,kit.protect(safe).text());assertTrue(kit.verify(safe).ok());
        }
    }
    /** 복합 비교 연산자 양방향 및 부정형의 원본 값만 보호한다. */
    @Test void sqlDistinctComparisonDoesNotRedactOperatorOrLeaveOperand(){
        String a="SyntheticDistinctA76",b="SyntheticDistinctB76";
        for(String op:new String[]{"IS DISTINCT FROM","IS NOT DISTINCT FROM","IS /*note*/ DISTINCT FROM"}){
            assertIndependentSqlProtection("SELECT id FROM qa WHERE password "+op+" '"+a+"' AND '"+b+"' "+op+" password",a,b);
            assertIndependentSqlProtection("SELECT id FROM qa WHERE '"+a+"' "+op+" password AND password "+op+" '"+b+"'",a,b);
        }
        assertIndependentSqlProtection("SELECT CASE WHEN password IS DISTINCT FROM '"+a+"' OR '"+b+"' IS DISTINCT FROM password THEN 1 ELSE 0 END FROM qa",a,b);
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            for(String source:new String[]{"SELECT id FROM qa WHERE password IS NULL","SELECT id FROM qa WHERE password IS NOT NULL"}){
                assertEquals(source,kit.protect(source).text());assertTrue(kit.verify(source).ok());
            }
        }
    }
    private void assertIndependentSqlProtection(String source,String a,String b){
        List<String> duties=new ArrayList<String>();
        assertTrue(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->{if(t==PrivacyType.PASSWORD)duties.add(source.substring(x,y));return true;}),source);
        assertTrue(duties.contains(a),source);assertTrue(duties.contains(b),source);
        assertFalse(AuditProbe.sqlCovered(source,new WorkLimit(100000),(t,x,y)->!source.substring(x,y).equals(b)),source);
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            String expected=source.replace(a,"[REDACTED]").replace(b,"[REDACTED]");
            io.javaprivacykit.ProtectionResult result=kit.protect(source);
            assertEquals(Completeness.COMPLETE,result.completeness(),source);assertEquals(expected,result.text(),source);
            assertFalse(kit.verify(source).ok(),source);assertFalse(kit.verify(source.replace(a,"[REDACTED]")).ok(),source);assertTrue(kit.verify(expected).ok(),source);
            for(String value:new String[]{a,b})assertTrue(kit.detect(source).findings().stream().anyMatch(f->f.type()==PrivacyType.PASSWORD&&f.start()==source.indexOf(value)&&f.end()==source.indexOf(value)+value.length()),source);
        }
    }
    @Test void ownerAndTopicCredentialAssertionsAreAuditedWithoutCandidates(){
        String secret="QA_secret_78";
        AuditProbe.Config cfg=config();
        AuditProbe.Request request=new AuditProbe.Request(cfg,null);
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            for(String source:new String[]{
                    "Password for this account is "+secret+"; status=OK",
                    "The passphrase of the service account equals "+secret+".",
                    "The password for our database was '"+secret+"'.",
                    "비밀번호는 "+secret+" 입니다. 상태=OK",
                    "암호는 "+secret+" 이었다. 상태=OK"}){
                int a=source.indexOf(secret), b=a+secret.length();
                AuditProbe.Report report=AuditProbe.inspect(source,Policy.defaults(),request,request.budget(source.length()),cfg.enabledTypes,InputFormat.TEXT);
                assertTrue(report.complete,source);
                assertTrue(report.obligations.stream().anyMatch(o->o.type==PrivacyType.PASSWORD&&o.start==a&&o.end==b),source);
                assertFalse(report.covered(request.budget(source.length()),(t,x,y)->false),source);
                assertFalse(report.covered(request.budget(source.length()),(t,x,y)->x==a&&y==b-1),source);
                assertTrue(report.covered(request.budget(source.length()),(t,x,y)->t==PrivacyType.PASSWORD&&x==a&&y==b),source);
                assertTrue(kit.detect(source).findings().stream().anyMatch(f->f.type()==PrivacyType.PASSWORD&&f.start()==a&&f.end()==b),source);
                assertFalse(kit.verify(source).ok(),source);
                io.javaprivacykit.ProtectionResult result=kit.protect(source,io.javaprivacykit.protection.ProtectOptions.defaults().recheck(false));
                assertEquals(source.replace(secret,"[REDACTED]"),result.text(),source);
                assertEquals(Completeness.COMPLETE,result.completeness(),source);
                assertTrue(kit.verify(result.text()).ok(),source);
            }
            for(String source:new String[]{"Password for this account is required.","Password for this account is a policy requirement.",
                    "Password for accessing the account is required.","비밀번호는 변경 대상입니다.","비밀번호는 정책 입니다."}){
                assertEquals(source,kit.protect(source).text(),source);
                assertTrue(kit.verify(source).ok(),source);
            }
        }
    }
    @Test void protectedAddressAndIpv6ShapesRetainTypeAndRejectPartialDisclosure(){
        try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.create()){
            String[][] rows={
                {"ADDRESS_LOT","부산광역시 가상구 시험동 10-2","부산광역시 가상구 시험동 **-2","부산광역시 가상구 시험동 **-*"},
                {"ADDRESS_ROAD","서울특별시 가상구 시험로 10-2","서울특별시 가상구 시험로 **-2","서울특별시 가상구 시험로 **-*"},
                {"IPV6","2001:db8:42::99","2001:***:**::**","****:***:**::**"},
                {"IPV6","::ffff:192.0.2.1","::ffff:***.*.*.*","::****:***.*.*.*"}
            };
            for(String[] row:rows){
                String key=row[0].equals("IPV6")?"clientIp":row[0].equals("ADDRESS_LOT")?"jibunAddress":"address";
                for(String[] frame:new String[][]{{"peer "," status=OK"},{key+"="," status=OK"},{"{\""+key+"\":\"","\",\"status\":\"OK\"}"}}){
                    String expected=frame[0]+row[3]+frame[1];
                    for(int i=1;i<=2;i++){
                        String source=frame[0]+row[i]+frame[1];
                        assertFalse(kit.verify(source).ok(),source);
                        io.javaprivacykit.ProtectionResult result=kit.protect(source);
                        assertEquals(expected,result.text(),source);
                        assertEquals(Completeness.COMPLETE,result.completeness(),source);
                    }
                    assertTrue(kit.verify(expected).ok(),expected);
                    assertEquals(expected,kit.protect(expected).text(),expected);
                }
            }
        }
    }
}
