package io.javaprivacykit.classification;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.detection.Finding;
import io.javaprivacykit.internal.core.RoleDictionary;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 카탈로그 지원 상태 근거 검증(TYPE-01/04, KR-02/07/12): 공개한 상태가 실제 탐지 결과로 뒷받침되는지 확인한다(지원 과장 금지).
 * DETECTABLE은 문맥 키워드 없는 자유문장 표본, CONTEXT_REQUIRED·PARTIAL은 필드 키 또는 문맥 표본으로 탐지돼야 한다.
 * 모든 값은 합성 값이다(KR-11). 독립 정확도 정답셋 검증은 별도 검수 단계에서 수행한다(D-02).
 */
class CatalogCoverageTest {

    /** 가상 필드 유형(값 형태로 세부 유형 결정) → 대표 값 */
    private static final Map<String, String[]> VIRTUAL = new HashMap<String, String[]>();

    static {
        VIRTUAL.put("NAME_KR", new String[] {"NAME", "홍길동"});
        VIRTUAL.put("NAME_INTL", new String[] {"NAME", "John Doe"});
        VIRTUAL.put("ADDRESS_ROAD", new String[] {"ADDRESS", "서울특별시 가상구 테스트로 1"});
        VIRTUAL.put("ADDRESS_LOT", new String[] {"ADDRESS", "서울특별시 가상구 테스트동 12-3"});
        VIRTUAL.put("ADDRESS_INTL", new String[] {"ADDRESS", "1 Main Street, Springfield"});
        VIRTUAL.put("PHONE_MOBILE", new String[] {"PHONE", "010-0000-1234"});
        VIRTUAL.put("PHONE_LANDLINE", new String[] {"PHONE", "02-000-0000"});
        VIRTUAL.put("PHONE_INTL", new String[] {"PHONE", "+1-202-555-0100"});
        VIRTUAL.put("IPV4", new String[] {"IP", "192.0.2.10"});
        VIRTUAL.put("IPV6", new String[] {"IP", "2001:db8::1"});
    }

    /** 합성 주민번호 형식 값(구형 체크섬 일치, 실행 중 생성) */
    private static String rrn(char gender) {
        String b = "900101" + gender + "23456";
        int[] w = {2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5};
        int s = 0;
        for (int i = 0; i < 12; i++) {
            s += (b.charAt(i) - '0') * w[i];
        }
        String d = b + (11 - (s % 11)) % 10;
        return d.substring(0, 6) + "-" + d.substring(6);
    }

    /** 합성 사업자등록번호(체크섬 일치) */
    private static String brn() {
        String body = "123456789";
        int[] w = {1, 3, 7, 1, 3, 7, 1, 3, 5};
        int s = 0;
        for (int i = 0; i < 9; i++) {
            s += (body.charAt(i) - '0') * w[i];
        }
        s += ((body.charAt(8) - '0') * 5) / 10;
        String d = body + (10 - (s % 10)) % 10;
        return d.substring(0, 3) + "-" + d.substring(3, 5) + "-" + d.substring(5);
    }

    /** 합성 법인등록번호(가중치 1,2 반복 체크섬 일치) */
    private static String crn() {
        String body = "110111000000";
        int s = 0;
        for (int i = 0; i < 12; i++) {
            s += (body.charAt(i) - '0') * (i % 2 == 0 ? 1 : 2);
        }
        String d = body + (10 - (s % 10)) % 10;
        return d.substring(0, 6) + "-" + d.substring(6);
    }

    /** 문맥 키워드 없는 자유문장 표본(DETECTABLE 근거) */
    private static Map<String, String> freeText() {
        String pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----";
        String cert = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ\n-----END CERTIFICATE-----";
        String jwt = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"HS256\"}".getBytes(StandardCharsets.UTF_8)) + ".eyJzdWIiOiJ0In0.c2ln";
        Map<String, String> m = new TreeMap<String, String>();
        m.put("RRN_KR", rrn('1'));
        m.put("FOREIGN_REG_KR", rrn('5'));
        m.put("PHONE_MOBILE", "010-0000-1234");
        m.put("PHONE_LANDLINE", "02-000-0000");
        m.put("PHONE_INTL", "+1-202-555-0100");
        m.put("CARD_PAN", "4111 1111 1111 1111");
        m.put("EMAIL", "user@example.com");
        m.put("IBAN", "GB82WEST12345698765432");
        m.put("MAC", "00:1A:2B:3C:4D:5E");
        m.put("IPV4", "192.0.2.10");
        m.put("IPV6", "2001:db8::1");
        m.put("JWT", jwt);
        m.put("PEM_PRIVATE_KEY", pem);
        m.put("SSH_PRIVATE_KEY", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----");
        m.put("PUBLIC_CERTIFICATE", cert);
        m.put("CERTIFICATE", cert + "\n" + pem);
        m.put("SERVICE_TOKEN", "AKIAIOSFODNN7EXAMPLE");
        m.put("URI_USERINFO", "postgres://app:s3cr3tpass@db.example.com/x");
        m.put("JDBC_URL", "jdbc:postgresql://db.example.com:5432/app");
        m.put("BASIC_AUTH", "Basic dXNlcjpwYXNzd29yZA==");
        m.put("BEARER_TOKEN", "Bearer abcdefgh12345678");
        m.put("AUTH_HEADER", "Authorization: Bearer abcdefgh12345678");
        m.put("BUSINESS_REG_KR", brn());
        m.put("CORPORATE_REG_KR", crn());
        m.put("DRIVER_LICENSE", "11-00-123456-00");
        m.put("VIN", "1HGCM82633A004352");
        m.put("ADDRESS_ROAD", "서울특별시 가상구 테스트로 123");
        m.put("ADDRESS_LOT", "서울특별시 가상구 테스트동 123-4");
        m.put("CONNECTION_STRING", "Server=db01;Database=app;User Id=svc;Password=Synthetic-1;");
        m.put("FILE_PATH", "/home/tester/app/a.log");
        m.put("VEHICLE_PLATE", "00가0000");
        m.put("INTERNAL_URL", "https://api.prod.internal/v1/users");
        m.put("INTERNAL_HOST", "db01.prod.internal");
        return m;
    }

    /** 문맥 키워드가 있는 표본(필드 키가 없는 문맥 유형 근거) */
    private static Map<String, String> contextText() {
        Map<String, String> m = new TreeMap<String, String>();
        m.put("NAME_KR", "홍길동 고객님 안녕하세요");
        m.put("PASSPORT", "여권번호 M00000000");
        return m;
    }

    /** 유형 → 필드 키(정규화된 키 중 사전 순 첫 번째) */
    private static Map<String, String> fieldKeys() {
        Map<String, String> m = new HashMap<String, String>();
        for (Map.Entry<String, java.util.Set<PrivacyType>> e : new TreeMap<String, java.util.Set<PrivacyType>>(RoleDictionary.builtInAliases()).entrySet()) {
            if(e.getValue().size()!=1)continue;
            PrivacyType type=e.getValue().iterator().next();
            if (!m.containsKey(type.id())) m.put(type.id(), e.getKey());
        }
        return m;
    }

    private static PrivacyKit allTypes() {
        PrivacyKit.Builder b = PrivacyKit.builder();
        for (TypeInfo i : TypeCatalog.builtIn().all()) {
            b.enable(i.type());
        }
        return b.build();
    }

    private static boolean found(PrivacyKit kit, String text, PrivacyType type) {
        for (Finding f : kit.detect(text).findings()) {
            if (f.type() == type) {
                return true;
            }
        }
        return false;
    }

    @Test
    void everyPublishedStatusHasDetectionEvidence() {
        Map<String, String> free = freeText();
        Map<String, String> ctx = contextText();
        Map<String, String> keys = fieldKeys();
        List<String> missing = new ArrayList<String>();
        try (PrivacyKit kit = allTypes()) {
            for (TypeInfo i : TypeCatalog.builtIn().all()) {
                String id = i.type().id();
                SupportStatus st = i.supportStatus();
                if (st == SupportStatus.DETECTABLE) {
                    String v = free.get(id);
                    if (v == null || !found(kit, "값 " + v + " 끝", i.type())) {
                        missing.add(id + "(free text)");
                    }
                } else if (st == SupportStatus.CONTEXT_REQUIRED || st == SupportStatus.PARTIAL) {
                    String[] virtual = VIRTUAL.get(id);
                    String key = virtual != null ? keys.get(virtual[0]) : keys.get(id);
                    String value = virtual != null ? virtual[1] : "A1234567";
                    boolean ok = false;
                    if (key != null) {
                        ok = found(kit, "{\"" + key + "\":\"" + value + "\"}", i.type());
                    }
                    if (!ok && ctx.containsKey(id)) {
                        ok = found(kit, ctx.get(id), i.type());
                    }
                    if (!ok && free.containsKey(id)) {
                        ok = found(kit, "값 " + free.get(id) + " 끝", i.type());
                    }
                    if (!ok) {
                        missing.add(id + "(" + st + ")");
                    }
                } else {
                    // 직접 지정 전용·미구현 유형은 자동 탐지 근거가 없어야 정직한 상태다
                    assertTrue(st == SupportStatus.EXPLICIT_ONLY || st == SupportStatus.NOT_IMPLEMENTED, id);
                }
            }
        }
        assertTrue(missing.isEmpty(), "status without detection evidence: " + missing);
    }

    @Test
    void vehiclePlateIsPartialUntilOfficialFormatsAreVerified() {
        // TYPE-03: 일반·사업용·렌터카·지역명 및 확인된 이륜차 구문 일부 구현. 특수 형식·전체 검증 미완료.
        assertEquals(SupportStatus.PARTIAL, TypeCatalog.builtIn().get(PrivacyType.VEHICLE_PLATE).supportStatus());
    }

    @Test
    void systemTypesAndNegatives() {
        try (PrivacyKit kit = allTypes()) {
            // 인증서+개인키 묶음은 전체 REDACT
            Map<String, String> free = freeText();
            assertEquals("값 [REDACTED] 끝", kit.protect("값 " + free.get("CERTIFICATE") + " 끝").text());
            // 공개 인증서 단독은 탐지만(DETECT_ONLY)
            String cert = free.get("PUBLIC_CERTIFICATE");
            assertEquals("값 " + cert + " 끝", kit.protect("값 " + cert + " 끝").text());
            assertTrue(found(kit, "url=http://192.168.0.10/admin", PrivacyType.INTERNAL_URL));
            assertTrue(found(kit, "C:" + '\\' + "Users" + '\\' + "tester" + '\\' + "a.txt", PrivacyType.FILE_PATH));
            assertTrue(found(kit, "share " + '\\' + '\\' + "fs01" + '\\' + "dept" + '\\' + "a.xlsx", PrivacyType.FILE_PATH));
            String[][] negatives = {
                {"INTERNAL_URL", "health http://localhost:8080/health ok"},
                {"INTERNAL_URL", "see https://www.example.com/docs"},
                {"INTERNAL_URL", "public http://8.8.8.8/x"},
                {"INTERNAL_HOST", "file config.local.yml loaded"},
                {"INTERNAL_HOST", "suffix .internal only"},
                {"FILE_PATH", "ratio 1/2 and 3/4"},
                {"FILE_PATH", "https://www.example.com/a/b/c"},
                {"FILE_PATH", "date 2026/11/27"},
                {"CONNECTION_STRING", "password=Synthetic-1; retry=3"},
                {"CERTIFICATE", cert}};
            for (String[] n : negatives) {
                assertFalse(found(kit, n[1], PrivacyType.of(n[0])), "false positive " + n[0] + ": " + n[1]);
            }
        }
    }

    @Test
    void fieldValueExtentStopsAtNextValue() {
        // "키: 값" 자유 형식에서 숫자형·토큰 값이 뒤 문장·다른 값을 흡수하지 않음
        try (PrivacyKit kit = PrivacyKit.create()) {
            String in = "연락처: 010-0000-1234 메일 user@example.com 카드 4111 1111 1111 1111";
            assertEquals("연락처: 010-****-1234 메일 u***@example.com 카드 41** **** **** **11", kit.protect(in).text());
            assertEquals("신용점수: ***점 확인", kit.protect("신용점수: 777점 확인").text());
            assertEquals("이메일: u***@example.com 입니다", kit.protect("이메일: user@example.com 입니다").text());
            // 서술형 민감정보는 여러 단어를 값으로 본다(누락보다 과보호)
            assertEquals("장애등급: ** ** *", kit.protect("장애등급: 합성 등급 3").text());
        }
    }
}
