package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.KeyVault;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 신규 엔진 키 저장소(KeyVault) 표적 검증(PROT-08/09, P-05): 가명 도메인 분리, 봉투 형식·무결성, 키 검증·교체, 표준 벡터.
 * 구형 Crypto 시험의 단언·기대값·표본을 그대로 이관했다. 키는 합성 바이트다.
 */
class CryptoTest {

    /** 합성 키 바이트(같은 값으로 채운 32바이트) */
    private static byte[] key(int seed) {
        byte[] k = new byte[32];
        Arrays.fill(k, (byte) seed);
        return k;
    }

    /** 구형 new Crypto(hmac, encryption, decryption)과 같은 키 구성(KeyVault.forKeys) */
    private static KeyVault vault(String hmacId, int hmacSeed, String encId, int encSeed, Map<String, byte[]> decryption) {
        return KeyVault.forKeys(hmacId, hmacId == null ? null : key(hmacSeed), encId, encId == null ? null : key(encSeed),
                decryption);
    }

    @Test
    void pseudonymDomainSeparation() {
        KeyVault c = vault("h1", 1, null, 0, null);
        String a = c.pseudonym("EMAIL", "value-1");
        assertEquals(a, c.pseudonym("EMAIL", "value-1"));
        assertNotEquals(a, c.pseudonym("CUSTOMER_ID", "value-1"));
        assertNotEquals(a, c.pseudonym("EMAIL", "value-2"));
        // 도메인·값 경계가 섞여 같은 입력이 되지 않음(구분자 포함)
        assertNotEquals(c.pseudonym("AB", "C"), c.pseudonym("A", "BC"));
        assertTrue(a.matches("PSN:h1:[A-Za-z0-9_-]{22}"), a);
    }

    @Test
    void envelopeFormatAndIntegrity() {
        KeyVault c = vault(null, 0, "e1", 2, null);
        String env = c.encrypt("합성 값");
        assertTrue(KeyVault.isEnvelopeToken(env));
        assertEquals(5, env.split(":").length);
        assertEquals("합성 값", c.decrypt(env));
        assertNotEquals(env, c.encrypt("합성 값")); // 매번 다른 nonce
        String[] parts = env.split(":");
        String swapped = parts[0] + ":e1:" + parts[2] + ":" + parts[3] + ":" + c.encrypt("x").split(":")[4];
        assertEquals(ErrorCode.INTEGRITY_FAILED, assertThrows(PrivacyKitException.class, () -> c.decrypt(swapped))
                .code());
        assertFalse(KeyVault.isEnvelopeToken("JPK1:e1:short"));
        assertThrows(PrivacyKitException.class, () -> c.decrypt("JPK1:e1:short"));
        KeyVault other = vault(null, 0, "e1", 3, Collections.<String, byte[]>emptyMap());
        assertEquals(ErrorCode.INTEGRITY_FAILED, assertThrows(PrivacyKitException.class, () -> other.decrypt(env))
                .code());
    }

    @Test
    void keyValidation() {
        assertThrows(PrivacyKitException.class, () -> KeyVault.validateKey("k", new byte[16]));
        assertThrows(PrivacyKitException.class, () -> KeyVault.validateKey("", new byte[32]));
        assertThrows(PrivacyKitException.class, () -> KeyVault.validateKey("bad:id", new byte[32]));
        // 진단 문자열에 키 바이트가 나오지 않는다
        assertFalse(vault(null, 0, "k", 1, null).toString().contains("1, 1"));
        assertEquals(ErrorCode.INVALID_CONFIG, assertThrows(PrivacyKitException.class,
                () -> vault(null, 0, null, 0, null).pseudonym("EMAIL", "v")).code());
    }

    @Test
    void envelopeTokenCheckMatchesTheFormatDefinition() {
        // R03: 보호 토큰 외형 판정은 형식 정의(정규식 기준)와 같아야 한다. 문자 단위 구현과 정의를 합성 사례·무작위 조합으로 비교한다.
        String b64 = "[A-Za-z0-9_-]+";
        java.util.regex.Pattern def = java.util.regex.Pattern.compile("JPK1:[A-Za-z0-9._-]{1,64}:" + b64 + ":" + b64 + ":"
                + b64 + "|PSN:[A-Za-z0-9._-]{1,64}:" + b64 + "|SHA256:[0-9a-f]{64}");
        java.util.List<String> samples = new java.util.ArrayList<String>(Arrays.asList("JPK1:k1:AAAA:BBBB:CCCC",
                "JPK1:k.1:A-_:B:C", "JPK1::A:B:C", "JPK1:k1:A:B", "JPK1:k1:A:B:C:D", "JPK1:k1:A:B:", "JPK1:k1:A.B:C:D",
                "PSN:k1:abc_-", "PSN:k1:", "PSN:k1:a:b", "SHA256:" + repeat('a', 64), "SHA256:" + repeat('A', 64),
                "SHA256:" + repeat('0', 63), "[REDACTED]ZXQSECRET", "JPK1:x:y:z:010-0000-1234", "PSN:" + repeat('k', 65) + ":v",
                "PSN:" + repeat('k', 64) + ":v", ""));
        java.util.Random random = new java.util.Random(7);
        String alphabet = "JPK1SN:HA256af09._-x ";
        for (int i = 0; i < 20000; i++) {
            StringBuilder b = new StringBuilder(new String[] {"JPK1:", "PSN:", "SHA256:", ""}[random.nextInt(4)]);
            for (int k = random.nextInt(24); k > 0; k--) {
                b.append(alphabet.charAt(random.nextInt(alphabet.length())));
            }
            samples.add(b.toString());
        }
        for (String s : samples) {
            assertEquals(def.matcher(s).matches(), KeyVault.matchesEnvelopeFormat(s), s);
        }
    }

    /** 표준 SHA-256 및 RFC 5869 벡터, 비정상 문자·키 ID 충돌을 검증한다. */
    @Test
    void standardVectorsAndStrictInput() throws Exception {
        String digest = KeyVault.sha256("abc");
        assertEquals("SHA256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest);
        assertTrue(KeyVault.isEnvelopeToken(digest));
        byte[] ikm = new byte[22];
        Arrays.fill(ikm, (byte) 0x0b);
        assertTrue(Arrays.equals(hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
                KeyVault.hkdf(hex("000102030405060708090a0b0c"), ikm, hex("f0f1f2f3f4f5f6f7f8f9"), 42)));
        KeyVault c = vault("h1", 1, "e1", 2, null);
        String value = "한글😀\0";
        assertEquals(value, c.decrypt(c.encrypt(value)));
        for (String malformed : Arrays.asList("\uD800", "\uDC00", "a\uD800b")) {
            assertEquals(ErrorCode.ENCODING_ERROR, assertThrows(PrivacyKitException.class,
                    () -> c.encrypt(malformed)).code());
            assertEquals(ErrorCode.ENCODING_ERROR, assertThrows(PrivacyKitException.class,
                    () -> c.pseudonym("EMAIL", malformed)).code());
            assertEquals(ErrorCode.ENCODING_ERROR, assertThrows(PrivacyKitException.class,
                    () -> KeyVault.sha256(malformed)).code());
        }
        assertEquals(ErrorCode.INVALID_CONFIG, assertThrows(PrivacyKitException.class, () -> vault(null, 0,
                "e1", 2, Collections.singletonMap("e1", key(3)))).code());
        KeyVault same = vault(null, 0, "e1", 2, Collections.singletonMap("e1", key(2)));
        assertEquals(value, same.decrypt(same.encrypt(value)));
        KeyVault rotated = vault(null, 0, "e2", 3, Collections.singletonMap("e1", key(2)));
        assertEquals(value, rotated.decrypt(c.encrypt(value)));
        assertEquals(value, rotated.decrypt(rotated.encrypt(value)));
    }

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) { out[i] = (byte) Integer.parseInt(s.substring(2*i, 2*i+2), 16); }
        return out;
    }

    private static String repeat(char c, int n) {
        char[] a = new char[n];
        Arrays.fill(a, c);
        return new String(a);
    }
}
