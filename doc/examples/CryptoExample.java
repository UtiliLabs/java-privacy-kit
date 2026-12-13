import io.javaprivacykit.PrivacyKit; // 암호화 API
import io.javaprivacykit.classification.PrivacyType; // HMAC 도메인
import java.security.SecureRandom; // 예제용 랜덤 키 생성
import java.util.Arrays; // 키 배열 정리
public class CryptoExample {
    public static void main(String[] args) {
        byte[] enc = new byte[32]; // AES-256 예제 키
        byte[] mac = new byte[32]; // 별도 HMAC 키
        SecureRandom random = new SecureRandom(); // JDK 난수
        random.nextBytes(enc); // 암호화 키 생성
        random.nextBytes(mac); // HMAC 키 생성
        try (PrivacyKit kit = PrivacyKit.builder().encryptionKey("demo", enc).hmacKey("demo-mac", mac).build()) {
            String value = "SYNTHETIC_ONLY"; // 합성 원문
            String encrypted = kit.encrypt(value); // 인증 암호화
            System.out.println(value.equals(kit.decrypt(encrypted))); // 복호화 일치 여부
            System.out.println(kit.hmac(PrivacyType.EMAIL, value).equals(kit.hmac(PrivacyType.EMAIL, value))); // 일관성
        } finally {
            Arrays.fill(enc, (byte) 0); // 호출자 키 배열 정리
            Arrays.fill(mac, (byte) 0); // 호출자 키 배열 정리
        }
    }
}
