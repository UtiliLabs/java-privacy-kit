import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/** 외부 전달 전 합성 장문을 보호하는 실습. 실제 발송이나 외부 연결은 수행하지 않는다. */
public class OutboundMessageExample {
    public static void main(String[] args) throws Exception {
        String message = new String(Files.readAllBytes(Paths.get("outbound-message.txt")), StandardCharsets.UTF_8);
        try (PrivacyKit kit = PrivacyKit.fromYaml(Paths.get("outbound-message.yml"))) {
            ProtectionResult result = kit.protect(message);
            // 승인된 필수 정책·업무 규칙을 별도로 검증하고 불완전 결과는 발송하지 않는다.
            if (result.blocked() || result.completeness() != Completeness.COMPLETE
                    || !result.residual().isEmpty() || !result.warnings().isEmpty()) {
                throw new IllegalStateException("외부 전달 중단: " + result.completeness());
            }
            // 실습용 합성 데이터만 출력한다. 운영에서는 검토된 보호 문자열만 전달한다.
            System.out.print(result.text());
        }
    }
}
