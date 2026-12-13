import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;

/** 실제 로그에 적용하기 전, 합성 원본 전체와 예상 결과를 비교합니다. */
public class VariableLogRuleExample {
    public static void main(String[] args) throws Exception {
        String input = new String(Files.readAllBytes(Paths.get("variable-log-input.txt")), StandardCharsets.UTF_8);
        String expected = new String(Files.readAllBytes(Paths.get("variable-log-expected.txt")), StandardCharsets.UTF_8);
        try (PrivacyKit kit = PrivacyKit.fromYaml(Paths.get("variable-log-rule.yml"))) {
            ProtectionResult result = kit.protect(input);
            if (result.blocked() || result.completeness() != Completeness.COMPLETE
                    || !result.residual().isEmpty() || !result.warnings().isEmpty()
                    || !expected.equals(result.text())) {
                throw new IllegalStateException("보호 범위 또는 정상 데이터 보존 검토 필요");
            }
            System.out.println("variable-log: OK");
        }
    }
}
