import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.io.StructuredInput;

/** 합성 데이터: 형식을 명시하고 보호 결과와 정상 필드 보존을 확인한다. */
public class StructuredValueExample {
    public static void main(String[] args) {
        String canary = "QAZ-Secret-Canary";
        String[][] examples = {
            {"JSON", "{\"pass\\u0077ord\":\"a%22" + canary + "\",\"status\":\"OK\"}"},
            {"JSON", "{\"pass\\u0077ord\":\"a&quot;" + canary + "\",\"status\":\"OK\"}"},
            {"PROPERTIES", "password=abc " + canary + "\nstatus=OK"},
            {"YAML", "password: |\n  " + canary + "\nstatus: OK\n"},
            {"TEXT", "INFO password=" + canary + " status=OK"}
        };
        try (PrivacyKit kit = PrivacyKit.create()) {
            for (String[] example : examples) {
                // 모호한 실제 로그와 Properties는 AUTO 대신 형식을 명시한다.
                StructuredInput.Result result = StructuredInput.protect(kit, example[1],
                        InputFormat.valueOf(example[0]), null);
                ProtectionResult p = result.protection();
                if (p.blocked() || p.completeness() != Completeness.COMPLETE || !p.residual().isEmpty()
                        || !p.warnings().isEmpty() || p.changedCount() == 0 || p.text().contains(canary)
                        || !p.text().contains("OK")) {
                    throw new IllegalStateException("합성 입력 보호 확인 실패: " + example[0]);
                }
                // 운영에서는 승인된 보호 결과만 전달하고 원문이나 키를 출력하지 않는다.
                System.out.println(example[0] + " " + p.completeness() + " changed=" + p.changedCount());
                System.out.println(p.text());
            }
        }
    }
}
