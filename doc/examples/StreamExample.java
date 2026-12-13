import io.javaprivacykit.PrivacyKit; // 처리 엔진
import io.javaprivacykit.protection.InputFormat; // 입력 형식
import io.javaprivacykit.io.StructuredInput; // 스트림 어댑터
import io.javaprivacykit.protection.ProtectOptions; // 호출별 옵션
import java.io.ByteArrayInputStream; // 합성 스트림
import java.nio.charset.StandardCharsets; // UTF-8 지정
public class StreamExample {
    public static void main(String[] args) throws Exception {
        byte[] bytes = "{\"phone\":\"010-0000-1234\"}".getBytes(StandardCharsets.UTF_8); // 합성 JSON
        try (PrivacyKit kit = PrivacyKit.create(); ByteArrayInputStream in = new ByteArrayInputStream(bytes)) {
            StructuredInput.Result result = StructuredInput.protectStream(kit, in, StandardCharsets.UTF_8, InputFormat.JSON, ProtectOptions.defaults()); // 명시 형식
            System.out.println(result.protection().completeness()); // 검사 상태
            System.out.println(result.structurePreserved()); // 구조 보존 여부
            io.javaprivacykit.ProtectionResult protection = result.protection();
            if (protection.blocked() || protection.completeness() != io.javaprivacykit.detection.Completeness.COMPLETE
                    || !protection.residual().isEmpty() || !protection.warnings().isEmpty()) {
                throw new IllegalStateException("보호 결과 검토 필요");
            }
            System.out.println(protection.text()); // 합성 입력 실습
        }
    }
}
