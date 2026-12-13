import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;
import java.nio.file.Paths;

public class AdvisorApplyExample {
    public static void main(String[] args) {
        // 추천 화면에서 저장한 최소 YAML을 독립 설정으로 읽습니다.
        try (PrivacyKit kit = PrivacyKit.fromYaml(Paths.get("recommended.yml"))) {
            // 추천에 사용하지 않은 합성 샘플로 확인합니다.
            ProtectionResult result = kit.protect("사번=EMP-345678 고객번호=CUST-456789 상태=SUCCESS");
            // 불완전하거나 검토가 필요한 결과는 업무 데이터로 넘기지 않습니다.
            if (result.blocked() || result.completeness() != Completeness.COMPLETE
                    || !result.residual().isEmpty() || !result.warnings().isEmpty()) {
                throw new IllegalStateException("보호 결과 검토 필요");
            }
            // 지정했던 보호 수준과 정상 업무값 보존을 함께 확인합니다.
            String expected = "사번=********** 고객번호=*********** 상태=SUCCESS";
            if (!expected.equals(result.text())) {
                throw new IllegalStateException("추천 설정의 보호 수준 확인 필요");
            }
            System.out.println(result.text()); // 합성 데이터 실습에만 사용
        }
    }
}
