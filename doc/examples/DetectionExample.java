import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Finding;

public class DetectionExample {
    public static void main(String[] args) throws Exception {
        try (PrivacyKit kit = PrivacyKit.create()) {
            String input = "phone=010-1234-5678; email=sample@example.invalid";
            DetectionResult result = kit.detect(input); // 혼합 문자열 탐지
            for (Finding finding : result.findings()) {
                // 원문 없이 유형과 원본 위치만 출력
                System.out.println(finding.type() + ":" + finding.start() + "-" + finding.end());
            }
            System.out.println(result.countsByType()); // 유형별 집계
            System.out.println(result.completeness()); // 검사 완료 여부
            ValidationResult valid = kit.validate(PrivacyType.PHONE_MOBILE, "010-1234-5678");
            System.out.println(valid.valid()); // 형식 검증 결과
        }
    }
}
