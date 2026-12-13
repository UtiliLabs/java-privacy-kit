import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.DetectionPattern;

public class RuleExample {
    public static void main(String[] args) throws Exception {
        DetectionPattern pattern = DetectionPattern.builder("DEMO_MEMBER_RULE")
            .type(PrivacyType.of("DEMO_MEMBER")) // 사용자 정의 유형
            .pattern("M-\\d{8}") // Java 문자열에서는 역슬래시 이스케이프
            .build();
        try (PrivacyKit kit = PrivacyKit.builder().pattern(pattern).build()) {
            System.out.println(kit.detect("M-12345678").countsByType());
        }
    }
}
