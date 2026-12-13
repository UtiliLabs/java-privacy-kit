import io.javaprivacykit.PrivacyKit; // 독립 처리 인스턴스
import io.javaprivacykit.classification.PrivacyType; // 사용자 유형
import io.javaprivacykit.detection.ForcedRule; // 강제 규칙
import io.javaprivacykit.policy.ProtectionAction; // 보호 방식
public class ForcedExample {
    public static void main(String[] args) {
        ForcedRule rule = ForcedRule.builder("DEMO") // 고유 ID
            .type(PrivacyType.of("DEMO_ID")) // 사용자 유형
            .anchor("id=") // 위치 시작 문자열
            .target(4, ForcedRule.CharClass.DIGIT) // 숫자 4자
            .action(ProtectionAction.MASK) // 마스킹
            .format("ALL").build(); // 전체 가림
        try (PrivacyKit kit = PrivacyKit.builder().automaticDetection(false).rule(rule).build()) {
            System.out.println(kit.mask("id=1234")); // id=****
        }
    }
}
