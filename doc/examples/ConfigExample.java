import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.protection.ProtectOptions;

public class ConfigExample {
    public static void main(String[] args) throws Exception {
        // API 전용 기본 설정에서 시작
        JpkConfig base = JpkConfig.defaults();
        // 필요한 항목만 재정의한 새 설정 생성
        JpkConfig custom = base.override("detection:\n  automatic: false\n");
        // 두 인스턴스의 설정을 독립적으로 유지
        try (PrivacyKit a = PrivacyKit.builder(base).build();
             PrivacyKit b = PrivacyKit.builder().config(custom).build()) { // 두 형식은 같은 의미
            String input = "phone=010-1234-5678"; // 합성 입력
            System.out.println(a.detect(input).count()); // 기본 탐지
            System.out.println(b.detect(input).count()); // 자동 탐지 OFF
            ProtectionResult result = a.protect(input, ProtectOptions.defaults());
            // 차단·미완료·잔존·경고가 있으면 업무 데이터로 전달하지 않음
            if (result.blocked() || result.completeness() != io.javaprivacykit.detection.Completeness.COMPLETE
                    || !result.residual().isEmpty() || !result.warnings().isEmpty()) {
                throw new IllegalStateException("보호 결과 검토 필요");
            }
            System.out.println(result.text()); // 합성 입력 실습
            System.out.println(result.completeness()); // 검사 완전성
        }
        // 변경된 설정 경로만 조회
        System.out.println(custom.changedPaths(base));
    }
}
