import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.advisor.RuleAdvisor;
import io.javaprivacykit.advisor.RuleSuggestion;
import io.javaprivacykit.advisor.RuleSuggestionRequest;
import io.javaprivacykit.advisor.RuleSuggestionResult;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;

/** 합성 업무 로그의 보호 대상 표시, 읽기 전용 추천, 별도 API 설정 적용 예제. */
public class AdvisorSuggestExample {
    public static void main(String[] args) {
        // 원본 설정은 유지하며 같은 기준에서 추천과 적용을 검증합니다.
        JpkConfig base = JpkConfig.defaults();
        try (PrivacyKit kit = PrivacyKit.builder(base).build()) {
            RuleSuggestionRequest request = RuleSuggestionRequest.builder()
                    .marked("INFO 사번=[[EMP-123456]] 상태=SUCCESS")
                    .marked("INFO 사번=[[EMP-654321]] 상태=SUCCESS")
                    .negative("INFO 작업코드=EMP-345678 상태=SUCCESS")
                    .build();
            // 실행 중인 인스턴스의 설정 스냅샷을 기준으로 읽기 전용 추천을 받습니다.
            RuleSuggestionResult result = RuleAdvisor.suggest(kit, request);
            System.out.println(result.status());
            // 검증된 후보가 없으면 적용하지 않습니다.
            RuleSuggestion best = result.best();
            if (result.status() != RuleSuggestionResult.Status.VERIFIED || best == null
                    || best.status() != RuleSuggestion.Status.VERIFIED) {
                System.out.println(result.reasons());
                return;
            }
            // 새 설정과 새 인스턴스에만 적용합니다. 실제 운영 설정은 변경하지 않습니다.
            try (PrivacyKit applied = PrivacyKit.builder(best.applyTo(base)).build()) {
                ProtectionResult positive = applied.protect("INFO 사번=EMP-777777 상태=SUCCESS");
                ProtectionResult negative = applied.protect("INFO 작업코드=EMP-777777 상태=SUCCESS");
                if (positive.completeness() != Completeness.COMPLETE || positive.blocked()
                        || !positive.residual().isEmpty() || !positive.warnings().isEmpty()
                        || !"INFO 사번=********** 상태=SUCCESS".equals(positive.text())
                        || !"INFO 작업코드=EMP-777777 상태=SUCCESS".equals(negative.text())
                        || negative.completeness() != Completeness.COMPLETE || negative.blocked()) {
                    throw new IllegalStateException("합성 샘플 보호 결과 검토 필요");
                }
                System.out.println("positive=OK, negative=OK");
            }
        }
    }
}
