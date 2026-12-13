import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;

public class SafeProtectionExample {
    public static void main(String[] args) {
        // 합성 로그: 실제 고객 데이터를 예제에 사용하지 않습니다.
        String input = "phone=010-0000-1234; email=sample@example.invalid";
        // 동일 설정의 인스턴스를 업무 호출에 재사용합니다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            // 보호된 텍스트뿐 아니라 차단 및 검사 상태를 받습니다.
            ProtectionResult result = kit.protect(input);
            // 빈 입력을 제외한 미완료 검사, 차단, 잔존 탐지, 경고는 검토합니다.
            if (result.blocked() || (result.completeness() != Completeness.COMPLETE
                    && result.completeness() != Completeness.EMPTY)
                    || !result.residual().isEmpty() || !result.warnings().isEmpty()) {
                // 실패한 원문이나 결과를 로그에 출력하지 않습니다.
                throw new IllegalStateException("보호 결과 검토 필요: " + result.completeness());
            }
            // 합성 데이터 실습에서만 결과를 표시합니다.
            System.out.println(result.text());
            System.out.println("changed=" + result.changedCount());
        }
    }
}
