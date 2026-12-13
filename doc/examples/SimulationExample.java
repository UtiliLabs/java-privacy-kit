import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.Policy;

public class SimulationExample {
    public static void main(String[] args) throws Exception {
        try (PrivacyKit kit = PrivacyKit.create()) {
            Policy candidate = Policy.of(Policy.Preset.STRICT); // 후보 정책
            SimulationResult result = kit.simulate("phone=010-1234-5678", candidate);
            System.out.println(result.detection().count()); // 탐지 건수
            System.out.println(result.current().completeness()); // 현재 검사 상태
            System.out.println(result.candidate().completeness()); // 후보 검사 상태
            System.out.println(result.changes().size()); // 변경 항목 수
            System.out.println(result.conflicts()); // 정책 충돌 확인
            System.out.println(result.nondeterministic()); // 비결정적 결과 여부
        }
    }
}
