// 업무 범위별 정책으로 보호하고, 같은 업무 범위 기준으로 잔존 여부를 검사하는 예제입니다.
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.VerifyResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.PolicyScope;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.policy.ScopeContext;
import io.javaprivacykit.protection.ProtectOptions;

import java.util.Collections;

public class ScopeVerifyExample {
    public static void main(String[] args) {
        // 합성 로그: 실제 고객 데이터를 예제에 사용하지 않습니다.
        String input = "phone=010-0000-1234";
        // 결제 업무(PAY)에서는 휴대전화번호를 전체 가림(REDACT)으로 보호합니다.
        Policy payPolicy = Policy.builder().action(PrivacyType.PHONE_MOBILE, ProtectionAction.REDACT).build();
        // 호출자가 businessCode=PAY를 전달할 때만 이 정책을 선택합니다.
        PolicyScope pay = new PolicyScope("PAY", Collections.singletonMap("businessCode", "PAY"), payPolicy);
        try (PrivacyKit kit = PrivacyKit.builder().scope(pay).build()) {
            // 업무 범위는 입력 내용이 아니라 신뢰된 호출자 코드가 정합니다.
            ProtectOptions payOptions = kit.defaultOptions()
                    .context(ScopeContext.builder().businessCode("PAY").build());
            // 기본 정책 결과(부분 가림)와 PAY 업무 결과(전체 가림)를 만듭니다.
            ProtectionResult general = kit.protect(input);
            ProtectionResult payResult = kit.protect(input, payOptions);
            // 보호와 같은 옵션으로 검사해야 같은 업무 기준이 적용됩니다.
            VerifyResult payCheck = kit.verify(payResult.text(), payOptions);
            // 기본 정책으로 부분 가림한 값은 PAY 기준에서는 보호가 부족합니다.
            VerifyResult weakCheck = kit.verify(general.text(), payOptions);
            // 합성 데이터 실습에서만 결과를 표시합니다.
            System.out.println(payResult.text());
            // 검사 통과 여부와 보호·검사에 쓴 정책 revision 일치 여부
            System.out.println(payCheck.ok() + " " + (payCheck.policyRevision() == payResult.policyRevision()));
            // 미보호 판정과 그 보호 상태
            System.out.println(weakCheck.ok() + " " + weakCheck.unprotected().get(0).state());
        }
    }
}
