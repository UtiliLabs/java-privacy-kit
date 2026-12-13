import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.protection.ProtectOptions;
import java.nio.file.Paths;

/** 독립 API 설정의 계층별 우선순위와 규칙 ID 병합을 확인하는 합성 실습. */
public class YamlOverrideExample {
    private static final String INPUT = "phone=010-0000-1234 ref=QX-2468 job=ABC123 status=OK";

    public static void main(String[] args) {
        // 1. 내장 API 기본값 + 공통 업무 YAML + 환경별 YAML (뒤 파일 우선)
        JpkConfig base = JpkConfig.load(Paths.get("override-base.yml"));
        JpkConfig env = base.withFiles(Paths.get("override-environment.yml"));
        // 2. 필요한 정책만 호출별로 다르게 사용할 새 설정 객체
        JpkConfig oneCall = env.override("policy:\n  formats:\n    PHONE_MOBILE: 'ALL;CHAR:@'\n");
        try (PrivacyKit common = PrivacyKit.builder(base).build();
             PrivacyKit custom = PrivacyKit.builder(env).build()) {
            check("base", common.protect(INPUT), "phone=***-****-**** ref=******* job=****** status=OK");
            check("environment", custom.protect(INPUT), "phone=###-####-#### ref=####### job=ABC123 status=OK");
            check("one-call", custom.protect(INPUT, ProtectOptions.defaults().policy(oneCall.policy())),
                    "phone=@@@-@@@@-@@@@ ref=####### job=ABC123 status=OK");
            check("environment-again", custom.protect(INPUT), "phone=###-####-#### ref=####### job=ABC123 status=OK");
        }
        // 3. 민감한 값 대신 변경 경로와 설정 출처만 확인합니다.
        System.out.println("changed=" + env.changedPaths(base));
        System.out.println("origin=" + env.origin("policy.formats.PHONE_MOBILE"));
    }

    private static void check(String stage, ProtectionResult r, String expected) {
        if (r.blocked() || r.completeness() != Completeness.COMPLETE || !r.residual().isEmpty()
                || !r.warnings().isEmpty() || !expected.equals(r.text())) {
            throw new IllegalStateException("Unexpected synthetic protection result: " + stage);
        }
        System.out.println(stage + ": " + r.text()); // 합성 데이터 전용
    }
}
