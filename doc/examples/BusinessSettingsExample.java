import io.javaprivacykit.PrivacyKit; // 공통 보호 엔진
import io.javaprivacykit.ProtectionResult; // 처리 상태와 결과
import io.javaprivacykit.config.JpkConfig; // 불변 설정 스냅샷
import java.nio.file.Paths; // 외부 YAML 경로 지정

public class BusinessSettingsExample {
    public static void main(String[] args) {
        // 예제 YAML 세 개를 작업 디렉터리에 두고 읽습니다.
        JpkConfig config = JpkConfig.load(Paths.get("dictionary.yml"),
                Paths.get("layout.yml"), Paths.get("profile.yml"));
        // 이 설정 인스턴스에만 금융 프로파일을 선택합니다.
        JpkConfig selected = config.withProfile("DEMO_FINANCE");
        // 별도의 관리자 초기화 없이 독립 엔진을 생성합니다.
        try (PrivacyKit kit = PrivacyKit.builder(selected).build()) {
            // 사전의 업무 문맥과 후보를 함께 평가합니다.
            System.out.println(kit.protect("업무표식 Demo-Code").text());
            // 고정폭 레코드의 선택 결과와 보호 결과를 조회합니다.
            String record = "DEMOabcdefgh";
            String id = kit.selectLayout(record);
            ProtectionResult result = kit.protectRecord(record, id, null);
            System.out.println(id + ": " + result.text());
            // 상태와 길이 보존 여부를 확인합니다.
            System.out.println(result.completeness() + " width=" + (record.length() == result.text().length()));
            // 상속된 업무 정책과 유효 설정을 조회합니다.
            System.out.println(kit.policy().preset() + " contextAfter=" + selected.value("detection.contextAfter"));
        }
    }
}
