import io.javaprivacykit.Jpk;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;

public class Example {
    public static void main(String[] args) {
        // 전체 문자열 자동 탐지 및 마스킹
        System.out.println(Jpk.mask("phone=010-1234-5678"));
        // 독립 인스턴스 생성 및 자동 자원 정리
        try (PrivacyKit kit = PrivacyKit.create()) {
            // 데이터 유형을 이미 알고 있을 때 직접 지정
            System.out.println(kit.mask(PrivacyType.PHONE_MOBILE,
                    "010-1234-5678", "ALL"));
        }
    }
}
