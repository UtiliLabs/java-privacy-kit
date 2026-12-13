import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.simulation.SyntheticData;
import java.nio.file.Paths;
import java.util.List;

/** 합성 데이터만 사용하는 표준 정규식 설정·생성 예제. */
public class RegexSyntheticExample {
    public static void main(String[] args) {
        List<String> samples = SyntheticData.seed(99).regex("M-\\d{8}", 3, 10, SyntheticData.Kind.VALID);
        try (PrivacyKit kit = PrivacyKit.fromYaml(Paths.get("regex-configuration.yml"))) {
            System.out.println(kit.mask(PrivacyType.PHONE_MOBILE, "010-1234-5678"));
            System.out.println(kit.mask(PrivacyType.PHONE_MOBILE, "01012345678"));
            for (String sample : samples) {
                System.out.println(sample + " -> " + kit.protect("member " + sample + " ready").text());
            }
        }
    }
}
