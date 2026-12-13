import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import java.util.Arrays;
import java.util.List;

/** 독립 배치의 순서와 상태 조회를 확인한다. */
public class BatchStatusExample {
    public static void main(String[] args) {
        try (PrivacyKit kit = PrivacyKit.create()) {
            List<ProtectionResult> results = kit.protectBatch(Arrays.asList("phone=010-0000-1234", "status=READY"));
            if (!"phone=010-****-1234".equals(results.get(0).text()) || !"status=READY".equals(results.get(1).text())) throw new AssertionError("batch");
            if (!kit.status().automaticDetection() || kit.detectBatch(Arrays.asList("phone=010-0000-1234", "status=READY")).get(0).count()!=1) throw new AssertionError("status");
            for (ProtectionResult r : results) System.out.println(r.text());
            System.out.println(kit.status().automaticDetection());
        }
    }
}
