import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.scan.*;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;

public class ScanExample {
    public static void main(String[] args) throws Exception {
        try (PrivacyKit kit = PrivacyKit.create()) {
            ScanOptions options = ScanOptions.defaults()
                .charset(StandardCharsets.UTF_8) // 입력 문자셋
                .recursive(true) // 하위 디렉터리 포함
                .pathPatterns(".*[.]txt", null); // API는 정규식 사용
            ScanResult result = FileScanner.scan(kit, Paths.get("input.txt"), options);
            System.out.println(result.scanned()); // 검사 파일 수
            System.out.println(result.count()); // 발견 건수
            System.out.println(result.completeness()); // 전체 검사 상태
            for (ScanResult.Entry entry : result.entries()) {
                System.out.println(entry.completeness()); // 파일별 상태
            }
        }
    }
}
