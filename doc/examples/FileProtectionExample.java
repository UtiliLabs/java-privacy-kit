import io.javaprivacykit.PrivacyKit; // 독립 Java API
import io.javaprivacykit.io.FileProtection; // 파일 및 디렉터리 보호
import io.javaprivacykit.protection.InputFormat; // 입력 형식
import java.nio.file.Files; // 실습 파일 생성
import java.nio.file.Path; // 경로 타입
import java.nio.charset.StandardCharsets; // UTF-8 지정

public class FileProtectionExample {
    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("jpk-demo-"); // 충돌 없는 실습 경로
        Path input = Files.createDirectories(work.resolve("input")); // 원본 폴더
        Path output = work.resolve("protected"); // 별도의 출력 폴더
        Files.write(input.resolve("a.log"), "phone=010-0000-1234\n".getBytes(StandardCharsets.UTF_8)); // 합성 로그
        try (PrivacyKit kit = PrivacyKit.create()) { // 기본 API 엔진
            FileProtection.Options options = FileProtection.Options.defaults()
                .charset(StandardCharsets.UTF_8) // 입력 UTF-8
                .outputCharset(StandardCharsets.UTF_8) // 출력 UTF-8
                .format(InputFormat.TEXT) // 일반 로그 명시
                .recursive(true) // 하위 폴더 포함
                .pathPatterns(".*[.]log", null) // API 정규식 필터
                .overwrite(false) // 기존 출력 덮어쓰기 금지
                .progress(e -> System.out.println(e.status())); // 파일별 상태만 출력
            FileProtection.Result preview = FileProtection.protect(kit, input, output, options.dryRun(true)); // 쓰지 않는 시험
            System.out.println("previewWritten=" + preview.written()); // 기대: 0
            FileProtection.Result result = FileProtection.protect(kit, input, output, options); // 실제 보호
            System.out.println("written=" + result.written()); // 기대: 1
            System.out.println(result.completeness()); // 기대: COMPLETE
            if (result.written() == 1) { // 성공적으로 쓴 경우만 읽기
                System.out.println(new String(Files.readAllBytes(output.resolve("a.log")), StandardCharsets.UTF_8)); // 보호된 합성 로그
            }
        }
        System.out.println("demoDir=" + work); // 확인 후 실습 폴더를 삭제할 수 있음
    }
}
