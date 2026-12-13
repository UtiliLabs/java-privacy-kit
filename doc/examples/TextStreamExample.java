import io.javaprivacykit.PrivacyKit; // 독립 API
import io.javaprivacykit.io.StreamProtection; // 텍스트 스트림 보호
import java.io.StringReader; // 합성 입력 Reader
import java.io.StringWriter; // 결과 확인 Writer

public class TextStreamExample {
    public static void main(String[] args) throws Exception {
        try (PrivacyKit kit = PrivacyKit.create(); // 기본 보호 엔진
             StringReader input = new StringReader("phone=010-0000-1234\n"); // 합성 로그
             StringWriter output = new StringWriter()) { // 실습용 결과 스트림
            StreamProtection.Result result = StreamProtection.protect(kit, input, output, null); // 인스턴스 기본 옵션 사용
            System.out.println(result.completeness()); // 기대: COMPLETE
            System.out.println(result.findings()); // 기대: 1
            System.out.println(output.toString()); // 보호된 합성 로그 확인
        } // 호출자가 스트림과 엔진을 닫음
    }
}
