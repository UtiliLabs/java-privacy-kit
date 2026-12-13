import io.javaprivacykit.PrivacyKit; // 독립 엔진
import io.javaprivacykit.io.ObjectProtection; // 객체 어댑터
import io.javaprivacykit.protection.ProtectOptions; // 옵션
import java.util.Map; // 맵 형태 입력
import java.util.LinkedHashMap; // 입력 순서 유지
public class ObjectExample {
    public static void main(String[] args) {
        Map<String,Object> source = new LinkedHashMap<>(); // 원본 객체
        source.put("phone", "010-0000-1234"); // 합성 데이터
        try (PrivacyKit kit = PrivacyKit.create()) {
            ObjectProtection.Result result = ObjectProtection.protect(kit, source, ProtectOptions.defaults()); // 보호 복사본
            System.out.println(result.value()); // 보호 값
            System.out.println(source.get("phone").equals("010-0000-1234")); // 원본 불변 확인
        }
    }
}
