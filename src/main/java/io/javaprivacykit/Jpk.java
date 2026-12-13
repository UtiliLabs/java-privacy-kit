package io.javaprivacykit;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.ProtectionState;
import io.javaprivacykit.detection.DetectOptions;
import io.javaprivacykit.metadata.Version;
import io.javaprivacykit.protection.ProtectOptions;

/**
 * 한 줄 간편 API(정적 파사드, UX-01). 초기화나 설정 객체 없이 자주 쓰는 업무 기능을 바로 호출한다.
 *
 * <pre>{@code
 * String safe = Jpk.mask(text);                                  // 탐지한 개인정보를 유형별 기본 방식으로 마스킹
 * ProtectionResult r = Jpk.protect(text);                         // 정책 액션 전체 적용(결과·근거 포함)
 * String phone = Jpk.mask(PrivacyType.PHONE_MOBILE, "010-0000-1234"); // typed 마스킹
 * }</pre>
 *
 * <p>내부적으로 기본 설정 {@link PrivacyKit} 하나를 처음 호출할 때 만들어 재사용한다. 이 인스턴스는 불변·스레드 안전이며
 * 외부에 노출하지 않으므로 닫거나 전역 설정을 바꿀 수 없다. 별도 탐지·보호 엔진을 두지 않고 그대로 위임한다.
 * 호출별 옵션은 해당 호출에만 적용된다. YAML·Builder·사용자 규칙·키가 필요한 경우에는 {@link PrivacyKit#builder()}로
 * 인스턴스를 만들어 재사용한다. 관리형 설정을 자동으로 찾거나 읽지 않으며 관리자 인증이 필요 없다.</p>
 */
public final class Jpk {

    /** 지연 생성한 공유 기본 인스턴스(생성 실패 시 다음 호출에서 다시 시도) */
    private static volatile PrivacyKit shared;

    private Jpk() {
    }

    /** 공유 기본 인스턴스(이중 검사 잠금, 생성 비용은 최초 1회) */
    private static PrivacyKit kit() {
        PrivacyKit k = shared;
        if (k == null) {
            synchronized (Jpk.class) {
                k = shared;
                if (k == null) {
                    k = PrivacyKit.create();
                    shared = k;
                }
            }
        }
        return k;
    }

    /**
     * 텍스트의 개인정보·비밀정보를 유형별 기본 방식으로 마스킹한다({@link PrivacyKit#mask(CharSequence)}).
     *
     * @param text 입력(null이면 빈 문자열)
     * @return 마스킹된 텍스트
     */
    public static String mask(CharSequence text) {
        return kit().mask(text);
    }

    /**
     * 호출별 옵션으로 마스킹한다(예: 프리셋 {@code ProtectOptions.defaults().policy(Policy.of(Preset.STRICT))}).
     * 유형 지정 가림 {@link #mask(PrivacyType, CharSequence)}와 null 인자 overload가 모호하지 않도록 별도 이름을 쓴다(API-08, M91).
     *
     * @param text    입력
     * @param options 옵션(이 호출에만 적용)
     * @return 마스킹된 텍스트
     */
    public static String maskText(CharSequence text, ProtectOptions options) {
        return kit().maskText(text, options);
    }

    /**
     * 지정 유형 값을 정책 포맷으로 마스킹한다({@link PrivacyKit#mask(PrivacyType, CharSequence)}).
     *
     * @param type  유형
     * @param value 값
     * @return 마스킹된 값
     */
    public static String mask(PrivacyType type, CharSequence value) {
        return kit().mask(type, value);
    }

    /**
     * 지정 유형 값을 포맷 표현식으로 마스킹한다(예: {@code "KEEP_LAST:4"}, {@link PrivacyKit#mask(PrivacyType, CharSequence, String)}).
     * 원문이 남는 결과는 완전 제거 표기가 되고, 탐지 전용 포맷(DETECT_ONLY)은 값을 그대로 돌려준다.
     *
     * @param type   유형
     * @param value  값
     * @param format 포맷 표현식(PROT-04)
     * @return 마스킹된 값
     * @throws io.javaprivacykit.exception.PrivacyKitException 인자가 null일 때(INVALID_ARGUMENT), 포맷이 잘못되었거나 유형에 허용되지 않을 때(INVALID_CONFIG)
     */
    public static String mask(PrivacyType type, CharSequence value, String format) {
        return kit().mask(type, value, format);
    }

    /**
     * 정책 액션 전체를 적용해 보호한다({@link PrivacyKit#protect(CharSequence)}). 키가 필요한 HMAC·ENCRYPT는 기본
     * 인스턴스에 키가 없으므로 안전하게 REDACT된다.
     *
     * @param text 입력
     * @return 보호 결과
     */
    public static ProtectionResult protect(CharSequence text) {
        return kit().protect(text);
    }

    /**
     * 호출별 옵션으로 보호한다.
     *
     * @param text    입력
     * @param options 옵션(이 호출에만 적용)
     * @return 보호 결과
     */
    public static ProtectionResult protect(CharSequence text, ProtectOptions options) {
        return kit().protect(text, options);
    }

    /**
     * 탐지만 수행한다(값 변경 없음, 결과에 원문 없음).
     *
     * @param text 입력
     * @return 탐지 결과
     */
    public static DetectionResult detect(CharSequence text) {
        return kit().detect(text);
    }

    /**
     * 호출별 옵션으로 탐지한다.
     *
     * @param text    입력
     * @param options 옵션(이 호출에만 적용)
     * @return 탐지 결과
     */
    public static DetectionResult detect(CharSequence text, DetectOptions options) {
        return kit().detect(text, options);
    }

    /**
     * 값이 유형 형식에 맞는지 검사한다(체크섬 통과는 실재 증명이 아님).
     *
     * @param type  유형
     * @param value 값
     * @return 결과
     */
    public static ValidationResult validate(PrivacyType type, CharSequence value) {
        return kit().validate(type, value);
    }

    /**
     * 값의 보호 상태를 외형으로 분류한다(실제 암호화 판정 아님).
     *
     * @param value 값
     * @return 보호 상태
     */
    public static ProtectionState classify(CharSequence value) {
        return kit().classify(value);
    }

    /**
     * 기본 정책으로 입력에 보호되지 않은 개인정보·비밀정보가 남았는지 독립 검사한다. {@link #protect(CharSequence)}와 같은 정책을 쓴다.
     *
     * @param text 검사할 입력(보호 결과 등)
     * @return 검사 결과(ok=false면 잔존 항목 포함)
     */
    public static VerifyResult verify(CharSequence text) {
        return kit().verify(text);
    }

    /**
     * 호출별 옵션(업무 범위·호출 정책·모드·마스킹 전용)으로 잔존 여부를 검사한다. 같은 옵션의
     * {@link #protect(CharSequence, ProtectOptions)}와 같은 정책 해석을 쓴다.
     *
     * @param text    검사할 입력(보호 결과 등)
     * @param options 옵션(이 호출에만 적용, null이면 기본)
     * @return 검사 결과(ok=false면 잔존 항목 포함)
     */
    public static VerifyResult verify(CharSequence text, ProtectOptions options) {
        return kit().verify(text, options);
    }

    /**
     * 독립형 YAML 설정으로 새 인스턴스를 만든다(생성 시 한 번 읽음, 공유 기본 인스턴스와 무관). 호출자가 재사용·close한다.
     *
     * @param files 설정 파일(여러 개면 뒤가 우선)
     * @return 인스턴스
     */
    public static PrivacyKit load(java.nio.file.Path... files) {
        return PrivacyKit.fromYaml(files);
    }

    /**
     * 실제 로딩된 JPK 버전(진단용, CO-06)을 돌려준다.
     *
     * @return 실제 로딩된 JPK 버전(진단용, CO-06)
     */
    public static Version version() {
        return Version.current();
    }
}
