package io.javaprivacykit.internal.text;

/**
 * 진단에 되돌려 보여 줄 사용자 입력 토큰의 표시 규칙(FQA-25). 식별자 형태만 그대로 보이고 비밀값일 수 있는 토큰은 자리표시로 바꾼다.
 * 인스턴스·정책과 무관한 순수 문자열 판정이므로 설정 문서 검증(ConfigTree)과 CLI 오류 표시가 함께 쓰는 하위 계층에 둔다(M90).
 */
public final class SafeTokens {
    private SafeTokens() { }

    /** 검증되지 않은 입력 토큰 대신 표시하는 자리표시(원문·길이를 드러내지 않음) */
    public static final String HIDDEN = "(...)";
    /** 소문자 이름(선택적 "-"/"--" 접두): 명령·옵션·하위 명령 형태. 숫자는 허용하지 않는다. */
    private static final java.util.regex.Pattern LOWER_NAME = java.util.regex.Pattern.compile("-{0,2}[a-z]+([-_.][a-z]+)*");
    /** 대문자 ID: 유형·프리셋·모드 ID 형태 */
    private static final java.util.regex.Pattern UPPER_ID = java.util.regex.Pattern.compile("[A-Z][A-Z0-9_]{1,63}");
    /** 영문자만의 camelCase: 설정 키 형태 */
    private static final java.util.regex.Pattern CAMEL = java.util.regex.Pattern.compile("[a-z]+([A-Z][a-z]*)*");

    /**
     * 오류 진단에 되돌려 보여 줄 사용자 입력 토큰(미등록 설정 키·옵션·명령·유형 ID, FQA-25). 식별자 형태(소문자 이름, 대문자 ID,
     * 영문자 camelCase, 40자 이하·ID 64자 이하)만 그대로 보이고, 숫자와 대소문자가 섞였거나 기호·제어 문자·공백이 있는 토큰은
     * 비밀값일 수 있으므로 {@link #HIDDEN}으로 바꾼다. 오류 위치(행·열)와 알려진 이름 제안은 호출자가 따로 제공한다.
     *
     * @param raw 사용자 입력 토큰(null 허용)
     * @return 표시 가능한 토큰 또는 {@link #HIDDEN}
     */
    public static String token(String raw) {
        if (raw == null || raw.isEmpty()) {
            return HIDDEN;
        }
        if (raw.length() <= 40 && (LOWER_NAME.matcher(raw).matches() || CAMEL.matcher(raw).matches())) {
            return raw;
        }
        if (UPPER_ID.matcher(raw).matches()) {
            return raw;
        }
        // 점으로 나뉜 설정 경로·규칙 ID(policy.formats.EMAIL, VEHICLE_PLATE.general): 모든 구간이 식별자 형태여야 한다.
        if (raw.length() <= 128 && raw.indexOf('.') > 0 && !raw.endsWith(".")) {
            for (String part : raw.split("\\.", -1)) {
                if (part.length() > 64 || !(LOWER_NAME.matcher(part).matches() && !part.startsWith("-")
                        || CAMEL.matcher(part).matches() || UPPER_ID.matcher(part).matches())) {
                    return HIDDEN;
                }
            }
            return raw;
        }
        return HIDDEN;
    }
}
