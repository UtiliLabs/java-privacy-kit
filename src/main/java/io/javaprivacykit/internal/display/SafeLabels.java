package io.javaprivacykit.internal.display;

import io.javaprivacykit.Jpk;
import io.javaprivacykit.PrivacyKit;

/**
 * 상위 계층(파일 보호·검사·통합 점검·CLI) 결과 표시 이름 보호. 공개 인스턴스 정책을 쓰므로 루트 패키지 위 계층에 둔다(M90).
 * 결과·진단 메타데이터(검사 상대 경로·JDBC 컬럼명·헤더 이름·파일 결과 문자열)의 안전한 표시 이름(API-03/12).
 * 호출자 인스턴스의 정책으로 먼저 보호하고, 업무 탐지 스위치(자동 탐지 OFF 등)와 무관하게 내장 기본 정책으로 한 번 더 보호한다.
 * 제어 문자는 '?'로 바꾸고 지나치게 긴 이름은 생략 표식으로 대체한다. 실제 파일 접근 경로·원본 파일명은 바꾸지 않는다.
 */
public final class SafeLabels {
    private SafeLabels() { }
    /** 표시 이름 최대 길이 */
    private static final int MAX = 1024;

    /** kit 정책과 내장 기본 정책을 모두 적용한 안전 표시 이름 */
    public static String name(PrivacyKit kit, String raw) {
        if (raw == null) return null;
        String clean = raw.length() > MAX ? "." : raw.replaceAll("[\\p{Cntrl}]", "?");
        String once = kit == null ? clean : kit.mask(clean);
        return Jpk.mask(once);
    }

    /** 내장 기본 정책만 적용한 안전 표시 이름(호출자 인스턴스가 없는 결과 문자열 표시용) */
    public static String name(String raw) {
        return name(null, raw);
    }
}
