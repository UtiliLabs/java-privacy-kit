package io.javaprivacykit.internal.resource;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.UnsupportedEncodingException;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLDecoder;
import java.security.CodeSource;
import java.util.Locale;

/**
 * JPK 내장 리소스 로딩 경계(M32, CO-06). WAS 클래스 로더가 클래스와 리소스의 위임 방식을 다르게 적용하면
 * JPK 클래스는 한 JAR에서, 카탈로그·기본 설정·버전 리소스는 다른 JPK JAR에서 읽혀 버전이 섞일 수 있다.
 * 이 클래스는 리소스가 클래스를 정의한 코드 소스(JAR·디렉터리)에서 왔는지 확인하고, 다르면 자기 코드 소스에서
 * 직접 읽는다. 직접 읽을 수 없으면 섞인 리소스를 쓰지 않고 명시적으로 실패한다(안전 실패).
 * 코드 소스를 확인할 수 없는 로더는 경계를 판정할 수 없으므로 기존 위임 결과를 사용한다(UNKNOWN).
 * 클래스·리소스 출력 디렉터리가 분리된 개발 배치(Gradle·IDE, 둘 다 JAR가 아닌 디렉터리)도 같은 빌드인지 판정할 수 없으므로
 * 위임된 디렉터리 리소스를 사용한다(UNKNOWN). JAR가 끼어 있으면 이 예외를 적용하지 않는다.
 */
public final class OwnResources {

    /** 경계 판정 결과(진단용) */
    public enum Boundary {
        /** 리소스가 클래스와 같은 코드 소스에서 반환됨 */
        SAME_SOURCE,
        /** 위임 결과가 다른 코드 소스를 가리켜 자기 코드 소스에서 직접 읽음 */
        MIXED_DELEGATION,
        /** 코드 소스 또는 리소스 위치를 확인할 수 없음 */
        UNKNOWN
    }

    private OwnResources() {
    }

    /**
     * 클래스를 정의한 코드 소스의 리소스를 연다.
     *
     * @param anchor 리소스를 소유한 JPK 클래스
     * @param resource 리소스 이름. '/'로 시작하지 않으면 {@link Class#getResource(String)}처럼 anchor 패키지 기준이다.
     * @return 입력 스트림. 리소스가 없으면 null
     * @throws PrivacyKitException 위임 결과가 다른 JAR를 가리키고 자기 코드 소스에서도 읽을 수 없는 경우(INTERNAL)
     */
    public static InputStream open(Class<?> anchor, String resource) {
        String name = absolute(anchor, resource);
        URL found = anchor.getResource(name);
        String own = origin(anchor);
        if (found == null || own == null || same(found.toExternalForm(), own, name)) {
            // 같은 코드 소스이거나 경계를 판정할 수 없는 경우: 기존 로더 위임 결과를 그대로 쓴다.
            return anchor.getResourceAsStream(name);
        }
        URL direct = direct(own, name);
        if (direct != null) {
            try {
                URLConnection connection = direct.openConnection();
                // JAR 파일 캐시를 쓰지 않아 WAS 재배포 시 파일 잠금을 남기지 않는다.
                connection.setUseCaches(false);
                return connection.getInputStream();
            } catch (FileNotFoundException missing) {
                // 클래스·리소스 출력 디렉터리가 분리된 개발 배치(Gradle·IDE): 디렉터리 코드 소스에 없는 리소스를 위임 결과의
                // 일반 디렉터리 파일에서 읽는다. 다른 JAR의 리소스로는 대체하지 않는다(JAR 혼용 방어 유지, M32).
                if (separatedDirectories(own, found)) {
                    return anchor.getResourceAsStream(name);
                }
                return null; // 자기 JAR에 없는 리소스: 다른 JAR의 리소스로 대체하지 않는다.
            } catch (IOException | RuntimeException e) {
                // 아래 명시 실패로 처리한다.
            }
        }
        throw new PrivacyKitException(ErrorCode.INTERNAL, "JPK resource " + name + " resolves to a different JAR than"
                + " the JPK classes (mixed class/resource delegation); load JPK classes and resources from the same JAR");
    }

    /** @return 진단용 경계 판정(리소스를 읽지 않음) */
    public static Boundary boundary(Class<?> anchor, String resource) {
        String name = absolute(anchor, resource);
        URL found;
        try {
            found = anchor.getResource(name);
        } catch (RuntimeException e) {
            return Boundary.UNKNOWN;
        }
        String own = origin(anchor);
        if (found == null || own == null) {
            return Boundary.UNKNOWN;
        }
        if (same(found.toExternalForm(), own, name)) {
            return Boundary.SAME_SOURCE;
        }
        // 분리된 클래스·리소스 디렉터리(개발 배치)는 같은 빌드인지 판정할 수 없으므로 혼용으로 단정하지 않는다.
        return separatedDirectories(own, found) && direct(own, name) != null && !exists(direct(own, name))
                ? Boundary.UNKNOWN : Boundary.MIXED_DELEGATION;
    }

    /** 코드 소스와 위임 결과가 모두 JAR가 아닌 일반 디렉터리(file:)인지. JAR가 하나라도 끼면 false다. */
    private static boolean separatedDirectories(String own, URL found) {
        return own.startsWith("file:") && own.endsWith("/") && "file".equals(found.getProtocol());
    }

    /** 디렉터리 코드 소스 안의 리소스 파일 존재 여부(읽지 않음) */
    private static boolean exists(URL url) {
        try {
            return "file".equals(url.getProtocol()) && new java.io.File(url.toURI()).isFile();
        } catch (java.net.URISyntaxException | RuntimeException e) {
            return false;
        }
    }

    /** 상대 이름을 anchor 패키지 기준 절대 이름('/'로 시작)으로 바꾼다. 코드 소스 경계 비교는 절대 이름으로 한다. */
    private static String absolute(Class<?> anchor, String name) {
        if (name.startsWith("/")) {
            return name;
        }
        String type = anchor.getName();
        int dot = type.lastIndexOf('.');
        return dot < 0 ? "/" + name : "/" + type.substring(0, dot).replace('.', '/') + "/" + name;
    }

    /** 클래스를 정의한 코드 소스 위치. 보안 관리자 제한·로더 미제공이면 null이다. */
    private static String origin(Class<?> anchor) {
        try {
            CodeSource source = anchor.getProtectionDomain().getCodeSource();
            URL location = source == null ? null : source.getLocation();
            return location == null ? null : location.toExternalForm();
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * 리소스 URL이 코드 소스 안의 같은 이름을 가리키는지. jar:·wsjar: 포장과 끝의 '!/'·'/'를 제거한 컨테이너를 비교하며
     * 퍼센트 인코딩 차이는 해석한 값으로 다시 비교한다(Spring Boot 중첩 JAR·Tomcat war: 등 포장 형식 공통).
     */
    static boolean same(String resource, String own, String name) {
        if (!resource.endsWith(name)) {
            return false;
        }
        String a = container(resource.substring(0, resource.length() - name.length()));
        String b = container(own);
        if (a.equals(b)) {
            return true;
        }
        String x = decode(a);
        String y = decode(b);
        return x.equals(y) || windows() && x.equalsIgnoreCase(y);
    }

    private static String container(String s) {
        String out = s;
        while (out.endsWith("/") || out.endsWith("!")) {
            out = out.substring(0, out.length() - 1);
        }
        for (String wrapper : new String[] {"jar:", "wsjar:"}) {
            if (out.startsWith(wrapper)) {
                out = out.substring(wrapper.length());
            }
        }
        return out;
    }

    private static String decode(String s) {
        try {
            return URLDecoder.decode(s.replace("+", "%2B"), "UTF-8");
        } catch (UnsupportedEncodingException | RuntimeException e) {
            return s;
        }
    }

    /** Windows 파일 경로는 대소문자를 구분하지 않으므로 해석한 경로 비교에서만 대소문자를 무시한다. */
    private static boolean windows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    /** 자기 코드 소스의 리소스 URL. 표준 file: JAR·디렉터리와 이미 포장된 jar: 위치만 만들고 그 밖은 null이다. */
    private static URL direct(String own, String name) {
        try {
            String base = container(own);
            if (own.startsWith("file:") && own.endsWith("/")) {
                return new URL(new URL(own), name.substring(1)); // 디렉터리 코드 소스(개발·풀린 배포)
            }
            if (own.startsWith("file:") || own.startsWith("jar:")) {
                return new URL("jar:" + base + "!" + name);
            }
        } catch (IOException | RuntimeException e) {
            return null;
        }
        return null;
    }
}
