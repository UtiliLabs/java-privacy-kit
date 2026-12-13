package io.javaprivacykit.internal.i18n;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.util.Collections;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;

/**
 * 한국어·영어 메시지(BASE-07). 내부 구현이며 공개 API가 아니다.
 * 리소스는 UTF-8 properties이며 Java 8에서도 UTF-8 Reader로 읽는다(Java 8 ResourceBundle 기본은 ISO-8859-1).
 * 메시지 형식은 {@link MessageFormat}이므로 작은따옴표는 두 번('') 써야 한다.
 */
public final class Messages {

    /** 지원 언어: 기본 ko */
    public static final String KO = "ko";
    /** 영어 */
    public static final String EN = "en";

    private final String lang;
    private final Properties props;

    private Messages(String lang, Properties props) {
        this.lang = lang;
        this.props = props;
    }

    /**
     * 언어별 메시지를 읽는다.
     *
     * @param lang "ko" 또는 "en"(그 밖의 값은 호출자가 먼저 검증)
     * @return 메시지
     * @throws IllegalArgumentException 지원하지 않는 언어
     * @throws IllegalStateException 리소스 누락·손상
     */
    public static Messages of(String lang) {
        if (!KO.equals(lang) && !EN.equals(lang)) {
            throw new IllegalArgumentException("unsupported language");
        }
        return new Messages(lang, load(lang));
    }

    /** 언어별 리소스를 UTF-8로 읽는다. */
    static Properties load(String lang) {
        String name = "messages_" + lang + ".properties";
        // 메시지 리소스도 클래스와 같은 JAR에서만 읽는다(M32 로딩 경계).
        InputStream in = io.javaprivacykit.internal.resource.OwnResources.open(Messages.class, "/io/javaprivacykit/internal/i18n/" + name);
        if (in == null) {
            throw new IllegalStateException("message resource missing: " + name);
        }
        Properties p = new Properties();
        try (Reader r = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            p.load(r);
        } catch (IOException e) {
            throw new IllegalStateException("message resource unreadable: " + name);
        }
        return p;
    }

    /** @return 언어 코드 */
    public String lang() {
        return lang;
    }

    /**
     * 메시지를 만든다. 키가 없으면 "[키]"를 돌려 누락을 드러낸다(테스트에서 ko/en 키 일치를 강제).
     *
     * @param key  메시지 키
     * @param args 자리표시자 값(원문 개인정보를 넣지 않는다)
     * @return 메시지
     */
    public String get(String key, Object... args) {
        String pattern = props.getProperty(key);
        if (pattern == null) {
            return "[" + key + "]";
        }
        if (args == null || args.length == 0) {
            // 인자가 없어도 MessageFormat 규칙('' → ')을 일관되게 적용한다.
            return new MessageFormat(pattern, locale()).format(new Object[0]);
        }
        return new MessageFormat(pattern, locale()).format(args);
    }

    /** @return 정렬된 메시지 키 집합(테스트·검증용) */
    public Set<String> keys() {
        return Collections.unmodifiableSet(new TreeSet<String>(props.stringPropertyNames()));
    }

    private Locale locale() {
        return KO.equals(lang) ? Locale.KOREAN : Locale.ENGLISH;
    }
}
