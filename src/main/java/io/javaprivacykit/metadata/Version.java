package io.javaprivacykit.metadata;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.Properties;

/**
 * 제품·설정 schema·카탈로그 버전(ARCH-02: 버전 분리, CLI {@code version}).
 */
public final class Version {

    /** 1회 지연 로딩: 리소스 누락·손상은 클래스 초기화 오류가 아니라 매 호출 같은 INTERNAL 제품 예외다. */
    private static final io.javaprivacykit.internal.resource.LoadOnce<Version> CURRENT = new io.javaprivacykit.internal.resource.LoadOnce<Version>(
            Version::load, io.javaprivacykit.exception.ErrorCode.INTERNAL);

    private final String product;
    private final String schema;
    private final String catalog;

    private Version(String product, String schema, String catalog) {
        this.product = product;
        this.schema = schema;
        this.catalog = catalog;
    }

    /**
     * 현재 JAR의 버전 정보를 돌려준다.
     *
     * @return 버전 정보
     * @throws PrivacyKitException 버전 리소스가 없거나 손상된 경우
     */
    public static Version current() {
        return CURRENT.get();
    }

    private static Version load() {
        Properties p = new Properties();
        // 다른 JPK JAR의 버전 정보를 표시하지 않도록 같은 JAR의 리소스만 읽는다(M32 로딩 경계).
        InputStream in = io.javaprivacykit.internal.resource.OwnResources.open(Version.class, "/io/javaprivacykit/version.properties");
        if (in == null) {
            throw new PrivacyKitException(ErrorCode.INTERNAL, "version resource missing");
        }
        // Java 8의 Properties.load(InputStream)은 ISO-8859-1이므로 UTF-8 Reader로 읽는다.
        try (Reader r = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            p.load(r);
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.INTERNAL, "version resource unreadable");
        }
        String product = p.getProperty("product.version");
        String schema = p.getProperty("schema.version");
        String catalog = p.getProperty("catalog.version");
        if (product == null || schema == null || catalog == null || product.contains("${")) {
            // 빌드 치환이 안 된 리소스로 실행되면 잘못된 버전을 표시하지 않고 실패한다.
            throw new PrivacyKitException(ErrorCode.INTERNAL, "version resource incomplete");
        }
        return new Version(product, schema, catalog);
    }

    /**
     * 제품 버전을 돌려준다.
     *
     * @return 제품 버전
     */
    public String product() {
        return product;
    }

    /**
     * 설정 schema 버전을 돌려준다.
     *
     * @return 설정 schema 버전
     */
    public String schema() {
        return schema;
    }

    /**
     * 내장 카탈로그 버전을 돌려준다.
     *
     * @return 내장 카탈로그 버전
     */
    public String catalog() {
        return catalog;
    }

    @Override
    public String toString() {
        return "java-privacy-kit " + product + " (schema " + schema + ", catalog " + catalog + ")";
    }
}
