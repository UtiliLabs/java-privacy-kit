package io.javaprivacykit.classification;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.metadata.Version;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 내장 카탈로그 리소스(TSV) 로더. 공개 API가 아니다(패키지 전용).
 * 형식: UTF-8, TAB 구분, '#'로 시작하는 줄과 빈 줄은 무시. 컬럼 수·열거형 값·중복 id·근거 참조를 모두 검증한다.
 */
final class TypeCatalogLoader {

    private static final String TYPES = "/io/javaprivacykit/catalog/types.tsv";
    private static final String BASIS = "/io/javaprivacykit/catalog/legal-basis.tsv";
    private static final int TYPE_COLUMNS = 12;
    /** 빈 값을 허용하는 컬럼이 없는 표 */
    private static final int NONE = -1;
    private static final int BASIS_COLUMNS = 7;
    /** 비워 둘 수 있는 근거 컬럼(effectiveDate: 공식 원문에서 시행일을 확인하지 못한 경우, M24) */
    private static final int BASIS_EFFECTIVE = 5;

    // ISO 달력으로 윤년과 월별 실제 일수까지 확인한다.
    static void checkDate(String value, int line, String column) {
        try {
            if (value.length() == 10 && java.time.LocalDate.parse(value).getYear() > 0) return;
        } catch (java.time.format.DateTimeParseException invalid) {
            // 원문 대신 컬럼과 행 번호만 알린다.
        }
        throw broken(BASIS, line, "invalid " + column);
    }

    private TypeCatalogLoader() {
    }

    /** 내장 리소스를 읽어 카탈로그를 만든다. 손상 시 INTERNAL 예외로 즉시 실패한다. */
    static TypeCatalog loadBuiltIn() {
        List<LegalBasis> basis = new ArrayList<LegalBasis>();
        Set<String> basisIds = new HashSet<String>();
        for (Row r : read(BASIS, BASIS_COLUMNS, BASIS_EFFECTIVE)) {
            String id = r.cols[0];
            if (!basisIds.add(id)) {
                throw broken(BASIS, r.line, "duplicate basis id");
            }
            // 시행일은 yyyy-MM-dd, 미확인(빈 값) 또는 법정 근거 아님("-")만 허용한다.
            String effective = r.cols[BASIS_EFFECTIVE];
            if (!effective.isEmpty() && !"-".equals(effective)) checkDate(effective, r.line, "effectiveDate");
            if (!"-".equals(r.cols[4]) || "VERIFIED".equals(r.cols[6])) checkDate(r.cols[4], r.line, "checkedDate");
            basis.add(new LegalBasis(id, r.cols[1], r.cols[2], r.cols[3], r.cols[4], effective,
                    enumOf(VerificationStatus.class, r.cols[6], BASIS, r.line)));
        }
        java.util.Map<?, ?> formats = defaultFormats();
        List<TypeInfo> types = new ArrayList<TypeInfo>();
        Set<String> ids = new HashSet<String>();
        for (Row r : read(TYPES, TYPE_COLUMNS, NONE)) {
            String[] c = r.cols;
            if (!ids.add(c[0])) {
                throw broken(TYPES, r.line, "duplicate type id");
            }
            List<String> refs = Arrays.asList(c[9].split(","));
            for (String ref : refs) {
                if (!basisIds.contains(ref)) {
                    throw broken(TYPES, r.line, "unknown basis reference");
                }
            }
            PrivacyType type;
            try {
                type = PrivacyType.of(c[0]);
            } catch (PrivacyKitException e) {
                throw broken(TYPES, r.line, "invalid type id");
            }
            types.add(new TypeInfo(type,
                    enumOf(TypeGroup.class, c[1], TYPES, r.line),
                    enumOf(LegalCategory.class, c[2], TYPES, r.line),
                    enumOf(RiskLevel.class, c[3], TYPES, r.line),
                    bool(c[4], r.line), bool(c[5], r.line),
                    enumOf(DetectionMethod.class, c[6], TYPES, r.line),
                    format(formats, c[0]),
                    enumOf(SupportStatus.class, c[7], TYPES, r.line),
                    enumOf(SupportStatus.class, c[8], TYPES, r.line),
                    refs, c[10], c[11]));
        }
        if (!formats.keySet().equals(ids)) throw broken(TYPES, 0, "default YAML type coverage mismatch");
        return new TypeCatalog(Version.current().catalog(), types, basis);
    }

    /**
     * 카탈로그 초기화 중에는 JpkConfig/Policy를 생성하지 않고 원본 YAML의 포맷 맵만 읽는다.
     * 내장 기본 포맷의 단일 정본은 설정 리소스이므로 누락·손상은 JpkConfig와 같은 INVALID_CONFIG 계약으로 알린다(FQA-21).
     */
    private static java.util.Map<?, ?> defaultFormats() {
        String resource = "/io/javaprivacykit/config/api-default.yml";
        // 클래스와 같은 JAR의 리소스만 사용한다(M32 로딩 경계).
        try (InputStream in = io.javaprivacykit.internal.resource.OwnResources.open(TypeCatalogLoader.class, resource)) {
            if (in == null) throw config("missing built-in resource");
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096]; int n;
            while ((n = in.read(buf)) != -1) {
                if (out.size() + n > io.javaprivacykit.internal.yaml.Yaml.MAX_BYTES)
                    throw config("built-in resource too large");
                out.write(buf, 0, n);
            }
            Object root;
            try {
                root = io.javaprivacykit.internal.yaml.Yaml.parse(out.toByteArray()).root();
            } catch (io.javaprivacykit.internal.yaml.Yaml.YamlError e) {
                // 파싱 오류는 위치·코드만 알린다(값 원문 없음).
                throw config("YAML " + e.code() + " at " + e.line() + ":" + e.column());
            }
            Object policy = root instanceof java.util.Map ? ((java.util.Map<?, ?>) root).get("policy") : null;
            Object formats = policy instanceof java.util.Map ? ((java.util.Map<?, ?>) policy).get("formats") : null;
            if (!(formats instanceof java.util.Map)) throw config("missing policy.formats map");
            return (java.util.Map<?, ?>) formats;
        } catch (IOException e) { throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read built-in configuration api-default.yml"); }
    }

    /** 내장 설정 리소스(api-default.yml) 오류: JpkConfig.defaults와 같은 코드·메시지 형식 */
    private static PrivacyKitException config(String why) {
        return new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid configuration api-default.yml: " + why);
    }

    private static String format(java.util.Map<?, ?> formats, String id) {
        Object value = formats.get(id);
        if (!(value instanceof String) || ((String) value).trim().isEmpty())
            throw broken(TYPES, 0, "missing default format: " + id);
        String spec = (String) value;
        for (String directive : spec.split(";"))
            if ("DEFAULT".equalsIgnoreCase(directive.trim())) throw broken(TYPES, 0, "recursive default format");
        return spec;
    }

    /** TSV 한 줄(줄 번호 포함) */
    private static final class Row {
        final int line;
        final String[] cols;

        Row(int line, String[] cols) {
            this.line = line;
            this.cols = cols;
        }
    }

    /**
     * 리소스를 UTF-8로 읽어 주석·빈 줄을 제외한 행을 돌려준다(컬럼 수 검증 포함). 잘못된 UTF-8 바이트는 대체 문자로 바꾸지 않고
     * 손상으로 거부한다(TYPE-04, M94).
     */
    private static List<Row> read(String name, int columns, int optional) {
        InputStream in = io.javaprivacykit.internal.resource.OwnResources.open(TypeCatalogLoader.class, name); // 같은 JAR 경계(M32)
        if (in == null) {
            throw new PrivacyKitException(ErrorCode.INTERNAL, "catalog resource missing: " + name);
        }
        List<Row> rows = new ArrayList<Row>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)))) {
            String l;
            int no = 0;
            while ((l = r.readLine()) != null) {
                no++;
                if (l.isEmpty() || l.startsWith("#")) {
                    continue;
                }
                String[] cols = l.split("\t", -1); // 빈 컬럼도 보존해 개수를 정확히 검사
                if (cols.length != columns) {
                    throw broken(name, no, "column count " + cols.length + " != " + columns);
                }
                for (int k = 0; k < cols.length; k++) {
                    if (cols[k].isEmpty() && k != optional) {
                        throw broken(name, no, "empty column");
                    }
                }
                rows.add(new Row(no, cols));
            }
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.INTERNAL, "catalog resource unreadable: " + name);
        }
        return rows;
    }

    private static <E extends Enum<E>> E enumOf(Class<E> type, String v, String file, int line) {
        try {
            return Enum.valueOf(type, v);
        } catch (IllegalArgumentException e) {
            throw broken(file, line, "unknown " + type.getSimpleName() + " value");
        }
    }

    private static boolean bool(String v, int line) {
        if ("true".equals(v)) {
            return true;
        }
        if ("false".equals(v)) {
            return false;
        }
        throw broken(TYPES, line, "boolean must be true or false");
    }

    private static PrivacyKitException broken(String file, int line, String why) {
        // 리소스 위치와 사유만 알린다(카탈로그는 개인정보를 담지 않지만 값 자체는 출력하지 않는다)
        return new PrivacyKitException(ErrorCode.INTERNAL, "catalog resource " + file + ":" + line + " " + why);
    }
}
