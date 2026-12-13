package io.javaprivacykit.integration;

import io.javaprivacykit.DetectionResult;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.internal.core.CallbackScope;
import io.javaprivacykit.internal.core.CallerText;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.io.IOException;
import java.io.Reader;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/** 호출자가 지정한 HTTP 헤더와 JDBC 현재 행을 공통 엔진으로 검사하는 읽기 전용 연동 API. */
public final class DataInspection {

    private static final int MAX_FIELDS = 256;
    private static final int MAX_VALUE_CHARS = 65_536;

    /** 원문을 담지 않는 개별 헤더 값 또는 컬럼 검사 결과. */
    public static final class Field {
        private final String name;
        private final int index;
        private final int valueStart;
        private final DetectionResult result;
        private final String reason;

        private Field(String name, int index, int valueStart, DetectionResult result, String reason) {
            this.name = name;
            this.index = index;
            this.valueStart = valueStart;
            this.result = result;
            this.reason = reason;
        }

        /**
         * 보호 처리를 적용한 필드 이름을 돌려준다.
         *
         * @return 보호 처리를 적용한 필드 이름
         */
        public String name() { return name; }

        /**
         * HTTP의 값 순서 또는 JDBC 컬럼 번호. 1부터 시작한다.
         *
         * @return HTTP의 값 순서 또는 JDBC 컬럼 번호. 1부터 시작한다.
         */
        public int index() { return index; }

        /**
         * 탐지 오프셋에서 값 시작을 가리키는 UTF-16 위치를 돌려준다.
         *
         * @return 탐지 오프셋에서 값 시작을 가리키는 UTF-16 위치
         */
        public int valueStart() { return valueStart; }

        /**
         * 공통 탐지 결과. 검사하지 못했으면 null.
         *
         * @return 공통 탐지 결과. 검사하지 못했으면 null
         */
        public DetectionResult result() { return result; }

        /**
         * 판정하지 못한 사유 코드를 돌려준다.
         *
         * @return 판정하지 못한 사유 코드
         */
        public String reason() { return reason; }
    }

    /** 각 필드의 검사 결과와 입력 전체의 완료 상태. */
    public static final class Result {
        private final List<Field> fields;
        private final Completeness completeness;

        private Result(List<Field> fields, boolean partial) {
            this.fields = Collections.unmodifiableList(new ArrayList<Field>(fields));
            this.completeness = partial ? Completeness.PARTIAL : fields.isEmpty() ? Completeness.EMPTY : Completeness.COMPLETE;
        }

        /**
         * 읽기 전용 필드 결과를 돌려준다.
         *
         * @return 읽기 전용 필드 결과
         */
        public List<Field> fields() { return fields; }

        /**
         * 검사 전체의 완료 상태를 돌려준다.
         *
         * @return 검사 전체의 완료 상태
         */
        public Completeness completeness() { return completeness; }
    }

    private DataInspection() {
    }

    /**
     * HTTP 헤더를 읽고 이름을 문맥으로 사용한다. 소켓이나 클라이언트에 접근하지 않는다.
     *
     * @return 헤더별 탐지 결과
     * @param kit 보호 엔진
     * @param headers 헤더 목록
     */
    public static Result headers(PrivacyKit kit, Map<String, ? extends Iterable<String>> headers) {
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        if (kit == null || headers == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "engine and headers are required");
        }
        List<Field> fields = new ArrayList<Field>();
        boolean partial = false;
        int groups = 0;
        java.util.Iterator<? extends Map.Entry<String, ? extends Iterable<String>>> entries;
        try {
            entries = CallbackScope.run(kit, () -> headers.entrySet().iterator());
        } catch (RuntimeException e) {
            // 호출자 Map 구현이 헤더 목록 자체를 제공하지 못하면 요청 전체 입력 오류다(원문 메시지 미노출).
            throw CallerText.failure(ErrorCode.INVALID_ARGUMENT, "headers could not be read", e);
        }
        while (true) {
            Map.Entry<String, ? extends Iterable<String>> header;
            try {
                if (!CallbackScope.run(kit, () -> entries.hasNext())) break;
                header = CallbackScope.run(kit, () -> entries.next());
            } catch (RuntimeException e) {
                throw CallerText.failure(ErrorCode.INVALID_ARGUMENT, "headers could not be read", e);
            }
            if (++groups > MAX_FIELDS) {
                return new Result(fields, true);
            }
            String name;
            Iterable<String> values;
            try {
                // 호출자 Map.Entry 구현의 오류 메시지는 원문을 담을 수 있으므로 버리고 그 헤더만 미완료로 남긴다(M08).
                name = CallbackScope.run(kit, () -> header.getKey());
                values = CallbackScope.run(kit, () -> header.getValue());
            } catch (RuntimeException e) {
                partial = true;
                continue;
            }
            if (name == null || name.length() > 128 || !name.matches("[A-Za-z0-9!#$%&'*+.^_\u0060|~-]+")
                    || values == null) {
                partial = true;
                continue;
            }
            int index = 0;
            try {
                // Iterable의 실행은 검사 호출과 분리해 같은 인스턴스 재진입을 막는다.
                java.util.Iterator<String> iterator = CallbackScope.run(kit, () -> values.iterator());
                while (CallbackScope.run(kit, () -> iterator.hasNext())) {
                    if (fields.size() >= MAX_FIELDS) {
                        return new Result(fields, true);
                    }
                    String value = CallbackScope.run(kit, () -> iterator.next());
                    Field field = inspect(kit, name, ++index, value);
                    fields.add(field);
                    partial |= incomplete(field);
                }
            } catch (PrivacyKitException e) {
                throw CallerText.failure(ErrorCode.IO_FAILED, "header value could not be read", e);
            } catch (RuntimeException e) {
                // 호출자 Iterable 구현의 오류는 그 헤더만 미완료로 남기고 다음 헤더를 계속 검사한다(원문 메시지 미노출).
                fields.add(new Field(io.javaprivacykit.internal.display.SafeLabels.name(kit, name), index + 1, 0, null, "VALUE_IO"));
                partial = true;
            }
        }
        return new Result(fields, partial);
    }

    /**
     * 현재 JDBC 행의 문자 컬럼만 제한 크기까지 읽는다. ResultSet을 이동하거나 닫거나 쓰지 않는다.
     *
     * @return 컬럼별 탐지 결과
     * @param kit 보호 엔진
     * @param row 행
     */
    public static Result currentRow(PrivacyKit kit, ResultSet row) {
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        if (kit == null || row == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "engine and current row are required");
        }
        List<Field> fields = new ArrayList<Field>();
        try {
            ResultSetMetaData meta = driver(kit, row::getMetaData);
            int columns = driver(kit, meta::getColumnCount);
            boolean partial = columns > MAX_FIELDS;
            for (int col = 1; col <= Math.min(columns, MAX_FIELDS); col++) {
                final int index = col;
                String label;
                int type;
                try {
                    label = driver(kit, () -> meta.getColumnLabel(index));
                    type = driver(kit, () -> meta.getColumnType(index));
                } catch (SQLException | RuntimeException e) {
                    // 열 메타데이터 오류는 그 열만 미완료로 남기고 다음 열을 계속 검사한다(PERF-07).
                    fields.add(new Field("column-" + col, col, 0, null, "METADATA_IO"));
                    partial = true;
                    continue;
                }
                if (label == null || label.length() > 256 || !textType(type)) {
                    fields.add(new Field("column-" + col, col, 0, null, "COLUMN_UNSUPPORTED"));
                    partial = true;
                    continue;
                }
                try {
                    Reader reader = driver(kit, () -> row.getCharacterStream(index));
                    String value = null;
                    if (reader != null) {
                        try { value = read(kit, reader); }
                        finally { CallerText.io(kit, () -> { reader.close(); return null; }); }
                    }
                    Field field = inspect(kit, label, col, value);
                    fields.add(field);
                    partial |= incomplete(field);
                } catch (PrivacyKitException e) {
                    // 값 한도 초과와 값 내용 거부(레코드 레이아웃 경계 등)는 그 열만 미완료로 남기고 다음 열을 계속 검사한다.
                    if (e.code() != ErrorCode.LIMIT_EXCEEDED && e.code() != ErrorCode.INVALID_ARGUMENT) {
                        throw e;
                    }
                    fields.add(new Field("column-" + col, col, 0, null, e.code() == ErrorCode.LIMIT_EXCEEDED ? "VALUE_LIMIT" : "ITEM_REJECTED"));
                    partial = true;
                } catch (SQLException | IOException | RuntimeException e) {
                    fields.add(new Field("column-" + col, col, 0, null, "VALUE_IO"));
                    partial = true;
                }
            }
            return new Result(fields, partial);
        } catch (SQLException | RuntimeException e) {
            if (e instanceof PrivacyKitException) {
                throw CallerText.failure(ErrorCode.IO_FAILED, "JDBC input could not be read", (RuntimeException) e);
            }
            // 드라이버 구현의 실행 오류도 원문 메시지 없이 제품 오류로 바꾼다(M08).
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read JDBC metadata");
        }
    }

    @FunctionalInterface
    private interface DriverCall<T> { T read() throws SQLException; }

    /** JDBC 드라이버 콜백 안에서만 동일 인스턴스 재진입을 금지한다. */
    private static <T> T driver(PrivacyKit kit, DriverCall<T> call) throws SQLException {
        SQLException[] failure = new SQLException[1];
        T result = CallbackScope.run(kit, () -> {
            try { return call.read(); }
            catch (SQLException ex) { failure[0] = ex; return null; }
        });
        if (failure[0] != null) throw failure[0];
        return result;
    }

    private static boolean textType(int type) {
        switch (type) {
            case Types.CHAR: case Types.VARCHAR: case Types.LONGVARCHAR: case Types.CLOB:
            case Types.NCHAR: case Types.NVARCHAR: case Types.LONGNVARCHAR: case Types.NCLOB:
                return true;
            default:
                return false;
        }
    }

    private static String read(PrivacyKit kit, Reader reader) throws IOException {
        StringBuilder value = new StringBuilder();
        char[] buffer = new char[4096];
        int count;
        while ((count = CallerText.io(kit, () -> reader.read(buffer))) != -1) {
            if (count == 0 || value.length() + count > MAX_VALUE_CHARS) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "JDBC field read limit");
            }
            value.append(buffer, 0, count);
        }
        return value.toString();
    }

    private static Field inspect(PrivacyKit kit, String name, int index, String value) {
        // 결과 필드명은 검사 인스턴스의 탐지 스위치와 무관하게 안전 표시 규칙을 적용한다(API-03).
        String safeName = io.javaprivacykit.internal.display.SafeLabels.name(kit, name);
        String prefix = name + "=";
        if (value != null && value.length() > MAX_VALUE_CHARS) {
            return new Field(safeName, index, prefix.length(), null, "VALUE_LIMIT");
        }
        // 필드명은 탐지 문맥에만 사용하고 결과에 값 원문은 담지 않는다.
        return new Field(safeName, index, prefix.length(), kit.detect(value == null ? "" : prefix + value), null);
    }

    private static boolean incomplete(Field field) {
        if (field.result() == null) {
            return true;
        }
        Completeness state = field.result().completeness();
        return state != Completeness.COMPLETE && state != Completeness.EMPTY;
    }
}
