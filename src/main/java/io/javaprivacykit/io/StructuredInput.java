package io.javaprivacykit.io;

import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.internal.core.EncodedView;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.protection.ProtectOptions;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeSet;

import javax.xml.XMLConstants;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParserFactory;
import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;
import org.xml.sax.helpers.DefaultHandler;

/** 입력·출력 구조를 검사하고 보호 동작 자체는 공통 엔진에 위임한다. */
public final class StructuredInput {

    private static final int MAX_INPUT = 2 * 1024 * 1024;
    private static final int MAX_STRUCTURE_EVENTS = 100_000;

    /** 실제 인식한 형식과 공통 엔진의 결과를 함께 제공한다. */
    public static final class Result {
        private final InputFormat format;
        private final ProtectionResult protection;
        private final int encodedValues;

        private Result(InputFormat format, ProtectionResult protection, int encodedValues) {
            this.format = format;
            this.protection = protection;
            this.encodedValues = encodedValues;
        }

        /**
         * 이스케이프·문자 참조·URL 인코딩 표기를 디코딩해 보호하고 같은 표기로 다시 쓴 원본 구간 수(부가 통계)를 돌려준다.
         *
         * @return 이스케이프·문자 참조·URL 인코딩 표기를 디코딩해 보호하고 같은 표기로 다시 쓴 원본 구간 수(부가 통계)
         */
        public int encodedValues() { return encodedValues; }

        /**
         * 실제 검사한 형식을 돌려준다.
         *
         * @return 실제 검사한 형식
         */
        public InputFormat format() { return format; }

        /**
         * 구조화 입력과 동일한 구조를 검증했는지 알려 준다.
         *
         * @return 구조화 입력과 동일한 구조를 검증했는지
         */
        public boolean structurePreserved() { return format != InputFormat.TEXT && !protection.blocked(); }

        /**
         * 공통 엔진의 보호 결과({@code items()}·{@code changedCount()}와 최초 입력 기준 UTF-16 좌표). 명시 형식의 값 경계·복합 값 제약과 검사 상태를 함께 확인한다.
         *
         * @return 공통 엔진의 보호 결과({@code items()}·{@code changedCount()}와 최초 입력 기준 UTF-16 좌표). 명시 형식의 값 경계·복합 값
         * 제약과 검사 상태를 함께 확인한다.
         */
        public ProtectionResult protection() { return protection; }
    }

    private StructuredInput() {
    }

    /**
     * 보호 전후의 구조를 확인한다. 임의 치환이 키, 계층, 행·열 또는 데이터 종류를 바꾸면 출력하지 않는다.
     *
     * @return 보호 결과와 실제 적용한 형식
     * @param kit 보호 엔진
     * @param input 입력
     * @param requested 요청 값
     * @param options 옵션
     */
    public static Result protect(PrivacyKit kit, CharSequence input, InputFormat requested, ProtectOptions options) {
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        if (kit == null || requested == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "engine and input format are required");
        }
        // 호출자 문자열은 한 번만 읽고 이후 길이·접두어 검사와 처리는 같은 사본으로 한다(M08).
        String text = input == null ? "" : io.javaprivacykit.internal.core.CallerText.text(kit,input);
        if (text.length() > MAX_INPUT && requested != InputFormat.TEXT
                && (requested != InputFormat.AUTO || structuredPrefix(text))) {
            throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "structured input exceeds limit");
        }
        InputFormat format = requested == InputFormat.AUTO ? recognize(text) : requested;
        // 자동 인식: 민감 열 머리글이 있는 구분 입력이 손상되었으면 일반 텍스트로 낮추지 않는다.
        // 해당 구분 형식으로 엔진에 넘겨 구조 불완전(PARTIAL, 원문 미노출)으로 처리하고 구조 보존 검증은 하지 않는다.
        boolean malformed = false;
        if (requested == InputFormat.AUTO && format == InputFormat.TEXT) {
            InputFormat delimitedFormat = sensitiveDelimited(text);
            if (delimitedFormat != null) {
                format = delimitedFormat;
                malformed = true;
            }
        }
        Object original = format == InputFormat.TEXT || malformed ? null : shape(text, format, ErrorCode.INVALID_ARGUMENT);
        // 이스케이프·문자 참조·URL 인코딩 값도 공통 엔진이 원본 좌표로 탐지·편집한다(C08, 원본을 먼저 바꾸지 않음).
        // 최상위 표준 스칼라 JSON 문서("문자열", 수, true/false, null)는 컨테이너 구조가 없으므로 값 자체를 일반 텍스트 경로로 보호하고,
        // 결과가 같은 스칼라 형태인지 아래 구조 보존 검증으로 확인한다(IO-01/02).
        boolean scalar = format == InputFormat.JSON && original != null && !(original instanceof Map) && !(original instanceof List);
        CharSequence source = io.javaprivacykit.internal.core.RequestText.of(text, scalar ? InputFormat.TEXT : format);
        ProtectionResult result = options == null ? kit.protect(source) : kit.protect(source, options);
        // 정책 차단(POLICY_BLOCKED)만 구조 검증 대상에서 제외한다. 엔진 실패·불완전으로 대체된 출력은 구조 보존 성공이 아니다.
        if (original != null && !(result.blocked() && result.warnings().contains("POLICY_BLOCKED"))) {
            if (result.completeness() != Completeness.COMPLETE && result.completeness() != Completeness.EMPTY
                    && !actionFallbackOnly(result)) {
                throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "structured protection is incomplete");
            }
            if (!original.equals(shape(result.text(), format, ErrorCode.PROCESSING_FAILED))) {
                throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "protection changed input structure");
            }
        }
        int encoded = 0;
        for (ProtectionResult.Item item : result.items()) {
            if (item.changed() && item.finding().evidence().contains(EncodedView.EVIDENCE)) {
                encoded++; // 인코딩 표기를 디코딩해 보호한 원본 구간 수(부가 통계)
            }
        }
        return new Result(format, result, encoded);
    }

    /**
     * 호출자의 Reader를 닫지 않고 한도 내에서 전체 논리 입력을 읽는다. 청크 경계에서 토큰이 끊기지 않는다.
     *
     * @return 보호 결과와 실제 적용한 형식
     * @param kit 보호 엔진
     * @param input 입력
     * @param format 보호 포맷
     * @param options 옵션
     */
    public static Result protectReader(PrivacyKit kit, Reader input, InputFormat format, ProtectOptions options) {
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        if (kit == null || format == null || input == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "reader is required");
        }
        StringBuilder text = new StringBuilder();
        char[] chunk = new char[8192];
        try {
            int n;
            while ((n = io.javaprivacykit.internal.core.CallerText.io(kit, () -> input.read(chunk))) != -1) {
                checkLength(text.length(), n);
                text.append(chunk, 0, n);
            }
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read structured input");
        } catch (PrivacyKitException e) {
            throw e;
        } catch (RuntimeException e) {
            // 호출자 Reader·InputStream 구현의 실행 오류는 원문 메시지 없이 입출력 오류로 바꾼다(API-13). 호출자 스트림은 닫지 않는다.
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read structured input");
        }
        return protect(kit, text, format, options);
    }

    /**
     * 호출자의 InputStream을 닫지 않는다. 명시한 인코딩이 잘못된 입력은 안전 오류로 처리한다.
     *
     * @return 보호 결과와 실제 적용한 형식
     * @param kit 보호 엔진
     * @param input 입력
     * @param charset 문자셋
     * @param format 보호 포맷
     * @param options 옵션
     */
    public static Result protectStream(PrivacyKit kit, InputStream input, Charset charset, InputFormat format,
                                       ProtectOptions options) {
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        if (kit == null || format == null || input == null || charset == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "stream and charset are required");
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        try {
            int n;
            while ((n = io.javaprivacykit.internal.core.CallerText.io(kit, () -> input.read(chunk))) != -1) {
                checkLength(bytes.size(), n);
                bytes.write(chunk, 0, n);
            }
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read structured input");
        } catch (PrivacyKitException e) {
            throw e;
        } catch (RuntimeException e) {
            // 호출자 Reader·InputStream 구현의 실행 오류는 원문 메시지 없이 입출력 오류로 바꾼다(API-13). 호출자 스트림은 닫지 않는다.
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read structured input");
        }
        try {
            CharSequence text = io.javaprivacykit.internal.core.CallerText.io(kit, () -> charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes.toByteArray())));
            return protect(kit, text, format, options);
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.ENCODING_ERROR, "malformed encoded input");
        }
    }

    /**
     * 검사는 완료됐고 요청 보호(키·사용자 처리기)만 REDACT로 안전 대체된 부분 상태인지(Q18). 이 경우 출력에는 원문이
     * 없으므로 구조 검증 후 결과를 돌려주고 completeness(PARTIAL)로 미수행을 알린다.
     */
    private static boolean actionFallbackOnly(ProtectionResult r) {
        if (r.completeness() != Completeness.PARTIAL) {
            return false;
        }
        for (String w : r.warnings()) {
            if (w.startsWith("INCOMPLETE_") || w.startsWith("UNSCANNED_")) {
                return false;
            }
        }
        return r.warnings().contains("HMAC_KEY_MISSING") || r.warnings().contains("ENCRYPTION_KEY_MISSING")
                || r.warnings().contains("CUSTOM_PROTECTOR_MISSING") || r.warnings().contains("CUSTOM_PROTECTOR_FAILED");
    }

    private static void checkLength(int current, int next) {
        if (current + next > MAX_INPUT) {
            throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "structured input exceeds limit");
        }
        if (Thread.currentThread().isInterrupted() || next == 0) {
            throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "structured read stopped");
        }
    }

    /**
     * 자동 형식 인식(UX-04). 확실한 경우만 구조 형식으로 판정하고 모호하면 TEXT(전체 문자열 검사, 구조 보존 주장 없음)로
     * 처리한다. 판정 순서: JSON → XML → TSV → CSV → properties → YAML. 업무 데이터 YAML은 JPK 설정으로 해석하지 않는다.
     */
    static InputFormat recognize(String text) {
        String start = text.trim();
        if (start.isEmpty()) {
            return InputFormat.TEXT;
        }
        List<InputFormat> candidates = new ArrayList<InputFormat>();
        if (start.startsWith("{") || start.startsWith("[")) {
            candidates.add(InputFormat.JSON);
        } else if (start.startsWith("<")) {
            candidates.add(InputFormat.XML);
        } else {
            List<String> lines = contentLines(text);
            // CSV·TSV는 인용 셀 안 줄바꿈을 레코드 일부로 보는 레코드 단위로 열 수를 판정한다(M83: 여러 행 셀이 있는 표가 TEXT로 강등되어
            // 머리글 역할을 잃던 문제). Properties·YAML은 물리 행 규칙을 그대로 쓴다.
            List<String> rows = delimitedRecords(text);
            if (rows.size() >= 2 && delimited(rows, '\t')) {
                candidates.add(InputFormat.TSV);
            } else if (rows.size() >= 2 && delimited(rows, ',') && header(rows.get(0), ',')) {
                candidates.add(InputFormat.CSV);
            } else if (!lines.isEmpty() && allMatch(lines, PROPERTY_LINE) && unambiguousProperties(lines)) {
                candidates.add(InputFormat.PROPERTIES);
            } else if (lines.size() >= 2 && yamlLines(lines) && YAML_KEY.matcher(lines.get(0)).matches()) {
                candidates.add(InputFormat.YAML);
            }
        }
        for (InputFormat candidate : candidates) {
            try {
                shape(text, candidate, ErrorCode.INVALID_ARGUMENT);
                return candidate;
            } catch (PrivacyKitException e) {
                // 자동 인식이 모호하면 일반 텍스트 검사로 처리하고 구조 보존으로 표시하지 않는다.
            }
        }
        return InputFormat.TEXT;
    }

    /**
     * 구조화 한도를 넘는 파일의 AUTO 형식 판별(FQA-14). 앞부분만 보고 판정한다. JSON·XML은 앞부분만으로 전체를 파싱할 수 없으므로
     * 시작 구조로 판정하고, CSV·TSV·Properties·YAML은 완결된 레코드까지 잘라 recognize와 같은 행 규칙을 쓴다.
     * "[2026-…] INFO"·"<14>…" 같은 일반 로그는 TEXT다.
     *
     * @param head 파일 앞부분(디코딩된 문자열)
     * @return 판정 형식(TEXT 포함)
     */
    static InputFormat recognizeHead(String head) {
        String start = head.trim();
        if (start.startsWith("{")) {
            return InputFormat.JSON;
        }
        if (start.startsWith("[")) {
            int i = 1;
            while (i < start.length() && Character.isWhitespace(start.charAt(i))) {
                i++;
            }
            char c = i < start.length() ? start.charAt(i) : 0;
            // 객체·배열·문자열 원소 배열만 JSON으로 본다(숫자·날짜로 시작하는 "[2026-…]"는 로그).
            return c == '{' || c == '[' || c == '"' ? InputFormat.JSON : InputFormat.TEXT;
        }
        if (start.startsWith("<")) {
            char c = start.length() > 1 ? start.charAt(1) : 0;
            return c == '?' || c == '!' || Character.isLetter(c) ? InputFormat.XML : InputFormat.TEXT;
        }
        // 인용 셀 안이 아닌 마지막 줄바꿈까지만 판정한다(잘린 마지막 레코드 제외).
        int cut = -1;
        boolean quoted = false;
        for (int i = 0; i < head.length(); i++) {
            char c = head.charAt(i);
            if (c == '"') {
                quoted = !quoted;
            } else if ((c == '\n' || c == '\r') && !quoted) {
                cut = i + 1;
            }
        }
        String records = cut > 0 ? head.substring(0, cut) : head;
        InputFormat f = recognize(records);
        // 구분 형식으로 인식되지 않았어도 첫 행이 민감 역할 열을 가진 머리글이면 해당 구분 형식의 레코드 보호로 넘긴다:
        // 레코드 구조가 맞으면 보호하고 맞지 않으면 명시 실패하며, 민감 열을 TEXT로 강등해 원문을 남기지 않는다(M83).
        if (f == InputFormat.TEXT) {
            InputFormat sensitive = sensitiveDelimited(records);
            if (sensitive != null) {
                return sensitive;
            }
        }
        return f == InputFormat.JSON || f == InputFormat.XML ? InputFormat.TEXT : f;
    }

    /**
     * 내용으로 인식한 구조 형식(CSV·TSV·JSON·XML·Properties·YAML)을 함께 담은 입력을 돌려준다. 파일 검사·시뮬레이션이
     * {@link #protect}의 AUTO와 같은 구조 문맥(머리글 열 역할 등)으로 탐지하게 한다(M11/M19). 구조가 확실하지 않으면 TEXT 형식으로 돌려준다.
     *
     * @param text 입력(2 MiB 이하에서만 구조를 인식한다)
     * @return 인식한 형식(구조가 확실하지 않으면 TEXT)을 담은 입력
     */
    public static CharSequence recognized(CharSequence text) {
        if (text == null) {
            return null;
        }
        String s = io.javaprivacykit.internal.core.CallerText.text(text);
        if (s.length() > MAX_INPUT) {
            return s;
        }
        InputFormat f = recognize(s);
        // 구조로 인식하지 못한 입력도 TEXT로 명시한다: protect(AUTO)와 같은 판정을 쓰며, 엔진 AUTO가 "<init>" 같은 문자열을
        // 손상 XML로 다시 판정해 부분 완료로 보고하지 않게 한다(M66: 정상 class 상수 검사).
        return io.javaprivacykit.internal.core.RequestText.of(s, f);
    }

    /** 공백 뒤 추가 key=value가 있는 로그와 Properties는 내용만으로 구별 불가하다(AUTO는 TEXT). */
    private static boolean unambiguousProperties(List<String> lines) {
        for (String line : lines) {
            String value = line.substring(line.indexOf('=') + 1).trim();
            for (int i = 0; i < value.length(); i++) {
                if (!Character.isWhitespace(value.charAt(i))) {
                    continue;
                }
                // 한 줄짜리 공백 포함 값은 문서 형식이 확실하지 않으므로 명시 PROPERTIES 사용.
                if (lines.size() == 1) {
                    return false;
                }
                while (i + 1 < value.length() && Character.isWhitespace(value.charAt(i + 1))) {
                    i++;
                }
                int start = i + 1;
                int j = start;
                while (j < value.length()) {
                    char ch = value.charAt(j);
                    if (!(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9'
                            || ch == '_' || ch == '.' || ch == '-')) {
                        break;
                    }
                    j++;
                }
                if (j > start) {
                    while (j < value.length() && (value.charAt(j) == ' ' || value.charAt(j) == '\t')) {
                        j++;
                    }
                    if (j < value.length() && value.charAt(j) == '=') {
                        return false;
                    }
                }
            }
        }
        return true;
    }

    /** properties 한 줄(key=value, 키는 공백 없는 식별자; ':' 구분은 YAML과 모호하므로 '='만 인정) */
    private static final java.util.regex.Pattern PROPERTY_LINE =
            java.util.regex.Pattern.compile("[ \\t]*[A-Za-z0-9_.\\-]{1,128}[ \\t]*=.*");
    /** YAML 한 줄(들여쓰기 key: value, 목록 항목) */
    private static final java.util.regex.Pattern YAML_LINE = java.util.regex.Pattern.compile(
            "( *[A-Za-z_][A-Za-z0-9_.\\-]{0,127}:( .*)?| *- .*)");
    /** block scalar 시작 행(key: | / key: >- / - |): 표시 뒤에는 공백과 주석만 온다. */
    private static final java.util.regex.Pattern YAML_BLOCK_START = java.util.regex.Pattern.compile(
            "( *(- +)*[A-Za-z_][A-Za-z0-9_.\\-]{0,127}: +| *(- +)*- +)[|>][0-9+\\-]{0,2}( +#.*)?");

    /**
     * YAML 후보 행 검사(FQA-10): 모든 행이 key/목록 행이어야 하며, block scalar 시작 행 뒤의 더 깊게 들여쓴 행은 본문으로 허용한다.
     * 본문 안의 콜론·기호는 구조 행으로 보지 않는다. 최종 판정은 실제 YAML 구조 파싱(shape)이 확정한다.
     */
    private static boolean yamlLines(List<String> lines) {
        int block = -1;
        for (String line : lines) {
            int indent = 0;
            while (indent < line.length() && line.charAt(indent) == ' ') {
                indent++;
            }
            // block scalar 본문: 시작 행보다 깊게 들여쓴 행
            if (block >= 0 && indent > block) {
                continue;
            }
            block = -1;
            if (!YAML_LINE.matcher(line).matches()) {
                return false;
            }
            if (YAML_BLOCK_START.matcher(line).matches()) {
                block = indent;
            }
        }
        return true;
    }

    /** YAML 첫 줄은 들여쓰기 없는 key: */
    private static final java.util.regex.Pattern YAML_KEY = java.util.regex.Pattern.compile(
            "[A-Za-z_][A-Za-z0-9_.\\-]{0,127}:( .*)?");

    /** 주석·빈 줄을 뺀 내용 줄(형식 판정용, 최대 2000줄만 확인) */
    /**
     * CSV·TSV 판정용 레코드 목록: 인용("…") 밖의 줄바꿈(LF·CRLF·CR)에서만 레코드가 끝난다. 빈 레코드와 주석(#·!) 레코드는
     * 행 판정과 같이 건너뛰며 최대 2,000개만 본다. 닫히지 않은 인용은 남은 입력 전체가 한 레코드가 되어 열 판정에서 거부된다.
     */
    private static List<String> delimitedRecords(String text) {
        List<String> out = new ArrayList<String>();
        boolean quoted = false;
        int start = 0;
        for (int i = 0; i <= text.length() && out.size() < 2000; i++) {
            char c = i < text.length() ? text.charAt(i) : '\n';
            if (c == '"') {
                quoted = !quoted;
                continue;
            }
            if ((c == '\n' || c == '\r') && (!quoted || i == text.length())) {
                String record = text.substring(start, Math.min(i, text.length()));
                String t = record.trim();
                if (!t.isEmpty() && !t.startsWith("#") && !t.startsWith("!")) {
                    out.add(record);
                }
                // CRLF는 하나의 레코드 끝이다.
                if (c == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') {
                    i++;
                }
                start = i + 1;
            }
        }
        return out;
    }

    private static List<String> contentLines(String text) {
        List<String> out = new ArrayList<String>();
        for (String line : text.split("\\r\\n|\\r|\\n", -1)) {
            String t = line.trim();
            if (t.isEmpty() || t.startsWith("#") || t.startsWith("!")) {
                continue;
            }
            out.add(line);
            if (out.size() >= 2000) {
                break;
            }
        }
        return out;
    }

    private static boolean allMatch(List<String> lines, java.util.regex.Pattern p) {
        for (String l : lines) {
            if (!p.matcher(l).matches()) {
                return false;
            }
        }
        return true;
    }

    /** 모든 줄의 구분 열 개수가 같고 2열 이상인지(인용 필드 안의 구분자는 제외) */
    private static boolean delimited(List<String> lines, char delimiter) {
        int width = -1;
        for (String line : lines) {
            int w = 1;
            boolean quoted = false;
            for (int i = 0; i < line.length(); i++) {
                char c = line.charAt(i);
                if (c == '"') {
                    quoted = !quoted;
                } else if (c == delimiter && !quoted) {
                    w++;
                }
            }
            if (quoted || w < 2 || width >= 0 && w != width) {
                return false; // 줄마다 열 수가 다르면 문장 속 쉼표로 본다(모호 → TEXT)
            }
            width = w;
        }
        return true;
    }

    /** CSV 머리글: 각 열이 짧은 이름(문장 아님)인지 */
    /**
     * 첫 줄이 탭 또는 쉼표로 나뉜 머리글이고 알려진 개인정보·인증 역할 열을 포함하면 해당 구분 형식을 반환한다(아니면 null).
     * 구조 해석에 실패한 자동 인식 입력을 일반 텍스트로 처리해 민감 열 값을 놓치지 않기 위한 판정이다.
     */
    private static InputFormat sensitiveDelimited(String text) {
        List<String> lines = contentLines(text);
        if (lines.size() < 2) {
            return null;
        }
        for (char delimiter : new char[] {'\t', ','}) {
            String first = lines.get(0);
            if (first.indexOf(delimiter) < 0) {
                continue;
            }
            for (String name : first.split(java.util.regex.Pattern.quote(String.valueOf(delimiter)), -1)) {
                String n = name.trim();
                if (n.length() >= 2 && n.startsWith("\"") && n.endsWith("\"")) {
                    n = n.substring(1, n.length() - 1);
                }
                if (!n.isEmpty() && !io.javaprivacykit.internal.core.RoleDictionary.known(n).isEmpty()) {
                    return delimiter == '\t' ? InputFormat.TSV : InputFormat.CSV;
                }
            }
        }
        return null;
    }

    private static boolean header(String line, char delimiter) {
        for (String name : line.split(java.util.regex.Pattern.quote(String.valueOf(delimiter)), -1)) {
            String n = name.trim();
            if (n.startsWith("\"") && n.endsWith("\"") && n.length() >= 2) {
                // 인용된 열 이름 안의 다른 구분자(탭·쉼표·세미콜론)는 이름의 일부이므로 공백처럼 취급한다.
                n = n.substring(1, n.length() - 1).replace('\t', ' ').replace(',', ' ').replace(';', ' ');
            }
            if (n.isEmpty() || n.length() > 64 || !n.matches("[\\p{L}\\p{N}_ .\\-]+") || n.split(" ").length > 4) {
                return false;
            }
        }
        return true;
    }

    private static Object shape(String text, InputFormat format, ErrorCode onFailure) {
        if (text.length() > MAX_INPUT) {
            throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "structured input or output exceeds limit");
        }
        try {
            switch (format) {
                case JSON: return tree(Json.parse(text));
                case YAML: return tree(Yaml.parse(text).root());
                case XML: return xml(text);
                case CSV: return separated(text, ',');
                case TSV: return separated(text, '\t');
                case PROPERTIES: return properties(text);
                default: throw new IllegalArgumentException("unsupported format");
            }
        } catch (IOException | ParserConfigurationException | SAXException | IllegalArgumentException
                | UnsupportedOperationException | Yaml.YamlError e) {
            throw new PrivacyKitException(onFailure, "invalid " + format.name() + " structure");
        }
    }

    private static boolean structuredPrefix(CharSequence text) {
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch > ' ') {
                return ch == '{' || ch == '[' || ch == '<';
            }
        }
        return false;
    }

    private static Object tree(Object value) {
        if (value instanceof Map) {
            Map<Object, Object> shape = new LinkedHashMap<Object, Object>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                shape.put(entry.getKey(), tree(entry.getValue()));
            }
            return shape;
        }
        if (value instanceof List) {
            List<Object> shape = new ArrayList<Object>();
            for (Object element : (List<?>) value) {
                shape.add(tree(element));
            }
            return shape;
        }
        return value == null ? Void.class : value instanceof Number ? Number.class : value.getClass();
    }

    private static Object properties(String text) throws IOException {
        Properties properties = new Properties() {
            @Override
            public synchronized Object put(Object key, Object value) {
                if (containsKey(key)) {
                    throw new IllegalArgumentException("duplicate property");
                }
                return super.put(key, value);
            }
        };
        properties.load(new StringReader(text));
        return new TreeSet<String>(properties.stringPropertyNames());
    }

    private static Object xml(String text) throws ParserConfigurationException, SAXException, IOException {
        SAXParserFactory factory = SAXParserFactory.newInstance();
        // DTD, 외부 스키마 및 외부 엔티티에 접근하는 입력은 허용하지 않는다.
        factory.setNamespaceAware(true);
        factory.setXIncludeAware(false);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        javax.xml.parsers.SAXParser parser = factory.newSAXParser();
        parser.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        parser.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        List<Object> events = new ArrayList<Object>();
        parser.parse(new InputSource(new StringReader(text)), new DefaultHandler() {
            @Override
            public void startElement(String uri, String local, String name, Attributes attributes) throws SAXException {
                if (events.size() > MAX_STRUCTURE_EVENTS) {
                    throw new SAXException("structure limit");
                }
                // 이름과 네임스페이스, 속성의 집합을 내용과 독립적으로 비교한다.
                List<String> names = new ArrayList<String>();
                for (int i = 0; i < attributes.getLength(); i++) {
                    names.add(attributes.getURI(i) + "|" + attributes.getQName(i));
                }
                Collections.sort(names);
                events.add(uri + "|" + name);
                events.add(names);
            }

            @Override
            public void endElement(String uri, String local, String name) {
                events.add("/");
            }

            @Override
            public void error(SAXParseException e) throws SAXException {
                throw e;
            }

            @Override
            public void fatalError(SAXParseException e) throws SAXException {
                throw e;
            }
        });
        return events;
    }

    private static Object separated(String text, char delimiter) {
        List<Integer> widths = new ArrayList<Integer>();
        boolean quoted = false;
        boolean start = true;
        boolean closed = false;
        int width = 1;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quoted) {
                if (c == '"') {
                    if (i + 1 < text.length() && text.charAt(i + 1) == '"') {
                        i++;
                    } else {
                        closed = true;
                        quoted = false;
                    }
                }
                continue;
            }
            if (c == delimiter || c == '\n' || c == '\r') {
                if (c == delimiter) {
                    width++;
                } else {
                    widths.add(width);
                    width = 1;
                    if (c == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') {
                        i++;
                    }
                    if (widths.size() > MAX_STRUCTURE_EVENTS) {
                        throw new IllegalArgumentException("structure limit");
                    }
                }
                start = true;
                closed = false;
            } else if (c == '"' && start) {
                start = false;
                quoted = true;
            } else {
                if (closed || c == '"') {
                    throw new IllegalArgumentException("invalid field quotation");
                }
                start = false;
            }
        }
        if (quoted) {
            throw new IllegalArgumentException("unterminated quoted field");
        }
        if (!start || width > 1) {
            widths.add(width);
        }
        return widths;
    }
}
