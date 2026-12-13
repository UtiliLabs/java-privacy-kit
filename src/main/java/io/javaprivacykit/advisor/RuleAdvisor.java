package io.javaprivacykit.advisor;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.config.SuggestionAccess;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.policy.ProtectionAction;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * 샘플 기반 규칙 추천 엔진(Rule Advisor, ADV-01~14). 사용자 명시 호출에서만 실행하는 읽기 전용 기능이다.
 *
 * <p>처리 순서: ① 기준 인스턴스로 샘플을 보호해 대상별 현재 보호 상태를 계산 ② 부족한 대상을 필드 이름·값 형식으로 그룹화
 * ③ 그룹마다 기존 설정 기능의 최소 변경 후보(유형 형식 → 필드 이름 뒤 값 규칙 → 값 형식 패턴 규칙)를 만든 뒤 ④ 기준 설정에
 * 병합한 별도 인스턴스로 모든 양성·음성 샘플을 다시 보호해 대상 보호·추가 보호·음성 변경·기존 보호 감소를 비교한다.
 * 외부 호출·저장·설정 변경은 하지 않으며, 생성한 YAML에 샘플 실제 값이 들어가지 않음을 확인한다(ADV-13).
 * 추론은 결정적이며 후보 수와 검증 횟수가 요청 한도로 제한된다(ADV-14).</p>
 */
public final class RuleAdvisor {

    /** 유형을 판단할 근거가 없을 때 제안하는 중립 사용자 정의 유형(법적 분류를 추측하지 않음, ADV-04) */
    public static final String NEUTRAL_TYPE = "USER_DEFINED";
    /** 그룹 수 상한(서로 다른 보호 대상 묶음) */
    static final int MAX_GROUPS = 10;

    private RuleAdvisor() {
    }

    /**
     * 보호 인스턴스의 설정 기준 추천(ADV-01·11, 읽기 전용).
     *
     * <p>현재 보호 결과를 먼저 확인하고, 부족하면 기존 설정 기능(유형 형식, 필드 이름 뒤 값 규칙, 안전 패턴 규칙) 중 최소 변경을
     * 후보로 만든 뒤 인스턴스의 설정 스냅샷에 병합한 별도 인스턴스로 모든 샘플을 다시 보호해 검증한다. 후보 인스턴스에는
     * Builder로 직접 지정한 옵션을 같은 순서로 다시 적용하고 인스턴스의 키를 재사용한다(키 파일을 다시 열지 않음). 인스턴스와
     * 설정은 바뀌지 않는다. 직접 지정한 옵션은 후보 설정 YAML에 포함되지 않으므로 그런 인스턴스의 추천은 설정만으로 적용할 수
     * 없다고 표시된다.</p>
     *
     * @param kit 기준 인스턴스(호출자 소유, 닫지 않음)
     * @param request 샘플·대상 요청
     * @return 원문 없는 추천 결과
     * @throws PrivacyKitException 인스턴스가 null이거나 닫혔을 때, 요청이 null일 때(INVALID_ARGUMENT)
     */
    public static RuleSuggestionResult suggest(PrivacyKit kit, RuleSuggestionRequest request) {
        // 인스턴스 추천 기준(설정 스냅샷·코드 지정 재적용·키 재사용)은 공개 API가 아니므로 내부 접근점으로 얻는다(M90).
        SuggestionAccess.Port<PrivacyKit, JpkConfig> port = SuggestionAccess.port(kit);
        JpkConfig base = port.source(kit); // 닫힌 인스턴스는 여기서 거부된다
        if (request == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "request required");
        }
        // 내부 접근점은 열림 상태와 기존 빌더를 직접 확인한다. 외부 팩토리만 콜백 범위로 감싼다.
        return new Run(kit, base, c -> port.candidate(kit, c), request, port.standalone(kit)).execute();
    }

    /**
     * 샘플 한 건에서 target 값의 모든 발생 위치를 보호 대상으로 추천한다(간편 진입점).
     *
     * @param kit 기준 인스턴스(호출자 소유, 닫지 않음)
     * @param sample 샘플(여러 줄 가능)
     * @param target 보호할 값(샘플에 정확히 들어 있어야 함)
     * @return 추천 결과
     * @throws PrivacyKitException 인스턴스가 null이거나 닫혔을 때, 샘플·대상이 잘못되었을 때(INVALID_ARGUMENT)
     */
    public static RuleSuggestionResult suggest(PrivacyKit kit, String sample, String target) {
        return suggest(kit, RuleSuggestionRequest.of(sample, target));
    }

    /**
     * 설정 스냅샷 기준 추천. 기준·후보 인스턴스를 {@code PrivacyKit.builder(config).build()}로 만든다(독립 API, 키 파일은 읽지 않음).
     *
     * @param base 기준 설정
     * @param request 요청
     * @return 추천 결과
     */
    public static RuleSuggestionResult suggestWithConfig(JpkConfig base, RuleSuggestionRequest request) {
        if (base == null || request == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "rule suggestion arguments required");
        }
        Function<JpkConfig, PrivacyKit> simulation = c -> PrivacyKit.builder(c.override("keys: null\n")).build();
        try (PrivacyKit kit = simulation.apply(base)) {
            return suggest(kit, base, simulation, request);
        }
    }

    /**
     * 기준 인스턴스와 후보 인스턴스 생성 방법을 지정한 추천(CLI 운영 설정 등 인스턴스 구성 방식이 다른 경우).
     *
     * @param baseline 현재 보호 결과를 계산할 인스턴스(호출자 소유, 닫지 않음)
     * @param base 후보 변경을 병합할 설정 스냅샷
     * @param factory 후보 설정으로 검증용 인스턴스를 만드는 함수(만든 인스턴스는 이 메서드가 닫는다)
     * @param request 요청
     * @return 추천 결과
     */
    public static RuleSuggestionResult suggest(PrivacyKit baseline, JpkConfig base,
                                               Function<JpkConfig, PrivacyKit> factory, RuleSuggestionRequest request) {
        return suggest(baseline, base, factory, request, true);
    }

    /**
     *  직접 Builder 옵션이 있는 API 경로는 같은 옵션을 가진 인스턴스에서만 검증 결과를 재현할 수 있다. 
     *
     * @param baseline baseline 값
     * @param base base 값
     * @param factory factory 값
     * @param request 요청
     * @param standaloneApply 독립 적용 여부
     * @return RuleSuggestionResult 결과
     */
    public static RuleSuggestionResult suggest(PrivacyKit baseline, JpkConfig base,
                                               Function<JpkConfig, PrivacyKit> factory, RuleSuggestionRequest request,
                                               boolean standaloneApply) {
        if (baseline == null || base == null || factory == null || request == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "rule suggestion arguments required");
        }
        Function<JpkConfig, PrivacyKit> guarded = config ->
                io.javaprivacykit.internal.core.CallerText.external(baseline, () -> factory.apply(config));
        return new Run(baseline, base, guarded, request, standaloneApply).execute();
    }

    // ------------------------------------------------------------ 보호 판정

    /** 노출 판정 대상 문자: 공백을 뺀 모든 문자(구분자 노출 여부는 요청 형식으로 판단) */
    private static boolean content(char c) {
        return !Character.isWhitespace(c);
    }

    /** 허용 노출은 개수가 아니라 실제 원문 위치 비교로 판정한다. */
    private static boolean meets(String value, int start, java.util.BitSet hidden, String format, PrivacyType type) {
        try {
            MaskPlan requested = MaskPlan.parse(format, type);
            String masked = requested.apply(value, type);
            if (value.equals(masked)) {
                return false; // 공백 등 실제 가림이 없는 요청은 이미 보호됐다고 판정하지 않는다.
            }
            if (requested.replacing() || masked.length() != value.length()) {
                return hidden.nextClearBit(start) >= start + value.length();
            }
            for (int i = 0; i < value.length(); i++) {
                if (masked.charAt(i) != value.charAt(i) && !hidden.get(start + i)) {
                    return false;
                }
            }
            return true;
        } catch (RuntimeException e) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "invalid rule suggestion format");
        }
    }

    /** 인식 여부와 무관하게 원문을 화면에 복제하지 않는다. 별표는 실제 보호 좌표를 나타낸다. */
    private static String safePreview(String text, java.util.BitSet hidden) {
        StringBuilder preview = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            preview.append(ch == '\n' ? '\n' : ch == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n'
                    ? '\r' : hidden.get(i) ? '*' : '·');
        }
        return preview.toString();
    }

    private static boolean conclusive(ProtectionResult result) {
        return (result.completeness() == Completeness.COMPLETE || result.completeness() == Completeness.DISABLED
                && result.items().isEmpty()) && !result.blocked() && !result.nondeterministic();
    }

    // ------------------------------------------------------------ 후보 근거

    /**
     * 대상 바로 앞의 필드 이름과 구분자(예: {@code 사번=}, {@code empNo: }, JSON {@code "empNo":"})를 찾는다. 같은 줄에서만 찾으며
     * 이름은 문자로 시작하는 32자 이하의 영문·숫자·한글·{@code _ . -}이다. 없으면 null.
     */
    static String anchor(String text, int start) {
        int i = start;
        boolean json = i > 0 && text.charAt(i - 1) == '"';
        if (json) {
            i--;
        }
        while (i > 0 && (text.charAt(i - 1) == ' ' || text.charAt(i - 1) == '\t')) {
            i--;
        }
        if (i == 0 || text.charAt(i - 1) != '=' && text.charAt(i - 1) != ':') {
            return null;
        }
        char separator = text.charAt(i - 1);
        i--;
        while (i > 0 && (text.charAt(i - 1) == ' ' || text.charAt(i - 1) == '\t')) {
            i--;
        }
        if (json) {
            if (i == 0 || text.charAt(i - 1) != '"') {
                return null;
            }
            i--;
        }
        int keyEnd = i;
        while (i > 0 && keyEnd - i < 32 && keyChar(text.charAt(i - 1))) {
            i--;
        }
        if (i == keyEnd || !Character.isLetter(text.charAt(i)) || i > 0 && keyChar(text.charAt(i - 1))) {
            return null;
        }
        String key = text.substring(i, keyEnd).toLowerCase(java.util.Locale.ROOT);
        String normalized = key.replace("_", "").replace("-", "").replace(".", "");
        if (io.javaprivacykit.internal.core.RoleDictionary.known(normalized).isEmpty()
                && !"ref".equals(normalized)) {
            return null; // 이름 자체가 민감할 수 있어 확인된 일반 필드만 설정에 쓴다.
        }
        if (json) {
            if (i == 0 || text.charAt(i - 1) != '"') {
                return null;
            }
            i--;
        }
        // 일반 로그는 키와 구분자를 기준으로 그룹화한다(공백 위치는 고정하지 않는다).
        return json ? text.substring(i, start) : text.substring(i, keyEnd) + separator;
    }

    /**
     * 대상이 한 줄(레코드) 전체이면 레코드 식별 접두어(줄 맨 앞 ASCII 대문자·숫자·밑줄 1~16자 + 구분자 1자, 예: {@code TRX|})를
     * 돌려준다. 접두어가 없거나 형식이 다르면 null(다른 레코드까지 가리는 규칙을 만들지 않기 위해, ADV-02A).
     */
    static String recordPrefix(String text, int start, int end) {
        boolean lineStart = start == 0 || text.charAt(start - 1) == '\n';
        boolean lineEnd = end == text.length() || text.charAt(end) == '\n' || text.charAt(end) == '\r';
        if (!lineStart || !lineEnd) {
            return null;
        }
        int i = start;
        while (i < end && i - start < 16) {
            char c = text.charAt(i);
            if (!(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_')) {
                break;
            }
            i++;
        }
        if (i == start || i >= end || "|,;:\t ".indexOf(text.charAt(i)) < 0 || !Character.isLetter(text.charAt(start))) {
            return null;
        }
        String key = text.substring(start, i);
        // 알려진 전문 구분자만 사용한다. 관찰된 임의 식별자나 거래번호를 설정에 복제하지 않는다.
        return ("TRX".equals(key) || "TX".equals(key) || "REC".equals(key))
                ? text.substring(start, i + 1) : null;
    }

    /** 알려진 레코드에서 앞 필드의 길이와 구분자를 기준으로 대상 필드의 상대 위치를 고정한다(ADV-06). */
    private static String relativeRecordPrefix(String text, int start, int end) {
        int lineStart = text.lastIndexOf('\n', start - 1) + 1;
        int lineEnd = text.indexOf('\n', start);
        lineEnd = lineEnd < 0 ? text.length() : lineEnd;
        if (lineEnd > lineStart && text.charAt(lineEnd - 1) == '\r') {
            lineEnd--;
        }
        String prefix = recordPrefix(text, lineStart, lineEnd);
        if (prefix == null || end > lineEnd) {
            return null;
        }
        int fieldsStart = lineStart + prefix.length();
        char delimiter = prefix.charAt(prefix.length() - 1);
        if ("|,;:".indexOf(delimiter) < 0 || start < fieldsStart || start - fieldsStart > 64
                || text.charAt(start - 1) != delimiter || end < lineEnd && text.charAt(end) != delimiter) {
            return null;
        }
        int nextDelimiter = text.indexOf(delimiter, start);
        if (nextDelimiter >= 0 && nextDelimiter < end) {
            return null; // 여러 필드를 가로지르는 선택에는 이 위치 규칙을 제안하지 않는다.
        }
        // 위치 근거에 앞 필드 값 자체를 복제하지 않고 ASCII 문자 종류·길이와 구분자만 사용한다.
        StringBuilder pattern = new StringBuilder("(?<![^\\n])").append(literal(prefix));
        int length = 0;
        for (int i = fieldsStart; i < start; i++) {
            char c = text.charAt(i);
            if (c == delimiter) {
                if (length > 0) {
                    pattern.append("[A-Za-z0-9_-]{").append(length).append('}');
                }
                pattern.append(literal(String.valueOf(delimiter)));
                length = 0;
            } else if (kind(c) == 'D' || kind(c) == 'U' || kind(c) == 'L' || c == '-' || c == '_') {
                length++;
            } else {
                return null;
            }
        }
        return pattern.toString();
    }

    private static boolean keyChar(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.'
                || c == '-' || c >= '가' && c <= '힣';
    }

    /** 문자 종류(D 숫자, U 대문자, L 소문자, H 한글 음절, S 구분자 1자, X 지원하지 않는 문자) */
    private static char kind(char c) {
        if (c >= '0' && c <= '9') {
            return 'D';
        }
        if (c >= 'A' && c <= 'Z') {
            return 'U';
        }
        if (c >= 'a' && c <= 'z') {
            return 'L';
        }
        if (c >= '가' && c <= '힣') {
            return 'H';
        }
        if (c == ' ' || "-_./:@#+()".indexOf(c) >= 0) {
            return 'S';
        }
        return 'X';
    }

    /** 값을 같은 종류 문자의 연속 구간으로 나눈다(구분자는 1자씩) */
    private static List<String> runs(String v) {
        List<String> out = new ArrayList<String>();
        int i = 0;
        while (i < v.length()) {
            char k = kind(v.charAt(i));
            int j = i + 1;
            while (k != 'S' && j < v.length() && kind(v.charAt(j)) == k) {
                j++;
            }
            out.add(v.substring(i, j));
            i = j;
        }
        return out;
    }

    /** 모양 서명(종류 순서와 구분자): 같은 서명의 값은 같은 패턴으로 일반화할 수 있다 */
    private static String signature(String v) {
        StringBuilder b = new StringBuilder();
        for (String r : runs(v)) {
            char k = kind(r.charAt(0));
            b.append(k == 'S' ? "S" + r : String.valueOf(k)).append('|');
        }
        return b.toString();
    }

    /**
     * 같은 모양의 값들을 안전 정규식으로 일반화한다. 숫자·한글은 항상 문자 종류와 길이로만 쓰고, 영문 구간은 서로 다른 값 2개
     * 이상에서 같고 값 전체가 아닐 때만 리터럴로 남긴다(실제 값 비복제, ADV-06·13). 지원하지 않는 문자가 있으면 null.
     * 인증정보처럼 공통 접두어도 비밀의 일부일 수 있는 값은 keepLiterals=false로 영문 구간도 문자 종류로만 쓴다(M88).
     */
    static String generalize(List<String> values) {
        return generalize(values, true);
    }

    static String generalize(List<String> values, boolean keepLiterals) {
        List<List<String>> all = new ArrayList<List<String>>();
        for (String v : values) {
            if (v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0) {
                return null;
            }
            all.add(runs(v));
        }
        String sig = signature(values.get(0));
        for (String v : values) {
            if (!signature(v).equals(sig)) {
                return null;
            }
        }
        Set<String> distinct = new HashSet<String>(values);
        StringBuilder p = new StringBuilder();
        List<String> first = all.get(0);
        for (int i = 0; i < first.size(); i++) {
            char k = kind(first.get(i).charAt(0));
            if (k == 'X') {
                return null;
            }
            if (k == 'S') {
                p.append(literal(first.get(i))); // 구분자는 구조이므로 그대로 쓴다(메타 문자만 이스케이프)
                continue;
            }
            int min = Integer.MAX_VALUE;
            int max = 0;
            boolean same = true;
            for (List<String> r : all) {
                min = Math.min(min, r.get(i).length());
                max = Math.max(max, r.get(i).length());
                same &= r.get(i).equals(first.get(i));
            }
            if (keepLiterals && (k == 'U' || k == 'L') && same && distinct.size() >= 2 && first.size() > 1
                    && first.get(i).length() >= 2) {
                p.append(first.get(i)); // 여러 값에 공통인 업무 접두어(예: 코드 문자)
                continue;
            }
            p.append(k == 'D' ? "[0-9]" : k == 'U' ? "[A-Z]" : k == 'L' ? "[a-z]" : "[\\uAC00-\\uD7A3]");
            p.append(min == max ? "{" + min + "}" : "{" + min + "," + max + "}");
        }
        return p.toString();
    }

    /**
     * 값 양 끝 문자 종류에 맞춘 경계(1자 고정 lookaround). 숫자로 끝나는 값은 뒤에 숫자만 금지하므로 한글 조사가 바로 붙은
     * "EMP-123456입니다"도 일치한다. 구분자로 시작·끝나는 값은 경계를 두지 않는다.
     */
    static String bounded(String core, String value) {
        return edge(kind(value.charAt(0)), true) + core + edge(kind(value.charAt(value.length() - 1)), false);
    }

    private static String edge(char k, boolean before) {
        String cls = k == 'D' ? "0-9" : k == 'U' || k == 'L' ? "0-9A-Za-z" : k == 'H' ? "\\uAC00-\\uD7A3" : null;
        return cls == null ? "" : before ? "(?<![" + cls + "])" : "(?![" + cls + "])";
    }

    /** YAML·정규식 리터럴로 쓰기 위해 정규식 메타 문자를 이스케이프한다 */
    static String literal(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if ("\\.[]{}()*+?^$|".indexOf(c) >= 0) {
                b.append('\\');
            }
            b.append(c);
        }
        return b.toString();
    }

    // ------------------------------------------------------------ 실행 상태

    /** 대상 하나의 분석 상태 */
    private static final class Spot {
        final int sample;
        final RuleSuggestionRequest.Target target;
        final String value;
        final RuleSuggestionResult.TargetState state;
        final String detectedType;
        final ProtectionAction detectedAction;
        final io.javaprivacykit.ValidationResult typeValidation;
        final boolean typeConflict;
        final String anchor;
        final String record;
        final String relativeRecord;
        int group;

        Spot(int sample, RuleSuggestionRequest.Target target, String value, RuleSuggestionResult.TargetState state,
             String detectedType, ProtectionAction detectedAction, String anchor, String record, String relativeRecord,
             io.javaprivacykit.ValidationResult typeValidation, boolean typeConflict) {
            this.sample = sample;
            this.target = target;
            this.value = value;
            this.state = state;
            this.detectedType = detectedType;
            this.detectedAction = detectedAction;
            this.typeValidation = typeValidation;
            this.typeConflict = typeConflict;
            this.anchor = anchor;
            this.record = record;
            this.relativeRecord = relativeRecord;
        }
    }

    /** 그룹 후보(검증 전) */
    private static final class Draft {
        final RuleSuggestion.Kind kind;
        final String type;
        final Map<String, Object> rule;
        final String formatType;
        final String format;
        final boolean actionChange;
        final List<String> reasons;

        Draft(RuleSuggestion.Kind kind, String type, Map<String, Object> rule, String formatType, String format, boolean actionChange,
              List<String> reasons) {
            this.kind = kind;
            this.type = type;
            this.rule = rule;
            this.formatType = formatType;
            this.format = format;
            this.actionChange = actionChange;
            this.reasons = reasons;
        }
    }

    private static final class Run {
        private final PrivacyKit baseline;
        private final JpkConfig base;
        private final Function<JpkConfig, PrivacyKit> factory;
        private final RuleSuggestionRequest request;
        private final List<RuleSuggestionRequest.Sample> samples;
        private final List<java.util.BitSet> baseHidden = new ArrayList<java.util.BitSet>();
        private boolean baselineConclusive = true;
        private final boolean standaloneApply;
        private final List<Spot> spots = new ArrayList<Spot>();
        private final Set<String> usedIds = new HashSet<String>();
        private final io.javaprivacykit.internal.text.WorkLimit work =
                new io.javaprivacykit.internal.text.WorkLimit(6_000_000L);

        Run(PrivacyKit baseline, JpkConfig base, Function<JpkConfig, PrivacyKit> factory, RuleSuggestionRequest request,
            boolean standaloneApply) {
            this.baseline = baseline;
            this.base = base;
            this.factory = factory;
            this.request = request;
            this.standaloneApply = standaloneApply;
            this.samples = request.samples();
        }

        RuleSuggestionResult execute() {
            // ① 현재 설정의 보호 결과
            for (int i = 0; i < samples.size(); i++) {
                RuleSuggestionRequest.Sample s = samples.get(i);
                charge(s.text().length() + s.targets().size());
                io.javaprivacykit.SimulationResult simulation = baseline.simulate(io.javaprivacykit.internal.core.RequestText.of(s.text(),request.inputFormat()));
                ProtectionResult r = simulation.current();
                java.util.BitSet h = simulation.protectedPositions(false);
                baselineConclusive &= conclusive(r);
                baseHidden.add(h);
                for (RuleSuggestionRequest.Target t : s.targets()) {
                    spots.add(spot(i, s.text(), t, r, h));
                }
            }
            List<String> reasons = new ArrayList<String>();
            int unprotected = 0;
            boolean typeConflict = false;
            for (Spot sp : spots) {
                unprotected += sp.state == RuleSuggestionResult.TargetState.PROTECTED ? 0 : 1;
                typeConflict |= sp.typeConflict;
            }
            if (typeConflict) {
                reasons.add("TYPE_SELECTION_CONFLICT");
                return result(RuleSuggestionResult.Status.NEEDS_REVIEW, Collections.<RuleSuggestion>emptyList(), reasons);
            }
            if (unprotected == 0 && baselineConclusive) {
                reasons.add("CURRENT_POLICY_PROTECTS_ALL");
                return result(RuleSuggestionResult.Status.ALREADY_PROTECTED, Collections.<RuleSuggestion>emptyList(),
                        reasons);
            }
            collectIds();
            // ② 그룹화(필드 이름 → 값 모양 → 개별)
            Map<String, List<Spot>> groups = new LinkedHashMap<String, List<Spot>>();
            for (Spot sp : spots) {
                if (sp.state == RuleSuggestionResult.TargetState.PROTECTED) {
                    continue;
                }
                String key = sp.target.group() > 0 ? "G:" + sp.target.group()
                        : (sp.record != null ? "R:" + sp.record : sp.anchor != null ? "A:" + sp.anchor
                        : sp.relativeRecord != null ? "P:" + sp.relativeRecord
                        : "S:" + signature(sp.value)) + "/" + format(sp.target) + "/" + explicitType(sp.target);
                List<Spot> g = groups.get(key);
                if (g == null) {
                    if (groups.size() >= MAX_GROUPS) {
                        throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED,
                                "rule suggestion supports at most " + MAX_GROUPS + " target groups");
                    }
                    g = new ArrayList<Spot>();
                    groups.put(key, g);
                }
                g.add(sp);
                sp.group = new ArrayList<String>(groups.keySet()).indexOf(key) + 1; // 그룹 번호(처음 나온 순서, 1부터)
            }
            // ③ 그룹별 후보
            List<List<Draft>> drafts = new ArrayList<List<Draft>>();
            int unsupported = 0;
            for (List<Spot> g : groups.values()) {
                charge(g.size());
                List<Draft> d = drafts(g);
                unsupported += d.isEmpty() ? 1 : 0;
                drafts.add(d);
            }
            if (unsupported > 0) {
                reasons.add("GROUP_UNSUPPORTED");
            }
            // ④ 후보 조합(그룹마다 k번째 후보, 없으면 첫 후보) 및 검증
            List<RuleSuggestion> verified = new ArrayList<RuleSuggestion>();
            Set<String> seen = new HashSet<String>();
            if (request.recordUnit != null) {
                Draft layout = recordLayout();
                RuleSuggestion candidate = layout == null ? null : verify(Collections.singletonList(layout), false);
                if (candidate != null && seen.add(candidate.yaml())) {
                    verified.add(candidate);
                } else {
                    reasons.add("RECORD_LAYOUT_NEEDS_STABLE_SELECTOR");
                }
            }
            for (int k = 0; k < RuleSuggestionRequest.MAX_SUGGESTIONS; k++) {
                charge(1);
                List<Draft> pick = new ArrayList<Draft>();
                boolean any = false;
                for (List<Draft> d : drafts) {
                    if (d.isEmpty()) {
                        continue;
                    }
                    any |= k < d.size();
                    pick.add(d.get(Math.min(k, d.size() - 1)));
                }
                if (!any || pick.isEmpty()) {
                    break;
                }
                RuleSuggestion s = verify(pick, unsupported > 0);
                if (s != null && seen.add(s.yaml())) {
                    verified.add(s);
                }
            }
            // 검증 통과 후보를 먼저(같은 상태 안에서는 단순한 방식 순서 유지)
            List<RuleSuggestion> ordered = new ArrayList<RuleSuggestion>();
            for (RuleSuggestion s : verified) {
                if (s.status() == RuleSuggestion.Status.VERIFIED) {
                    ordered.add(s);
                }
            }
            for (RuleSuggestion s : verified) {
                if (s.status() != RuleSuggestion.Status.VERIFIED) {
                    ordered.add(s);
                }
            }
            List<RuleSuggestion> top = ordered.subList(0, Math.min(ordered.size(), request.maxSuggestions()));
            RuleSuggestionResult.Status status = top.isEmpty() ? RuleSuggestionResult.Status.UNAVAILABLE
                    : top.get(0).status() == RuleSuggestion.Status.VERIFIED ? RuleSuggestionResult.Status.VERIFIED
                    : RuleSuggestionResult.Status.NEEDS_REVIEW;
            if (top.isEmpty()) {
                reasons.add("MORE_SAMPLES_NEEDED");
            }
            reasons.add("SAMPLE_CHECK_IS_NOT_PRODUCTION_ACCURACY");
            return result(status, top, reasons);
        }

        private RuleSuggestionResult result(RuleSuggestionResult.Status status, List<RuleSuggestion> suggestions,
                                            List<String> reasons) {
            List<RuleSuggestionResult.TargetResult> out = new ArrayList<RuleSuggestionResult.TargetResult>();
            for (Spot sp : spots) {
                out.add(new RuleSuggestionResult.TargetResult(sp.sample, sp.target.start(), sp.target.end(), sp.state,
                        sp.detectedType, sp.group, explicitType(sp.target) == null ? null
                        : explicitType(sp.target).id(), safeFormat(format(sp.target), sp.value), sp.typeValidation, sp.typeConflict));
            }
            return new RuleSuggestionResult(status, base.revision(), out, suggestions, reasons);
        }

        private Spot spot(int sample, String text, RuleSuggestionRequest.Target t, ProtectionResult r, java.util.BitSet h) {
            String value = text.substring(t.start(), t.end());
            PrivacyType requested = explicitType(t);
            String detected = null;
            ProtectionAction action = null;
            for (ProtectionResult.Item it : r.items()) {
                if (it.finding().start() <= t.start() && it.finding().end() >= t.end()) {
                    if (detected == null || requested != null && requested.equals(it.finding().type())) {
                        detected = it.finding().type().id();
                        action = it.action();
                    }
                    if (requested == null || requested.equals(it.finding().type())) { break; }
                }
            }
            PrivacyType type = requested != null ? requested : PrivacyType.of(detected != null ? detected : NEUTRAL_TYPE);
            if (detected != null) {
                detectedTypes.put(t, PrivacyType.of(detected)); // 기본 포맷 해석(format)에 쓰는 대상별 탐지 유형
            }
            int firstHidden = h.nextSetBit(t.start());
            RuleSuggestionResult.TargetState state = conclusive(r) && typeCovered(r, t, requested) && meets(value, t.start(), h, format(t), type)
                    ? RuleSuggestionResult.TargetState.PROTECTED
                    : firstHidden < 0 || firstHidden >= t.end() ? RuleSuggestionResult.TargetState.UNPROTECTED
                    : RuleSuggestionResult.TargetState.PARTIAL;
            String anchor = anchor(text, t.start());
            String record = recordPrefix(text, t.start(), t.end());
            String relative = state == RuleSuggestionResult.TargetState.PROTECTED || anchor != null || record != null
                    ? null : relativeRecordPrefix(text, t.start(), t.end());
            io.javaprivacykit.ValidationResult validation = null;
            if (requested != null || detected != null) {
                if (io.javaprivacykit.classification.TypeCatalog.builtIn().find(type) != null) {
                    charge(value.length());
                    // 기존 검증기를 재사용한다. 독립 값의 형식 인식은 보호 강제 여부와 별개다.
                    validation = baseline.validate(type, value);
                }
            }
            boolean typeConflict = false;
            if (requested != null && detected != null && !requested.id().equals(detected)
                    && validation != null && !validation.valid() && standalonePattern(requested)) {
                PrivacyType other = PrivacyType.of(detected);
                if (standalonePattern(other)) {
                    charge(value.length());
                    typeConflict = baseline.validate(other, value).valid();
                }
            }
            return new Spot(sample, t, value, state, detected, action, anchor, record, relative, validation, typeConflict);
        }

        /** 문맥 의존/업무 정의 유형은 단독 값 검사 미인식만으로 선택을 금지하지 않는다. */
        private static boolean standalonePattern(PrivacyType type) {
            io.javaprivacykit.classification.TypeInfo info = io.javaprivacykit.classification.TypeCatalog.builtIn().find(type);
            return info != null && (info.detectionMethod() == io.javaprivacykit.classification.DetectionMethod.PATTERN
                    || info.detectionMethod() == io.javaprivacykit.classification.DetectionMethod.VALIDATED_PATTERN);
        }

        /** 다른 유형의 가림만으로 명시 선택한 유형의 검증을 통과시키지 않는다. */
        private static boolean typeCovered(ProtectionResult r, RuleSuggestionRequest.Target t, PrivacyType requested) {
            if (requested == null) { return true; }
            for (ProtectionResult.Item item : r.items()) {
                if (requested.equals(item.finding().type()) && item.finding().start() <= t.start()
                        && item.finding().end() >= t.end()) { return true; }
            }
            return false;
        }

        private PrivacyType explicitType(RuleSuggestionRequest.Target target) {
            return target.type() != null ? target.type() : request.type();
        }

        /**
         * 결과 메타데이터에 되돌려 보이는 요청 포맷(M28). 포맷 문자열 안에 선택한 원문 값(또는 영숫자 핵심 4자 이상)이 들어 있으면
         * 원문을 다시 출력하지 않도록 포맷 전체를 [REDACTED]로 바꾼다. 포맷 자체의 보호 효과 판정은 원래 포맷으로 한다.
         */
        private String safeFormat(String format, String value) {
            if (format == null || value == null || value.trim().isEmpty()) {
                return format;
            }
            String core = alnum(value);
            return format.contains(value.trim()) || core.length() >= 4 && alnum(format).contains(core) ? "[REDACTED]" : format;
        }

        private String alnum(String v) {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < v.length(); ) {
                int cp = v.codePointAt(i);
                if (Character.isLetterOrDigit(cp)) {
                    b.appendCodePoint(Character.toLowerCase(cp));
                }
                i += Character.charCount(cp);
            }
            return b.toString();
        }

        /** 대상별 기존 탐지 유형(유형 미지정 선택값의 기본 포맷 해석용, M27). spot에서 대상마다 한 번 기록한다. */
        private final java.util.IdentityHashMap<RuleSuggestionRequest.Target, PrivacyType> detectedTypes =
                new java.util.IdentityHashMap<RuleSuggestionRequest.Target, PrivacyType>();

        private String format(RuleSuggestionRequest.Target target) {
            String f = target.format() != null ? target.format() : request.format();
            // 인증정보 유형은 완전 제거(REDACT)만 허용되므로, 포맷을 지정하지 않은 기본 요청은 제품 정책과 같은 REDACT를 쓴다(M27).
            // 유형을 지정하지 않은 선택값은 기존 탐지가 확인한 유형(이미 보호된 값 포함)을 기준으로 같은 규칙을 적용한다.
            PrivacyType t = explicitType(target) != null ? explicitType(target) : detectedTypes.get(target);
            if (target.format() == null && RuleSuggestionRequest.DEFAULT_FORMAT.equals(f) && t != null
                    && io.javaprivacykit.internal.rule.MandatoryProtection.authentication(t)) {
                return "REDACT";
            }
            return f;
        }

        private void collectIds() {
            for (String section : Arrays.asList("rules", "patterns", "layouts", "dictionaries")) {
                Object entries = base.tree().get(section);
                if (entries instanceof List) {
                    for (Object e : (List<?>) entries) {
                        if (e instanceof Map && ((Map<?, ?>) e).get("id") != null) {
                            usedIds.add(String.valueOf(((Map<?, ?>) e).get("id")));
                        }
                    }
                }
            }
        }

        /** 값과 무관하고 기존 ID와 겹치지 않는 규칙 ID */
        private String newId(String type) {
            String prefix = "SUGGESTED_" + (type.length() > 40 ? type.substring(0, 40) : type) + "_";
            for (int n = 1; ; n++) {
                if (usedIds.add(prefix + n)) {
                    return prefix + n;
                }
            }
        }

        /** 그룹 하나의 후보: 유형 형식 → 필드 이름 뒤 값 규칙 → 값 형식 패턴 규칙(단순한 방식 우선, ADV-06) */
        private List<Draft> drafts(List<Spot> g) {
            List<Draft> out = new ArrayList<Draft>();
            String detected = g.get(0).detectedType;
            ProtectionAction action = g.get(0).detectedAction;
            boolean sameType = detected != null;
            Set<String> distinct = new LinkedHashSet<String>();
            PrivacyType requested = explicitType(g.get(0).target);
            String format = format(g.get(0).target);
            String anchor = g.get(0).anchor;
            String record = g.get(0).record;
            String relative = g.get(0).relativeRecord;
            for (Spot sp : g) {
                if (!format.equals(format(sp.target)) || !java.util.Objects.equals(requested, explicitType(sp.target))) {
                    throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "suggestion group has conflicting protection");
                }
                sameType &= detected != null && detected.equals(sp.detectedType);
                if (!java.util.Objects.equals(anchor, sp.anchor)) {
                    anchor = null;
                }
                if (!java.util.Objects.equals(record, sp.record)) {
                    record = null;
                }
                if (!java.util.Objects.equals(relative, sp.relativeRecord)) {
                    relative = null;
                }
                distinct.add(sp.value);
            }
            String type = requested != null ? requested.id() : sameType ? detected : NEUTRAL_TYPE;
            List<String> common = new ArrayList<String>();
            if (distinct.size() == 1) {
                common.add("SINGLE_VALUE_GENERALIZED"); // 값 하나로 일반화: 다른 형태가 있으면 샘플 추가 권장
            }
            if (sameType && action != ProtectionAction.ALLOW
                    && (requested == null || requested.id().equals(detected))) {
                List<String> r = new ArrayList<String>(Arrays.asList("TYPE_ALREADY_DETECTED", "AFFECTS_ALL_VALUES_OF_TYPE"));
                out.add(new Draft(RuleSuggestion.Kind.TYPE_FORMAT, detected, null, detected, format,
                        action != ProtectionAction.MASK, r));
            }
            io.javaprivacykit.classification.TypeInfo selected = requested == null ? null
                    : io.javaprivacykit.classification.TypeCatalog.builtIn().find(requested);
            if (selected != null && !selected.enabledByDefault() && !baseline.enabledTypes().contains(requested)) {
                out.add(new Draft(RuleSuggestion.Kind.TYPE_ENABLE, type, null, type, format, true,
                        Arrays.asList("TYPE_EXPLICIT_ACTIVATION", "AFFECTS_ALL_VALUES_OF_TYPE")));
            }
            if (record != null) {
                // 레코드 전체 선택: 같은 식별 접두어로 시작하는 줄 전체를 가린다(다른 레코드 형식은 영향 없음).
                // 반복 상한은 안전 정규식 한도(1000) 안에서 정하며 더 긴 레코드는 검증 결과로 드러난다.
                List<String> r = new ArrayList<String>(Collections.singletonList("RECORD_PREFIX"));
                r.addAll(common);
                out.add(new Draft(RuleSuggestion.Kind.RECORD_RULE, type, rule(type, null,
                        "(?<![^\\n])" + literal(record) + "[^\\r\\n]{0,1000}", format), null, format, false, r));
                return out;
            }
            List<String> values = new ArrayList<String>(distinct);
            // 인증정보(요청 유형 또는 기존 탐지 유형)의 공통 접두어는 사용자 확인 없이 규칙·YAML에 복제하지 않는다(M88, ADV-13).
            boolean secret = requested != null && io.javaprivacykit.internal.rule.MandatoryProtection.authentication(requested);
            for (Spot sp : g) {
                secret |= sp.detectedType != null
                        && io.javaprivacykit.internal.rule.MandatoryProtection.authentication(PrivacyType.of(sp.detectedType));
            }
            String shape = generalize(values, !secret);
            if (anchor != null) {
                List<String> r = new ArrayList<String>(Collections.singletonList("FIELD_NAME_BEFORE_VALUE"));
                String pattern;
                if (anchor.startsWith("\"")) {
                    // JSON 이스케이프를 나누지 않고 원문의 값 범위를 대상으로 한다. 후보 결과 또한 같은 JSON 파서로 확인한다.
                    pattern = "(?![*#●•×]{1,64}\")(?:[^\"\\\\\\r\\n]|\\\\(?:[\"\\\\/bfnrt]|u[0-9A-Fa-f]{4})){1,64}(?=\")";
                    r.add("JSON_VALUE_BOUNDARY");
                } else if (shape != null) {
                    r.add("COMMON_VALUE_SHAPE");
                    String v = values.get(0);
                    pattern = shape + edge(kind(v.charAt(v.length() - 1)), false);
                } else {
                    r.add("VALUE_SHAPES_DIFFER");
                    pattern = "[^\\s\"',;&|<>]{1,64}"; // 필드 값 전체(구분자 전까지, 상한 있음)
                }
                r.addAll(common);
                Map<String, Object> fieldRule;
                if (anchor.startsWith("\"")) {
                    fieldRule = rule(type, anchor, pattern, format);
                } else {
                    // 키의 일부만 일치하거나 다른 키의 접미사인 경우를 제외한다. 구분자 주변 가변 공백 허용.
                    // 전체 일치가 아닌 값 캡처만 보호해 로그의 키와 구분자를 보존한다.
                    String key = literal(anchor.substring(0, anchor.length() - 1));
                    String separator = literal(anchor.substring(anchor.length() - 1));
                    String full = "(?<![A-Za-z0-9_.\\-\\uAC00-\\uD7A3])" + key
                            + "[ \\t]{0,32}" + separator + "[ \\t]{0,32}(" + pattern + ")";
                    fieldRule = rule(type, null, full, format);
                    fieldRule.put("targetGroup", "1");
                }
                out.add(new Draft(RuleSuggestion.Kind.FIELD_RULE, type, fieldRule, null, format, false, r));
            }
            if (relative != null && shape != null) {
                Spot first = g.get(0);
                char separator = samples.get(first.sample).text().charAt(first.target.start() - 1);
                String delimiter = literal(String.valueOf(separator));
                Map<String, Object> patch = rule(type, null, relative + "(" + shape + ")(?:" + delimiter + "|[\\r\\n]|$)", format);
                patch.put("targetGroup", "1"); // 주변 필드는 조건으로만 쓰고 캡처된 필드만 보호한다.
                List<String> r = new ArrayList<String>(Collections.singletonList("RECORD_RELATIVE_FIELD"));
                r.addAll(common);
                out.add(new Draft(RuleSuggestion.Kind.RECORD_RULE, type, patch, null, format, false, r));
            }
            if (shape != null && runs(values.get(0)).size() > 1) {
                // 한 종류 문자만으로 된 값(예: 한글 이름, 영문 단어)은 필드 이름 없이 일반화하면 정상 단어까지 가리므로 제외한다.
                List<String> r = new ArrayList<String>(Collections.singletonList("COMMON_VALUE_SHAPE"));
                r.addAll(common);
                out.add(new Draft(RuleSuggestion.Kind.PATTERN_RULE, type, rule(type, null, bounded(shape, values.get(0)), format),
                        null, format, false, r));
            }
            if (requested != null && selected != null) {
                String word = publicContext(g, requested);
                if (word != null) {
                    Map<String, Object> dictionary = new LinkedHashMap<String, Object>();
                    dictionary.put("id", newId("CONTEXT"));
                    dictionary.put("type", requested.id());
                    dictionary.put("entries", Collections.singletonList(word));
                    dictionary.put("purpose", "CONTEXT");
                    out.add(new Draft(RuleSuggestion.Kind.CONTEXT_DICTIONARY, requested.id(), dictionary,
                            requested.id(), format, true, Collections.singletonList("PUBLIC_CONTEXT_KEY")));
                }
            }
            return out;
        }

        private String publicContext(List<Spot> group, PrivacyType type) {
            for (String word : Arrays.asList("tel", "phone", "address", "passport", "생년월일", "연락처", "사번")) {
                // 가상 역할(phone·address 등)은 가능한 실제 유형으로 펼쳐 비교한다.
                java.util.Set<PrivacyType> typed = io.javaprivacykit.internal.core.RoleDictionary.concrete(
                        io.javaprivacykit.internal.core.RoleDictionary.known(word));
                if (!typed.contains(type)) {
                    continue;
                }
                boolean common = true;
                for (Spot spot : group) {
                    String text = samples.get(spot.sample).text();
                    int end = spot.target.start();
                    common &= text.substring(Math.max(0, end - 32), end).toLowerCase(java.util.Locale.ROOT).contains(word);
                }
                if (common) {
                    return word;
                }
            }
            return null;
        }

        private Map<String, Object> rule(String type, String anchor, String pattern, String format) {
            Map<String, Object> rule = new LinkedHashMap<String, Object>();
            rule.put("id", newId(type));
            rule.put("type", type);
            if (anchor != null) {
                rule.put("anchor", anchor);
            }
            rule.put("pattern", pattern);
            rule.put("action", "MASK");
            rule.put("format", format);
            return rule;
        }

        /** 그룹 후보를 하나의 최소 변경 YAML로 합쳐 별도 인스턴스로 모든 샘플을 검증한다 */
        private RuleSuggestion verify(List<Draft> pick, boolean partialGroups) {
            Map<String, Object> root = new LinkedHashMap<String, Object>();
            Map<String, Object> formats = new LinkedHashMap<String, Object>();
            Map<String, Object> actions = new LinkedHashMap<String, Object>();
            List<Object> rules = new ArrayList<Object>();
            List<Object> layouts = new ArrayList<Object>();
            List<Object> dictionaries = new ArrayList<Object>();
            Set<String> enabledTypes = new LinkedHashSet<String>();
            List<String> ids = new ArrayList<String>();
            Set<String> reasons = new LinkedHashSet<String>();
            for (Draft d : pick) {
                if (d.formatType != null) {
                    Object previous = formats.put(d.formatType, d.format);
                    if (previous != null && !previous.equals(d.format)) {
                        return null; // 한 유형의 전역 포맷은 두 그룹에서 동시에 다르게 지정할 수 없다.
                    }
                    if (d.actionChange) {
                        actions.put(d.formatType, "MASK");
                    }
                    if (d.kind == RuleSuggestion.Kind.TYPE_ENABLE) {
                        enabledTypes.add(d.type);
                    } else if (d.kind == RuleSuggestion.Kind.CONTEXT_DICTIONARY) {
                        dictionaries.add(d.rule);
                        ids.add(String.valueOf(d.rule.get("id")));
                    }
                } else if (d.kind == RuleSuggestion.Kind.RECORD_LAYOUT) {
                    layouts.add(d.rule);
                    ids.add(String.valueOf(d.rule.get("id")));
                } else {
                    rules.add(d.rule);
                    ids.add(String.valueOf(d.rule.get("id")));
                }
                reasons.addAll(d.reasons);
            }
            if (!formats.isEmpty()) {
                Map<String, Object> policy = new LinkedHashMap<String, Object>();
                if (!actions.isEmpty()) {
                    policy.put("actions", actions);
                }
                policy.put("formats", formats);
                root.put("policy", policy);
            }
            if (!rules.isEmpty()) {
                root.put("rules", rules);
            }
            if (!layouts.isEmpty()) {
                root.put("layouts", layouts);
            }
            if (!dictionaries.isEmpty()) {
                root.put("dictionaries", dictionaries);
            }
            if (!enabledTypes.isEmpty()) {
                Object original = base.value("detection.enable");
                if (original instanceof List) {
                    for (Object type : (List<?>) original) {
                        enabledTypes.add((String) type);
                    }
                }
                root.put("detection", Collections.singletonMap("enable", new ArrayList<String>(enabledTypes)));
            }
            String yaml = Yaml.write(root);
            for (Spot sp : spots) {
                // 실제 값(또는 정규식 이스케이프 변형)이 설정에 복제되면 후보로 내지 않는다(ADV-13).
                if (sp.value.length() >= 3 && (yaml.contains(sp.value) || yaml.contains(literal(sp.value)))) {
                    return null;
                }
            }
            JpkConfig candidate;
            try {
                candidate = base.override(yaml);
            } catch (PrivacyKitException e) {
                return null; // 기존 검증을 통과하지 못한 후보는 제시하지 않는다
            }
            int total = spots.size();
            int protectedTargets = 0;
            int extra = 0;
            int negative = 0;
            int reduced = 0;
            boolean complete = baselineConclusive;
            List<String> preview = new ArrayList<String>();
            List<String> details = new ArrayList<>();
            boolean previewSafe = true;
            // 실패한 팩토리가 기준 인스턴스를 닫거나 호출자 메시지를 노출하지 않게 한다.
            PrivacyKit created = factory.apply(candidate);
            if (created == null || created == baseline) {
                throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "candidate factory must return a new instance");
            }
            try (PrivacyKit kit = created) {
                for (int i = 0; i < samples.size(); i++) {
                    RuleSuggestionRequest.Sample s = samples.get(i);
                    String text = s.text();
                    charge(text.length() + s.targets().size());
                    io.javaprivacykit.SimulationResult simulation = kit.simulate(io.javaprivacykit.internal.core.RequestText.of(text,request.inputFormat()));
                    ProtectionResult r = simulation.current();
                    complete &= conclusive(r) && r.residual().isEmpty();
                    if (request.inputFormat() != io.javaprivacykit.protection.InputFormat.TEXT && structuredJson(text)) {
                        complete &= structuredJson(r.text());
                    }
                    java.util.BitSet h = simulation.protectedPositions(false);
                    java.util.BitSet before = baseHidden.get(i);
                    boolean[] inTarget = new boolean[text.length()];
                    for (RuleSuggestionRequest.Target t : s.targets()) {
                        Arrays.fill(inTarget, t.start(), t.end(), true);
                        Spot spot = spotFor(i, t);
                        PrivacyType requested = explicitType(t);
                        PrivacyType type = requested != null ? requested
                                : PrivacyType.of(spot.detectedType == null ? NEUTRAL_TYPE : spot.detectedType);
                        boolean ok = conclusive(r) && typeCovered(r, t, requested)
                                && meets(text.substring(t.start(), t.end()), t.start(), h,
                                format(t), type);
                        protectedTargets += ok ? 1 : 0;
                        detail(details,i,ok?"PROTECTED":"UNMET",t.start(),t.end());
                        previewSafe &= ok; // 요청 수준보다 많이 보이는 대상이 있으면 미리보기를 내지 않는다
                    }
                    // 집계와 동시에 추가 보호·보호 감소의 연속 좌표를 기록한다. 원문은 저장하지 않는다.
                    int from=-1;
                    String state=null;
                    for (int p=0;p<=text.length();p++){
                        String next=null;
                        if(p<text.length()&&content(text.charAt(p))){
                            if(h.get(p)&&!before.get(p)&&!inTarget[p]){
                                if(s.negative()){negative++;next="NEGATIVE";}
                                else{extra++;next="EXTRA";}
                            }else if(before.get(p)&&!h.get(p)){reduced++;next="REDUCED";}
                        }
                        if(!java.util.Objects.equals(state,next)){
                            if(state!=null)detail(details,i,state,from,p);
                            state=next;
                            from=p;
                        }
                    }
                    if (!s.negative()) {
                        preview.add(safePreview(text, h));
                    }
                }
            } catch (PrivacyKitException e) {
                return null; // 인스턴스를 만들 수 없는 후보(키 경로 등)는 제시하지 않는다
            }
            if (protectedTargets < total) {
                reasons.add("TARGET_NOT_PROTECTED");
            }
            if (extra > 0) {
                reasons.add("EXTRA_PROTECTION_IN_SAMPLES");
            }
            if (negative > 0) {
                reasons.add("NEGATIVE_SAMPLE_CHANGED");
            }
            if (reduced > 0) {
                reasons.add("EXISTING_PROTECTION_REDUCED");
            }
            if (!complete) {
                reasons.add("INCOMPLETE_RESULT");
            }
            if (partialGroups) {
                reasons.add("GROUP_UNSUPPORTED");
            }
            if (!standaloneApply) {
                reasons.add("BUILDER_OVERRIDES_REQUIRED");
            }
            boolean ok = protectedTargets == total && extra == 0 && negative == 0 && reduced == 0 && complete
                    && !partialGroups;
            if (!previewSafe) {
                preview.clear(); // 가려지지 않은 대상이 있으면 미리보기로 원문을 다시 보여 주지 않는다
                reasons.add("PREVIEW_WITHHELD");
            }
            return new RuleSuggestion(pick.get(0).kind, ok ? RuleSuggestion.Status.VERIFIED
                    : RuleSuggestion.Status.NEEDS_REVIEW, pick.get(0).type, ids, yaml, new ArrayList<String>(reasons),
                    total, protectedTargets, extra, negative, reduced, preview, details, base, standaloneApply);
        }

        // 상세 내역은 상한과 생략 여부를 명시하며 총계는 끝까지 계산한다.
        private static void detail(List<String> details,int sample,String state,int start,int end){
            if(details.size()<256)details.add((sample+1)+" "+state+" ["+start+","+end+")");
            else if(details.size()==256)details.add("TRUNCATED");
        }

        private void charge(long amount) {
            if (Thread.currentThread().isInterrupted()) {
                throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "rule suggestion cancelled");
            }
            try { work.spend(amount); } catch (io.javaprivacykit.internal.text.WorkLimit.Exhausted e) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "rule suggestion work limit exceeded");
            }
        }

        private boolean structuredJson(String text) {
            String trimmed = text.trim();
            if (!(trimmed.startsWith("{") || trimmed.startsWith("["))) {
                return false;
            }
            try {
                Object value = io.javaprivacykit.internal.json.Json.parse(text);
                return value instanceof Map || value instanceof List;
            } catch (IllegalArgumentException e) {
                return false;
            }
        }

        private Spot spotFor(int sample, RuleSuggestionRequest.Target target) {
            for (Spot spot : spots) {
                if (spot.sample == sample && spot.target == target) {
                    return spot;
                }
            }
            throw new IllegalStateException("suggestion target is missing");
        }

        private Draft recordLayout() {
            String prefix = null;
            int recordLength = -1;
            List<Map<String, Object>> referenceFields = null;
            String primaryType = NEUTRAL_TYPE;
            for (int sample = 0; sample < samples.size(); sample++) {
                RuleSuggestionRequest.Sample s = samples.get(sample);
                if (s.negative()) {
                    continue;
                }
                String text = s.text();
                String selector = recordPrefix(text, 0, text.length());
                if (selector == null || text.indexOf('\n') >= 0 || text.indexOf('\r') >= 0
                        || !request.recordCharset.newEncoder().canEncode(text)
                        || prefix != null && !prefix.equals(selector)) {
                    return null;
                }
                int length = recordWidth(text, text.length());
                if (recordLength >= 0 && recordLength != length) {
                    return null;
                }
                prefix = selector;
                recordLength = length;
                List<Map<String, Object>> fields = new ArrayList<Map<String, Object>>();
                for (RuleSuggestionRequest.Target t : s.targets()) {
                    if (t.start() < prefix.length()) {
                        return null; // 보호 결과의 레코드 식별자를 유지한다.
                    }
                    Spot hit = spotFor(sample, t);
                    PrivacyType requested = explicitType(t);
                    String type = requested != null ? requested.id()
                            : hit.detectedType == null ? NEUTRAL_TYPE : hit.detectedType;
                    int start = recordWidth(text, t.start());
                    Map<String, Object> field = new LinkedHashMap<String, Object>();
                    field.put("id", "FIELD_" + (fields.size() + 1));
                    field.put("start", start + 1);
                    field.put("length", recordWidth(text, t.end()) - start);
                    field.put("type", type);
                    field.put("format", format(t));
                    fields.add(field);
                    primaryType = type;
                }
                if (referenceFields != null && !referenceFields.equals(fields)) {
                    return null; // 서로 다른 구조를 하나의 레이아웃이라고 추정하지 않는다.
                }
                referenceFields = fields;
            }
            if (referenceFields == null || referenceFields.isEmpty()) {
                return null;
            }
            Map<String, Object> config = new LinkedHashMap<String, Object>();
            config.put("id", newId("LAYOUT"));
            config.put("charset", request.recordCharset.name());
            config.put("recordLength", recordLength);
            config.put("offsetUnit", request.recordUnit.name());
            config.put("selector", Collections.singletonMap("prefix", prefix));
            config.put("fields", referenceFields);
            return new Draft(RuleSuggestion.Kind.RECORD_LAYOUT, primaryType, config, null, null, false,
                    Collections.singletonList("FIXED_WIDTH_FIELDS"));
        }

        private int recordWidth(String source, int end) {
            return request.recordUnit == io.javaprivacykit.detection.OffsetUnit.BYTE
                    ? source.substring(0, end).getBytes(request.recordCharset).length : source.codePointCount(0, end);
        }
    }
}
