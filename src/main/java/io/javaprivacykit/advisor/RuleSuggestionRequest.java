package io.javaprivacykit.advisor;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 샘플 기반 규칙 추천 요청(ADV-02·02A·03·11). 불변 객체이며 Builder로 만든다.
 *
 * <p>보호 대상은 원문을 바꾸지 않은 구간(0-based UTF-16 반개구간)으로 확정한다. 값 지정, 발생 순번 지정, 표시자
 * ({@code [[...]]}) 해석 중 편한 방식을 쓸 수 있다. 샘플 원문은 호출자가 소유하며 {@link #toString()}·예외 메시지에는
 * 원문과 대상 값을 넣지 않는다(ADV-13).</p>
 */
public final class RuleSuggestionRequest {

    /** 전체 샘플 문자 수 상한(양성·음성 합계, ADV-14) */
    public static final int MAX_TOTAL_CHARS = 100_000;
    /** 샘플 수 상한 */
    public static final int MAX_SAMPLES = 50;
    /** 보호 대상 수 상한 */
    public static final int MAX_TARGETS = 100;
    /** 기본 요청 보호 형식: 선택한 범위의 문자·숫자·구분자를 모두 가린다 */
    public static final String DEFAULT_FORMAT = "ALL;SEPARATORS:MASK";
    /** 추천 후보 수 상한(기본값이자 최댓값) */
    public static final int MAX_SUGGESTIONS = 3;

    /** 보호 대상 구간(샘플 원문 기준 0-based UTF-16 반개구간) */
    public static final class Target {
        private final int start;
        private final int end;
        private final int group;
        private final PrivacyType type;
        private final String format;

        Target(int start, int end) {
            this(start, end, 0, null, null);
        }

        Target(int start, int end, int group, PrivacyType type, String format) {
            this.start = start;
            this.end = end;
            this.group = group;
            this.type = type;
            this.format = format;
        }

        /**
         * 시작 위치(포함)를 돌려준다.
         *
         * @return 시작 위치(포함)
         */
        public int start() {
            return start;
        }

        /**
         * 끝 위치(제외)를 돌려준다.
         *
         * @return 끝 위치(제외)
         */
        public int end() {
            return end;
        }

        int group() { return group; }
        PrivacyType type() { return type; }
        String format() { return format; }

        @Override
        public String toString() {
            return "Target[" + start + "," + end + "]"; // 좌표만 표시(원문 없음)
        }
    }

    /** 샘플 하나: 원문과 보호 대상(음성 샘플은 대상 없음) */
    public static final class Sample {
        private final String text;
        private final List<Target> targets;
        private final boolean negative;

        Sample(String text, List<Target> targets, boolean negative) {
            this.text = text;
            this.targets = Collections.unmodifiableList(new ArrayList<Target>(targets));
            this.negative = negative;
        }

        /**
         * 샘플 원문(호출자 소유)을 돌려준다.
         *
         * @return 샘플 원문(호출자 소유)
         */
        public String text() {
            return text;
        }

        /**
         * 보호 대상(시작 위치 순)을 돌려준다.
         *
         * @return 보호 대상(시작 위치 순)
         */
        public List<Target> targets() {
            return targets;
        }

        /**
         * 보호하면 안 되는 정상 샘플이면 true(허용 목록 등록 요청이 아님, ADV-04).
         *
         * @return 보호하면 안 되는 정상 샘플이면 true(허용 목록 등록 요청이 아님, ADV-04)
         */
        public boolean negative() {
            return negative;
        }

        @Override
        public String toString() {
            return "Sample[length=" + text.length() + ",targets=" + targets.size() + ",negative=" + negative + "]";
        }
    }

    private final List<Sample> samples;
    private final PrivacyType type;
    private final String format;
    private final io.javaprivacykit.protection.InputFormat inputFormat;
    /** @return 샘플 해석 형식. 보호 표현식과 독립적이다. */
    public io.javaprivacykit.protection.InputFormat inputFormat() { return inputFormat; }
    private final int maxSuggestions;
    final java.nio.charset.Charset recordCharset;
    final io.javaprivacykit.detection.OffsetUnit recordUnit;

    private RuleSuggestionRequest(Builder b) {
        this.samples = Collections.unmodifiableList(new ArrayList<Sample>(b.samples));
        this.type = b.type;
        this.format = b.format;
        this.maxSuggestions = b.maxSuggestions;
        this.inputFormat = b.inputFormat;
        this.recordCharset = b.recordCharset;
        this.recordUnit = b.recordUnit;
    }

    /**
     * 새 Builder를 돌려준다.
     *
     * @return 새 Builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * 샘플 한 건에서 target 값의 모든 발생 위치를 대상으로 하는 요청.
     *
     * @param sample 샘플
     * @param target 보호할 값
     * @return 요청
     * @throws PrivacyKitException 값이 샘플에 없거나 비어 있는 경우({@link ErrorCode#INVALID_ARGUMENT})
     */
    public static RuleSuggestionRequest of(String sample, String target) {
        return builder().value(sample, target).build();
    }

    /**
     * 양성·음성 샘플(추가한 순서)을 돌려준다.
     *
     * @return 양성·음성 샘플(추가한 순서)
     */
    public List<Sample> samples() {
        return samples;
    }

    /**
     * 사용자가 지정한 보호 유형(없으면 null: 탐지 결과 또는 중립 사용자 정의 유형 사용)을 돌려준다.
     *
     * @return 사용자가 지정한 보호 유형(없으면 null: 탐지 결과 또는 중립 사용자 정의 유형 사용)
     */
    public PrivacyType type() {
        return type;
    }

    /**
     * 요청 보호 형식(기본 {@link #DEFAULT_FORMAT}: 선택 범위 전체 가림)을 돌려준다.
     *
     * @return 요청 보호 형식(기본 {@link #DEFAULT_FORMAT}: 선택 범위 전체 가림)
     */
    public String format() {
        return format;
    }

    /**
     * 최대 추천 수(1~3)를 돌려준다.
     *
     * @return 최대 추천 수(1~3)
     */
    public int maxSuggestions() {
        return maxSuggestions;
    }

    @Override
    public String toString() {
        int targets = 0;
        for (Sample s : samples) {
            targets += s.targets.size();
        }
        return "RuleSuggestionRequest[samples=" + samples.size() + ",targets=" + targets + "]";
    }

    /** 요청 Builder. 대상 지정 메서드는 같은 원문을 연속으로 넘기면 같은 샘플에 대상을 추가한다. */
    public static final class Builder {
        private final List<Sample> samples = new ArrayList<Sample>();
        private PrivacyType type;
        /** 기본 보호 의도: 선택 범위 전체 가림(구분자 포함, ADV-04) */
        private String format = DEFAULT_FORMAT;
        private io.javaprivacykit.protection.InputFormat inputFormat = io.javaprivacykit.protection.InputFormat.AUTO;

        /**
         * 기준 정책과 모든 후보를 같은 입력 형식으로 평가한다.
         * @param value 샘플 형식
         * @return 이 빌더
         */
        public Builder inputFormat(io.javaprivacykit.protection.InputFormat value) {
            require(value != null, "INPUT_FORMAT_REQUIRED");
            inputFormat = value;
            return this;
        }

        private int maxSuggestions = MAX_SUGGESTIONS;
        private int group;
        private PrivacyType groupType;
        private String groupFormat;
        private java.nio.charset.Charset recordCharset;
        private io.javaprivacykit.detection.OffsetUnit recordUnit;

        private Builder() {
        }

        /**
         * 구간으로 대상을 지정한다. 직전에 같은 원문을 지정했으면 그 샘플에 대상을 추가한다.
         *
         * @param text 샘플 원문
         * @param start 시작(0-based, 포함)
         * @param end 끝(제외)
         * @return 이 Builder
         */
        public Builder target(String text, int start, int end) {
            require(text != null, "SAMPLE_REQUIRED");
            require(start >= 0 && end <= text.length() && start < end, "TARGET_OUT_OF_RANGE");
            require(boundary(text, start) && boundary(text, end), "TARGET_SPLIT_CHARACTER");
            addTargets(text, Collections.singletonList(new Target(start, end)));
            return this;
        }

        /**
         * 값으로 대상을 지정한다: 샘플에서 정확히 일치하는 모든 발생 위치(ADV-03A).
         *
         * @param text 샘플 원문
         * @param value 보호할 값
         * @return 이 Builder
         */
        public Builder value(String text, String value) {
            return value(text, value, 0);
        }

        /**
         *  같은 키를 가진 key=value 또는 JSON 문자열 필드의 모든 값을 보호 대상으로 지정한다. 
         *
         * @param text 입력 문자열
         * @param key 키
         * @return 이 빌더
         */
        public Builder field(String text, String key) {
            require(text != null && key != null && !key.trim().isEmpty() && key.length() <= 64, "FIELD_REQUIRED");
            checkLength(text, 0);
            List<Target> found = new ArrayList<Target>();
            try {
                for (int[] range : io.javaprivacykit.internal.core.FieldStructure.fieldSpans(text, key)) {
                    checkTargetCount(found.size() + 1);
                    found.add(new Target(range[0], range[1]));
                }
            } catch (IllegalArgumentException malformedJson) {
                require(false, "FIELD_JSON_INVALID");
            }
            require(!found.isEmpty(), "FIELD_NOT_FOUND");
            addTargets(text, found);
            return this;
        }

        /**
         *  1 기반 행 번호를 보호할 레코드로 선택한다. 원래 행 구분자는 선택 범위에서 제외한다. 
         *
         * @param text 입력 문자열
         * @param line 수
         * @return 이 빌더
         */
        public Builder record(String text, int line) {
            require(text != null && line > 0, "RECORD_LINE_REQUIRED");
            checkLength(text, 0);
            int start = 0;
            for (int n = 1; n < line; n++) {
                int delimiter = text.indexOf('\n', start);
                require(delimiter >= 0, "RECORD_NOT_FOUND");
                start = delimiter + 1;
            }
            int end = text.indexOf('\n', start);
            end = end < 0 ? text.length() : end;
            if (end > start && text.charAt(end - 1) == '\r') {
                end--;
            }
            return target(text, start, end);
        }

        /**
         * 값의 특정 발생 위치만 대상으로 지정한다.
         *
         * @param text 샘플 원문
         * @param value 보호할 값
         * @param occurrence 1부터 시작하는 발생 순번(0이면 모든 발생 위치)
         * @return 이 Builder
         */
        public Builder value(String text, String value, int occurrence) {
            require(text != null, "SAMPLE_REQUIRED");
            require(value != null && !value.isEmpty(), "TARGET_EMPTY");
            require(occurrence >= 0, "OCCURRENCE_INVALID");
            checkLength(text, 0);
            List<Target> found = new ArrayList<Target>();
            int n = 0;
            for (int at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + value.length())) {
                if (Thread.currentThread().isInterrupted()) {
                    throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "suggestion cancelled");
                }
                n++;
                if (occurrence == 0 || occurrence == n) {
                    require(boundary(text, at) && boundary(text, at + value.length()), "TARGET_SPLIT_CHARACTER");
                    checkTargetCount(found.size() + 1);
                    found.add(new Target(at, at + value.length()));
                    if (occurrence != 0) {
                        break;
                    }
                }
            }
            require(n > 0, "TARGET_NOT_FOUND");
            require(!found.isEmpty(), "OCCURRENCE_NOT_FOUND");
            addTargets(text, found);
            return this;
        }

        /**
         * 표시자 {@code [[...]]}로 대상을 표시한 샘플을 해석한다(ADV-03). 표시자를 제거한 원문과 좌표를 정확히 복원한다.
         * 실제 {@code [[}·{@code ]]} 문자는 {@code \[[}·{@code \]]}로 적는다.
         *
         * @param marked 표시한 샘플
         * @return 이 Builder
         * @throws PrivacyKitException 닫히지 않은 표시, 빈 대상, 중첩 표시, 짝 없는 닫는 표시
         */
        public Builder marked(String marked) {
            require(marked != null, "SAMPLE_REQUIRED");
            checkLength(marked, MAX_TARGETS * 4);
            StringBuilder clean = new StringBuilder(marked.length());
            List<Target> targets = new ArrayList<Target>();
            int open = -1;
            for (int i = 0; i < marked.length(); i++) {
                char c = marked.charAt(i);
                if (c == '\\' && (marked.startsWith("[[", i + 1) || marked.startsWith("]]", i + 1))) {
                    clean.append(marked, i + 1, i + 3); // 이스케이프한 실제 표시 문자
                    i += 2;
                } else if (marked.startsWith("[[", i)) {
                    require(open < 0, "MARK_NESTED");
                    open = clean.length();
                    i++;
                } else if (marked.startsWith("]]", i)) {
                    require(open >= 0, "MARK_UNOPENED");
                    require(clean.length() > open, "MARK_EMPTY");
                    checkTargetCount(targets.size() + 1);
                    targets.add(new Target(open, clean.length()));
                    open = -1;
                    i++;
                } else {
                    clean.append(c);
                }
            }
            require(open < 0, "MARK_UNCLOSED");
            require(!targets.isEmpty(), "MARK_NONE");
            addTargets(clean.toString(), targets);
            return this;
        }

        /**
         * 보호하면 안 되는 정상 샘플을 추가한다. 추천 후보의 추가 오탐 평가에만 쓰며 허용 목록으로 등록하지 않는다.
         *
         * @param text 정상 샘플
         * @return 이 Builder
         */
        public Builder negative(String text) {
            require(text != null, "SAMPLE_REQUIRED");
            for (Sample sample : samples) {
                if (sample.text.equals(text)) {
                    require(sample.negative, "SAMPLE_EXPECTATION_CONFLICT");
                    return this;
                }
            }
            checkSample(text, null, 0);
            samples.add(new Sample(text, Collections.<Target>emptyList(), true));
            return this;
        }

        /**
         * 보호 유형을 지정한다(기존 유형 또는 사용자 정의 유형, null이면 자동 결정).
         *
         * @param t 보호 유형(기존 유형 또는 사용자 정의 유형 ID). null이면 자동 결정
         * @return 이 빌더
         */
        public Builder type(PrivacyType t) {
            this.type = t;
            return this;
        }

        /**
         * 요청 보호 형식(기존 마스킹 포맷 문법)을 지정한다.
         *
         * @param f 요청 보호 형식(기존 마스킹 DSL, 기본 {@link #DEFAULT_FORMAT}). 예: 뒤 4자리만 보이게 {@code KEEP_LAST:4}
         * @return 이 빌더
         */
        public Builder format(String f) {
            require(f != null && !f.trim().isEmpty(), "FORMAT_REQUIRED");
            this.format = f.trim();
            return this;
        }

        /**
         * 최대 추천 수(1~3)를 지정한다.
         *
         * @param n 최대 추천 수(1~3)
         * @return 이 빌더
         */
        public Builder maxSuggestions(int n) {
            require(n >= 1 && n <= MAX_SUGGESTIONS, "MAX_SUGGESTIONS_INVALID");
            this.maxSuggestions = n;
            return this;
        }

        /**
         * 이후 추가하는 대상에 그룹 번호와 선택적 유형·형식을 지정한다. 0은 자동 분류다.
         * 이미 추가한 대상의 보호 의도는 바꾸지 않는다.
         *
         * @param number 수
         * @param type 개인정보 유형
         * @param format 보호 포맷
         * @return 이 빌더
         */
        public Builder group(int number, PrivacyType type, String format) {
            require(number >= 0 && number <= RuleAdvisor.MAX_GROUPS, "GROUP_OUT_OF_RANGE");
            require(format == null || !format.trim().isEmpty(), "FORMAT_REQUIRED");
            this.group = number;
            this.groupType = type;
            this.groupFormat = format == null ? null : format.trim();
            return this;
        }

        /**
         * 이미 선택한 대상의 유형·형식을 수정한다. 샘플/대상 번호는 0부터 시작한다.
         * 유형 null은 요청 기본 유형을 상속하며, format null은 기존 대상 형식을 유지한다.
         * 개별 수정한 대상은 명시 그룹에서 분리되어 자동 그룹화된다. 원문·좌표는 그대로 유지한다.
         *
         * @param sampleIndex 샘플 순번
         * @param targetIndex 대상 순번
         * @param type 개인정보 유형
         * @param format 보호 포맷
         * @return 이 빌더
         */
        public Builder targetIntent(int sampleIndex, int targetIndex, PrivacyType type, String format) {
            require(sampleIndex >= 0 && sampleIndex < samples.size(), "SAMPLE_OUT_OF_RANGE");
            Sample sample = samples.get(sampleIndex);
            require(targetIndex >= 0 && targetIndex < sample.targets.size(), "TARGET_OUT_OF_RANGE");
            require(format == null || !format.trim().isEmpty(), "FORMAT_REQUIRED");
            List<Target> targets = new ArrayList<Target>(sample.targets);
            Target old = targets.get(targetIndex);
            targets.set(targetIndex, new Target(old.start, old.end, 0, type,
                    format == null ? old.format : format.trim()));
            samples.set(sampleIndex, new Sample(sample.text, targets, false));
            return this;
        }

        /**
         *  양성 샘플마다 고정폭 레코드 한 건을 평가한다. 문자 단위는 CODE_POINT를 사용한다. 
         *
         * @param charset 문자셋
         * @param unit 좌표 단위
         * @return 이 빌더
         */
        public Builder fixedWidth(java.nio.charset.Charset charset, io.javaprivacykit.detection.OffsetUnit unit) {
            require(charset != null && (unit == io.javaprivacykit.detection.OffsetUnit.BYTE
                    || unit == io.javaprivacykit.detection.OffsetUnit.CODE_POINT), "RECORD_UNIT_INVALID");
            require(java.util.Arrays.asList("UTF-8", "x-windows-949", "EUC-KR", "US-ASCII").contains(charset.name()),
                    "RECORD_CHARSET_UNSUPPORTED");
            this.recordCharset = charset;
            this.recordUnit = unit;
            return this;
        }

        /**
         * 요청을 검증해 만든다.
         *
         * @return 불변 요청
         * @throws PrivacyKitException 대상 없음, 겹치는 대상, 한도 초과({@link ErrorCode#LIMIT_EXCEEDED})
         */
        public RuleSuggestionRequest build() {
            int targets = 0;
            long chars = 0;
            for (Sample s : samples) {
                targets += s.targets.size();
                chars += s.text.length();
                for (int i = 1; i < s.targets.size(); i++) {
                    // 같은 샘플의 대상은 겹치지 않아야 한다(서로 다른 보호 의도 충돌 방지).
                    require(s.targets.get(i - 1).end <= s.targets.get(i).start, "TARGET_OVERLAP");
                }
            }
            require(targets > 0, "TARGET_REQUIRED");
            if (samples.size() > MAX_SAMPLES || targets > MAX_TARGETS || chars > MAX_TOTAL_CHARS) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "rule suggestion request exceeds limits ("
                        + MAX_SAMPLES + " samples, " + MAX_TARGETS + " targets, " + MAX_TOTAL_CHARS + " chars)");
            }
            return new RuleSuggestionRequest(this);
        }

        private void addTargets(String text, List<Target> add) {
            int existing = -1;
            for (int i = 0; i < samples.size(); i++) {
                Sample sample = samples.get(i);
                if (sample.text.equals(text)) {
                    require(!sample.negative, "SAMPLE_EXPECTATION_CONFLICT");
                    existing = i;
                    break;
                }
            }
            Sample last = existing < 0 ? null : samples.get(existing);
            List<Target> merged = new ArrayList<Target>();
            boolean same = last != null && !last.negative && last.text.equals(text);
            if (same) {
                merged.addAll(last.targets);
            }
            for (Target t : add) {
                require(boundary(text, t.start) && boundary(text, t.end), "TARGET_SPLIT_CHARACTER");
                boolean duplicate = false;
                for (Target e : merged) {
                    if (e.start == t.start && e.end == t.end) {
                        require(e.group == group && java.util.Objects.equals(e.type, groupType)
                                && java.util.Objects.equals(e.format, groupFormat), "TARGET_INTENT_CONFLICT");
                        duplicate = true;
                    }
                }
                if (!duplicate) {
                    checkTargetCount(merged.size() + 1);
                    merged.add(new Target(t.start, t.end, group, groupType, groupFormat));
                }
            }
            checkSample(text, same ? last : null, merged.size());
            Collections.sort(merged, (x, y) -> x.start != y.start ? Integer.compare(x.start, y.start)
                    : Integer.compare(x.end, y.end));
            for (int i = 1; i < merged.size(); i++) {
                // 겹침은 추가 시점에 거부해 Builder가 잘못된 상태를 갖지 않게 한다(대화형 재입력 후 계속 사용 가능).
                require(merged.get(i - 1).end <= merged.get(i).start, "TARGET_OVERLAP");
            }
            Sample replacement = new Sample(text, merged, false);
            if (same) {
                samples.set(existing, replacement);
            } else {
                samples.add(replacement);
            }
        }

        private void checkSample(String text, Sample replaced, int newTargets) {
            checkLength(text, 0);
            long chars = text.length();
            int total = newTargets;
            if (replaced == null && samples.size() >= MAX_SAMPLES) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "rule suggestion sample limit exceeded");
            }
            for (Sample sample : samples) {
                if (sample != replaced) {
                    chars += sample.text.length();
                    total += sample.targets.size();
                }
            }
            checkTargetCount(total);
            if (chars > MAX_TOTAL_CHARS) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "rule suggestion total input limit exceeded");
            }
        }

        private static boolean boundary(String text, int index) {
            return index == 0 || index == text.length()
                    || !(Character.isHighSurrogate(text.charAt(index - 1)) && Character.isLowSurrogate(text.charAt(index)));
        }

        private static void checkLength(String text, int overhead) {
            if (text.length() > MAX_TOTAL_CHARS + overhead) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "rule suggestion input limit exceeded");
            }
        }

        private static void checkTargetCount(int count) {
            if (count > MAX_TARGETS) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "rule suggestion target limit exceeded");
            }
        }

        private static void require(boolean ok, String code) {
            if (!ok) {
                // 오류 코드만 전달한다(샘플 원문·대상 값 비노출).
                throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "invalid rule suggestion request: " + code);
            }
        }
    }
}
