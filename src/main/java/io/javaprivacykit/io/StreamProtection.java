package io.javaprivacykit.io;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.Finding;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.protection.ProtectOptions;

import java.io.IOException;
import java.io.FilterOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

/**
 * 대용량 텍스트 스트림 보호(API-10/15, IO-03/102, Q12). 입력 전체를 메모리에 올리지 않고 줄 경계 구간 단위로 보호해 출력한다.
 *
 * <p>구간 경계 계약: 각 구간은 줄 끝에서 자르며, 경계 주변을 다시 탐지해 경계를 가로지르는 후보(여러 줄 PEM 키 등)가 있으면
 * 그 후보가 시작하는 줄 앞으로 경계를 옮긴다(carry-over). 사용자 규칙·패턴은 임의 길이와 스트림 전체에 대한 선후 조건을 가질
 * 수 있으므로 한도 내 입력 전체를 한 번 보호한다. 한도(1 MiB)까지 안전한 경계를 확정할 수 없으면 안전 오류를 반환한다.</p>
 *
 * <p>스트림 소유권: 호출자가 준 Reader·Writer·InputStream·OutputStream은 닫지 않으며 처리 끝에 출력만 flush한다.
 * 원문은 결과·예외 메시지에 넣지 않는다. 같은 PrivacyKit 인스턴스를 여러 스레드에서 동시에 써도 된다.</p>
 */
public final class StreamProtection {

    /** 한 번에 보호하는 목표 구간 크기(문자) */
    static final int WINDOW = 256 * 1024;
    /** 다음 구간으로 넘기는 최소 꼬리(문자): 여러 줄 토큰이 경계를 넘지 않게 한다 */
    static final int MARGIN = 16 * 1024;
    /** 경계를 찾지 못할 때 늘릴 수 있는 최대 버퍼(문자) */
    static final int MAX_CARRY = 1024 * 1024;
    /** 경계 확인용 국소 탐지 범위(경계 앞, 문자) */
    private static final int LOOKBACK = 64 * 1024;

    /** 스트림 보호 요약(원문 없음, 불변) */
    public static final class Result {
        private final long charsRead;
        private final long charsWritten;
        private final int findings;
        private final int changed;
        private final int segments;
        private final boolean blocked;
        private final Completeness completeness;
        private final List<String> warnings;

        Result(long charsRead, long charsWritten, int findings, int changed, int segments, boolean blocked,
               Completeness completeness, List<String> warnings) {
            this.charsRead = charsRead;
            this.charsWritten = charsWritten;
            this.findings = findings;
            this.changed = changed;
            this.segments = segments;
            this.blocked = blocked;
            this.completeness = completeness;
            this.warnings = Collections.unmodifiableList(new ArrayList<String>(warnings));
        }

        /**
         * 읽은 문자 수를 돌려준다.
         *
         * @return 읽은 문자 수
         */
        public long charsRead() {
            return charsRead;
        }

        /**
         * 쓴 문자 수(보호 결과)를 돌려준다.
         *
         * @return 쓴 문자 수(보호 결과)
         */
        public long charsWritten() {
            return charsWritten;
        }

        /**
         * 탐지 건수 합계를 돌려준다.
         *
         * @return 탐지 건수 합계
         */
        public int findings() {
            return findings;
        }

        /**
         * 실제로 바뀐 구간 수 합계를 돌려준다.
         *
         * @return 실제로 바뀐 구간 수 합계
         */
        public int changed() {
            return changed;
        }

        /**
         * 처리한 구간 수를 돌려준다.
         *
         * @return 처리한 구간 수
         */
        public int segments() {
            return segments;
        }

        /**
         * 차단(BLOCK) 정책이 적용된 구간이 있었는지 알려 준다.
         *
         * @return 차단(BLOCK) 정책이 적용된 구간이 있었는지
         */
        public boolean blocked() {
            return blocked;
        }

        /**
         * 전체 상태(EMPTY·COMPLETE·PARTIAL·FAILED 중 가장 나쁜 값)를 돌려준다.
         *
         * @return 전체 상태(EMPTY·COMPLETE·PARTIAL·FAILED 중 가장 나쁜 값)
         */
        public Completeness completeness() {
            return completeness;
        }

        /**
         * 경고 코드(중복 제거, 원문 없음)를 돌려준다.
         *
         * @return 경고 코드(중복 제거, 원문 없음)
         */
        public List<String> warnings() {
            return warnings;
        }

        @Override
        public String toString() {
            return "StreamProtection.Result[read=" + charsRead + ", written=" + charsWritten + ", findings=" + findings
                    + ", " + completeness + "]";
        }
    }

    private StreamProtection() {
    }

    /**
     * 문자 스트림을 보호해 출력 Writer에 쓴다. 호출자의 Reader·Writer는 닫지 않는다.
     *
     * @param kit     보호 엔진(호출자 소유)
     * @param input   입력(호출자 소유)
     * @param output  출력(호출자 소유, 끝에 flush)
     * @param options 호출별 보호 옵션(null이면 인스턴스 기본)
     * @return 요약
     * @throws PrivacyKitException 읽기·쓰기 실패({@link ErrorCode#IO_FAILED}), 중단({@link ErrorCode#PROCESSING_FAILED})
     */
    public static Result protect(PrivacyKit kit, Reader input, Writer output, ProtectOptions options) {
        return protect(kit, input, output, options, null);
    }

    private static Result protect(PrivacyKit kit, Reader input, Writer output, ProtectOptions options,
                                  Consumer<ProtectionResult> observer) {
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        if (kit == null || input == null || output == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "engine, reader and writer are required");
        }
        StringBuilder buf = new StringBuilder();
        char[] chunk = new char[8192];
        boolean eof = false;
        long read = 0;
        long written = 0;
        int findings = 0;
        int changed = 0;
        int segments = 0;
        boolean blocked = false;
        Completeness worst = null;
        Set<String> warnings = new LinkedHashSet<String>();
        // 유한 길이를 정적으로 보장할 수 없는 사용자 패턴과 first/nth 조건은 청크마다 다시 적용하면 안 된다(N09).
        // 사용자 사전과 고정폭 전문도 절단된 입력으로는 전체 값 일치나 전문 폭을 확정할 수 없다.
        boolean wholeInput = !kit.rules().isEmpty() || !kit.patterns().isEmpty() || kit.hasRecordSettings();
        try {
            while (true) {
                int target = wholeInput ? MAX_CARRY : WINDOW;
                int cut;
                while (true) {
                    while (!eof && buf.length() < target) {
                        if (Thread.currentThread().isInterrupted()) {
                            throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "stream protection interrupted");
                        }
                        int capacity = Math.min(chunk.length, target - buf.length());
                        int n = io.javaprivacykit.internal.core.CallerText.io(kit, () -> input.read(chunk, 0, capacity));
                        if (n == 0) {
                            throw new IOException("reader made no progress");
                        }
                        if (n < 0) {
                            eof = true;
                        } else {
                            buf.append(chunk, 0, n);
                            read += n;
                        }
                    }
                    if (eof) {
                        cut = buf.length();
                        break;
                    }
                    if (wholeInput) {
                        if (io.javaprivacykit.internal.core.CallerText.io(kit, input::read) == -1) {
                            eof = true;
                            cut = buf.length();
                            break;
                        }
                        throw unsafeBoundary();
                    }
                    cut = safeCut(kit, buf, options);
                    if (cut > 0) {
                        break;
                    }
                    if (target >= MAX_CARRY) {
                        // 나누면 후보 자체를 잃을 수 있으므로 미확정 구간은 출력하지 않는다.
                        if (io.javaprivacykit.internal.core.CallerText.io(kit, input::read) == -1) {
                            eof = true;
                            cut = buf.length();
                            break;
                        }
                        throw unsafeBoundary();
                    }
                    target = Math.min(MAX_CARRY, target * 2); // 경계를 넘는 후보 → 버퍼를 늘려 다시 시도
                }
                if (buf.length() == 0) {
                    break;
                }
                String segment = buf.substring(0, cut);
                ProtectionResult r = options == null ? kit.protect(segment) : kit.protect(segment, options);
                if (r.completeness() == Completeness.PARTIAL || r.completeness() == Completeness.FAILED) {
                    // 보호 결과 자체를 문자로 출력할 수 없는 경우(짝 없는 대리 문자)는 문자셋 오류로 알린다.
                    if (r.warnings().contains(io.javaprivacykit.internal.core.CoreEngine.OUTPUT_ENCODING)) {
                        throw new PrivacyKitException(ErrorCode.ENCODING_ERROR, "protected output cannot be encoded");
                    }
                    throw unsafeBoundary();
                }
                String text = r.text();
                if (observer != null) {
                    observer.accept(r); // 파일 보고서에는 안전한 항목만 보관한다.
                }
                io.javaprivacykit.internal.core.CallerText.io(kit, () -> { output.write(text); return null; });
                written += text.length();
                findings += r.items().size();
                changed += r.changedCount();
                blocked |= r.blocked();
                segments++;
                warnings.addAll(r.warnings());
                worst = worse(worst, r.completeness());
                buf.delete(0, cut);
                if (eof && buf.length() == 0) {
                    break;
                }
            }
            io.javaprivacykit.internal.core.CallerText.io(kit, () -> { output.flush(); return null; });
        } catch (CharacterCodingException e) {
            throw new PrivacyKitException(ErrorCode.ENCODING_ERROR, "malformed or unmappable stream characters");
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "stream read or write failed");
        } catch (PrivacyKitException e) {
            throw e;
        } catch (RuntimeException e) {
            // 호출자 Reader·Writer 구현의 실행 오류는 원문 메시지 없이 입출력 오류로 바꾼다(API-13, SEC-03). 호출자 스트림은 닫지 않는다.
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "stream read or write failed");
        }
        Completeness c = read == 0 ? Completeness.EMPTY : worst == null || worst == Completeness.EMPTY
                ? Completeness.COMPLETE : worst;
        return new Result(read, written, findings, changed, segments, blocked, c, new ArrayList<String>(warnings));
    }

    private static PrivacyKitException unsafeBoundary() {
        return new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "safe stream boundary could not be established");
    }

    /**
     * 바이트 스트림을 엄격한 문자셋 변환(잘못된 바이트·표현 불가 문자는 오류)으로 보호한다. 호출자의 스트림은 닫지 않는다.
     *
     * @param kit           보호 엔진
     * @param input         입력 바이트(호출자 소유)
     * @param inputCharset  입력 문자셋(명시 필수)
     * @param output        출력 바이트(호출자 소유, 끝에 flush)
     * @param outputCharset 출력 문자셋(명시 필수)
     * @param options       호출별 보호 옵션(null이면 인스턴스 기본)
     * @return 요약
     * @throws PrivacyKitException 문자셋 오류({@link ErrorCode#ENCODING_ERROR}) 등
     */
    public static Result protect(PrivacyKit kit, InputStream input, Charset inputCharset, OutputStream output,
                                 Charset outputCharset, ProtectOptions options) {
        return protect(kit, input, inputCharset, output, outputCharset, options, null);
    }

    /** 파일 처리에서 구간별 자세한 항목을 같은 보호 호출의 결과로 받는다. */
    static Result protect(PrivacyKit kit, InputStream input, Charset inputCharset, OutputStream output,
                          Charset outputCharset, ProtectOptions options, Consumer<ProtectionResult> observer) {
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        if (input == null || output == null || inputCharset == null || outputCharset == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "streams and charsets are required");
        }
        // 호출자 스트림은 닫지 않는다. 성공 시 인코더만 종료하여 상태형 문자셋의 종료 바이트와 미완성 문자를 검증한다.
        Reader reader = io.javaprivacykit.internal.core.CallerText.external(kit, () -> new InputStreamReader(input, inputCharset.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)));
        OutputStream nonClosing = new FilterOutputStream(output) {
            @Override
            public void write(byte[] b, int off, int len) throws IOException { out.write(b, off, len); }
            @Override
            public void close() throws IOException { out.flush(); }
        };
        Writer writer = io.javaprivacykit.internal.core.CallerText.external(kit, () -> new OutputStreamWriter(nonClosing, outputCharset.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)));
        Result result = protect(kit, reader, writer, options, observer);
        try {
            io.javaprivacykit.internal.core.CallerText.io(kit, () -> { writer.close(); return null; });
        } catch (CharacterCodingException e) {
            throw new PrivacyKitException(ErrorCode.ENCODING_ERROR, "malformed or unmappable stream characters");
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "stream output finalization failed");
        } catch (RuntimeException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "stream output finalization failed");
        }
        return result;
    }

    /**
     * 꼬리 MARGIN을 남긴 마지막 줄 끝을 고르고, 경계 주변 국소 탐지로 경계를 가로지르는 후보가 있으면 그 후보 줄 앞으로 옮긴다.
     *
     * @return 안전한 경계(0이면 더 읽어야 함)
     */
    private static int safeCut(PrivacyKit kit, StringBuilder buf, ProtectOptions options) {
        int cut = lineSafe(buf, buf.length() - MARGIN);
        // 공통 PEM 구조 사실에서 정확한 종료 라벨과 원본 블록 경계를 확인한다.
        // 탐지 후보가 없거나 국소 조회 범위보다 긴 블록이라도 경계를 승인하지 않는다.
        cut=io.javaprivacykit.internal.core.PemFacts.streamBoundary(buf,cut);
        for (int round = 0; round < 8 && cut > 0; round++) {
            int from = Math.max(0, cut - LOOKBACK);
            int to = Math.min(buf.length(), cut + MARGIN);
            io.javaprivacykit.DetectionResult result =
                    options == null || options.mode() == null ? kit.detect(buf.subSequence(from, to))
                    : kit.detect(buf.subSequence(from, to), io.javaprivacykit.detection.DetectOptions.defaults()
                    .mode(options.mode()));
            if (result.completeness() == Completeness.PARTIAL || result.completeness() == Completeness.FAILED) {
                return 0; // 미완전한 재탐지 결과로 경계를 승인하지 않는다.
            }
            List<Finding> local = result.findings();
            int moved = cut;
            for (Finding f : local) {
                int s = from + f.start();
                int e = from + f.end();
                if (s < moved && e > moved) {
                    moved = Math.min(moved, s); // 경계를 넘는 후보는 다음 구간으로 넘긴다
                }
            }
            // 문맥 의존 후보(M10): 경계 앞 근거(키·관계 문장)로만 탐지되는 경계 뒤 값, 또는 그 반대는 경계에서 나누면 사라진다.
            // 경계 양쪽을 따로 재탐지해 전체 창의 후보가 그대로 나오지 않으면 경계를 앞 행으로 옮긴다.
            if (moved == cut && !splitPreserves(kit, buf, from, cut, to, local, options)) {
                moved = cut > 0 ? lineStart(buf, cut - 1) : 0;
                if (moved <= from) {
                    return 0;
                }
            }
            if (moved == cut) {
                return cut;
            }
            cut = io.javaprivacykit.internal.core.PemFacts.streamBoundary(buf,lineStart(buf, moved));
        }
        return 0;
    }

    /**
     * [from,to) 창의 후보가 cut에서 나눈 두 구간을 각각 탐지해도 같은 위치·유형으로 모두 나오는지. 미완전 탐지는 보존하지 않는 것으로 본다.
     */
    private static boolean splitPreserves(PrivacyKit kit, StringBuilder buf, int from, int cut, int to, List<Finding> whole,
                                          ProtectOptions options) {
        if (whole.isEmpty()) {
            return true;
        }
        java.util.Set<String> parts = new java.util.HashSet<String>();
        for (int[] range : new int[][] {{from, cut}, {cut, to}}) {
            if (range[1] <= range[0]) {
                continue;
            }
            io.javaprivacykit.DetectionResult r = options == null || options.mode() == null ? kit.detect(buf.subSequence(range[0], range[1]))
                    : kit.detect(buf.subSequence(range[0], range[1]), io.javaprivacykit.detection.DetectOptions.defaults().mode(options.mode()));
            if (r.completeness() == Completeness.PARTIAL || r.completeness() == Completeness.FAILED) {
                return false;
            }
            for (Finding f : r.findings()) {
                parts.add((range[0] + f.start()) + ":" + (range[0] + f.end()) + ":" + f.type().id());
            }
        }
        for (Finding f : whole) {
            if (!parts.contains((from + f.start()) + ":" + (from + f.end()) + ":" + f.type().id())) {
                return false;
            }
        }
        return true;
    }

    /** limit 이하의 마지막 줄 끝 다음 위치(줄 끝이 없으면 아직 자르지 않음) */
    private static int lineSafe(StringBuilder buf, int limit) {
        if (limit <= 0) {
            return 0;
        }
        for (int i = limit - 1; i >= 0; i--) {
            if (buf.charAt(i) == '\n') {
                return i + 1;
            }
        }
        return 0;
    }

    /** pos가 속한 줄의 시작(앞 줄 끝 다음) */
    private static int lineStart(StringBuilder buf, int pos) {
        for (int i = pos - 1; i >= 0; i--) {
            if (buf.charAt(i) == '\n') {
                return i + 1;
            }
        }
        return 0;
    }

    /** 두 상태 중 더 나쁜 상태(FAILED > PARTIAL > …). 파일 레코드 단위 보호도 같은 규칙으로 합친다. */
    static Completeness worse(Completeness a, Completeness b) {
        if (a == null) {
            return b;
        }
        return rank(b) > rank(a) ? b : a;
    }

    private static int rank(Completeness c) {
        switch (c) {
            case FAILED: return 4;
            case PARTIAL: return 3;
            case COMPLETE: return 2;
            default: return 1;
        }
    }
}
