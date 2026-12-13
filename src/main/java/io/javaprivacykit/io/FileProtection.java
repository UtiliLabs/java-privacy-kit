package io.javaprivacykit.io;

import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.store.Home;
import io.javaprivacykit.internal.store.SafeFileOutput;
import io.javaprivacykit.protection.ProtectOptions;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * 파일·디렉터리 보호(API-10/15, FILE-01, IO-04, Q08). 원본은 바꾸지 않고 별도 출력 경로에 임시 파일 + 원자적 이동으로 쓴다.
 *
 * <ul>
 *   <li>입력이 파일이면 출력은 파일 경로(기존 디렉터리면 그 안에 같은 이름). 입력이 디렉터리면 출력은 디렉터리이며 상대
 *       경로를 그대로 재현한다. 출력이 입력 자신이거나 입력 디렉터리 안이면 거부한다(원본 보호·재귀 방지).</li>
 *   <li>텍스트는 {@link StreamProtection}으로 구간 단위 처리해 크기와 무관하게 메모리를 일정하게 쓴다. 구조 형식(JSON 등)은
 *       2 MiB까지 구조 검증 후 보호한다({@link StructuredInput}). AUTO는 2 MiB 이하에서 전체 구조를 인식한다. 초과 시 앞부분으로 판별해 CSV/TSV는 머리글을 유지한 레코드 단위로 보호하고, 그 밖의 구조 형식은 STRUCTURED_LIMIT로 실패하며, 일반 텍스트는 TEXT 스트림으로 처리한다.</li>
 *   <li>심볼릭 링크는 따라가지 않고, 이진 파일(NUL 포함)·크기 초과·필터 제외는 SKIPPED, 문자셋 오류·쓰기 실패는 FAILED로
 *       파일별 결과에 남긴다. dry-run은 아무 파일도 만들지 않는다. 원문은 결과·예외에 넣지 않는다.</li>
 * </ul>
 */
public final class FileProtection {

    /** 구조 형식으로 처리할 수 있는 최대 파일 크기(바이트) */
    static final long STRUCTURED_LIMIT = 2L * 1024 * 1024;
    /** 디렉터리 순회 한도 */
    static final int MAX_FILES = 100_000;
    static final int MAX_DEPTH = 64;
    private static final int MAX_DETAILS = 2048;

    /** 파일 보호 옵션(불변). 각 메서드는 지정 항목만 바꾼 새 옵션을 돌려준다. */
    public static final class Options {
        private final Charset charset;
        private final Charset outputCharset;
        private final InputFormat format;
        private final boolean recursive;
        private final String include;
        private final String exclude;
        private final boolean overwrite;
        private final boolean dryRun;
        private final long maxFileBytes;
        private final boolean continueOnError;
        private final ProtectOptions protectOptions;
        private final Consumer<Entry> progress;
        private final BooleanSupplier cancel;
        /** 출력이 덮어쓰거나 그 안에 쓰면 안 되는 파일·디렉터리(키·설정·관리 저장소 등, C03/C04) */
        private final List<Path> protectedPaths;

        private Options(Charset charset, Charset outputCharset, InputFormat format, boolean recursive, String include,
                        String exclude, boolean overwrite, boolean dryRun, long maxFileBytes, boolean continueOnError,
                        ProtectOptions protectOptions, Consumer<Entry> progress, BooleanSupplier cancel,
                        List<Path> protectedPaths) {
            this.protectedPaths = protectedPaths;
            this.charset = charset;
            this.outputCharset = outputCharset;
            this.format = format;
            this.recursive = recursive;
            this.include = include;
            this.exclude = exclude;
            this.overwrite = overwrite;
            this.dryRun = dryRun;
            this.maxFileBytes = maxFileBytes;
            this.continueOnError = continueOnError;
            this.protectOptions = protectOptions;
            this.progress = progress;
            this.cancel = cancel;
        }

        /**
         * 기본 옵션(UTF-8 입출력, AUTO 형식, 비재귀, 덮어쓰기 금지, 1 GiB 한도, 오류 시 계속)을 돌려준다.
         *
         * @return 기본 옵션(UTF-8 입출력, AUTO 형식, 비재귀, 덮어쓰기 금지, 1 GiB 한도, 오류 시 계속)
         */
        public static Options defaults() {
            return new Options(StandardCharsets.UTF_8, null, InputFormat.AUTO, false, null, null, false, false,
                    1024L * 1024 * 1024, true, null, null, null, java.util.Collections.<Path>emptyList());
        }

        /**
         * 출력 대상에서 제외할 보호 경로를 지정한다. 파일은 같은 파일(링크·별칭 포함)에, 디렉터리는 그 안 어디에도 쓰지 않는다.
         * 입력 파일·트리는 지정하지 않아도 항상 보호된다. 키·인증 파일, 설정 파일, 관리 저장소처럼 호출에 사용한 자료를 넘긴다.
         *
         * @param paths 보호 경로
         * @return 새 옵션
         */
        public Options protectedPaths(Path... paths) {
            List<Path> list = new ArrayList<Path>();
            for (Path path : paths) {
                if (path != null) {
                    list.add(path.toAbsolutePath().normalize());
                }
            }
            return new Options(charset, outputCharset, format, recursive, include, exclude, overwrite, dryRun,
                    maxFileBytes, continueOnError, protectOptions, progress, cancel,
                    java.util.Collections.unmodifiableList(list));
        }

        /**
         * 입력 문자셋(엄격 해석)을 지정한다.
         *
         * @param c 입력 문자셋(엄격 해석)
         * @return 새 옵션
         */
        public Options charset(Charset c) {
            return new Options(require(c), outputCharset, format, recursive, include, exclude, overwrite, dryRun,
                    maxFileBytes, continueOnError, protectOptions, progress, cancel, protectedPaths);
        }

        /**
         * 출력 문자셋(null이면 입력 문자셋)을 지정한다.
         *
         * @param c 출력 문자셋(null이면 입력 문자셋)
         * @return 새 옵션
         */
        public Options outputCharset(Charset c) {
            return new Options(charset, c, format, recursive, include, exclude, overwrite, dryRun, maxFileBytes,
                    continueOnError, protectOptions, progress, cancel, protectedPaths);
        }

        /**
         * 입력 형식(AUTO는 2 MiB 이하에서 전체 구조 인식, 초과 시 CSV/TSV 레코드 단위 보호·그 밖의 구조 형식은 STRUCTURED_LIMIT 실패)을 지정한다.
         *
         * @param f 입력 형식(AUTO는 2 MiB 이하에서 전체 구조 인식, 초과 시 CSV/TSV 레코드 단위 보호·그 밖의 구조 형식은 STRUCTURED_LIMIT 실패)
         * @return 새 옵션
         */
        public Options format(InputFormat f) {
            return new Options(charset, outputCharset, require(f), recursive, include, exclude, overwrite, dryRun,
                    maxFileBytes, continueOnError, protectOptions, progress, cancel, protectedPaths);
        }

        /**
         * 하위 디렉터리까지 처리할지 지정한다.
         *
         * @param r 하위 디렉터리 포함 여부
         * @return 새 옵션
         */
        public Options recursive(boolean r) {
            return new Options(charset, outputCharset, format, r, include, exclude, overwrite, dryRun, maxFileBytes,
                    continueOnError, protectOptions, progress, cancel, protectedPaths);
        }

        /**
         * 상대 경로('/' 구분)와 전체 일치하는 안전 정규식 필터(FileScanner와 같은 의미, null은 제한 없음).
         *
         * @param includePattern 포함할 경로
         * @param excludePattern 제외할 경로(포함보다 우선)
         * @return 새 옵션
         */
        public Options pathPatterns(String includePattern, String excludePattern) {
            return new Options(charset, outputCharset, format, recursive, includePattern, excludePattern, overwrite,
                    dryRun, maxFileBytes, continueOnError, protectOptions, progress, cancel, protectedPaths);
        }

        /**
         * 기존 출력 파일을 덮어쓸지 지정한다(입력 파일은 어떤 경우에도 쓰지 않는다).
         *
         * @param o 기존 출력 파일 덮어쓰기 허용(입력 파일은 어떤 경우에도 쓰지 않음)
         * @return 새 옵션
         */
        public Options overwrite(boolean o) {
            return new Options(charset, outputCharset, format, recursive, include, exclude, o, dryRun, maxFileBytes,
                    continueOnError, protectOptions, progress, cancel, protectedPaths);
        }

        /**
         * 파일을 쓰지 않고 결과만 계산할지 지정한다.
         *
         * @param d 파일을 쓰지 않고 결과만 계산
         * @return 새 옵션
         */
        public Options dryRun(boolean d) {
            return new Options(charset, outputCharset, format, recursive, include, exclude, overwrite, d, maxFileBytes,
                    continueOnError, protectOptions, progress, cancel, protectedPaths);
        }

        /**
         * 파일당 최대 바이트(초과는 SKIPPED)를 지정한다.
         *
         * @param max 파일당 최대 바이트(초과는 SKIPPED)
         * @return 새 옵션
         */
        public Options maxFileBytes(long max) {
            if (max < 1) {
                throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "maxFileBytes must be positive");
            }
            return new Options(charset, outputCharset, format, recursive, include, exclude, overwrite, dryRun, max,
                    continueOnError, protectOptions, progress, cancel, protectedPaths);
        }

        /**
         * 한 파일이 실패해도 나머지 파일을 계속 처리할지 지정한다(false면 첫 실패에서 중단).
         *
         * @param c 한 파일이 실패해도 나머지를 계속 처리(false면 첫 실패에서 중단)
         * @return 새 옵션
         */
        public Options continueOnError(boolean c) {
            return new Options(charset, outputCharset, format, recursive, include, exclude, overwrite, dryRun,
                    maxFileBytes, c, protectOptions, progress, cancel, protectedPaths);
        }

        /**
         * 파일마다 적용할 보호 옵션(null이면 인스턴스 기본)을 지정한다.
         *
         * @param p 파일마다 적용할 보호 옵션(null이면 인스턴스 기본)
         * @return 새 옵션
         */
        public Options protectOptions(ProtectOptions p) {
            return new Options(charset, outputCharset, format, recursive, include, exclude, overwrite, dryRun,
                    maxFileBytes, continueOnError, p, progress, cancel, protectedPaths);
        }

        /**
         * 파일 하나를 마칠 때마다 호출할 진행 알림을 지정한다(알림에서 난 예외는 처리에 영향을 주지 않는다).
         *
         * @param listener 파일 하나를 마칠 때마다 호출(예외는 처리에 영향 없음)
         * @return 새 옵션
         */
        public Options progress(Consumer<Entry> listener) {
            return new Options(charset, outputCharset, format, recursive, include, exclude, overwrite, dryRun,
                    maxFileBytes, continueOnError, protectOptions, listener, cancel, protectedPaths);
        }

        /**
         * 취소 조건을 지정한다. 조건이 true를 돌려주면 다음 파일부터 처리를 멈추고, 진행 중인 파일은 쓰지 않고 정리한다.
         *
         * @param flag true를 돌려주면 다음 파일부터 처리를 멈춤(진행 중 파일은 쓰지 않고 정리)
         * @return 새 옵션
         */
        public Options cancelWhen(BooleanSupplier flag) {
            return new Options(charset, outputCharset, format, recursive, include, exclude, overwrite, dryRun,
                    maxFileBytes, continueOnError, protectOptions, progress, flag, protectedPaths);
        }

        /**
         * 입력 문자셋을 돌려준다.
         *
         * @return 입력 문자셋
         */
        public Charset charset() {
            return charset;
        }

        /**
         * 출력 문자셋(지정하지 않으면 입력 문자셋)을 돌려준다.
         *
         * @return 출력 문자셋(지정하지 않으면 입력 문자셋)
         */
        public Charset outputCharset() {
            return outputCharset == null ? charset : outputCharset;
        }

        /**
         * 입력 형식을 돌려준다.
         *
         * @return 입력 형식
         */
        public InputFormat format() {
            return format;
        }

        /**
         * 재귀 여부를 알려 준다.
         *
         * @return 재귀 여부
         */
        public boolean recursive() {
            return recursive;
        }

        /**
         * 덮어쓰기 허용 여부를 알려 준다.
         *
         * @return 덮어쓰기 허용 여부
         */
        public boolean overwrite() {
            return overwrite;
        }

        /**
         * dry-run 여부를 알려 준다.
         *
         * @return dry-run 여부
         */
        public boolean dryRun() {
            return dryRun;
        }

        /**
         * 파일당 최대 바이트를 돌려준다.
         *
         * @return 파일당 최대 바이트
         */
        public long maxFileBytes() {
            return maxFileBytes;
        }

        private static <T> T require(T value) {
            if (value == null) {
                throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "option value is required");
            }
            return value;
        }
    }

    /** 파일 1건 결과(원문 없음, 불변) */
    public static final class Entry {
        private final String path;
        private final String output;
        private final Completeness status;
        private final InputFormat format;
        private final int findings;
        private final int changed;
        private final String reason;
        private final boolean written;
        private final List<String> warnings;
        private final List<ProtectionResult.Item> items;

        Entry(String path, String output, Completeness status, InputFormat format, int findings, int changed,
              String reason, boolean written, List<String> warnings) {
            this(path, output, status, format, findings, changed, reason, written, warnings,
                    Collections.<ProtectionResult.Item>emptyList());
        }

        Entry(String path, String output, Completeness status, InputFormat format, int findings, int changed,
              String reason, boolean written, List<String> warnings, List<ProtectionResult.Item> items) {
            this.path = path;
            this.output = output;
            this.status = status;
            this.format = format;
            this.findings = findings;
            this.changed = changed;
            this.reason = reason;
            this.written = written;
            this.warnings = Collections.unmodifiableList(new ArrayList<String>(warnings));
            this.items = Collections.unmodifiableList(new ArrayList<ProtectionResult.Item>(items));
        }

        /**
         * 입력 기준 상대 경로('/' 구분)를 돌려준다.
         *
         * @return 입력 기준 상대 경로('/' 구분)
         */
        public String path() {
            return path;
        }

        /**
         * 출력 파일 경로(쓰지 않았으면 예정 경로 또는 null)를 돌려준다.
         *
         * @return 출력 파일 경로(쓰지 않았으면 예정 경로 또는 null)
         */
        public String output() {
            return output;
        }

        /**
         * 상태(COMPLETE·PARTIAL·EMPTY·SKIPPED·FAILED)를 돌려준다.
         *
         * @return 상태(COMPLETE·PARTIAL·EMPTY·SKIPPED·FAILED)
         */
        public Completeness status() {
            return status;
        }

        /**
         * 적용 형식(건너뛴 파일은 null)을 돌려준다.
         *
         * @return 적용 형식(건너뛴 파일은 null)
         */
        public InputFormat format() {
            return format;
        }

        /**
         * 탐지 건수를 돌려준다.
         *
         * @return 탐지 건수
         */
        public int findings() {
            return findings;
        }

        /**
         * 바뀐 구간 수를 돌려준다.
         *
         * @return 바뀐 구간 수
         */
        public int changed() {
            return changed;
        }

        /**
         * 상태 사유 코드(예: BINARY, SIZE_LIMIT, OUTPUT_EXISTS, ENCODING_ERROR, 정상은 null)를 돌려준다.
         *
         * @return 상태 사유 코드(예: BINARY, SIZE_LIMIT, OUTPUT_EXISTS, ENCODING_ERROR, 정상은 null)
         */
        public String reason() {
            return reason;
        }

        /**
         * 출력 파일을 실제로 썼는지 알려 준다.
         *
         * @return 출력 파일을 실제로 썼는지
         */
        public boolean written() {
            return written;
        }

        /**
         * 보호 경고(원문 없음)를 돌려준다.
         *
         * @return 보호 경고(원문 없음)
         */
        public List<String> warnings() {
            return warnings;
        }

        /**
         * 파일별 제한된 보호 근거 목록. 스트리밍 파일의 위치는 해당 처리 구간 기준이다.
         *
         * @return 파일별 제한된 보호 근거 목록. 스트리밍 파일의 위치는 해당 처리 구간 기준이다.
         */
        public List<ProtectionResult.Item> items() {
            return items;
        }

        @Override
        public String toString() {
            // 일반 진단 문자열은 안전 표시 이름만 쓴다. 업무상 실제 경로가 필요하면 path()를 명시적으로 사용한다.
            return "FileProtection.Entry[" + io.javaprivacykit.internal.display.SafeLabels.name(path) + ", " + status + (reason == null ? "" : ", " + reason) + "]";
        }
    }

    /** 전체 결과(파일별 결과와 요약) */
    public static final class Result {
        private final List<Entry> entries;
        private final boolean cancelled;

        Result(List<Entry> entries, boolean cancelled) {
            this.entries = Collections.unmodifiableList(new ArrayList<Entry>(entries));
            this.cancelled = cancelled;
        }

        /**
         * 파일별 결과(처리 순서)를 돌려준다.
         *
         * @return 파일별 결과(처리 순서)
         */
        public List<Entry> entries() {
            return entries;
        }

        /**
         * 취소로 일부만 처리했는지 알려 준다.
         *
         * @return 취소로 일부만 처리했는지
         */
        public boolean cancelled() {
            return cancelled;
        }

        /**
         * 출력 파일을 쓴 수를 돌려준다.
         *
         * @return 출력 파일을 쓴 수
         */
        public int written() {
            int n = 0;
            for (Entry e : entries) {
                n += e.written ? 1 : 0;
            }
            return n;
        }

        /**
         * 실패한 파일 수를 돌려준다.
         *
         * @return 실패한 파일 수
         */
        public int failed() {
            return count(Completeness.FAILED);
        }

        /**
         * 건너뛴 파일 수를 돌려준다.
         *
         * @return 건너뛴 파일 수
         */
        public int skipped() {
            return count(Completeness.SKIPPED);
        }

        /**
         * 탐지 건수 합계를 돌려준다.
         *
         * @return 탐지 건수 합계
         */
        public int findings() {
            int n = 0;
            for (Entry e : entries) {
                n += e.findings;
            }
            return n;
        }

        /**
         * 전체 상태: 실패가 있으면 FAILED(전부 실패) 또는 PARTIAL, 취소·부분·건너뜀이 있으면 PARTIAL, 처리할 파일이 없으면 EMPTY.
         *
         * @return 전체 상태
         */
        public Completeness completeness() {
            if (entries.isEmpty()) {
                return cancelled ? Completeness.PARTIAL : Completeness.EMPTY;
            }
            int failed = failed();
            if (failed == entries.size()) {
                return Completeness.FAILED;
            }
            if (failed > 0 || cancelled || count(Completeness.PARTIAL) > 0 || skipped() > 0) {
                return Completeness.PARTIAL;
            }
            return Completeness.COMPLETE;
        }

        private int count(Completeness c) {
            int n = 0;
            for (Entry e : entries) {
                n += e.status == c ? 1 : 0;
            }
            return n;
        }

        @Override
        public String toString() {
            return "FileProtection.Result[files=" + entries.size() + ", written=" + written() + ", failed=" + failed()
                    + ", " + completeness() + "]";
        }
    }

    private final PrivacyKit kit;
    private final Options options;
    private final RulePattern include;
    private final RulePattern exclude;
    private final List<Entry> entries = new ArrayList<Entry>();
    private boolean cancelled;
    private boolean stop;
    private int detailsAvailable = MAX_DETAILS;

    private FileProtection(PrivacyKit kit, Options options) {
        this.kit = kit;
        this.options = options;
        this.include = compile(options.include);
        this.exclude = compile(options.exclude);
    }

    /**
     * 파일 또는 디렉터리를 보호해 출력 경로에 쓴다.
     *
     * @param kit     보호 엔진(호출자 소유)
     * @param input   입력 파일 또는 디렉터리(바꾸지 않음)
     * @param output  출력 파일 또는 디렉터리(dry-run이면 쓰지 않음)
     * @param options 옵션(null이면 기본)
     * @return 파일별 결과
     * @throws PrivacyKitException 입력 없음·출력 경로 충돌 등 시작 전 오류({@link ErrorCode#INVALID_ARGUMENT})
     */
    public static Result protect(PrivacyKit kit, Path input, Path output, Options options) {
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        if (kit != null && options != null) {
            // 인스턴스 설정이 실제로 읽은 YAML·키 파일은 호출자가 지정하지 않아도 출력 대상에서 제외한다(C03).
            List<Path> guarded = new ArrayList<Path>(options.protectedPaths);
            guarded.addAll(io.javaprivacykit.internal.store.ReadPaths.of(kit));
            options = options.protectedPaths(guarded.toArray(new Path[0]));
        }
        if (kit == null || input == null || output == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "engine, input and output are required");
        }
        Options o = options == null ? Options.defaults() : options;
        if (Files.notExists(input, LinkOption.NOFOLLOW_LINKS)) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "input does not exist");
        }
        if (Files.isSymbolicLink(input)) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "symbolic link input is not followed");
        }
        Path in;
        try {
            in = input.toRealPath();
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot resolve input path");
        }
        // 입력은 이미 긴 실제 경로다. 순회 시작 전부터 출력의 8.3 상위 경로도 같은 기준으로 비교한다.
        Path out;
        try {
            out = SafeFileOutput.outputPath(output.toAbsolutePath().normalize());
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot resolve output path");
        }
        FileProtection p = new FileProtection(kit, o);
        if (Files.isDirectory(in, LinkOption.NOFOLLOW_LINKS)) {
            if (out.equals(in) || out.startsWith(in)) {
                throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "output directory must be outside the input");
            }
            if (Files.exists(out) && !Files.isDirectory(out)) {
                throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "output for a directory must be a directory");
            }
            p.walk(in, in, out, 0);
        } else {
            Path target = Files.isDirectory(out) ? out.resolve(in.getFileName().toString()) : out;
            String name = in.getFileName().toString();
            if (p.selected(name)) {
                p.file(in, null, target, name);
            }
        }
        return new Result(p.entries, p.cancelled);
    }

    private void walk(Path root, Path dir, Path outRoot, int depth) {
        if (stop) {
            return;
        }
        if (depth > MAX_DEPTH) {
            record(new Entry(relative(root, dir), null, Completeness.SKIPPED, null, 0, 0, "DEPTH_LIMIT", false,
                    Collections.<String>emptyList()));
            return;
        }
        List<Path> children = new ArrayList<Path>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path child : stream) {
                if (children.size() >= MAX_FILES) {
                    record(new Entry(relative(root, dir), null, Completeness.SKIPPED, null, 0, 0, "FILE_LIMIT", false,
                            Collections.<String>emptyList()));
                    break;
                }
                children.add(child);
            }
        } catch (IOException | DirectoryIteratorException e) {
            record(new Entry(relative(root, dir), null, Completeness.FAILED, null, 0, 0, "IO_FAILED", false,
                    Collections.<String>emptyList()));
            return;
        }
        Collections.sort(children); // 결정적 처리 순서
        for (Path child : children) {
            if (stop) {
                return;
            }
            String name = relative(root, child);
            if (entries.size() >= MAX_FILES) {
                record(new Entry(name, null, Completeness.SKIPPED, null, 0, 0, "FILE_LIMIT", false,
                        Collections.<String>emptyList()));
                stop = true;
                return;
            }
            BasicFileAttributes a;
            try {
                a = Files.readAttributes(child, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            } catch (IOException e) {
                record(new Entry(name, null, Completeness.FAILED, null, 0, 0, "IO_FAILED", false,
                        Collections.<String>emptyList()));
                continue;
            }
            if (a.isSymbolicLink()) {
                record(new Entry(name, null, Completeness.SKIPPED, null, 0, 0, "SYMBOLIC_LINK", false,
                        Collections.<String>emptyList()));
            } else if (a.isDirectory()) {
                if (options.recursive) {
                    walk(root, child, outRoot, depth + 1);
                }
            } else {
                if (!selected(name)) {
                    continue; // 필터 제외 파일은 결과에 넣지 않는다(검사 대상 아님)
                }
                file(child, root, outRoot.resolve(root.relativize(child)), name);
            }
        }
    }

    private boolean selected(String name) {
        return (include == null || include.matchesAll(name, 100_000L))
                && (exclude == null || !exclude.matchesAll(name, 100_000L));
    }

    /**
     * 파일당 바이트 한도를 실제로 읽은 바이트에 적용한다(M47). 처리 시작 때의 크기 확인 뒤 파일이 커져도 한도를 넘겨 읽지 않고
     * LIMIT_EXCEEDED로 중단해 결과를 게시하지 않는다.
     */
    private InputStream limited(InputStream in) {
        final long max = options.maxFileBytes;
        return new java.io.FilterInputStream(in) {
            private long read;

            private int count(int n) throws IOException {
                if (n > 0 && (read += n) > max) {
                    throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "file grew beyond the per-file limit while processing");
                }
                return n;
            }

            @Override
            public int read() throws IOException {
                int c = super.read();
                if (c >= 0) {
                    count(1);
                }
                return c;
            }

            @Override
            public int read(byte[] b, int off, int len) throws IOException {
                return count(super.read(b, off, len));
            }

            @Override
            public long skip(long n) throws IOException {
                return 0;
            }
        };
    }

    /** 처리 중 취소 요청을 받아 진행 중 파일을 중단했는지 */
    private boolean cancelInFile;

    /**
     * 파일 처리 중 취소 확인(M12): 청크·레코드 묶음마다 호출한다. 취소 요청(또는 취소 판정 콜백 오류)이면 진행 중 파일의 게시를
     * 막는 제품 예외를 던진다. 스트림 보호의 관찰 콜백 안에서도 같은 예외가 그대로 전파된다.
     */
    /** 취소 판정 콜백 실행(같은 인스턴스 재진입 거부, M59). 콜백 오류는 호출자가 안전 취소로 처리한다. */
    private boolean cancelRequested() {
        return io.javaprivacykit.internal.core.CallbackScope.run(kit, () -> options.cancel.getAsBoolean());
    }

    private void checkCancel() {
        boolean cancel;
        try {
            cancel = Thread.currentThread().isInterrupted() || options.cancel != null && cancelRequested();
        } catch (RuntimeException e) {
            cancel = true;
        }
        if (cancel) {
            cancelInFile = true;
            cancelled = true;
            stop = true;
            throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "file protection cancelled");
        }
    }

    /** 파일 하나 처리: 검사 → 임시 파일 쓰기 → 원자적 이동(dry-run이면 쓰지 않음) */
    private void file(Path source, Path inputTree, Path target, String name) {
        boolean cancel;
        try {
            cancel = options.cancel != null && cancelRequested();
        } catch (RuntimeException e) {
            // 취소 판정 콜백 오류: 취소 의도를 확인할 수 없으므로 후속 파일을 처리하지 않고 안전 취소한다(원문 메시지 미노출, API-15).
            record(new Entry(name, target.toString(), Completeness.FAILED, null, 0, 0, "CANCEL_CHECK_FAILED", false, new ArrayList<String>()));
            cancelled = true;
            stop = true;
            return;
        }
        if (cancel) {
            cancelled = true;
            stop = true;
            return;
        }
        String outName = target.toString();
        List<String> warnings = new ArrayList<String>();
        try {
            if (target.toAbsolutePath().normalize().equals(source.toAbsolutePath().normalize())) {
                record(new Entry(name, outName, Completeness.FAILED, null, 0, 0, "SAME_AS_INPUT", false, warnings));
                return;
            }
            SafeFileOutput.check(source, inputTree, target);
            // 키·설정·관리 저장소·실행 JAR 등 보호 경로는 dry-run에서도 쓰기 전에 거부한다(C03/C04).
            SafeFileOutput.checkProtected(target, null, options.protectedPaths.toArray(new Path[0]));
            // FIFO 등 특수 파일은 크기·본문을 읽기 전에 단일 입력과 디렉터리에서 동일하게 보고한다.
            if (!Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) {
                record(new Entry(name, null, Completeness.SKIPPED, null, 0, 0, "NON_REGULAR_FILE", false, warnings));
                return;
            }
            long size = Files.size(source);
            if (size > options.maxFileBytes) {
                record(new Entry(name, null, Completeness.SKIPPED, null, 0, 0, "SIZE_LIMIT", false, warnings));
                return;
            }
            if (binary(source)) {
                record(new Entry(name, null, Completeness.SKIPPED, null, 0, 0, "BINARY", false, warnings));
                return;
            }
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS) && !options.overwrite) {
                record(new Entry(name, outName, Completeness.FAILED, null, 0, 0, "OUTPUT_EXISTS", false, warnings));
                return;
            }
            InputFormat format = options.format;
            boolean structured = format != InputFormat.TEXT && (format != InputFormat.AUTO || size <= STRUCTURED_LIMIT);
            if (structured && size > STRUCTURED_LIMIT) {
                record(new Entry(name, null, Completeness.FAILED, format, 0, 0, "STRUCTURED_LIMIT", false, warnings));
                return;
            }
            // 구조화 한도를 넘는 AUTO 파일은 앞부분으로 형식을 판별한다(FQA-14). 헤더 역할을 잃는 TEXT 강등 대신
            // CSV/TSV는 머리글을 유지한 레코드 단위 구조 보호를 쓰고, 레코드로 나눌 수 없는 구조 형식은 출력 없이 명시 실패한다.
            InputFormat records = null;
            if (format == InputFormat.AUTO && size > STRUCTURED_LIMIT) {
                InputFormat head = StructuredInput.recognizeHead(head(source));
                if (head == InputFormat.CSV || head == InputFormat.TSV) {
                    records = head;
                } else if (head != InputFormat.TEXT) {
                    record(new Entry(name, null, Completeness.FAILED, head, 0, 0, "STRUCTURED_LIMIT", false, warnings));
                    return;
                }
            }
            if (options.dryRun) {
                // dry-run도 실제 실행이 임시 파일을 만들 목적지의 쓰기 권한을 확인한다(M22). 거부되면 실제와 같은 IO_FAILED.
                SafeFileOutput.checkWritable(target, true);
            }
            Entry result;
            try (SafeFileOutput staged = options.dryRun ? null
                    : new SafeFileOutput(source, inputTree, target, options.overwrite, true, null,
                    options.protectedPaths.toArray(new Path[0]))) {
                result = records != null ? records(source, name, outName, records, staged, warnings)
                        : process(source, name, outName, format, structured, staged, warnings);
            }
            record(result);
        } catch (PrivacyKitException e) {
            if (cancelInFile) {
                // 처리 중 취소(M12): 진행 중 파일의 결과는 게시하지 않고 취소로 기록한 뒤 후속 파일을 처리하지 않는다.
                cancelInFile = false;
                record(new Entry(name, outName, Completeness.PARTIAL, null, 0, 0, "CANCELLED", false, warnings));
                return;
            }
            record(new Entry(name, outName, Completeness.FAILED, null, 0, 0, e.code().name(), false, warnings));
        } catch (CharacterCodingException e) {
            record(new Entry(name, outName, Completeness.FAILED, null, 0, 0, ErrorCode.ENCODING_ERROR.name(), false,
                    warnings));
        } catch (IOException | RuntimeException e) {
            record(new Entry(name, outName, Completeness.FAILED, null, 0, 0, ErrorCode.IO_FAILED.name(), false,
                    warnings));
        }
    }

    private Entry process(Path source, String name, String outName, InputFormat format, boolean structured,
                          SafeFileOutput staged, List<String> warnings) throws IOException {
        Completeness status;
        int findings;
        int changed;
        boolean blocked;
        InputFormat applied;
        List<ProtectionResult.Item> items = new ArrayList<ProtectionResult.Item>();
        if (structured) {
            String text = decode(Home.read(source, (int) STRUCTURED_LIMIT));
            StructuredInput.Result r = StructuredInput.protect(kit, text, format, options.protectOptions);
            ProtectionResult pr = r.protection();
            applied = r.format();
            status = pr.completeness();
            findings = pr.items().size();
            changed = pr.changedCount();
            blocked = pr.blocked();
            warnings.addAll(pr.warnings());
            collect(items, pr);
            if (staged != null) {
                try (OutputStream output = staged.stream()) {
                    output.write(encode(pr.text()));
                }
            }
        } else {
            StreamProtection.Result r;
            try (InputStream in = new BufferedInputStream(limited(Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS)));
                 OutputStream out = staged == null ? new NullOutput() : staged.stream()) {
                r = StreamProtection.protect(kit, in, options.charset, out, options.outputCharset(),
                        options.protectOptions, pr -> {
                            collect(items, pr);
                            checkCancel();
                        });
            }
            applied = InputFormat.TEXT;
            status = r.completeness();
            findings = r.findings();
            changed = r.changed();
            blocked = r.blocked();
            warnings.addAll(r.warnings());
        }
        if (blocked) {
            warnings.add("BLOCKED");
        }
        // 게시 직전에도 취소를 확인한다(구조화 경로는 한 번에 처리하므로 이 지점이 마지막 취소 기회다).
        checkCancel();
        if (staged != null) {
            staged.publish();
        }
        return new Entry(name, outName, status == Completeness.EMPTY ? Completeness.COMPLETE : status, applied,
                findings, changed, null, staged != null, warnings, items);
    }

    /** 형식 판별용 앞부분 크기(문자) */
    private static final int HEAD_CHARS = 64 * 1024;
    /** 레코드 단위 보호의 묶음 크기와 한 레코드 상한(문자). 머리글을 더해도 구조화 입력 한도 안에 든다. */
    private static final int RECORD_CHUNK = 512 * 1024;
    private static final int MAX_RECORD = 512 * 1024;

    /** 파일 앞부분을 입력 문자셋으로 디코딩한다(마지막 불완전 문자는 버림, 판별 전용). */
    private String head(Path source) throws IOException {
        byte[] bytes = new byte[HEAD_CHARS * 4];
        int n = 0;
        try (InputStream in = Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS)) {
            int r;
            while (n < bytes.length && (r = in.read(bytes, n, bytes.length - n)) != -1) {
                if (r == 0) {
                    throw new IOException("input made no progress"); // 무진행 입력은 EOF가 아니다(M21 공통 원인)
                }
                n += r;
            }
        }
        CharBuffer out = CharBuffer.allocate(bytes.length);
        options.charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes, 0, n), out, false);
        out.flip();
        return out.length() > HEAD_CHARS ? out.subSequence(0, HEAD_CHARS).toString() : out.toString();
    }

    /**
     * 대용량 CSV/TSV의 레코드 단위 보호(FQA-14, IO-03 record 단위 처리). 첫 레코드(머리글)를 매 묶음 앞에 붙여 기존 구조화 보호를
     * 그대로 적용하므로 열 역할·인용·레코드 경계가 유지된다. 인용 셀의 줄바꿈은 레코드 안에 남는다. 머리글은 변경하지 않으며
     * 결과가 머리글을 바꾸거나 구조를 잃으면 실패한다. 전체 파일을 메모리에 올리지 않는다.
     */
    private Entry records(Path source, String name, String outName, InputFormat format, SafeFileOutput staged,
                          List<String> warnings) throws IOException {
        List<ProtectionResult.Item> items = new ArrayList<ProtectionResult.Item>();
        Completeness status = null;
        int findings = 0;
        int changed = 0;
        boolean blocked = false;
        java.nio.charset.CharsetDecoder decoder = options.charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try (java.io.Reader in = new java.io.BufferedReader(new java.io.InputStreamReader(
                limited(Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS)), decoder));
             // 파일 전체에서 BOM과 상태형 인코더를 한 번만 초기화하고 닫을 때 끝 문자를 검증한다.
                java.io.Writer out = new java.io.BufferedWriter(new java.io.OutputStreamWriter(
                        staged == null ? new NullOutput() : staged.stream(), options.outputCharset().newEncoder()
                        .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)))) {
            RecordReader reader = new RecordReader(in);
            String header = reader.next();
            if (header != null) {
                out.write(header);
                StringBuilder chunk = new StringBuilder();
                for (String record = reader.next(); ; record = reader.next()) {
                    if (record != null) {
                        chunk.append(record);
                    }
                    if (chunk.length() > 0 && (record == null || chunk.length() >= RECORD_CHUNK)) {
                        checkCancel();
                        StructuredInput.Result r = StructuredInput.protect(kit, header + chunk, format, options.protectOptions);
                        ProtectionResult pr = r.protection();
                        String text = pr.text();
                        if (pr.blocked()) {
                            blocked = true;
                            out.write(text);
                        } else if (r.format() != format || !text.startsWith(header)) {
                            // 머리글이 바뀌거나 구조를 잃은 결과는 열 역할 근거가 없으므로 게시하지 않는다.
                            throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "record structure changed");
                        } else {
                            out.write(text.substring(header.length()));
                        }
                        status = StreamProtection.worse(status, pr.completeness());
                        findings += pr.items().size();
                        changed += pr.changedCount();
                        for (String w : pr.warnings()) {
                            if (!warnings.contains(w)) {
                                warnings.add(w);
                            }
                        }
                        collect(items, pr);
                        chunk.setLength(0);
                    }
                    if (record == null) {
                        break;
                    }
                }
            }
        }
        if (blocked) {
            warnings.add("BLOCKED");
        }
        warnings.add("RECORD_STREAMED");
        checkCancel();
        if (staged != null) {
            staged.publish();
        }
        Completeness c = status == null || status == Completeness.EMPTY ? Completeness.COMPLETE : status;
        return new Entry(name, outName, c, format, findings, changed, null, staged != null, warnings, items);
    }

    /** CSV/TSV 레코드 읽기: 인용("…") 밖의 줄바꿈(LF·CRLF·CR)에서 레코드가 끝나며 줄바꿈 문자를 레코드에 포함한다. */
    private static final class RecordReader {
        private final java.io.Reader in;
        private int pending = -2;

        RecordReader(java.io.Reader in) {
            this.in = in;
        }

        private int read() throws IOException {
            if (pending != -2) {
                int c = pending;
                pending = -2;
                return c;
            }
            return in.read();
        }

        /** 다음 레코드(줄바꿈 포함), 끝이면 null */
        String next() throws IOException {
            StringBuilder b = new StringBuilder();
            boolean quoted = false;
            int c;
            while ((c = read()) != -1) {
                b.append((char) c);
                if (b.length() > MAX_RECORD) {
                    throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "record exceeds limit");
                }
                if (c == '"') {
                    quoted = !quoted;
                } else if (!quoted && c == '\n') {
                    return b.toString();
                } else if (!quoted && c == '\r') {
                    int d = read();
                    if (d == '\n') {
                        b.append('\n');
                    } else {
                        pending = d;
                    }
                    return b.toString();
                }
            }
            return b.length() == 0 ? null : b.toString();
        }
    }

    private void collect(List<ProtectionResult.Item> items, ProtectionResult result) {
        // 파일 수와 입력 길이와 무관하게 진단 항목을 제한한다. 텍스트와 값은 저장하지 않는다.
        int count = Math.min(Math.min(detailsAvailable, 64 - items.size()), result.items().size());
        items.addAll(result.items().subList(0, count));
        detailsAvailable -= count;
    }

    private void record(Entry e) {
        entries.add(e);
        if (e.status == Completeness.FAILED && !options.continueOnError) {
            stop = true;
        }
        if (options.progress != null) {
            try {
                // 진행 콜백 안에서 같은 인스턴스로 다시 들어오는 호출은 거부된다(M59).
                io.javaprivacykit.internal.core.CallbackScope.run(kit, () -> options.progress.accept(e));
            } catch (RuntimeException ignored) {
                // 진행 알림 오류는 처리 결과에 영향 없음
            }
        }
    }

    private String decode(byte[] bytes) throws CharacterCodingException {
        CharBuffer c = options.charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes));
        return c.toString();
    }

    private byte[] encode(String text) throws CharacterCodingException {
        ByteBuffer b = options.outputCharset().newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(text));
        byte[] out = new byte[b.remaining()];
        b.get(out);
        return out;
    }

    /** 처음 8 KiB에 NUL이 있으면 이진 파일로 본다(UTF-16 등은 명시 문자셋 지정 시에도 건너뜀) */
    private boolean binary(Path f) throws IOException {
        byte[] head = new byte[8192];
        try (InputStream in = Files.newInputStream(f)) {
            // 명시 문자셋보다 먼저 압축·클래스 형식을 판정한다. 짧은 읽기도 누적한다.
            int n = 0;
            while (n < head.length) {
                int read = in.read(head, n, head.length - n);
                if (read <= 0) break;
                n += read;
            }
            if (n >= 4) {
                int magic = java.nio.ByteBuffer.wrap(head).getInt();
                if (magic == 0x504b0304 || magic == 0x504b0506 || magic == 0x504b0708
                        || magic == 0xcafebabe || magic >>> 16 == 0x1f8b) return true;
            }
            if (options.charset.name().startsWith("UTF-16") || options.charset.name().startsWith("UTF-32")) return false;
            for (int i = 0; i < n; i++) {
                if (head[i] == 0) {
                    return true;
                }
            }
        }
        return false;
    }

    private static String relative(Path root, Path p) {
        String r = root.relativize(p).toString().replace('\\', '/');
        return r.isEmpty() ? p.getFileName().toString() : r;
    }

    private static RulePattern compile(String pattern) {
        if (pattern == null) {
            return null;
        }
        try {
            return RulePattern.compile(pattern, false);
        } catch (IllegalArgumentException e) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "unsupported path pattern");
        }
    }

    /** dry-run용 출력 버림 스트림 */
    private static final class NullOutput extends OutputStream {
        @Override
        public void write(int b) {
            // 버림
        }

        @Override
        public void write(byte[] b, int off, int len) {
            // 버림
        }
    }
}
