package io.javaprivacykit.scan;

import io.javaprivacykit.DetectionResult;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.Finding;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.rule.KeyVault;
import io.javaprivacykit.internal.store.Home;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** 파일과 배포물을 변경 없이 제한적으로 읽고 공통 탐지 엔진에 전달한다. */
public final class FileScanner {

    private static final int FILE_BYTES = 2 * 1024 * 1024;
    private static final long TOTAL_BYTES = 64L * 1024 * 1024;
    private static final int MAX_ITEMS = 4096;
    private static final int MAX_FINDINGS = 10_000;
    private static final int ARCHIVE_DEPTH = 2;
    private static final int DIRECTORY_DEPTH = 24;

    private final PrivacyKit kit;
    private final ScanOptions options;
    private final RulePattern include;
    private final RulePattern exclude;
    private final KeyVault fingerprints;
    private final List<ScanResult.Entry> entries = new ArrayList<ScanResult.Entry>();
    private int items;
    private long bytes;
    private int count;
    private int scanned;
    private boolean partial;
    private boolean stopped;

    private FileScanner(PrivacyKit kit, ScanOptions options) {
        this.kit = kit;
        this.options = options;
        this.include = compile(options.include());
        this.exclude = compile(options.exclude());
        byte[] key = options.baselineKey();
        try {
            this.fingerprints = key == null ? null : new KeyVault(Collections.<String,byte[]>emptyMap(),null,Collections.singletonMap("baseline",key),"baseline");
        } finally {
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
        }
    }

    /**
     *  공통 엔진으로 하나의 파일 또는 디렉터리를 탐지 전용으로 검사한다. 
     *
     * @param kit 보호 엔진
     * @param path 경로
     * @param options 옵션
     * @return ScanResult 결과
     */
    public static ScanResult scan(PrivacyKit kit, Path path, ScanOptions options) {
        io.javaprivacykit.internal.core.CallbackScope.checkOpen(kit, kit != null && kit.status().closed()); // 종료·재진입 거부(M58, M59)
        if (kit == null || path == null || options == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "scanner requires engine, path and options");
        }
        FileScanner scanner = new FileScanner(kit, options);
        // 검사 기록 파일은 검사 입력(자신·트리 안 다른 입력)이나 JPK 기록이 아닌 기존 파일을 덮어쓰지 않는다(M54).
        if (options.checkpoint() != null) {
            Checkpoint.requireSafe(options.checkpoint(), path);
        }
        scanner.checkpoint = options.checkpoint() == null ? null : Checkpoint.load(options.checkpoint(), scanner.header());
        try { scanner.walk(path.toAbsolutePath().normalize()); } finally {
            if(scanner.fingerprints!=null)scanner.fingerprints.close();
            // 취소·중단·정상 종료 모두에서 완료한 파일 기록을 남겨 다음 실행이 이어서 검사한다(M16).
            if (scanner.checkpoint != null && (scanner.checkpoint.pending > 0 || !Thread.currentThread().isInterrupted())) {
                scanner.checkpoint.save();
            }
        }
        return new ScanResult(scanner.partial ? Completeness.PARTIAL : Completeness.COMPLETE, scanner.entries,
                scanner.scanned, scanner.count, kit.policy().revision());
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

    private void walk(Path root) {
        try {
            if (Files.notExists(root, LinkOption.NOFOLLOW_LINKS)) {
                throw new PrivacyKitException(ErrorCode.IO_FAILED, "scan source is missing");
            }
            Files.walkFileTree(root, Collections.<java.nio.file.FileVisitOption>emptySet(),
                    options.recursive() ? DIRECTORY_DEPTH : 1, new SimpleFileVisitor<Path>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) {
                    String name = root.equals(file) ? file.getFileName().toString()
                            : root.relativize(file).toString().replace('\\', '/');
                    if (attributes.isDirectory() && !options.recursive()) {
                        return FileVisitResult.CONTINUE;
                    }
                    if (!budget(name)) {
                        return FileVisitResult.TERMINATE;
                    }
                    if (!attributes.isRegularFile()) {
                        report(name, Completeness.SKIPPED, attributes.isSymbolicLink() ? "SYMBOLIC_LINK" : "PATH_LIMIT");
                    } else {
                        visit(name, file, attributes.size());
                    }
                    return stopped ? FileVisitResult.TERMINATE : FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    report(root.equals(file) ? "." : root.relativize(file).toString(), Completeness.FAILED, "FILE_IO");
                    return stopped ? FileVisitResult.TERMINATE : FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException | SecurityException e) {
            report(".", Completeness.FAILED, "SCAN_IO");
        }
    }

    /** 증분·재개 기록(없으면 null) */
    private Checkpoint checkpoint;

    /**
     * 기록 머리글: 제품·카탈로그 버전, 정책 revision, 검사 옵션과 유효 탐지 설정 지문(하나라도 다르면 기록을 쓰지 않는다).
     * 유효 설정 지문은 규칙·패턴 내용과 정책 지문을 포함하므로 같은 규칙 ID·revision에서 내용만 바뀌어도 기록을 다시 쓴다(M16).
     */
    private String header() {
        String opts = String.valueOf(options.charset()) + "|" + options.recursive() + "|" + options.include() + "|" + options.exclude();
        return io.javaprivacykit.metadata.Version.current().product() + " " + io.javaprivacykit.metadata.Version.current().catalog()
                + " r" + kit.policy().revision() + " " + Checkpoint.sha((opts + "|" + kit.enabledTypes() + "|" + kit.rules().keySet()
                + "|" + io.javaprivacykit.internal.store.KitFingerprints.of(kit)).getBytes(java.nio.charset.StandardCharsets.UTF_8)).substring(0, 16);
    }

    /**
     * 검사 기록 파일(M16). 줄 형식: 머리글 1줄, 이후 "경로SHA256 크기 내용SHA256". 원문 경로·내용은 저장하지 않는다.
     * 머리글이 다르거나 손상된 기록은 빈 기록으로 시작한다(기존 기록 덮어씀). 기록 항목은 최대 100,000개다.
     */
    static final class Checkpoint {
        private static final String MAGIC = "JPK-SCAN-CHECKPOINT 1";
        private final Path file;
        private final String header;
        private final java.util.Map<String, String> done = new java.util.LinkedHashMap<String, String>();
        private int pending;

        private Checkpoint(Path file, String header) {
            this.file = file;
            this.header = header;
        }

        /**
         * 기록 경로 안전 조건(M54): 검사 입력 자체·입력 디렉터리 트리 안의 경로는 거부하고(실제 경로 기준, 링크 포함), 이미 있는 파일은
         * JPK 검사 기록 형식(첫 줄 MAGIC)일 때만 갱신한다. 위반은 아무것도 쓰지 않고 INVALID_ARGUMENT로 실패한다.
         */
        static void requireSafe(Path file, Path input) {
            Path target = real(file.toAbsolutePath().normalize());
            Path source = real(input.toAbsolutePath().normalize());
            if (target.equals(source) || Files.isDirectory(source) && target.startsWith(source)) {
                throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "checkpoint must be outside the scan input");
            }
            if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
                if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "checkpoint is not a regular file");
                }
                byte[] head;
                try (java.io.InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                    head = new byte[MAGIC.length() + 1];
                    int n = 0, r;
                    while (n < head.length && (r = in.read(head, n, head.length - n)) > 0) {
                        n += r;
                    }
                    head = Arrays.copyOf(head, n);
                } catch (IOException e) {
                    throw new PrivacyKitException(ErrorCode.IO_FAILED, "checkpoint cannot be read");
                }
                // 빈 파일 또는 JPK 기록만 덮어쓴다(무관한 기존 파일 보존).
                if (head.length > 0 && !(MAGIC + "\n").equals(new String(head, StandardCharsets.UTF_8))) {
                    throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "checkpoint file exists and is not a JPK scan checkpoint");
                }
            }
        }

        /** 존재하는 가장 가까운 상위 경로를 실제 경로로 풀고 나머지 이름을 붙인다(링크로 입력 트리를 가리키는 경우 포함). */
        private static Path real(Path p) {
            Path existing = p;
            java.util.Deque<String> rest = new java.util.ArrayDeque<String>();
            while (existing != null && !Files.exists(existing)) {
                if (existing.getFileName() != null) {
                    rest.push(existing.getFileName().toString());
                }
                existing = existing.getParent();
            }
            Path base;
            try {
                base = existing == null ? p.getRoot() : existing.toRealPath();
            } catch (IOException e) {
                base = existing;
            }
            if (base == null) {
                return p;
            }
            for (String name : rest) {
                base = base.resolve(name);
            }
            return base.normalize();
        }

        static Checkpoint load(Path file, String header) {
            Checkpoint c = new Checkpoint(file, header);
            if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    String[] lines = new String(Home.read(file, 16 * 1024 * 1024), StandardCharsets.UTF_8).split("\n");
                    if (lines.length >= 2 && MAGIC.equals(lines[0]) && header.equals(lines[1])) {
                        for (int i = 2; i < lines.length && c.done.size() < 100_000; i++) {
                            String[] f = lines[i].split(" ");
                            if (f.length == 3 && f[0].matches("[0-9a-f]{64}") && f[1].matches("[0-9]{1,10}") && f[2].matches("[0-9a-f]{64}")) {
                                c.done.put(f[0], f[1] + " " + f[2]);
                            }
                        }
                    }
                } catch (PrivacyKitException e) {
                    // 읽을 수 없는 기록은 쓰지 않고 새로 시작한다(전체 재검사, 안전 방향).
                }
            }
            return c;
        }

        boolean unchanged(String pathKey, int size, String contentKey) {
            return (size + " " + contentKey).equals(done.get(pathKey));
        }

        void record(String pathKey, int size, String contentKey, boolean clean) {
            if (clean && done.size() < 100_000) {
                done.put(pathKey, size + " " + contentKey);
            } else {
                done.remove(pathKey);
            }
            if (++pending >= 50) {
                save();
            }
        }

        void save() {
            StringBuilder b = new StringBuilder(MAGIC).append('\n').append(header).append('\n');
            for (java.util.Map.Entry<String, String> e : done.entrySet()) {
                b.append(e.getKey()).append(' ').append(e.getValue()).append('\n');
            }
            // 이미 완료된 기록을 원자 저장하는 동안에만 취소 신호를 보류한다.
            boolean interrupted = Thread.interrupted();
            try {
                Home.writeAtomic(file, b.toString().getBytes(StandardCharsets.UTF_8));
                pending = 0;
            } finally {
                if (interrupted) Thread.currentThread().interrupt();
            }
        }

        static String sha(byte[] data) {
            try {
                byte[] d = java.security.MessageDigest.getInstance("SHA-256").digest(data);
                StringBuilder b = new StringBuilder();
                for (byte x : d) {
                    b.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
                }
                return b.toString();
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new PrivacyKitException(ErrorCode.UNSUPPORTED_RUNTIME, "SHA-256 unavailable");
            }
        }
    }

    private void visit(String name, Path file, long size) {
        try {
            if (excluded(name) || !archive(name) && !included(name)) {
                return;
            }
            if (size > FILE_BYTES) {
                report(name, Completeness.PARTIAL, "FILE_SIZE_LIMIT");
                return;
            }
            byte[] data = Home.read(file, FILE_BYTES);
            String pathKey = checkpoint == null ? null : Checkpoint.sha(name.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            String contentKey = checkpoint == null ? null : Checkpoint.sha(data);
            // 증분 검사(M16): 같은 버전·정책·옵션에서 발견 없이 완료한 같은 내용의 파일은 다시 탐지하지 않는다.
            if (checkpoint != null && checkpoint.unchanged(pathKey, data.length, contentKey)) {
                return;
            }
            int entriesBefore = entries.size(), countBefore = count;
            boolean partialBefore = partial;
            inspect(name, data, 0);
            // 디코딩 중 취소된 마지막 파일은 완료로 기록하지 않는다.
            if (!stopped && Thread.currentThread().isInterrupted()) {
                report(name, Completeness.PARTIAL, "CANCELLED");
                stopped = true;
            }
            if (checkpoint != null) {
                boolean clean = !stopped && entries.size() == entriesBefore && count == countBefore && partial == partialBefore;
                checkpoint.record(pathKey, data.length, contentKey, clean);
            }
        } catch (PrivacyKitException e) {
            report(name, e.code() == ErrorCode.LIMIT_EXCEEDED ? Completeness.PARTIAL : Completeness.FAILED,
                    e.code().name());
        } catch (RulePattern.BudgetExceeded e) {
            report(name, Completeness.PARTIAL, "PATH_MATCH_LIMIT");
        }
    }

    private boolean selected(String name) {
        return !excluded(name) && (archive(name) || included(name));
    }

    private boolean included(String name) {
        return include == null || include.matchesAll(name, 100_000L);
    }

    private boolean excluded(String name) {
        return exclude != null && exclude.matchesAll(name, 100_000L);
    }

    private static boolean archive(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".zip") || lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".ear")
                || lower.endsWith(".gz");
    }

    private void inspect(String name, byte[] data, int depth) {
        if (stopped) {
            return;
        }
        if (!consume(name, data.length)) {
            return;
        }
        try {
            if (archive(name)) {
                unpack(name, data, depth);
            } else if (name.toLowerCase(Locale.ROOT).endsWith(".class")) {
                constants(name, data);
            } else {
                text(name, decode(data));
            }
        } catch (PrivacyKitException e) {
            report(name, e.code() == ErrorCode.LIMIT_EXCEEDED ? Completeness.PARTIAL : Completeness.FAILED,
                    e.code().name());
        } catch (RulePattern.BudgetExceeded e) {
            report(name, Completeness.PARTIAL, "PATH_MATCH_LIMIT");
        } catch (IOException | IllegalArgumentException e) {
            report(name, Completeness.UNSUPPORTED, "MALFORMED_OR_UNSUPPORTED_INPUT");
        }
    }

    private void unpack(String name, byte[] data, int depth) throws IOException {
        if (depth >= ARCHIVE_DEPTH) {
            report(name, Completeness.PARTIAL, "ARCHIVE_DEPTH_LIMIT");
            return;
        }
        ByteArrayInputStream raw = new ByteArrayInputStream(data);
        if (name.toLowerCase(Locale.ROOT).endsWith(".gz")) {
            String child = name.substring(0, name.length() - 3);
            if (budget(child)) {
                // 멤버 구조(헤더·deflate 끝·CRC32·ISIZE)를 직접 확인한다. 마지막 멤버 뒤의 후행 바이트는 표준 스트림이 조용히 버리므로
                // 내용은 검사하되 전체 검사 성공으로 보고하지 않는다(M30).
                boolean[] trailing = new boolean[1];
                byte[] value = gunzip(data, trailing);
                if (selected(child)) {
                    inspect(child, value, depth + 1);
                } else {
                    consume(child, value.length);
                }
                if (trailing[0] && !stopped) {
                    report(name, Completeness.PARTIAL, "ARCHIVE_STRUCTURE_INVALID");
                }
            }
            return;
        }
        if (data.length < 22 || data[0] != 'P' || data[1] != 'K'
                || !((data[2] == 3 && data[3] == 4) || (data[2] == 5 && data[3] == 6))) {
            throw new IOException("invalid archive header");
        }
        // 종료 구조(EOCD·중앙 디렉터리) 검증: 손상·위조 archive는 로컬 항목을 검사해 결과를 보존하되 전체 검사 성공으로 표시하지 않는다(FQA-06).
        List<String> declared;
        List<long[]> meta = new ArrayList<long[]>();
        try {
            java.util.TreeMap<Long, String> byOffset = new java.util.TreeMap<Long, String>();
            java.util.TreeMap<Long, long[]> sums = new java.util.TreeMap<Long, long[]>();
            centralWalk(data, byOffset, sums);
            declared = new ArrayList<String>(byOffset.values());
            meta.addAll(sums.values());
        } catch (IOException e) {
            declared = null;
        }
        List<String> seen = new ArrayList<String>();
        // 중앙 디렉터리의 CRC32·원본 크기와 실제 항목 내용이 다르면(중앙 CRC 변조 등) 검사 완전성 근거가 없다(M30).
        boolean contentMismatch = false;
        try (ZipInputStream zip = new ZipInputStream(raw, StandardCharsets.UTF_8)) {
            ZipEntry entry;
            while (!stopped && (entry = zip.getNextEntry()) != null) {
                seen.add(entry.getName());
                String entryName = entry.getName();
                if (!budget(name) || !validEntry(entryName)) {
                    report(name, Completeness.PARTIAL, "ARCHIVE_ENTRY_REJECTED");
                    return; // 읽지 않은 항목을 closeEntry로 소진하지 않는다.
                }
                String child = name + "!/" + entryName;
                // 제외 항목도 크기 제한 안에서만 지나간다. 압축 데이터는 디스크에 풀지 않는다.
                byte[] value = bounded(zip, entry.getCompressedSize());
                long compressed = entry.getCompressedSize();
                if (compressed > 0 && value.length > Math.max(8192L, compressed * 200L)) {
                    report(name, Completeness.PARTIAL, "ARCHIVE_RATIO_LIMIT");
                    return;
                }
                int index = seen.size() - 1;
                if (declared != null && index < meta.size() && index < declared.size() && declared.get(index).equals(entryName)) {
                    java.util.zip.CRC32 crc = new java.util.zip.CRC32();
                    crc.update(value, 0, value.length);
                    long[] expected = meta.get(index);
                    contentMismatch |= crc.getValue() != expected[0] || value.length != expected[1] || compressed != expected[2] || entry.getMethod() != expected[3];
                }
                if (!entry.isDirectory() && selected(child)) {
                    inspect(child, value, depth + 1);
                } else {
                    consume(child, value.length);
                }
            }
        }
        // 중단 없이 끝까지 읽었는데 종료 구조가 없거나 손상됐거나, 중앙 디렉터리 선언 항목 수와 실제 로컬 항목 수가 다르면 검사 완전성 근거가 없다.
        // 로컬 항목 이름·순서가 중앙 디렉터리(로컬 헤더 위치 순)와 정확히 같아야 한다(M30: 숨은 로컬 항목·이름 바꿔치기 탐지).
        if (!stopped && (declared == null || !declared.equals(seen) || contentMismatch)) {
            report(name, Completeness.PARTIAL, "ARCHIVE_STRUCTURE_INVALID");
        }
    }

    /**
     * ZIP 종료 구조를 검증하고 중앙 디렉터리의 선언 항목 수를 돌려준다(FQA-06). 메모리의 바이트만 읽고 압축을 풀지 않는다.
     * EOCD(필요하면 ZIP64 EOCD·위치자)가 파일 끝(주석 길이 포함)과 정확히 맞고, 중앙 디렉터리가 종료 구조 바로 앞에 있으며,
     * 모든 중앙 항목의 시그니처·길이·로컬 헤더 위치가 범위 안이어야 한다. 다중 디스크 archive는 지원하지 않는다.
     *
     * @throws IOException 종료 구조 누락·위조·범위 밖 참조
     */
    static long centralEntries(byte[] d) throws IOException {
        return centralNames(d).size();
    }

    /**
     * 중앙 디렉터리 항목 이름을 로컬 헤더 위치 순서로 돌려준다. 각 중앙 항목의 이름은 가리키는 로컬 헤더의 이름과 같아야 하고,
     * 두 중앙 항목이 같은 로컬 헤더를 가리키면 안 된다(M30).
     *
     * @throws IOException 종료 구조·중앙 디렉터리·로컬 헤더 참조가 맞지 않을 때
     */
    static List<String> centralNames(byte[] d) throws IOException {
        java.util.TreeMap<Long, String> byOffset = new java.util.TreeMap<Long, String>();
        centralWalk(d, byOffset, null);
        return new ArrayList<String>(byOffset.values());
    }

    /** 상위 헤더 안에 포함된 확장 필드에서 원본 길이·압축 길이·위치·디스크 번호를 복원한다. */
    private static void expandZip64(byte[] d,int p,int length,long[] values)throws IOException{
        int end=p+length;
        boolean required=false;
        for(int i=0;i<values.length;i++)required|=values[i]==(i==3?0xffffL:0xffffffffL);
        if(!required)return;
        while(end-p>=4){
            int tag=u16(d,p), size=u16(d,p+2);
            p+=4;
            if(size>end-p)break;
            if(tag!=1){p+=size;continue;}
            end=p+size;
            for(int i=0;i<values.length;i++){
                if(values[i]!=(i==3?0xffffL:0xffffffffL))continue;
                int width=i==3?4:8;
                if(end-p<width)throw new IOException("truncated zip64 field");
                values[i]=width==4?u32(d,p):u64(d,p);
                if(values[i]<0)throw new IOException("zip64 field out of range");
                p+=width;
            }
            return;
        }
        throw new IOException("missing zip64 field");
    }

    /** 로컬 헤더 위치별 CRC32·원본 크기·압축 크기·압축 방식을 읽고 실제 항목과 대조한다. */
    private static long centralWalk(byte[] d, java.util.Map<Long, String> byOffset, java.util.Map<Long, long[]> sums) throws IOException {
        int n = d.length;
        int eocd = -1;
        // EOCD는 파일 끝에서 22바이트 + 최대 65535바이트 주석 안에 있고, 주석 길이가 파일 끝과 정확히 맞아야 한다.
        for (int p = n - 22, min = Math.max(0, n - 22 - 0xFFFF); p >= min; p--) {
            if (u32(d, p) == 0x06054b50L && p + 22 + u16(d, p + 20) == n) {
                eocd = p;
                break;
            }
        }
        if (eocd < 0) {
            throw new IOException("archive end record missing");
        }
        long disk = u16(d, eocd + 4), cdDisk = u16(d, eocd + 6), diskEntries = u16(d, eocd + 8), total = u16(d, eocd + 10);
        long cdSize = u32(d, eocd + 12), cdOffset = u32(d, eocd + 16);
        long cdEnd = eocd;
        if (disk == 0xFFFF || cdDisk == 0xFFFF || diskEntries == 0xFFFF || total == 0xFFFF
                || cdSize == 0xFFFFFFFFL || cdOffset == 0xFFFFFFFFL) {
            // ZIP64: 위치자(locator)가 EOCD 바로 앞 20바이트에 있고 ZIP64 EOCD를 가리켜야 한다.
            int locator = eocd - 20;
            if (locator < 0 || u32(d, locator) != 0x07064b50L) {
                throw new IOException("zip64 locator missing");
            }
            long z = u64(d, locator + 8);
            if (z < 0 || z > locator - 56L || u32(d, (int) z) != 0x06064b50L) {
                throw new IOException("zip64 end record invalid");
            }
            int zp = (int) z;
            if (u64(d,zp+4) != locator-z-12 || u32(d,locator+4)!=0 || u32(d,locator+16)!=1)
                throw new IOException("invalid zip64 record length or disk");
            disk = u32(d, zp + 16);
            cdDisk = u32(d, zp + 20);
            diskEntries = u64(d, zp + 24);
            total = u64(d, zp + 32);
            cdSize = u64(d, zp + 40);
            cdOffset = u64(d, zp + 48);
            cdEnd = zp;
        }
        if (disk != 0 || cdDisk != 0 || diskEntries != total) {
            throw new IOException("multi-disk archive");
        }
        // 중앙 디렉터리는 종료 구조 바로 앞에 있어야 하며, 항목마다 최소 46바이트이므로 선언 항목 수의 상한이 정해진다.
        if (cdOffset < 0 || cdSize < 0 || total < 0 || cdOffset > cdEnd || cdSize != cdEnd - cdOffset || total > cdSize / 46) {
            throw new IOException("central directory out of range");
        }
        long p = cdOffset;
        for (long i = 0; i < total; i++) {
            if (p + 46 > cdEnd || u32(d, (int) p) != 0x02014b50L) {
                throw new IOException("central directory entry invalid");
            }
            int h=(int)p, nameLength=u16(d,h+28), extra=u16(d,h+30);
            long next=p+46+nameLength+extra+u16(d,h+32);
            if(next>cdEnd)throw new IOException("central entry truncated");
            // 포화된 필드만 ZIP64 확장 영역에서 규격 순서로 읽는다.
            long[] values={u32(d,h+24),u32(d,h+20),u32(d,h+42),u16(d,h+34)};
            expandZip64(d,h+46+nameLength,extra,values);
            long local=values[2];
            if(values[3]!=0 || local<0 || local>cdOffset-30 || u32(d,(int)local)!=0x04034b50L)
                throw new IOException("invalid local header reference");
            int l=(int)local, ln=u16(d,l+26), le=u16(d,l+28), flags=u16(d,h+8), method=u16(d,h+10);
            long data=local+30+ln+le;
            if(ln!=nameLength || data>cdOffset || values[1]>cdOffset-data || (flags&0x41)!=0
                    || flags!=u16(d,l+6) || method!=u16(d,l+8))
                throw new IOException("inconsistent zip headers");
            for(int j=0;j<ln;j++)if(d[l+30+j]!=d[h+46+j])throw new IOException("zip name mismatch");
            String name=new String(d,h+46,ln,StandardCharsets.UTF_8);
            if(byOffset.put(local,name)!=null)throw new IOException("duplicate local entry");
            long crc=u32(d,h+16);
            // 데이터 기술자가 있으면 로컬 헤더의 미정 값은 허용하고 해제 후 실제 값과 대조한다.
            if((flags&8)==0){
                long[] sizes={u32(d,l+22),u32(d,l+18)};
                expandZip64(d,l+30+ln,le,sizes);
                if(sizes[0]!=values[0] || sizes[1]!=values[1] || u32(d,l+14)!=crc)
                    throw new IOException("zip size or checksum mismatch");
            }
            if(sums!=null)sums.put(local,new long[]{crc,values[0],values[1],method});
            p=next;
        }
        if (p != cdEnd) {
            throw new IOException("central directory size mismatch");
        }
        return total;
    }

    private static int u16(byte[] d, int p) {
        return (d[p] & 0xff) | (d[p + 1] & 0xff) << 8;
    }

    private static long u32(byte[] d, int p) {
        return (long) u16(d, p) | (long) u16(d, p + 2) << 16;
    }

    private static long u64(byte[] d, int p) {
        return u32(d, p) | u32(d, p + 4) << 32;
    }

    private boolean budget(String name) {
        if (Thread.currentThread().isInterrupted()) {
            report(name, Completeness.PARTIAL, "CANCELLED");
            stopped = true;
        }
        if (stopped || ++items > MAX_ITEMS || name.length() > 1024) {
            if (!stopped) {
                report(".", Completeness.PARTIAL, "SCAN_ITEM_LIMIT");
            }
            stopped = true;
            return false;
        }
        return true;
    }

    private boolean consume(String name, int length) {
        bytes += length;
        if (bytes > TOTAL_BYTES) {
            report(name, Completeness.PARTIAL, "TOTAL_SIZE_LIMIT");
            stopped = true;
        }
        return !stopped;
    }

    /** 압축 크기에 따른 해제 상한(압축 폭탄 방지): 압축 크기의 200배(최소 8 KiB), 파일 한도 이하 */
    private static int expansionLimit(long compressed) {
        return compressed > 0 && compressed < FILE_BYTES
                ? (int) Math.min(FILE_BYTES, Math.max(8192L, compressed * 200L)) : FILE_BYTES;
    }

    /**
     * GZIP 멤버들을 직접 해제한다(M30). 각 멤버의 헤더(FEXTRA·FNAME·FCOMMENT·FHCRC 포함)를 검증하고 deflate 끝 뒤의 CRC32·ISIZE를
     * 확인한다. 멤버 뒤에 다른 GZIP 멤버가 아닌 바이트가 남으면 trailing[0]=true로 알린다(내용은 그때까지 해제한 값).
     *
     * @throws IOException 헤더·압축 데이터·트레일러가 손상되었을 때
     */
    static byte[] gunzip(byte[] d, boolean[] trailing) throws IOException {
        int limit = expansionLimit(d.length);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int p = 0;
        do {
            if (p > 0 && (d.length - p < 18 || (d[p] & 0xff) != 0x1f || (d[p + 1] & 0xff) != 0x8b)) {
                trailing[0] = true; // 다음 멤버 시그니처가 아닌 후행 바이트
                break;
            }
            if (d.length - p < 18 || (d[p] & 0xff) != 0x1f || (d[p + 1] & 0xff) != 0x8b || d[p + 2] != 8 || (d[p + 3] & 0xe0) != 0) {
                throw new IOException("invalid gzip header");
            }
            int flags = d[p + 3] & 0xff, q = p + 10;
            if ((flags & 4) != 0) {
                if (q > d.length - 2) {
                    throw new IOException("gzip extra field out of range");
                }
                int extra = u16(d,q);
                if(extra>d.length-q-2)throw new IOException("gzip extra field truncated");
                q += 2 + extra;
            }
            for (int bit : new int[] {8, 16}) {
                if ((flags & bit) != 0) {
                    while (q < d.length && d[q] != 0) {
                        q++;
                    }
                    if(q>=d.length)throw new IOException("unterminated gzip header");
                    q++;
                }
            }
            if ((flags & 2) != 0) {
                // FHCRC는 현재 멤버 시작부터 선택 헤더 끝까지 CRC32의 하위 16비트다.
                java.util.zip.CRC32 header = new java.util.zip.CRC32();
                header.update(d, p, q-p);
                if (q > d.length-2 || u16(d,q)!=(header.getValue() & 0xffffL))
                    throw new IOException("gzip header checksum mismatch");
                q += 2;
            }
            if (q > d.length) {
                throw new IOException("gzip header out of range");
            }
            java.util.zip.Inflater inflater = new java.util.zip.Inflater(true);
            try {
                inflater.setInput(d, q, d.length - q);
                java.util.zip.CRC32 crc = new java.util.zip.CRC32();
                long size = 0;
                while (!inflater.finished()) {
                    int n = inflater.inflate(chunk);
                    if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) {
                        throw new IOException("truncated gzip data");
                    }
                    if (Thread.currentThread().isInterrupted()) {
                        throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "scan cancelled");
                    }
                    if (out.size() + n > limit) {
                        throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "archive expansion exceeds limit");
                    }
                    out.write(chunk, 0, n);
                    crc.update(chunk, 0, n);
                    size += n;
                }
                int end = d.length - inflater.getRemaining();
                if (end > d.length - 8 || u32(d, end) != crc.getValue() || u32(d, end + 4) != (size & 0xFFFFFFFFL)) {
                    throw new IOException("gzip trailer mismatch");
                }
                p = end + 8;
            } catch (java.util.zip.DataFormatException e) {
                throw new IOException("invalid gzip data");
            } finally {
                inflater.end();
            }
        } while (p < d.length);
        return out.toByteArray();
    }

    private static byte[] bounded(InputStream in, long compressed) throws IOException {
        int limit = expansionLimit(compressed);
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int n;
        while ((n = in.read(chunk)) != -1) {
            if (n == 0) {
                throw new IOException("input made no progress"); // 무진행 입력은 EOF가 아니다(M21 공통 원인)
            }
            if (Thread.currentThread().isInterrupted()) {
                throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "scan cancelled");
            }
            if (buffer.size() + n > limit) {
                throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "archive expansion exceeds limit");
            }
            buffer.write(chunk, 0, n);
        }
        return buffer.toByteArray();
    }

    private static boolean validEntry(String name) {
        if (name.isEmpty() || name.length() > 1024 || name.startsWith("/")
                || name.indexOf('\\') >= 0 || name.indexOf(':') >= 0) {
            return false;
        }
        for (String segment : name.split("/")) {
            if ("..".equals(segment) || ".".equals(segment) || segment.isEmpty()) {
                return false;
            }
        }
        for (int i = 0; i < name.length(); i++) {
            if (Character.isISOControl(name.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    /**
     * 클래스 파일은 상수 풀만 탐지한다. 클래스 로딩·초기화·재작성은 하지 않는다.
     * 상수 풀 뒤의 필수 구조(접근 플래그, this/super 클래스 참조, 인터페이스·필드·메서드·속성 표)와 파일 끝 위치까지 검증해
     * 잘리거나 무효인 클래스 파일을 검사 성공으로 표시하지 않는다(FQA-06). 이미 탐지한 상수 결과는 보존된다.
     */
    private void constants(String name, byte[] data) throws IOException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            if (in.readInt() != 0xCAFEBABE) {
                throw new IOException("invalid class magic");
            }
            in.readInt(); // minor·major
            int poolSize = in.readUnsignedShort();
            // 상수 풀 개수는 1(빈 풀) 이상이어야 하고, this_class가 참조할 클래스 상수가 필요하므로 실제 유효 최소는 2다.
            if (poolSize < 2) {
                throw new IOException("invalid constant pool count");
            }
            byte[] tags = new byte[poolSize];
            // 상수 간 참조(클래스 이름·이름과 형식·메서드 핸들 등)는 풀을 다 읽은 뒤 대상 태그를 확인한다(M67: JVM이 ClassFormatError로
            // 거부하는 참조를 완료로 보고하지 않음). refs[i] = {첫 참조, 둘째 참조}(없으면 0), handle[i] = 메서드 핸들 종류.
            int[][] refs = new int[poolSize][];
            int[] handle = new int[poolSize];
            List<Object[]> strings = new ArrayList<Object[]>();
            for (int index = 1; index < poolSize; index++) {
                int tag = in.readUnsignedByte();
                tags[index] = (byte) tag;
                switch (tag) {
                    case 1:
                        strings.add(new Object[] {index, in.readUTF()});
                        break;
                    case 3: case 4:
                        in.readInt(); break;
                    case 9: case 10: case 11: case 12: case 17: case 18:
                        refs[index] = new int[] {in.readUnsignedShort(), in.readUnsignedShort()}; break;
                    case 5: case 6:
                        // long·double은 두 칸을 차지하며 다음 칸은 사용할 수 없다.
                        in.readLong();
                        if (++index >= poolSize) {
                            throw new IOException("invalid wide constant");
                        }
                        break;
                    case 7: case 8: case 16: case 19: case 20:
                        refs[index] = new int[] {in.readUnsignedShort(), 0}; break;
                    case 15:
                        handle[index] = in.readUnsignedByte();
                        refs[index] = new int[] {in.readUnsignedShort(), 0}; break;
                    default:
                        throw new IOException("unknown constant tag");
                }
            }
            constantReferences(tags, refs, handle);
            classStructure(in, tags);
            // 구조 검증을 통과한 class의 문자열 상수만 검사한다(손상 class 내용을 완료 근거로 쓰지 않음).
            for (Object[] constant : strings) {
                if (stopped || !budget(name)) {
                    return;
                }
                text(name + "#constant[" + constant[0] + "]", (String) constant[1]);
            }
        }
    }

    /**
     * 상수 풀 내부 참조의 대상 태그를 확인한다(JVMS 4.4, M67). Class·String·MethodType·Module·Package는 Utf8,
     * Fieldref·Methodref·InterfaceMethodref는 Class와 NameAndType, NameAndType은 Utf8 두 개, Dynamic·InvokeDynamic의 둘째 참조는
     * NameAndType, MethodHandle은 종류 1~9와 그에 맞는 Fieldref/Methodref/InterfaceMethodref 대상이어야 한다.
     */
    private static void constantReferences(byte[] tags, int[][] refs, int[] handle) throws IOException {
        for (int i = 1; i < tags.length; i++) {
            int[] r = refs[i];
            switch (tags[i]) {
                case 7: case 8: case 16: case 19: case 20:
                    if (!utf8(tags, r[0])) {
                        throw new IOException("invalid constant reference");
                    }
                    break;
                case 9: case 10: case 11:
                    if (!tag(tags, r[0], 7) || !tag(tags, r[1], 12)) {
                        throw new IOException("invalid member constant reference");
                    }
                    break;
                case 12:
                    if (!utf8(tags, r[0]) || !utf8(tags, r[1])) {
                        throw new IOException("invalid name and type reference");
                    }
                    break;
                case 17: case 18:
                    if (!tag(tags, r[1], 12)) {
                        throw new IOException("invalid dynamic constant reference");
                    }
                    break;
                case 15: {
                    int kind = handle[i];
                    boolean ok = kind >= 1 && kind <= 4 ? tag(tags, r[0], 9)
                            : kind == 5 || kind == 8 ? tag(tags, r[0], 10)
                            : kind == 6 || kind == 7 ? tag(tags, r[0], 10) || tag(tags, r[0], 11)
                            : kind == 9 && tag(tags, r[0], 11);
                    if (!ok) {
                        throw new IOException("invalid method handle reference");
                    }
                    break;
                }
                default:
                    break;
            }
        }
    }

    private static boolean tag(byte[] tags, int index, int expected) {
        return index >= 1 && index < tags.length && tags[index] == expected;
    }

    /** 상수 풀 뒤 필수 클래스 구조와 파일 끝을 검증한다(값은 해석하지 않고 길이·참조 범위만 확인). */
    private static void classStructure(DataInputStream in, byte[] tags) throws IOException {
        in.readUnsignedShort(); // access_flags
        int thisClass = in.readUnsignedShort(), superClass = in.readUnsignedShort();
        // this_class는 반드시 클래스 상수(tag 7)이고, super_class는 0(java.lang.Object·module-info) 또는 클래스 상수다.
        if (thisClass < 1 || thisClass >= tags.length || tags[thisClass] != 7
                || superClass != 0 && (superClass >= tags.length || tags[superClass] != 7)) {
            throw new IOException("invalid class reference");
        }
        int interfaces = in.readUnsignedShort();
        for (int i = 0; i < interfaces; i++) {
            int ref = in.readUnsignedShort();
            if (ref < 1 || ref >= tags.length || tags[ref] != 7) {
                throw new IOException("invalid interface reference");
            }
        }
        for (int table = 0; table < 2; table++) { // fields, methods
            int members = in.readUnsignedShort();
            for (int i = 0; i < members; i++) {
                in.readUnsignedShort(); // access_flags
                int nameRef = in.readUnsignedShort(), descriptorRef = in.readUnsignedShort();
                if (!utf8(tags, nameRef) || !utf8(tags, descriptorRef)) {
                    throw new IOException("invalid member reference");
                }
                attributes(in, tags);
            }
        }
        attributes(in, tags);
        // 선언 구조 뒤에 남은 바이트가 있으면 구조가 일치하지 않는다.
        if (in.read() != -1) {
            throw new IOException("trailing class bytes");
        }
    }

    private static void attributes(DataInputStream in, byte[] tags) throws IOException {
        int count = in.readUnsignedShort();
        for (int i = 0; i < count; i++) {
            if (!utf8(tags, in.readUnsignedShort())) {
                throw new IOException("invalid attribute name");
            }
            long length = in.readInt() & 0xFFFFFFFFL;
            // 속성 본문은 해석하지 않고 건너뛴다. 선언 길이만큼 실제 바이트가 없으면 잘린 파일이다.
            if (in.skip(length) != length) {
                throw new IOException("truncated attribute");
            }
        }
    }

    private static boolean utf8(byte[] tags, int index) {
        return index >= 1 && index < tags.length && tags[index] == 1;
    }

    private String decode(byte[] data) throws IOException {
        Charset charset = options.charset();
        if (charset == null) {
            if (data.length >= 2 && ((data[0] & 0xff) == 0xff && (data[1] & 0xff) == 0xfe
                    || (data[0] & 0xff) == 0xfe && (data[1] & 0xff) == 0xff)) {
                charset = StandardCharsets.UTF_16;
            } else {
                charset = StandardCharsets.UTF_8;
            }
        }
        // 디코더 생성과 실제 디코딩 모두 호출자 코드이므로 같은 인스턴스의 재진입을 막는다.
        final Charset selectedCharset = charset;
        String value;
        try {
            value = io.javaprivacykit.internal.core.CallerText.io(kit, () -> selectedCharset.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(data)).toString());
        } catch (java.nio.charset.CoderMalfunctionError e) {
            // JDK가 외부 decodeLoop 오류를 감싼 경우에도 메시지와 원인을 전달하지 않는다.
            throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "decoder failed");
        }
        if (!value.isEmpty() && value.charAt(0) == '\ufeff') {
            value = value.substring(1);
        }
        if (value.indexOf('\0') >= 0) {
            throw new IOException("binary data");
        }
        return value;
    }

    private void text(String name, String value) {
        // 보호와 같은 내용 기반 구조 인식(CSV 머리글 열 역할 등)으로 검사한다(M11).
        DetectionResult result = kit.detect(io.javaprivacykit.io.StructuredInput.recognized(value));
        scanned++;
        List<Finding> findings = result.findings();
        if (findings.size() > MAX_FINDINGS - count) {
            findings = findings.subList(0, MAX_FINDINGS - count);
            entries.add(new ScanResult.Entry(safe(name), Completeness.PARTIAL, "FINDING_LIMIT", findings,
                    fingerprints(name, value, findings)));
            count += findings.size();
            partial = true;
            stopped = true;
            return;
        }
        count += findings.size();
        Completeness state = result.completeness();
        boolean incomplete = state != Completeness.COMPLETE && state != Completeness.EMPTY;
        if (incomplete) {
            partial = true;
        }
        if (!findings.isEmpty() || incomplete) {
            entries.add(new ScanResult.Entry(safe(name), state, "DETECTION", findings, fingerprints(name, value, findings)));
        }
    }

    private List<String> fingerprints(String path, String value, List<Finding> findings) {
        if (fingerprints == null) {
            return Collections.emptyList();
        }
        List<String> ids = new ArrayList<String>();
        for (Finding finding : findings) {
            // 경로·규칙·유형·값을 묶되 오프셋은 제외한다. 같은 파일 안에서 줄 위치가 바뀌어도 유지된다.
            String domain = "file-baseline/v1/" + path.length() + "/" + path + "/" + finding.ruleId()
                    + "/" + finding.type().id();
            ids.add(fingerprints.pseudonym(domain, value.substring(finding.start(), finding.end())));
        }
        return ids;
    }

    private void report(String name, Completeness state, String reason) {
        partial = true;
        if (entries.size() < MAX_ITEMS) {
            entries.add(new ScanResult.Entry(safe(name), state, reason, Collections.<Finding>emptyList()));
        }
    }

    /** 공개 결과의 보호된 상대 경로: 검사 인스턴스의 탐지 스위치와 무관하게 안전 표시 규칙을 적용한다(실제 파일 경로는 바꾸지 않음). */
    private String safe(String name) {
        return io.javaprivacykit.internal.display.SafeLabels.name(kit, name);
    }
}
