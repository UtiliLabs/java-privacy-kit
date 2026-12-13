package io.javaprivacykit.internal.store;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * JPK 운영 홈 디렉터리(D-19, CFG-01/05, ADM-04, P-04). 경로 결정 순서: 명시 경로(--home·Agent home=) &gt; -Djpk.home &gt;
 * JPK_HOME &gt; JAR 옆 jpk-home/. 명시 경로가 잘못되면 다른 위치로 조용히 대체하지 않는다. 하위 디렉터리 config·admin·keys·
 * backup·audit·state를 분리하고 소유자 전용 권한(POSIX 0700/0600, Windows ACL 소유자만)을 적용한다.
 *
 * <p>파일 저장은 같은 디렉터리 임시 파일 → fsync → ATOMIC_MOVE. Windows에서 다른 핸들이 연 파일 교체가 거부되면 제한 횟수만
 * 재시도하고 실패하면 원본을 유지한 채 명시 오류를 낸다. 쓰기는 state/write.lock(FileLock)으로 한 프로세스만 한다.</p>
 */
public final class Home {

    /** 하위 디렉터리 */
    public static final String CONFIG = "config";
    public static final String ADMIN = "admin";
    public static final String KEYS = "keys";
    public static final String BACKUP = "backup";
    public static final String AUDIT = "audit";
    public static final String STATE = "state";

    private static final String[] DIRS = {CONFIG, ADMIN, KEYS, BACKUP, AUDIT, STATE};
    private static final int MOVE_RETRIES = 5;
    /** 이 JVM이 보유 중인 잠금 파일 실제 경로(M69). 채널을 열기 전 중복 요청을 거부해 다른 JVM 진입을 막는다. */
    private static final Set<String> HELD = Collections.newSetFromMap(new ConcurrentHashMap<String, Boolean>());

    private final Path root;
    private final String source;

    private Home(Path root, String source) {
        this.root = root;
        this.source = source;
    }

    /**
     * 홈 위치를 결정한다.
     *
     * @param explicit 명시 경로(--home, 없으면 null)
     * @return 홈(존재 여부와 무관, 초기화는 {@link #create()})
     */
    public static Home resolve(String explicit) {
        if (explicit != null) {
            return new Home(Paths.get(explicit).toAbsolutePath().normalize(), "--home");
        }
        String prop = System.getProperty("jpk.home");
        if (prop != null && !prop.trim().isEmpty()) {
            return new Home(Paths.get(prop.trim()).toAbsolutePath().normalize(), "-Djpk.home");
        }
        String env = System.getenv("JPK_HOME");
        if (env != null && !env.trim().isEmpty()) {
            return new Home(Paths.get(env.trim()).toAbsolutePath().normalize(), "JPK_HOME");
        }
        Path jar = jarDir();
        return jar == null ? null : new Home(jar.resolve("jpk-home"), "jar");
    }

    /** JAR이 있는 디렉터리(클래스 디렉터리에서 실행 중이면 null: 개발 환경에서 임의 위치를 만들지 않음) */
    private static Path jarDir() {
        Path jar = runningJar();
        return jar == null ? null : jar.getParent();
    }

    /** 현재 코드 소스의 실제 JAR 경로. 링크 별칭도 출력 금지 검사에 사용한다. */
    public static Path runningJar() {
        try {
            java.security.CodeSource cs = Home.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) {
                return null;
            }
            Path p = Paths.get(cs.getLocation().toURI());
            return Files.isRegularFile(p) ? p.toRealPath() : null;
        } catch (IOException | URISyntaxException | RuntimeException e) {
            return null;
        }
    }

    /** @return 루트 경로 */
    public Path root() {
        return root;
    }

    /** @return 결정 출처(--home, -Djpk.home, JPK_HOME, jar) */
    public String source() {
        return source;
    }

    /** @return 초기화(admin 검증값 존재) 여부 */
    public boolean initialized() {
        return Files.isRegularFile(path(ADMIN, "admin.properties"), LinkOption.NOFOLLOW_LINKS);
    }

    /** @return 하위 경로 */
    public Path path(String dir, String name) {
        return root.resolve(dir).resolve(name);
    }

    /**
     * 명시 경로 검증: 존재하면 디렉터리여야 하고, 존재하지 않으면 상위 디렉터리가 있어야 한다(조용한 대체 금지).
     *
     * @throws PrivacyKitException 잘못된 경로({@link ErrorCode#INVALID_CONFIG})
     */
    public void checkUsable() {
        if (Files.exists(root, LinkOption.NOFOLLOW_LINKS) && !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "JPK home is not a directory (" + source + ")");
        }
        if (!Files.exists(root) && (root.getParent() == null || !Files.isDirectory(root.getParent()))) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "parent of JPK home does not exist (" + source + ")");
        }
    }

    /** 디렉터리 구조를 만들고 소유자 전용 권한을 적용한다. */
    public void create() {
        checkUsable();
        try {
            Files.createDirectories(root);
            restrict(root, true);
            for (String d : DIRS) {
                Path p = root.resolve(d);
                if (Files.notExists(p, LinkOption.NOFOLLOW_LINKS)) {
                    try {
                        Files.createDirectory(p);
                    } catch (java.nio.file.FileAlreadyExistsException e) {
                        // 동시 초기화가 만든 경로도 아래에서 디렉터리와 권한을 확인한다.
                    }
                }
                restrict(p, true);
            }
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot create JPK home (" + e.getClass().getSimpleName()
                    + ")");
        }
    }

    /** @return POSIX 권한 지원 여부 */
    public static boolean posix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    /**
     * 소유자 전용 권한을 적용한다. 권한을 확보할 수 없으면 다음 단계로 진행하지 않는다.
     * OS 관리자는 우회할 수 있다(ADM-04).
     */
    public static void restrict(Path p, boolean dir) {
        try {
            if (dir ? !Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)
                    : !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("not a regular path");
            }
            if (Files.getFileStore(p).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(dir ? "rwx------" : "rw-------"));
            } else {
                AclFileAttributeView acl = Files.getFileAttributeView(p, AclFileAttributeView.class,
                        LinkOption.NOFOLLOW_LINKS);
                if (acl == null) {
                    throw new IOException("ACL unavailable");
                }
                AclEntry entry = AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(acl.getOwner())
                        .setPermissions(EnumSet.allOf(AclEntryPermission.class)).build();
                acl.setAcl(Collections.singletonList(entry));
            }
            requirePrivate(p);
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot restrict file permissions");
        }
    }

    /**
     * 진단용(doctor, EXT-01): 홈 최상위와 상태 디렉터리가 소유자 전용 권한인지 확인한다. 권한은 바꾸지 않는다.
     *
     * @return 소유자 외 접근 권한이 없으면 true
     */
    public boolean ownerOnly() {
        try {
            requirePrivate(root);
            requirePrivate(root.resolve(STATE));
            return true;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    /**
     * 디렉터리에 소유자·OS 관리 주체(SYSTEM, Administrators, root 소유 시스템 디렉터리 제외) 외 계정의 쓰기 권한이 없는지.
     * POSIX는 그룹·기타 쓰기 비트, ACL은 쓰기·추가·하위 삭제·권한 변경 허용 항목을 본다. 판단할 수 없으면 false다.
     */
    static boolean foreignWriteFree(Path dir) {
        try {
            if (Files.getFileStore(dir).supportsFileAttributeView("posix")) {
                Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(dir, LinkOption.NOFOLLOW_LINKS);
                return !permissions.contains(PosixFilePermission.GROUP_WRITE) && !permissions.contains(PosixFilePermission.OTHERS_WRITE);
            }
            AclFileAttributeView acl = Files.getFileAttributeView(dir, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (acl == null) {
                return false;
            }
            UserPrincipal owner = acl.getOwner();
            for (AclEntry entry : acl.getAcl()) {
                if (entry.type() != AclEntryType.ALLOW || owner.equals(entry.principal()) || systemPrincipal(entry.principal().getName())) {
                    continue;
                }
                for (java.nio.file.attribute.AclEntryPermission w : EnumSet.of(java.nio.file.attribute.AclEntryPermission.WRITE_DATA,
                        java.nio.file.attribute.AclEntryPermission.APPEND_DATA, java.nio.file.attribute.AclEntryPermission.DELETE_CHILD,
                        java.nio.file.attribute.AclEntryPermission.WRITE_ACL, java.nio.file.attribute.AclEntryPermission.WRITE_OWNER)) {
                    if (entry.permissions().contains(w)) {
                        return false;
                    }
                }
            }
            return true;
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            return false;
        }
    }

    /**
     * 비밀 파일 경로의 모든 상위 구성 요소에 사용자 제어 symlink가 없는지 확인한다(HAND-05, M100). OS가 설치한 시스템 배치 링크
     * (root·SYSTEM 소유이고 다른 계정이 쓸 수 없는 디렉터리 안의 링크, 예: /home → /var/home)만 허용한다. 그 밖의 symlink는 검사와
     * 읽기 사이에 대상이 바뀔 수 있으므로 실제 경로를 지정하도록 거부한다.
     */
    static void requireNoUserLinks(Path p) {
        Path abs = p.toAbsolutePath().normalize();
        Path cur = abs.getRoot();
        for (Path part : abs) {
            cur = cur == null ? part : cur.resolve(part);
            if (Files.isSymbolicLink(cur) && !systemLink(cur)) {
                throw new PrivacyKitException(ErrorCode.IO_FAILED,
                        "private file path contains a user-controlled symbolic link; specify the real path");
            }
        }
    }

    /** root(POSIX) 또는 Windows 관리 주체가 소유하고 상위 디렉터리를 다른 계정이 쓸 수 없는 링크인지 */
    private static boolean systemLink(Path link) {
        try {
            String owner = Files.getOwner(link, LinkOption.NOFOLLOW_LINKS).getName();
            boolean system = "root".equals(owner) || systemPrincipal(owner);
            Path parent = link.getParent();
            return system && parent != null && foreignWriteFree(parent);
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            return false;
        }
    }

    /**
     * 관리형 키 디렉터리 권한 확인(D-14, M18): 소유자 전용(POSIX 0700, Windows 소유자 ACL)이어야 한다. 그룹 읽기·실행(0750)도
     * 키 목록 노출과 접근 경로를 넓히므로 허용하지 않는다.
     *
     * @return 소유자 외 접근 권한이 없는 디렉터리면 true
     */
    public static boolean ownerOnlyDirectory(Path dir) {
        try {
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            requirePrivate(dir);
            return true;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    /** Windows 기본 관리 주체(로컬 시스템·관리자 그룹·신뢰 설치자) */
    private static boolean systemPrincipal(String name) {
        String n = name.toUpperCase(java.util.Locale.ROOT);
        return n.endsWith("\\SYSTEM") || n.equals("SYSTEM") || n.endsWith("\\ADMINISTRATORS") || n.equals("ADMINISTRATORS")
                || n.endsWith("\\TRUSTEDINSTALLER");
    }

    /** 파일 또는 디렉터리에서 소유자 외 계정의 접근 권한을 확인한다. */
    private static void requirePrivate(Path p) throws IOException {
        if (Files.getFileStore(p).supportsFileAttributeView("posix")) {
            Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS);
            if (!EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE).containsAll(permissions)) {
                throw new IOException("non-owner permissions");
            }
            return;
        }
        AclFileAttributeView acl = Files.getFileAttributeView(p, AclFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS);
        if (acl == null) {
            throw new IOException("ACL unavailable");
        }
        UserPrincipal owner = acl.getOwner();
        for (AclEntry entry : acl.getAcl()) {
            if (entry.type() == AclEntryType.ALLOW && !owner.equals(entry.principal())
                    && !entry.permissions().isEmpty()) {
                throw new IOException("non-owner permissions");
            }
        }
    }

    /** 링크를 따라가지 않고 제한 크기까지 파일을 읽는다. */
    public static byte[] read(Path p, int maxBytes) {
        return read(p, maxBytes, false);
    }

    /** 비밀 파일은 동일한 제한 읽기 경로에서 권한과 읽기 전후 파일 상태까지 확인한다. */
    public static byte[] readSecret(Path p, int maxBytes) {
        return read(p, maxBytes, true);
    }

    /** 권한 제한 키 파일의 원본 32바이트 또는 Base64 표현을 읽는다. */
    public static byte[] readKey(Path path) {
        byte[] raw = readSecret(path, 4096);
        if (raw.length == 32) {
            return raw;
        }
        byte[] encoded = null;
        try {
            int start = 0;
            int end = raw.length;
            while (start < end && raw[start] >= 0 && raw[start] <= ' ') {
                start++;
            }
            while (end > start && raw[end - 1] >= 0 && raw[end - 1] <= ' ') {
                end--;
            }
            encoded = Arrays.copyOfRange(raw, start, end);
            byte[] key = Base64.getDecoder().decode(encoded);
            if (key.length == 32) {
                return key;
            }
            Arrays.fill(key, (byte) 0);
        } catch (IllegalArgumentException e) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid key encoding");
        } finally {
            Arrays.fill(raw, (byte) 0);
            if (encoded != null) {
                Arrays.fill(encoded, (byte) 0);
            }
        }
        throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "key file must hold 32 bytes");
    }

    private static byte[] read(Path p, int maxBytes, boolean secret) {
        byte[] chunk = new byte[1];
        byte[] bytes = null;
        try {
            BasicFileAttributes before = Files.readAttributes(p, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!before.isRegularFile()) {
                throw new IOException("not a regular file");
            }
            if (secret) {
                // 상위 경로의 symlink를 통해 다른 위치의 비밀 파일로 바뀌지 않도록 경로 전체를 확인한다(HAND-05, M100).
                requireNoUserLinks(p);
                if (!Files.isDirectory(p.toAbsolutePath().getParent(), LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("invalid private file directory");
                }
                // 키·인증 상태 파일이 있는 디렉터리를 다른 계정이 쓸 수 있으면 파일을 바꿔치기할 수 있으므로 거부한다(M18).
                if (!foreignWriteFree(p.toAbsolutePath().getParent())) {
                    throw new PrivacyKitException(ErrorCode.IO_FAILED,
                            "private file directory is writable by other accounts; restrict it to the owner");
                }
                requirePrivate(p);
            }
            try (FileChannel channel = FileChannel.open(p, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
                long size = channel.size();
                if (size > maxBytes) {
                    throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "file exceeds read limit");
                }
                // 열린 핸들 기준 크기로 제한하고 파일이 늘거나 줄면 스냅샷을 거부한다.
                bytes = new byte[(int) size];
                ByteBuffer data = ByteBuffer.wrap(bytes);
                while (data.hasRemaining() && channel.read(data) >= 0) {
                    // 전체 내용을 같은 핸들에서 읽는다.
                }
                if (data.hasRemaining() || channel.read(ByteBuffer.wrap(chunk, 0, 1)) >= 0) {
                    throw new IOException("file size changed");
                }
                if (secret) {
                    requirePrivate(p);
                    BasicFileAttributes after = Files.readAttributes(p, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                    if (!after.isRegularFile() || !Objects.equals(before.fileKey(), after.fileKey())
                            || !before.creationTime().equals(after.creationTime())
                            || !before.lastModifiedTime().equals(after.lastModifiedTime())
                            || before.size() != after.size()) {
                        throw new IOException("file changed");
                    }
                }
            }
            return bytes;
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            if (secret && bytes != null) {
                java.util.Arrays.fill(bytes, (byte) 0);
            }
            throw new PrivacyKitException(ErrorCode.IO_FAILED, secret ? "cannot read private file"
                    : "cannot read file");
        } finally {
            java.util.Arrays.fill(chunk, (byte) 0);
        }
    }

    /**
     * 원자적 저장: 같은 디렉터리 임시 파일 → fsync → ATOMIC_MOVE. Windows 접근 거부는 제한 재시도.
     * 실패하면 원본을 그대로 두고 임시 파일을 지운다.
     */
    public static void writeAtomic(Path target, byte[] bytes) {
        writeAtomic(target, bytes, true);
    }

    /** 기존 파일을 덮어쓰지 않고 권한 제한이 적용된 결과만 공개한다. */
    public static void writeNew(Path target, byte[] bytes) {
        writeAtomic(target, bytes, false);
    }

    private static void writeAtomic(Path target, byte[] bytes, boolean replace) {
        SafeFileOutput.checkArtifact(target);
        Path tmp = null;
        try {
            Path dir = target.toAbsolutePath().getParent();
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("invalid target directory");
            }
            tmp = Files.getFileStore(dir).supportsFileAttributeView("posix")
                    ? Files.createTempFile(dir, ".jpk-", ".tmp",
                            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
                    : Files.createTempFile(dir, ".jpk-", ".tmp");
            restrict(tmp, false);
            try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                java.nio.ByteBuffer bb = java.nio.ByteBuffer.wrap(bytes);
                while (bb.hasRemaining()) {
                    ch.write(bb);
                }
                ch.force(true); // 내용·메타데이터 디스크 반영
            }
            if (!replace) {
                // 같은 볼륨에서 완성된 데이터에 새 이름을 붙이며, 기존 이름이 있으면 실패한다.
                Files.createLink(target, tmp);
                return;
            }
            IOException last = null;
            for (int k = 0; k < MOVE_RETRIES; k++) {
                try {
                    Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                    tmp = null;
                    return;
                } catch (AccessDeniedException e) {
                    last = e; // Windows: 다른 핸들이 대상 파일을 연 경우
                    sleep(50L << k);
                }
            }
            throw last;
        } catch (IOException | UnsupportedOperationException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot write file ("
                    + e.getClass().getSimpleName() + "), original kept");
        } finally {
            if (tmp != null) {
                try {
                    Files.deleteIfExists(tmp);
                } catch (IOException ignored) {
                    // 임시 파일 정리 실패는 원본 보존에 영향 없음
                }
            }
        }
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** 쓰기 잠금(state/write.lock). close로 해제한다. 다른 프로세스가 잡고 있으면 즉시 실패(대기 없음). */
    public Lock lock() {
        return lock("write.lock");
    }

    /** 여러 명령과 JVM이 같은 감사 체인을 동시에 갱신하지 않도록 직렬화한다. */
    public Lock auditLock() {
        return lock("audit.lock");
    }

    /** 운영 인스턴스별 잠금은 설정 쓰기 잠금과 분리해 JVM 수명 동안 보유한다. */
    public Lock agentLock(String instance) {
        if (!instance.matches("(?:[0-9]{1,20}|jvm)-[0-9]{1,20}")) throw new IllegalArgumentException("instance");
        return lock("agent-" + instance + ".lock");
    }

    /** 상태 조회는 잠금 파일을 생성하지 않는다. 검사 불가와 실제 해제를 구별한다. */
    static Boolean agentAlive(Path file) {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) return null;
        try {
            String key=file.getParent().toRealPath().resolve(file.getFileName()).toString();
            if (HELD.contains(key)) return true;
            try (FileChannel channel=FileChannel.open(file, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
                 FileLock probe=channel.tryLock()) {
                return probe == null;
            }
        } catch (OverlappingFileLockException held) {
            return true;
        } catch (IOException | SecurityException unknown) {
            return null;
        }
    }

    private Lock lock(String name) {
        Path p = path(STATE, name);
        String key = null;
        try {
            Files.createDirectories(p.getParent());
            if (!Files.isDirectory(p.getParent(), LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("invalid state directory");
            }
            // 같은 JVM 중복 요청은 채널을 열기 전에 거부한다(M69). POSIX에서 같은 파일의 두 번째 채널을 닫으면 이 프로세스가
            // 보유한 기존 잠금까지 해제되어 다른 JVM이 잠금을 얻을 수 있기 때문이다. 별칭 경로도 같은 키가 되도록 실제 경로를 쓴다.
            key = p.getParent().toRealPath().resolve(name).toString();
            if (!HELD.add(key)) {
                key = null; // 다른 보유자의 키이므로 이 요청의 실패 처리에서 제거하지 않는다.
                throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "another JPK process is changing the configuration");
            }
            FileChannel f = FileChannel.open(p, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                    LinkOption.NOFOLLOW_LINKS);
            FileLock l;
            try {
                l = f.tryLock();
            } catch (IOException | RuntimeException e) {
                f.close();
                throw e;
            }
            if (l == null) {
                f.close();
                throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "another JPK process is changing the configuration");
            }
            Lock lock = new Lock(f, l, key);
            key = null; // 소유권이 Lock으로 넘어갔으며 close에서 해제한다.
            return lock;
        } catch (OverlappingFileLockException e) {
            throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "another JPK process is changing the configuration");
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot lock JPK home (" + e.getClass().getSimpleName()
                    + ")");
        } finally {
            if (key != null) {
                HELD.remove(key); // 잠금 획득에 실패한 이 요청이 등록한 JVM 안 보유 표시만 되돌린다.
            }
        }
    }

    /** 쓰기 잠금 핸들 */
    public static final class Lock implements AutoCloseable {
        private final FileChannel file;
        private final FileLock lock;
        private final String key;
        private final AtomicBoolean closed = new AtomicBoolean();

        Lock(FileChannel file, FileLock lock, String key) {
            this.file = file;
            this.lock = lock;
            this.key = key;
        }

        @Override
        public void close() {
            // 중복 close가 이후 다른 보유자의 JVM 안 표시를 지우지 않도록 한 번만 해제한다.
            if (!closed.compareAndSet(false, true)) {
                return;
            }
            try {
                lock.release();
            } catch (IOException ignored) {
                // 해제 실패는 파일 닫기로 마무리
            }
            try {
                file.close();
            } catch (IOException ignored) {
                // 닫기 실패는 프로세스 종료 시 OS가 정리
            } finally {
                HELD.remove(key); // 파일 잠금이 풀린 뒤에만 같은 JVM의 다음 요청을 허용한다.
            }
        }
    }

    /** @return 디렉터리 안 파일 이름 목록(정렬) */
    public List<String> list(String dir) {
        List<String> out = new ArrayList<String>();
        Path d = root.resolve(dir);
        if (!Files.isDirectory(d, LinkOption.NOFOLLOW_LINKS)) {
            return out;
        }
        try (java.nio.file.DirectoryStream<Path> s = Files.newDirectoryStream(d)) {
            for (Path p : s) {
                out.add(p.getFileName().toString());
            }
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot list " + dir);
        }
        Collections.sort(out);
        return out;
    }
}
