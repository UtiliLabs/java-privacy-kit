package io.javaprivacykit.internal.store;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.file.AccessDeniedException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/** 입력 트리와 결과를 분리하고 임시 파일을 검증된 출력 디렉터리에서만 공개한다(FILE-01, N01). */
public final class SafeFileOutput implements AutoCloseable {
    private static final Path RUNNING_JAR = Home.runningJar();
    private final Path source;
    private final Path inputTree;
    private final Path target;
    private final Path temporary;
    private final boolean overwrite;
    private final Path protectedDirectory;
    private final Path[] protectedFiles;
    private final Map<Path, BasicFileAttributes> directories;
    private final SecureDirectoryStream<Path> anchored;
    private final SeekableByteChannel channel;
    private final BasicFileAttributes tempAttributes;
    private boolean moved;

    /**
     * Windows TEMP 등에 포함된 8.3 디렉터리 이름만 긴 이름으로 고정한다.
     * 링크를 따라 실제 목적지로 치환하지 않는다. 출력 파일 자체와 미생성 경로는 원래 이름을 유지한다.
     */
    private static Path expandParent(Path target) throws IOException {
        Path parent = target.getParent();
        return parent == null ? target : expandDirectory(parent).resolve(target.getFileName());
    }

    /** 디렉터리 출력이면 마지막 요소도 입력 트리와 비교하기 전에 확인한다. */
    public static Path outputPath(Path target) throws IOException {
        return Files.isDirectory(target, LinkOption.NOFOLLOW_LINKS)
                ? expandDirectory(target) : expandParent(target);
    }

    private static Path expandDirectory(Path parent) throws IOException {
        if (!"\\".equals(parent.getFileSystem().getSeparator())
                || parent.toString().indexOf('~') < 0) {
            return parent;
        }
        Path expanded = parent.getRoot();
        for (Path component : parent) {
            Path path = expanded.resolve(component);
            if (component.toString().indexOf('~') >= 0) {
                BasicFileAttributes original;
                try {
                    original = attributes(path);
                } catch (NoSuchFileException absent) {
                    return path.getNameCount() == parent.getNameCount() ? path
                            : path.resolve(parent.subpath(path.getNameCount(), parent.getNameCount()));
                }
                Path longPath = path.toRealPath(LinkOption.NOFOLLOW_LINKS);
                // 동일 부모의 동일 디렉터리임을 확인한 뒤 기존 전체 경로 검사와 게시 직전 검사를 그대로 수행한다.
                if (!original.isDirectory() || original.isSymbolicLink() || original.isOther()
                        || !expanded.equals(longPath.getParent()) || !Files.isSameFile(path, longPath)
                        || !sameIdentity(original, attributes(longPath))) {
                    throw unsafe();
                }
                path = longPath;
            }
            expanded = path;
        }
        return expanded;
    }

    /** 경로 요소를 링크 없이 확인한다. dry-run과 대상 확인에 사용하며 파일을 생성하지 않는다. */
    public static void check(Path source, Path inputTree, Path target) throws IOException {
        target = expandParent(target);
        validateParents(target.getParent(), inputTree, false);
        checkLeaf(source, inputTree, target);
    }

    /**
     * dry-run 목적지 쓰기 가능 판정(M22). 실제 실행이 임시 파일을 만들 디렉터리의 쓰기·탐색 권한을 운영체제 접근 판정으로
     * 확인해 dry-run과 실제 실행의 성공 여부를 일치시킨다. 상위 생성이 허용되면 새로 만들어질 디렉터리 대신 가장 가까운
     * 기존 상위 디렉터리를 확인한다. 파일·디렉터리를 만들지 않으며, 권한이 없으면 AccessDeniedException을 던진다.
     */
    public static void checkWritable(Path target, boolean createParents) throws IOException {
        Path directory = target.toAbsolutePath().normalize().getParent();
        if (directory == null) {
            throw unsafe();
        }
        while (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            Path up = directory.getParent();
            // 상위 생성을 하지 않는 출력은 디렉터리가 없으면 실제 실행도 실패한다.
            if (!createParents || up == null) {
                throw new NoSuchFileException(target.toString());
            }
            directory = up;
        }
        boolean posix = Files.getFileStore(directory).supportsFileAttributeView("posix");
        // POSIX는 새 항목 생성에 디렉터리 쓰기와 탐색(x) 권한이 모두 필요하다. 읽기 전용 마운트도 쓰기 불가로 판정된다.
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS) || !Files.isWritable(directory)
                || posix && !Files.isExecutable(directory)) {
            throw new AccessDeniedException(target.toString());
        }
        // Windows는 읽기 전용 속성 파일을 교체 이동할 수 없으므로 기존 대상의 쓰기 가능 여부도 확인한다.
        if (!posix && Files.exists(target, LinkOption.NOFOLLOW_LINKS) && !Files.isWritable(target)) {
            throw new AccessDeniedException(target.toString());
        }
    }

    /** 결과를 먼저 비공개 파일에 기록할 출력 트랜잭션을 시작한다. */
    public SafeFileOutput(Path source, Path inputTree, Path target, boolean overwrite, boolean createParents)
            throws IOException {
        this(source, inputTree, target, overwrite, createParents, null);
    }

    /** CLI 사용자 출력은 별도의 입력 파일 및 관리 저장소에도 기록할 수 없다. */
    public SafeFileOutput(Path source, Path inputTree, Path target, boolean overwrite, boolean createParents,
                          Path protectedDirectory, Path... protectedFiles) throws IOException {
        target = expandParent(target);
        this.source = source;
        this.inputTree = inputTree;
        this.target = target;
        this.overwrite = overwrite;
        this.protectedDirectory = protectedDirectory;
        this.protectedFiles = protectedFiles.clone();
        checkProtected(target, protectedDirectory, this.protectedFiles);
        directories = validateParents(target.getParent(), inputTree, createParents);
        checkLeaf(source, inputTree, target);
        if (!overwrite && Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new FileAlreadyExistsException(target.toString());
        }
        temporary = target.resolveSibling(".jpk-" + UUID.randomUUID() + ".tmp");
        anchored = openAnchored(target.getParent(), directories);
        SeekableByteChannel opened = null;
        try {
            verifyParents();
            Set<OpenOption> options = new HashSet<OpenOption>(Arrays.<OpenOption>asList(StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS));
            FileAttribute<?>[] attributes = Files.getFileStore(target.getParent()).supportsFileAttributeView("posix")
                    ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(
                            PosixFilePermissions.fromString("rw-------"))} : new FileAttribute<?>[0];
            // 상대 핸들이 지원되면 디렉터리 교체가 있어도 임시 파일 쓰기가 다른 트리로 넘어가지 않는다.
            opened = anchored == null ? Files.newByteChannel(temporary, options, attributes)
                    : anchored.newByteChannel(temporary.getFileName(), options, attributes);
            verifyParents();
            if (attributes.length == 0) {
                Home.restrict(temporary, false); // Windows를 포함해 보호 결과에 기존 비공개 권한 계약을 적용한다.
            }
            tempAttributes = temporaryAttributes();
            verifyParents();
        } catch (IOException | RuntimeException failure) {
            if (opened != null) {
                try {
                    opened.close();
                    deleteTemporary();
                } catch (IOException cleanup) {
                    failure.addSuppressed(cleanup);
                }
            }
            if (anchored != null) {
                try {
                    anchored.close();
                } catch (IOException cleanup) {
                    failure.addSuppressed(cleanup);
                }
            }
            throw failure;
        }
        channel = opened;
    }

    /** @return 임시 파일 출력 스트림. 이 스트림의 종료와 별도로 publish를 호출해야 공개된다. */
    public OutputStream stream() {
        return Channels.newOutputStream(channel);
    }

    /** 작성이 끝난 파일을 공개한다. 확인과 이동 사이에 링크가 대상 파일의 원문을 수정하지 않는다. */
    public void publish() throws IOException {
        channel.close();
        verifyParents();
        if (!sameIdentity(tempAttributes, temporaryAttributes())) {
            throw unsafe();
        }
        checkLeaf(source, inputTree, target);
        checkProtected(target, protectedDirectory, protectedFiles);
        if (!overwrite) {
            // 기존 대상을 대체하는 ATOMIC_MOVE 구현이 있으므로 새 이름은 배타적 하드 링크로 생성한다.
            Files.createLink(target, temporary);
        } else if (anchored != null) {
            anchored.move(temporary.getFileName(), anchored, target.getFileName());
            moved = true;
        } else {
            // Windows 기본 파일 시스템에는 상대 디렉터리 핸들이 없다. 현재 경로·임시 파일을 다시 확인하고
            // 같은 디렉터리 내 이름 교체만 허용한다. 기존 파일 핸들을 열거나 따라가서 쓰지 않는다.
            verifyParents();
            Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            moved = true;
        }
    }

    @Override
    public void close() throws IOException {
        try {
            channel.close();
            if (!moved && sameIdentity(tempAttributes, temporaryAttributes())) {
                deleteTemporary();
            }
        } catch (NoSuchFileException removed) {
            // 이미 이동 또는 삭제한 파일은 다시 정리하지 않는다.
        } finally {
            if (anchored != null) {
                anchored.close();
            }
        }
    }

    private void deleteTemporary() throws IOException {
        if (anchored != null) {
            anchored.deleteFile(temporary.getFileName());
        } else {
            verifyParents(); // 경로가 바뀌면 다른 파일을 삭제하지 않는다.
            Files.deleteIfExists(temporary);
        }
    }

    private BasicFileAttributes temporaryAttributes() throws IOException {
        return anchored == null ? attributes(temporary)
                : anchored.getFileAttributeView(temporary.getFileName(), BasicFileAttributeView.class,
                        LinkOption.NOFOLLOW_LINKS).readAttributes();
    }

    private void verifyParents() throws IOException {
        for (Map.Entry<Path, BasicFileAttributes> directory : directories.entrySet()) {
            Path path = directory.getKey();
            BasicFileAttributes actual = attributes(path);
            if (!sameIdentity(directory.getValue(), actual) || !actual.isDirectory() || actual.isSymbolicLink()
                    || actual.isOther() || !path.equals(path.toRealPath())) {
                throw unsafe();
            }
        }
    }

    private static SecureDirectoryStream<Path> openAnchored(Path parent, Map<Path, BasicFileAttributes> expected)
            throws IOException {
        DirectoryStream<Path> stream = Files.newDirectoryStream(parent.getRoot());
        if (!(stream instanceof SecureDirectoryStream)) {
            stream.close();
            return null;
        }
        SecureDirectoryStream<Path> current = (SecureDirectoryStream<Path>) stream;
        Path absolute = parent.getRoot();
        try {
            for (Path component : parent) {
                absolute = absolute.resolve(component);
                SecureDirectoryStream<Path> child = current.newDirectoryStream(component, LinkOption.NOFOLLOW_LINKS);
                current.close();
                current = child;
                BasicFileAttributes actual = current.getFileAttributeView(BasicFileAttributeView.class).readAttributes();
                if (!sameIdentity(expected.get(absolute), actual)) {
                    throw unsafe();
                }
            }
            return current;
        } catch (IOException | RuntimeException e) {
            current.close();
            throw e;
        }
    }

    private static Map<Path, BasicFileAttributes> validateParents(Path parent, Path inputTree, boolean create)
            throws IOException {
        if (parent == null) {
            throw unsafe();
        }
        Map<Path, BasicFileAttributes> checked = new LinkedHashMap<Path, BasicFileAttributes>();
        Path path = parent.getRoot();
        for (Path component : parent) {
            path = path.resolve(component);
            if (inputTree != null && path.startsWith(inputTree)) {
                throw unsafe();
            }
            BasicFileAttributes current;
            try {
                current = attributes(path);
            } catch (NoSuchFileException missing) {
                if (!create) {
                    break;
                }
                Files.createDirectory(path);
                current = attributes(path);
            }
            // NOFOLLOW 속성과 실제 경로를 함께 검사한다. Windows junction과 별칭 경로도 허용하지 않는다.
            if (!current.isDirectory() || current.isSymbolicLink() || current.isOther()
                    || !path.equals(path.toRealPath())) {
                throw unsafe();
            }
            checked.put(path, current);
        }
        return checked;
    }

    private static void checkLeaf(Path source, Path inputTree, Path target) throws IOException {
        checkArtifact(target);
        if (target.equals(source) || inputTree != null && target.startsWith(inputTree)) {
            throw unsafe();
        }
        BasicFileAttributes leaf;
        try {
            leaf = attributes(target);
        } catch (NoSuchFileException absent) {
            return;
        }
        if (!leaf.isRegularFile() || leaf.isSymbolicLink() || leaf.isOther()
                || !target.equals(target.toRealPath()) || source != null && Files.isSameFile(source, target)) {
            throw unsafe();
        }
    }

    /** 원본 파일과 관리 저장소의 경계, 실행 JAR 및 하드 링크를 확인한다. */
    public static void checkProtected(Path target, Path directory, Path... sources) throws IOException {
        target = expandParent(target);
        if (directory != null && (target.startsWith(expandParent(directory))
                || Files.isDirectory(directory) && target.startsWith(directory.toRealPath()))) {
            throw unsafe();
        }
        checkArtifact(target);
        Path absolute = target.toAbsolutePath().normalize();
        for (Path source : sources) {
            if (source == null) {
                continue;
            }
            Path normalized = expandParent(source.toAbsolutePath().normalize());
            if (Files.isDirectory(normalized, LinkOption.NOFOLLOW_LINKS)) {
                // 보호 디렉터리(관리 저장소 등): 별칭·링크를 따라간 실제 경로까지 그 안에는 쓰지 않는다.
                if (absolute.startsWith(normalized) || realParentWithin(absolute, normalized.toRealPath())) {
                    throw unsafe();
                }
                continue;
            }
            if (absolute.equals(normalized) || Files.exists(target) && Files.exists(normalized)
                    && Files.isSameFile(normalized, target)) {
                throw unsafe(); // 같은 파일(하드 링크·심볼릭 링크·대소문자 별칭 포함)
            }
        }
    }

    /** 아직 없는 대상의 가장 가까운 기존 상위 디렉터리를 실제 경로로 풀어 보호 디렉터리 안인지 본다(링크·junction 우회 방지). */
    private static boolean realParentWithin(Path target, Path protectedReal) throws IOException {
        for (Path p = target; p != null; p = p.getParent()) {
            if (Files.exists(p)) {
                return p.toRealPath().startsWith(protectedReal);
            }
        }
        return false;
    }

    /** Home 내부 저장과 사용자 출력에서 공통으로 사용할 실행 산출물 보호. */
    static void checkArtifact(Path target) {
        if (RUNNING_JAR == null) {
            return;
        }
        try {
            if (RUNNING_JAR.equals(target.toAbsolutePath().normalize())
                    || Files.exists(target) && Files.isSameFile(RUNNING_JAR, target)) {
                throw unsafe();
            }
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot verify output artifact");
        }
    }

    private static BasicFileAttributes attributes(Path path) throws IOException {
        return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }

    private static boolean sameIdentity(BasicFileAttributes before, BasicFileAttributes after) {
        Object key = before.fileKey();
        return !after.isSymbolicLink() && (key == null
                ? after.fileKey() == null && before.creationTime().equals(after.creationTime())
                : Objects.equals(key, after.fileKey()));
    }

    private static PrivacyKitException unsafe() {
        return new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "unsafe output path or input/output collision");
    }
}
