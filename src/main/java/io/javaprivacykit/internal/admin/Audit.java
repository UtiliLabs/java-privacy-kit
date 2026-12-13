package io.javaprivacykit.internal.admin;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.internal.store.Home;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 관리 변경 감사 로그(ADM-05, OPS-04): audit/audit.log(JSON Lines). 각 줄에 actor·시각·동작·revision·결과·안전한 변경 항목
 * (경로 이름만, 값·비밀 원문 없음)과 앞 줄 해시를 연결한 SHA-256 체인을 담아 수정·삭제·순서 변경을 탐지한다. 5MiB마다 회전해
 * 최근 5개 파일을 남기며 체인은 회전을 넘어 이어진다. 마지막 해시와 신뢰 시작 경계(base)를 state/audit.head에 함께 원자적으로 두어
 * 끝 잘림과 앞부분 삭제를 모두 탐지한다. base는 처음에 GENESIS이고, 회전으로 가장 오래된 파일을 지울 때만 남은 첫 항목의 prev로 옮긴다(FQA-22).
 * 감사 기록에 실패하면 호출자는 보안 변경을 거부해야 한다(fail-closed). 임의 OFF 설정은 없다. 기록 전에 로그 끝 항목이
 * 마지막 해시와 이어지지 않으면(로그 삭제·head 불일치·끝 항목 변조) 기록을 거부하고, 줄 기록 후 head 갱신 전 중단만 안전하게 확정한다(M70).
 */
public final class Audit {

    static final long ROTATE_BYTES = 5L * 1024 * 1024;
    static final int KEEP = 5;
    private static final String GENESIS = "0000000000000000000000000000000000000000000000000000000000000000";

    private final Home home;
    /** 회전 크기(운영은 ROTATE_BYTES 고정, 같은 패키지 시험만 작게 지정) */
    private final long rotateBytes;

    public Audit(Home home) {
        this(home, ROTATE_BYTES);
    }

    /** 회전·시작 경계 시험용(package-private). 회전 크기는 ROTATE_BYTES 이하만 허용한다. */
    Audit(Home home, long rotateBytes) {
        this.home = home;
        this.rotateBytes = Math.max(1, Math.min(ROTATE_BYTES, rotateBytes));
    }

    private Path file(int n) {
        return home.path(Home.AUDIT, n == 0 ? "audit.log" : "audit.log." + n);
    }

    /**
     * 감사 1건 추가.
     *
     * @param action   동작(예: init, config.set, admin.password, auth.failed)
     * @param revision 관련 설정 revision(없으면 -1)
     * @param result   결과(OK, FAILED, DENIED)
     * @param items    변경 항목 경로(값 없음)
     * @throws PrivacyKitException 기록 실패({@link ErrorCode#IO_FAILED}): 호출자는 변경을 거부한다
     */
    public void append(String action, long revision, String result, List<String> items) {
        try (Home.Lock ignored = home.auditLock()) {
            if (!Files.isDirectory(file(0).getParent(), LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("invalid audit directory");
            }
            String[] state = state();
            String prev = state[0];
            // 기록 전에 로그 끝 항목이 마지막 해시(head)와 이어지는지 확인한다(M70). 로그 삭제·head 불일치는 기록을 거부한다.
            Tail tail = tail();
            String last = tail.hash == null ? GENESIS : tail.hash;
            if (!last.equals(prev)) {
                // 줄 기록 후 head 갱신 전에 중단된 경우만 안전 복구한다: 끝 항목이 head에 이어지고 해시가 맞으면 그 항목까지 확정한다.
                if (tail.hash == null || !tail.valid || !prev.equals(tail.prev)) {
                    throw new IOException("audit chain mismatch");
                }
                prev = tail.hash;
            }
            if (tail.partialFile != null) {
                // 줄바꿈으로 끝나지 않은 끝 조각은 확정되지 않은 중단 기록이다. 다음 항목이 손상 줄에 붙지 않도록 잘라낸다.
                try (FileChannel channel = FileChannel.open(tail.partialFile, StandardOpenOption.WRITE,
                        LinkOption.NOFOLLOW_LINKS)) {
                    channel.truncate(tail.partialAt);
                    channel.force(true);
                }
            }
            // 회전으로 가장 오래된 파일을 지우면 신뢰 시작 경계가 남은 첫 항목의 prev로 옮겨진다.
            String base = rotateIfNeeded(state[1]);
            Map<String, Object> e = new LinkedHashMap<String, Object>();
            e.put("ts", Instant.now().toString());
            e.put("actor", actor());
            e.put("action", action);
            e.put("revision", revision);
            e.put("result", result);
            e.put("items", items == null ? new ArrayList<String>() : items);
            e.put("prev", prev);
            String body = Json.write(e);
            String hash = Admin.hex(Admin.sha256((prev + "\n" + body).getBytes(StandardCharsets.UTF_8)));
            e.put("hash", hash);
            byte[] line = (Json.write(e) + "\n").getBytes(StandardCharsets.UTF_8);
            try (FileChannel channel = FileChannel.open(file(0), StandardOpenOption.CREATE, StandardOpenOption.APPEND,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                // 원문은 기록하지 않으며, 기존 로그도 링크를 따라가지 않고 권한을 확인한다.
                Home.restrict(file(0), false);
                ByteBuffer buffer = ByteBuffer.wrap(line);
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                channel.force(true);
            }
            // 마지막 해시와 시작 경계를 한 파일에 원자적으로 쓴다(둘이 어긋난 중간 상태 없음).
            Home.writeAtomic(home.path(Home.STATE, "audit.head"), (hash + "\n" + base).getBytes(StandardCharsets.US_ASCII));
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "audit log write failed; change rejected");
        }
    }

    /** 로그 끝 확인 창. 감사 항목은 짧으므로 이 범위 안에 마지막 완결 줄 전체가 있어야 한다. */
    private static final int TAIL_WINDOW = 1024 * 1024;

    /** 로그 끝 상태(M70): 마지막 완결 항목의 해시·prev·해시 검증 결과와 확정되지 않은 끝 조각 위치. */
    private static final class Tail {
        String hash;
        String prev;
        boolean valid;
        Path partialFile;
        long partialAt;
    }

    /**
     * 가장 최근 비어 있지 않은 감사 파일부터 마지막 완결 항목을 찾는다. 항목이 없으면 hash는 null(GENESIS 체인)이다.
     * 최근 파일에 완결 줄 없이 중단 조각만 있으면(회전 직후 중단) 이전 파일의 끝 항목을 사용한다.
     */
    @SuppressWarnings("unchecked")
    private Tail tail() throws IOException {
        Tail tail = new Tail();
        for (int n = 0; n <= KEEP; n++) {
            Path f = file(n);
            if (!Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }
            byte[] data;
            long offset;
            try (FileChannel channel = FileChannel.open(f, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
                long size = channel.size();
                if (size == 0) {
                    continue;
                }
                offset = Math.max(0, size - TAIL_WINDOW);
                data = new byte[(int) (size - offset)];
                ByteBuffer buffer = ByteBuffer.wrap(data);
                while (buffer.hasRemaining()) {
                    if (channel.read(buffer, offset + buffer.position()) < 0) {
                        throw new IOException("audit log changed while reading");
                    }
                }
            }
            int end = data.length;
            while (end > 0 && data[end - 1] != '\n') {
                end--;
            }
            if (end < data.length && tail.partialFile == null) {
                tail.partialFile = f; // 가장 최근 파일의 중단 조각만 정리 대상이다.
                tail.partialAt = offset + end;
            }
            if (end == 0) {
                if (offset > 0) {
                    throw new IOException("audit entry too long");
                }
                continue; // 완결 줄이 없는 중단 파일: 이전 파일의 끝 항목이 마지막 확정 항목이다.
            }
            int start = end - 1;
            while (start > 0 && data[start - 1] != '\n') {
                start--;
            }
            if (start == 0 && offset > 0) {
                throw new IOException("audit entry too long");
            }
            try {
                Object parsed = Json.parse(new String(data, start, end - 1 - start, StandardCharsets.UTF_8));
                Map<String, Object> e = parsed instanceof Map ? (Map<String, Object>) parsed : null;
                Object hash = e == null ? null : e.remove("hash");
                Object prev = e == null ? null : e.get("prev");
                if (hash instanceof String && prev instanceof String) {
                    tail.hash = (String) hash;
                    tail.prev = (String) prev;
                    tail.valid = tail.hash.equals(Admin.hex(Admin.sha256((prev + "\n" + Json.write(e))
                            .getBytes(StandardCharsets.UTF_8))));
                    return tail;
                }
            } catch (RuntimeException malformed) {
                // 해석할 수 없는 끝 항목은 체인 불일치로 처리해 기록을 거부한다.
            }
            throw new IOException("audit chain mismatch");
        }
        return tail;
    }

    /** OS 사용자 이름(신뢰 경계는 OS 계정, ADM-04). 제어문자는 제거한다. */
    static String actor() {
        String u = System.getProperty("user.name", "unknown");
        return u.replaceAll("[\\p{Cntrl}\"\\\\]", "").trim();
    }

    /**
     * state/audit.head의 {마지막 해시, 신뢰 시작 경계}. 파일이 없으면 둘 다 GENESIS(감사 기록 없음)다.
     * 시작 경계가 없는 한 줄 형식은 회전 파일이 없을 때만 GENESIS로 본다. 회전 파일이 있는데 경계가 없으면 null(검증 실패 근거)이다.
     */
    private String[] state() throws IOException {
        Path h = home.path(Home.STATE, "audit.head");
        if (Files.notExists(h, LinkOption.NOFOLLOW_LINKS)) {
            return new String[] {GENESIS, GENESIS};
        }
        String[] parts = new String(Home.readSecret(h, 129), StandardCharsets.US_ASCII).split("\n", -1);
        if (parts.length > 2 || !parts[0].matches("[0-9a-f]{64}") || parts.length == 2 && !parts[1].matches("[0-9a-f]{64}")) {
            throw new IOException("invalid audit head");
        }
        if (parts.length == 2) {
            return parts;
        }
        boolean rotated = false;
        for (int n = 1; n <= KEEP; n++) {
            rotated |= Files.exists(file(n), LinkOption.NOFOLLOW_LINKS);
        }
        return new String[] {parts[0], rotated ? null : GENESIS};
    }

    /**
     * 현재 파일이 회전 크기에 이르면 회전한다. 가장 오래된 파일을 지우는 경우에만 새 시작 경계(남게 될 가장 오래된 파일의 첫 prev)를
     * 돌려주고, 그 밖에는 기존 경계를 그대로 돌려준다.
     */
    private String rotateIfNeeded(String base) throws IOException {
        if (base == null) {
            throw new IOException("audit start boundary missing");
        }
        Path cur = file(0);
        if (!Files.isRegularFile(cur) || Files.size(cur) < rotateBytes) {
            return base;
        }
        String next = base;
        if (Files.exists(file(KEEP), LinkOption.NOFOLLOW_LINKS)) {
            // file(KEEP-1)(또는 그보다 최근의 첫 남은 파일)이 가장 오래된 파일이 된다.
            for (int n = KEEP - 1; n >= 0; n--) {
                if (Files.isRegularFile(file(n), LinkOption.NOFOLLOW_LINKS)) {
                    next = firstPrev(file(n));
                    break;
                }
            }
        }
        Files.deleteIfExists(file(KEEP));
        for (int n = KEEP - 1; n >= 1; n--) {
            if (Files.exists(file(n))) {
                Files.move(file(n), file(n + 1));
            }
        }
        Files.move(cur, file(1));
        return next;
    }

    /** 파일 첫 항목의 prev(64자 16진). 형식이 맞지 않으면 회전하지 않고 기록을 거부한다. */
    @SuppressWarnings("unchecked")
    private static String firstPrev(Path f) throws IOException {
        String text = new String(Home.readSecret(f, (int) ROTATE_BYTES + 1024 * 1024), StandardCharsets.UTF_8);
        int end = text.indexOf('\n');
        Object parsed = Json.parse(end < 0 ? text : text.substring(0, end));
        Object prev = parsed instanceof Map ? ((Map<String, Object>) parsed).get("prev") : null;
        if (!(prev instanceof String) || !((String) prev).matches("[0-9a-f]{64}")) {
            throw new IOException("invalid audit entry");
        }
        return (String) prev;
    }

    /** 검증 결과 */
    public static final class Check {
        public final boolean ok;
        public final int entries;
        public final String problem;

        Check(boolean ok, int entries, String problem) {
            this.ok = ok;
            this.entries = entries;
            this.problem = problem;
        }
    }

    /**
     * 체인 검증(오래된 회전 파일부터 현재까지). 첫 항목의 prev는 신뢰 시작 경계(base)와 같아야 하고(앞부분 삭제 탐지),
     * 마지막 해시는 state/audit.head의 해시와 같아야 한다(끝 잘림 탐지). 정상 회전으로 지워진 앞부분은 base가 이미 옮겨져 있으므로 정상이다.
     */
    @SuppressWarnings("unchecked")
    public Check verify() {
        int entries = 0;
        String expectPrev;
        String head;
        try {
            String[] state = state();
            if (state[1] == null) {
                return new Check(false, 0, "audit start boundary missing");
            }
            head = state[0];
            expectPrev = state[1];
        } catch (IOException | RuntimeException e) {
            return new Check(false, 0, "unreadable audit head (" + e.getClass().getSimpleName() + ")");
        }
        try {
            for (int n = KEEP; n >= 0; n--) {
                Path f = file(n);
                if (!Files.isRegularFile(f)) {
                    continue;
                }
                for (String line : new String(Home.readSecret(f, (int) ROTATE_BYTES + 1024 * 1024),
                        StandardCharsets.UTF_8).split("\n")) {
                    if (line.isEmpty()) {
                        continue;
                    }
                    Map<String, Object> e = (Map<String, Object>) Json.parse(line);
                    String prev = (String) e.get("prev");
                    String hash = (String) e.remove("hash");
                    if (!expectPrev.equals(prev)) {
                        // 첫 항목의 불일치는 앞부분 삭제(시작 경계 위반), 그 뒤는 중간 삭제·순서 변경이다.
                        return new Check(false, entries, entries == 0 ? "log start removed or start boundary mismatch"
                                : "chain broken at entry " + (entries + 1));
                    }
                    String calc = Admin.hex(Admin.sha256((prev + "\n" + Json.write(e)).getBytes(StandardCharsets.UTF_8)));
                    if (!calc.equals(hash)) {
                        return new Check(false, entries, "entry " + (entries + 1) + " modified");
                    }
                    expectPrev = hash;
                    entries++;
                }
            }
            if (!expectPrev.equals(head)) {
                return new Check(false, entries, "log truncated or head mismatch");
            }
            return new Check(true, entries, null);
        } catch (RuntimeException e) {
            return new Check(false, entries, "unreadable audit log (" + e.getClass().getSimpleName() + ")");
        }
    }
}
