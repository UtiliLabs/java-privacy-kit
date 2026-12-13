package io.javaprivacykit.internal.admin;

import io.javaprivacykit.internal.store.Home;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.config.ConfigTree;
import io.javaprivacykit.internal.yaml.Yaml;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.FileTime;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 관리형 운영 설정 저장소(CFG-05~07, D-17, ADM-03/05). config/jpk.yml은 정규 YAML 끝에 서명 주석 한 줄
 * ({@code # jpk-signature: v1 rev=N key=ID sha256=HEX sig=B64})을 붙여 내용과 서명을 한 번에 원자적으로 교체한다. 서명은
 * ECDSA P-256(관리자 공개키가 신뢰 기준점)이며 직접 편집한 파일은 서명 불일치로 거부된다(config apply로 검증 후 적용).
 *
 * <p>변경 절차: 쓰기 잠금 → 예상 revision 비교(CAS) → 후보 검증 → 감사(적용 시작, 실패 시 거부) → 백업 → 서명·원자적 저장 →
 * 최고 revision 커밋 → LKG 갱신 → 감사(결과). 로딩은 서명·해시·revision을 확인하고, 실패하면 커밋된 마지막 정상 설정(LKG)으로
 * 명시적 degraded 상태를 돌려준다. 여러 인스턴스 적용을 하나의 원자적 트랜잭션이라고 주장하지 않는다.</p>
 */
public final class ConfigStore {

    static final String TRAILER = "# jpk-signature: v1 ";
    static final int KEEP_BACKUPS = 20;
    private static final int MAX_SIGNED_BYTES = Yaml.MAX_BYTES + 1024;
    private static final Pattern SIGNATURE_FIELDS = Pattern.compile(
            "rev=([1-9][0-9]{0,18}) key=([0-9a-f]{16}) sha256=([0-9a-f]{64}) sig=([A-Za-z0-9+/]{1,128}={0,2})");

    /** 로딩 상태 */
    public enum State {
        /** 관리형 설정 없음: 내장 기본 읽기 전용 */
        DEFAULT,
        /** 서명 검증된 관리형 설정 */
        OK,
        /** 현재 설정이 손상·롤백·서명 불일치로 거부되어 마지막 정상 설정 사용 */
        DEGRADED
    }

    /** 로딩 결과 */
    public static final class Loaded {
        public final JpkConfig config;
        public final State state;
        public final String reason;
        public final long revision;
        private final byte[] signed;

        Loaded(JpkConfig config, State state, String reason, byte[] signed) {
            this.config = config;
            this.state = state;
            this.reason = reason;
            this.revision = config.revision();
            this.signed = signed;
        }
    }

    private final Home home;
    private final Admin admin;
    private final Audit audit;

    public ConfigStore(Home home, Admin admin, Audit audit) {
        this.home = home;
        this.admin = admin;
        this.audit = audit;
    }

    public Path file() {
        return home.path(Home.CONFIG, "jpk.yml");
    }

    private Path lkg() {
        return home.path(Home.STATE, "lkg.yml");
    }

    /** 서명된 설정으로 관리형 엔진을 구성한다. 독립형 설정의 수명주기에는 영향을 주지 않는다. */
    @SuppressWarnings("unchecked")
    public PrivacyKit.Builder builder(JpkConfig config) {
        Map<String, Object> originalKeys = (Map<String, Object>) config.value("keys");
        Map<String, Object> keys = ConfigTree.deepCopyMap(originalKeys);
        mapKeyPath((Map<String, Object>) keys.get("hmac"));
        mapKeyPath((Map<String, Object>) keys.get("encryption"));
        Object decryption = keys.get("decryption");
        if (decryption instanceof List) {
            for (Object entry : (List<?>) decryption) {
                mapKeyPath((Map<String, Object>) entry);
            }
        }
        JpkConfig effective = keys.isEmpty() || keys.equals(originalKeys) ? config
                : config.override(Yaml.write(Collections.<String, Object>singletonMap("keys", keys)));
        // 관리형 자동 OFF에서도 내장 필수 탐지와 강제 규칙은 유지한다(Agent 독립 설정과 같은 공통 규칙).
        return ManagedProtection.retainUnderAutomaticOff(PrivacyKit.builder(effective), config);
    }

    private void mapKeyPath(Map<String, Object> entry) {
        if (entry == null || entry.get("file") == null) {
            return;
        }
        Path keyDir = home.root().resolve(Home.KEYS);
        Path path = file().getParent().resolve(Paths.get((String) entry.get("file"))).normalize();
        if (!path.startsWith(keyDir) || path.equals(keyDir)) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "managed key must be in the home keys directory");
        }
        for (Path parent = path.getParent(); parent != null && parent.startsWith(keyDir); parent = parent.getParent()) {
            if (!Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS)) {
                throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "managed key directory unavailable");
            }
            // 관리형 키 디렉터리는 소유자 전용(0700)이어야 한다. 그룹 접근(0750 등)도 거부한다(D-14, M18).
            if (!Home.ownerOnlyDirectory(parent)) {
                throw new PrivacyKitException(ErrorCode.IO_FAILED,
                        "managed key directory must be accessible only by the owner (POSIX 0700 or owner-only ACL)");
            }
        }
        entry.put("file", path.toString());
    }

    /**
     * 운영 설정을 읽는다(서명·롤백 검증, 실패 시 LKG).
     *
     * @throws PrivacyKitException 현재 설정과 LKG가 모두 유효하지 않음({@link ErrorCode#INTEGRITY_FAILED})
     */
    public Loaded load() {
        for (int attempt = 0; attempt < 3; attempt++) {
            long committed = highest();
            if (committed == 0) {
                if (!home.initialized() && absent(file()) && absent(lkg())) {
                    return new Loaded(JpkConfig.defaults(JpkConfig.Scope.CLI), State.DEFAULT, null, null);
                }
                throw integrity("managed revision is missing");
            }
            if (!home.initialized()) {
                throw integrity("administrator state is missing");
            }
            Loaded value;
            try {
                value = verified(file(), committed, State.OK, null);
            } catch (PrivacyKitException primary) {
                try {
                    value = verified(lkg(), committed, State.DEGRADED, "CURRENT_REJECTED");
                } catch (PrivacyKitException secondary) {
                    if (highest() != committed) {
                        continue;
                    }
                    throw integrity("no valid configuration for committed revision");
                }
            }
            // 다른 프로세스가 커밋 기준을 바꾸는 동안에는 새 기준에서 다시 읽는다.
            if (highest() == committed) {
                return value;
            }
        }
        throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "configuration revision changed while reading");
    }

    /** 같은 불변 바이트 배열을 검증하고 파싱한다. 경로에서 설정을 다시 읽지 않는다. */
    private Loaded verified(Path f, long expected, State state, String reason) {
        byte[] signed = Home.readSecret(f, MAX_SIGNED_BYTES);
        try {
            String text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(signed)).toString();
            int start = text.indexOf("\n" + TRAILER) + 1;
            if (start == 0 || !text.endsWith("\n")) {
                throw integrity("configuration signature trailer missing");
            }
            Matcher fields = SIGNATURE_FIELDS.matcher(text.substring(start + TRAILER.length(), text.length() - 1));
            if (!fields.matches()) {
                throw integrity("configuration signature trailer invalid");
            }
            long revision = Long.parseLong(fields.group(1));
            String keyId = fields.group(2);
            String sha = fields.group(3);
            byte[] sig = Base64.getDecoder().decode(fields.group(4));
            String content = text.substring(0, start);
            byte[] contentBytes = content.getBytes(StandardCharsets.UTF_8);
            if (revision != expected || contentBytes.length > Yaml.MAX_BYTES
                    || !sha.equals(Admin.hex(Admin.sha256(contentBytes)))
                    || !Base64.getEncoder().encodeToString(sig).equals(fields.group(4))
                    || !admin.verify(keyId, signedData(revision, sha), sig)) {
                throw integrity("configuration signature or revision rejected");
            }
            JpkConfig parsed = JpkConfig.parse(content, JpkConfig.Scope.CLI);
            if (parsed.revision() != revision) {
                throw integrity("configuration revision mismatch");
            }
            return new Loaded(parsed, state, reason, signed);
        } catch (CharacterCodingException | IllegalArgumentException e) {
            throw integrity("configuration encoding or signature invalid");
        } catch (PrivacyKitException e) {
            if (e.code() == ErrorCode.INVALID_CONFIG || e.code() == ErrorCode.INVALID_ARGUMENT) {
                throw integrity("signed configuration is invalid");
            }
            throw e;
        }
    }

    /** 서명 대상: 목적 표지 + revision + 내용 해시 */
    static byte[] signedData(long rev, String sha) {
        return ("JPK-CONFIG-SIG-v1\n" + rev + "\n" + sha).getBytes(StandardCharsets.US_ASCII);
    }

    private static PrivacyKitException integrity(String message) {
        return new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, message);
    }

    private static boolean absent(Path path) {
        return Files.notExists(path, LinkOption.NOFOLLOW_LINKS);
    }

    private Path revisionFile() {
        return home.path(Home.STATE, "revision.highest");
    }

    /** 읽기 전용 폴링에서 현행 파일의 교체 또는 부재를 확인한다. */
    public FileTime currentFileTime() {
        try {
            return Files.getLastModifiedTime(file(), LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            return null;
        }
    }

    /** 활성 인스턴스에 동일한 서명 설정을 다시 확인하도록 요청한다. */
    public String requestReload(Admin.Session session, long revision) {
        try (Home.Lock ignored = home.lock()) {
            admin.requireSession(session);
            if (load().revision != revision) {
                throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "configuration revision changed");
            }
            String request = UUID.randomUUID().toString().replace("-", "");
            audit.append("config.reload", revision, "APPLY", Collections.<String>emptyList());
            Home.writeAtomic(home.path(Home.STATE, "reload.request"), request.getBytes(StandardCharsets.US_ASCII));
            return request;
        }
    }

    /** @return 마지막 적용 요청 식별자. 없으면 null */
    public String reloadRequest() {
        Path file = home.path(Home.STATE, "reload.request");
        if (absent(file)) {
            return null;
        }
        String request = new String(Home.readSecret(file, 32), StandardCharsets.US_ASCII);
        if (!request.matches("[0-9a-f]{32}")) {
            throw integrity("reload request is invalid");
        }
        return request;
    }

    /** @return 지금까지 적용된 최고 revision(롤백 방어 기준) */
    public long highest() {
        Path f = revisionFile();
        if (absent(f)) {
            return 0;
        }
        try {
            String value = new String(Home.readSecret(f, 20), StandardCharsets.US_ASCII);
            if (!value.matches("[1-9][0-9]{0,18}")) {
                throw new NumberFormatException();
            }
            return Long.parseLong(value);
        } catch (NumberFormatException e) {
            throw integrity("revision state damaged");
        }
    }

    /** 초기 관리자 인증 후 첫 관리형 스냅샷을 저장한다. */
    public JpkConfig bootstrap(Admin.Session session) {
        try (Home.Lock ignored = home.lock()) {
            if (!home.initialized() || highest() != 0 || !absent(file()) || !absent(lkg())) {
                throw integrity("managed configuration already exists or needs recovery");
            }
            return commit(session, JpkConfig.defaults(JpkConfig.Scope.CLI), null, 1, "init",
                    Collections.<String>emptyList());
        }
    }

    /**
     * 새 설정을 검증·서명·저장한다(관리자 세션 필요).
     *
     * @param session          관리자 세션
     * @param configuration    새 설정 스냅샷(revision은 저장소가 정함)
     * @param expectedRevision 변경 기준 revision(CAS, 다르면 거부)
     * @param action           감사 동작 이름
     * @param items            감사 항목(경로 이름만)
     * @return 저장된 설정
     */
    public JpkConfig save(Admin.Session session, JpkConfig configuration, long expectedRevision, String action,
                          List<String> items) {
        try (Home.Lock ignored = home.lock()) {
            Loaded cur = load();
            if (cur.revision != expectedRevision) {
                throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "configuration changed concurrently (expected"
                        + " revision " + expectedRevision + ", found " + cur.revision + "); retry");
            }
            if (cur.state == State.DEFAULT || cur.revision == Long.MAX_VALUE) {
                throw integrity("managed configuration is unavailable for update");
            }
            return commit(session, configuration, cur, cur.revision + 1, action, items);
        }
    }

    /** 사용자 입력의 이력은 신뢰하지 않는다. 새 ID(복제 포함)는 새 이력, 동일 ID의 변경은 최초 작성 번호를 유지한다. */
    @SuppressWarnings("unchecked")
    private static void stampRules(Map<String,Object> next,Map<String,Object> before,long revision,String action){
        for(String section:new String[]{"rules","patterns"}){
            if(!(next.get(section) instanceof List))continue;
            Map<Object,Map<String,Object>> prior=new java.util.HashMap<>();
            if(before.get(section) instanceof List)for(Object item:(List<?>)before.get(section)){
                Map<String,Object> row=(Map<String,Object>)item;
                prior.put(row.get("id"),row);
            }
            for(Object item:(List<?>)next.get(section)){
                Map<String,Object> row=(Map<String,Object>)item;
                Map<String,Object> old=prior.get(row.get("id"));
                for(String field:new String[]{"createdRevision","updatedRevision","source"}){
                    row.remove(field);
                    if(old!=null&&old.containsKey(field))row.put(field,old.get(field));
                }
                if(row.equals(old)||Boolean.TRUE.equals(row.get("remove")))continue;
                // 과거 설정에 작성 번호가 없으면 추측하지 않고 마지막 변경만 기록한다.
                if(old==null)row.put("createdRevision",revision);
                row.put("updatedRevision",revision);
                row.put("source",action!=null&&action.matches("[a-z]+([.][a-z]+)*")?action:"managed");
            }
        }
    }

    private JpkConfig commit(Admin.Session session, JpkConfig configuration, Loaded previous, long revision,
                             String action, List<String> items) {
        // 유효값을 평탄화하면 프로파일의 상속과 명시적 기본값이 동시에 사라진다. 사용자 층을 그대로 서명한다.
        Map<String, Object> diff = configuration.declaredTree();
        // CAS에 성공한 동일 잠금 안에서만 작성 정보를 부여한다. 서명 검증한 백업은 이력도 함께 복구한다.
        if(previous!=null&&!"config.restore".equals(action))stampRules(diff,previous.config.declaredTree(),revision,action);
        diff.put("schemaVersion", 1L);
        diff.put("revision", revision);
        String yaml = Yaml.write(diff);
        JpkConfig candidate = JpkConfig.parse(yaml, JpkConfig.Scope.CLI);
        builder(candidate); // 키 경로와 권한도 실제 관리 모드와 같은 경로에서 검증한다.
        byte[] content = yaml.getBytes(StandardCharsets.UTF_8);
        if (content.length > Yaml.MAX_BYTES) {
            throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "configuration exceeds byte limit");
        }
        String hash = Admin.hex(Admin.sha256(content));
        byte[] signature = session.sign(signedData(revision, hash));
        if (!admin.verify(session.keyId(), signedData(revision, hash), signature)) {
            throw integrity("administrator session does not match the trust anchor");
        }
        byte[] signed = (yaml + TRAILER + "rev=" + revision + " key=" + session.keyId() + " sha256=" + hash
                + " sig=" + Base64.getEncoder().encodeToString(signature) + "\n").getBytes(StandardCharsets.UTF_8);
        audit.append(action, revision, "APPLY", items);
        try {
            if (previous != null) {
                backup(previous);
                // 커밋 전에는 기존 revision을 LKG에서 복구할 수 있어야 한다.
                Home.writeAtomic(lkg(), previous.signed);
            }
            Home.writeAtomic(file(), signed);
            Home.writeAtomic(revisionFile(), Long.toString(revision).getBytes(StandardCharsets.US_ASCII));
        } catch (PrivacyKitException e) {
            try {
                audit.append(action, revision, "FAILED", items);
            } catch (PrivacyKitException logging) {
                e.addSuppressed(logging);
            }
            throw e;
        }
        // 최고 revision 교체 이후에는 커밋 완료 상태를 실패나 원상 복구로 표시하지 않는다.
        try {
            Home.writeAtomic(lkg(), signed);
            audit.append(action, revision, "OK", items);
        } catch (PrivacyKitException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "revision " + revision
                    + " committed; recovery snapshot or audit completion failed");
        }
        return candidate;
    }

    /** 현재 파일을 backup/jpk.yml.r<rev>.<UTC시각>으로 복사하고 오래된 백업은 정리 */
    private String backup(Loaded cur) {
        SimpleDateFormat f = new SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'", Locale.ROOT);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        String name = "jpk.yml.r" + cur.revision + "." + f.format(new Date());
        // 검증한 현재 스냅샷을 백업한다. 현재 파일이 손상된 경우에도 LKG가 보존된다.
        Home.writeAtomic(home.path(Home.BACKUP, name), cur.signed);
        retain(cur);
        return name;
    }

    /**
     * 백업 보존 정책(M44, MIG-06/104): 설정 backup.keep 개수와 backup.retentionDays 기간을 넘는 오래된 백업을 지운다.
     * 가장 최근 백업 1개는 기간과 관계없이 유지한다. 삭제 실패는 다음 저장 때 다시 시도한다.
     */
    private void retain(Loaded cur) {
        Object section = cur.config == null ? null : cur.config.value("backup");
        java.util.Map<?, ?> b = section instanceof java.util.Map ? (java.util.Map<?, ?>) section : java.util.Collections.emptyMap();
        long keep = b.get("keep") instanceof Number ? ((Number) b.get("keep")).longValue() : KEEP_BACKUPS;
        long days = b.get("retentionDays") instanceof Number ? ((Number) b.get("retentionDays")).longValue() : 0L;
        List<String> all = backups();
        long now = System.currentTimeMillis();
        for (int k = 0; k < all.size() - 1; k++) {
            boolean overCount = k < all.size() - keep;
            boolean expired = false;
            if (days > 0) {
                try {
                    long modified = Files.getLastModifiedTime(home.path(Home.BACKUP, all.get(k))).toMillis();
                    expired = now - modified > days * 86_400_000L;
                } catch (IOException e) {
                    expired = false;
                }
            }
            if (overCount || expired) {
                try {
                    Files.deleteIfExists(home.path(Home.BACKUP, all.get(k)));
                } catch (IOException e) {
                    // 오래된 백업 삭제 실패는 다음 저장 때 다시 시도
                }
            }
        }
    }

    /** 검증된 현행 스냅샷을 요청 시 백업한다. */
    public String backup(Admin.Session session, long expectedRevision) {
        try (Home.Lock ignored = home.lock()) {
            admin.requireSession(session);
            Loaded current = load();
            if (current.state == State.DEFAULT || current.revision != expectedRevision) {
                throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "configuration revision changed");
            }
            audit.append("config.backup", current.revision, "APPLY", Collections.<String>emptyList());
            String backup = backup(current);
            audit.append("config.backup", current.revision, "OK", Collections.<String>emptyList());
            return backup;
        }
    }

    /** @return 백업 파일 이름(오래된 순) */
    public List<String> backups() {
        List<String> out = new ArrayList<String>();
        for (String n : home.list(Home.BACKUP)) {
            if (n.matches("jpk\\.yml\\.r[1-9][0-9]{0,18}\\.[0-9]{8}T[0-9]{6}Z") && rev(n) > 0) {
                out.add(n);
            }
        }
        out.sort((a, b) -> Long.compare(rev(a), rev(b)));
        return out;
    }

    static long rev(String backupName) {
        String r = backupName.substring("jpk.yml.r".length());
        int dot = r.indexOf('.');
        try {
            return Long.parseLong(dot < 0 ? r : r.substring(0, dot));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * 백업 revision을 새 revision으로 복원(서명 검증된 백업만, 롤백 방어를 위해 새 revision으로 다시 서명).
     */
    public JpkConfig restore(Admin.Session session, long revision, long expectedRevision) {
        Loaded old = verified(backupPath(revision), revision, State.OK, null);
        return save(session, old.config, expectedRevision, "config.restore", Collections.singletonList(
                "revision:" + revision));
    }

    /** 백업 바이트를 읽어 검증하되 현행 파일은 변경하지 않는다. */
    public void verifyBackup(long revision) {
        verified(backupPath(revision), revision, State.OK, null);
    }

    private Path backupPath(long revision) {
        String name = null;
        for (String n : backups()) {
            if (rev(n) == revision) {
                name = n;
            }
        }
        if (name == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "no backup for revision " + revision);
        }
        return home.path(Home.BACKUP, name);
    }
}
