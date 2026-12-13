package io.javaprivacykit.internal.admin;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.store.Home;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 관리자 인증·서명 키(ADM-01~05, D-15~17, G-08). JCK 관리자 관례(비밀번호 규칙, PBKDF2-HMAC-SHA256 600,000회·Salt 16B,
 * 목적 표지, 일정 시간 비교, --admin-pass-file)를 따르되 검증값은 jpk-home/admin에 둔다(D-19).
 *
 * <ul>
 *   <li>마스터 키 = PBKDF2(비밀번호, 목적 표지·Salt). 검증값 = HMAC(마스터, "verify"), 서명키 보호키(KEK) = HMAC(마스터, "kek").
 *       저장된 검증값으로 KEK를 만들 수 없고 관리 작업마다 KDF를 한 번만 실행한다.</li>
 *   <li>설정 서명: ECDSA P-256(SHA256withECDSA). 공개키(admin/signing.pub)가 독립 신뢰 기준점이며, 개인키는 비밀번호 KEK와
 *       1회 복구 코드 KEK로 각각 AES-256-GCM 보호한다(복구 후에도 같은 서명키 유지, D-16·D-17).</li>
 *   <li>실패 제한: 연속 실패 3회부터 지연(최대 30초), 10회 이상이면 15분 일시 잠금(영구 잠금 없음, 복구 코드로 해제). 상태는
 *       state/auth.properties에 둔다(비밀 없음).</li>
 * </ul>
 * OS 관리자·JVM 제어권 보유자는 우회할 수 있다(ADM-04). 비밀번호·키·복구 코드는 출력·로그·예외에 넣지 않는다.
 */
public final class Admin {

    public static final int MIN_LENGTH = 10;
    public static final int MAX_LENGTH = 128;
    static final String SPECIALS = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    static final String KDF = "PBKDF2WithHmacSHA256";
    public static final int ITERATIONS = 600_000;
    static final int MIN_ITERATIONS = 100_000;
    static final int MAX_ITERATIONS = 5_000_000;
    static final int SALT_BYTES = 16;
    private static final byte[] PURPOSE = "java-privacy-kit/cli-admin-password/v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RECOVERY_PURPOSE = "java-privacy-kit/recovery-code/v1".getBytes(StandardCharsets.US_ASCII);
    /** 복구 코드 KDF 반복(160비트 무작위 코드이므로 비밀번호보다 낮아도 대입이 불가능) */
    static final int RECOVERY_ITERATIONS = 100_000;
    static final int LOCK_AFTER = 10;
    static final long LOCK_MILLIS = 15 * 60 * 1000L;
    private static final SecureRandom RNG = new SecureRandom();

    /** 지연 실행기(테스트에서 대기 없이 검증하도록 주입) */
    public interface Sleeper {
        void sleep(long millis);
    }

    /** 실제 대기 */
    public static final Sleeper REAL = new Sleeper() {
        @Override
        public void sleep(long millis) {
            try {
                Thread.sleep(millis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    };

    private final Home home;
    private final Sleeper sleeper;
    private final Clock clock;

    /** 시각(테스트 주입) */
    public interface Clock {
        long now();
    }

    public Admin(Home home) {
        this(home, REAL, new Clock() {
            @Override
            public long now() {
                return System.currentTimeMillis();
            }
        });
    }

    public Admin(Home home, Sleeper sleeper, Clock clock) {
        this.home = home;
        this.sleeper = sleeper;
        this.clock = clock;
    }

    // ---------------- 비밀번호 규칙 ----------------

    /** @return 규칙 위반 코드 목록(SHORT, LONG, CHARS, LETTER, DIGIT, SPECIAL; 통과하면 빈 문자열) */
    public static String violations(char[] p) {
        boolean letter = false;
        boolean digit = false;
        boolean special = false;
        boolean other = false;
        for (char c : p) {
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
                letter = true;
            } else if (c >= '0' && c <= '9') {
                digit = true;
            } else if (SPECIALS.indexOf(c) >= 0) {
                special = true;
            } else {
                other = true;
            }
        }
        StringBuilder b = new StringBuilder();
        if (p.length < MIN_LENGTH) {
            b.append("SHORT ");
        }
        if (p.length > MAX_LENGTH) {
            b.append("LONG ");
        }
        if (other) {
            b.append("CHARS ");
        }
        if (!letter) {
            b.append("LETTER ");
        }
        if (!digit) {
            b.append("DIGIT ");
        }
        if (!special) {
            b.append("SPECIAL ");
        }
        return b.toString().trim();
    }

    // ---------------- 초기화·인증 ----------------

    /** 인증 성공 후 쓰는 짧은 수명의 관리 세션(서명 개인키를 메모리에만 보관) */
    public static final class Session implements AutoCloseable {
        private static final long LIFETIME_MILLIS = 5 * 60 * 1000L;

        private final Admin admin;
        private PrivateKey signingKey;
        private final String keyId;
        private final String generation;
        private final long expiresAt;

        Session(Admin admin, PrivateKey signingKey, String keyId, String generation) {
            this.admin = admin;
            this.signingKey = signingKey;
            this.keyId = keyId;
            this.generation = generation;
            this.expiresAt = admin.clock.now() + LIFETIME_MILLIS;
        }

        /** 설정 서명(ECDSA P-256) */
        public synchronized byte[] sign(byte[] data) {
            check(admin);
            try {
                Signature s = Signature.getInstance("SHA256withECDSA");
                s.initSign(signingKey);
                s.update(data);
                return s.sign();
            } catch (GeneralSecurityException e) {
                throw new PrivacyKitException(ErrorCode.UNSUPPORTED_RUNTIME, "ECDSA unavailable");
            }
        }

        /** @return 서명키 ID(공개키 지문) */
        public String keyId() {
            return keyId;
        }

        /** 비밀번호 변경·복구 때 새로 발급되는 salt로 이전 인증 세션을 무효화한다. */
        private void check(Admin owner) {
            if (signingKey == null || admin.clock.now() >= expiresAt || !admin.home.root().equals(owner.home.root())
                    || !generation.equals(owner.props().getProperty("salt")) || !keyId.equals(owner.keyId())) {
                close();
                throw new PrivacyKitException(ErrorCode.AUTH_FAILED, "admin session expired or revoked");
            }
        }

        @Override
        public synchronized void close() {
            signingKey = null;
        }
    }

    /**
     * 최초 설정: 검증값·서명키·복구 코드를 만든다. 이미 초기화돼 있으면 거부한다.
     *
     * @param password 새 비밀번호(규칙 검사, 호출자가 지운다)
     * @return 1회 복구 코드(한 번만 표시하고 저장하지 않는다)
     */
    public String initialize(char[] password) {
        return initialize(password, null);
    }

    /**
     * 최초 설정. 복구 코드는 관리자 파일을 쓰기 전에 publish로 전달한다(M03/M14). 전달이 실패하면 관리자 상태를 만들지 않고,
     * 전달 뒤 저장이 실패하면 이번에 만든 관리자 파일을 지워 반쪽 상태를 남기지 않는다.
     *
     * @param password 새 비밀번호
     * @param publish  복구 코드 전달(null이면 반환값으로만 전달)
     * @return 1회 복구 코드
     */
    public String initialize(char[] password, java.util.function.Consumer<String> publish) {
        rules(password);
        home.create();
        try (Home.Lock ignored = home.lock()) {
            // 설정 이력이 있는 홈에서는 관리자 파일을 새로 생성하지 않는다.
            if (!Files.notExists(home.path(Home.ADMIN, "admin.properties"), java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    || !Files.notExists(home.path(Home.CONFIG, "jpk.yml"), java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    || !Files.notExists(home.path(Home.STATE, "revision.highest"), java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    || !Files.notExists(home.path(Home.STATE, "lkg.yml"), java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "already initialized or managed state exists");
            }
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"), RNG);
            KeyPair kp = g.generateKeyPair();
            String code = newRecoveryCode();
            if (publish != null) {
                publish.accept(code);
            }
            try {
                Home.writeAtomic(home.path(Home.ADMIN, "signing.pub"), Base64.getEncoder()
                        .encode(kp.getPublic().getEncoded()));
                write(password, code.toCharArray(), kp.getPrivate().getEncoded());
            } catch (RuntimeException e) {
                discardAdminFiles();
                throw e;
            }
            return code;
        } catch (GeneralSecurityException e) {
            throw new PrivacyKitException(ErrorCode.UNSUPPORTED_RUNTIME, "EC P-256 unavailable");
        }
    }

    /** 검증값·보호된 서명키 파일을 쓴다(비밀번호 KEK와 복구 KEK 두 겹). */
    private void write(char[] password, char[] recovery, byte[] pkcs8) {
        byte[] salt = random(SALT_BYTES);
        byte[] master = derive(password, PURPOSE, salt, ITERATIONS);
        byte[] rsalt = random(SALT_BYTES);
        byte[] rmaster = derive(recovery, RECOVERY_PURPOSE, rsalt, RECOVERY_ITERATIONS);
        try {
            Map<String, String> p = new LinkedHashMap<String, String>();
            p.put("format.version", "1");
            p.put("kdf", KDF);
            p.put("kdf.iterations", String.valueOf(ITERATIONS));
            p.put("salt", b64(salt));
            p.put("verifier", b64(hmac(master, "verify")));
            p.put("signing.key", wrap(hmac(master, "kek"), pkcs8));
            p.put("recovery.iterations", String.valueOf(RECOVERY_ITERATIONS));
            p.put("recovery.salt", b64(rsalt));
            p.put("recovery.verifier", b64(hmac(rmaster, "verify")));
            p.put("recovery.signing.key", wrap(hmac(rmaster, "kek"), pkcs8));
            StringBuilder b = new StringBuilder("# JPK admin verifier: one-way PBKDF2-HMAC-SHA256 values and wrapped"
                    + " signing key (no password stored)\n");
            for (Map.Entry<String, String> e : p.entrySet()) {
                b.append(e.getKey()).append('=').append(e.getValue()).append('\n');
            }
            Path f = home.path(Home.ADMIN, "admin.properties");
            // 실패 카운터를 먼저 초기화한 뒤 검증값과 새 세션 세대를 원자적으로 교체한다.
            resetFailures();
            Home.writeAtomic(f, b.toString().getBytes(StandardCharsets.US_ASCII));
        } finally {
            Arrays.fill(master, (byte) 0);
            Arrays.fill(rmaster, (byte) 0);
            Arrays.fill(pkcs8, (byte) 0);
            Arrays.fill(recovery, '\0');
        }
    }

    /**
     * 비밀번호로 인증하고 관리 세션을 연다. 실패하면 실패 횟수를 늘리고 지연·일시 잠금을 적용한다.
     *
     * @throws PrivacyKitException 미초기화(AUTH_REQUIRED), 잠금·불일치(AUTH_FAILED), 손상(INTEGRITY_FAILED)
     */
    public Session authenticate(char[] password) {
        requireInitialized();
        try (Home.Lock ignored = home.lock()) {
            return authenticateLocked(password);
        }
    }

    private Session authenticateLocked(char[] password) {
        Properties p = props();
        throttle();
        int it = iterations(p.getProperty("kdf.iterations"));
        byte[] master = derive(password, PURPOSE, unb64(p.getProperty("salt"), SALT_BYTES), it);
        try {
            if (!MessageDigest.isEqual(hmac(master, "verify"), unb64(p.getProperty("verifier"), 32))) {
                fail();
                throw new PrivacyKitException(ErrorCode.AUTH_FAILED, "admin authentication failed");
            }
            resetFailures();
            return session(hmac(master, "kek"), p);
        } finally {
            Arrays.fill(master, (byte) 0);
        }
    }

    /**
     * 비밀번호 변경(현재 비밀번호 인증 후). 서명키는 유지하고(새 KEK로 다시 보호) 새 1회 복구 코드를 발급한다.
     *
     * @return 새 1회 복구 코드
     */
    public String changePassword(char[] current, char[] next) {
        try (Session session = authenticate(current)) {
            return changePassword(session, next);
        }
    }

    /** 중앙 인증 게이트에서 얻은 유효 세션을 사용해 비밀번호를 한 번만 검증한다. */
    public String changePassword(Session session, char[] next) {
        return changePassword(session, next, null);
    }

    /** 비밀번호 변경. 새 복구 코드는 저장 전에 publish로 전달하고, 전달이 실패하면 기존 비밀번호·복구 코드를 유지한다(M14). */
    public String changePassword(Session session, char[] next, java.util.function.Consumer<String> publish) {
        rules(next);
        try (Home.Lock ignored = home.lock()) {
            synchronized (session) {
                session.check(this);
                String code = newRecoveryCode();
                if (publish != null) {
                    publish.accept(code);
                }
                write(next, code.toCharArray(), session.signingKey.getEncoded());
                session.close();
                return code;
            }
        }
    }

    /** 서명이 필요 없는 관리 작업에도 같은 세션 만료와 홈 경계를 적용한다. */
    public void requireSession(Session session) {
        synchronized (session) {
            session.check(this);
        }
    }

    /**
     * 복구 코드로 비밀번호 재설정(1회용, 사용 즉시 새 코드 발급). 잠금 상태에서도 쓸 수 있다(무인증 우회 아님).
     *
     * @return 새 1회 복구 코드
     */
    public String recover(char[] code, char[] next) {
        return recover(code, next, null);
    }

    /** 복구. 새 복구 코드는 저장 전에 publish로 전달한다(전달 실패 시 상태 불변, M14). */
    public String recover(char[] code, char[] next, java.util.function.Consumer<String> publish) {
        rules(next);
        requireInitialized();
        try (Home.Lock ignored = home.lock()) {
            return recoverLocked(code, next, publish);
        }
    }

    /** 초기화 중 실패: 이번 초기화가 만든 관리자 파일만 지운다(설정 이력이 없는 홈에서만 호출). */
    private void discardAdminFiles() {
        for (Path f : new Path[] {home.path(Home.ADMIN, "admin.properties"), home.path(Home.ADMIN, "signing.pub"),
            home.path(Home.STATE, "auth.properties")}) {
            try {
                Files.deleteIfExists(f);
            } catch (IOException | RuntimeException ignored) {
                // 지우지 못한 파일은 다음 init이 "이미 초기화"로 거부하므로 진단에서 드러난다.
            }
        }
    }

    /**
     * 첫 설정 스냅샷 저장이 실패한 초기화를 되돌린다(M03). 설정·revision·LKG가 아직 없을 때만 관리자 파일을 지운다.
     *
     * @return 되돌렸으면 true
     */
    public boolean abandonInitialization() {
        try (Home.Lock ignored = home.lock()) {
            if (!Files.notExists(home.path(Home.CONFIG, "jpk.yml"), java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    || !Files.notExists(home.path(Home.STATE, "revision.highest"), java.nio.file.LinkOption.NOFOLLOW_LINKS)
                    || !Files.notExists(home.path(Home.STATE, "lkg.yml"), java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            discardAdminFiles();
            return true;
        }
    }

    private String recoverLocked(char[] code, char[] next, java.util.function.Consumer<String> publish) {
        Properties p = props();
        char[] normalized = normalizeCode(code);
        byte[] rmaster;
        try {
            rmaster = derive(normalized, RECOVERY_PURPOSE, unb64(p.getProperty("recovery.salt"), SALT_BYTES),
                    iterations(p.getProperty("recovery.iterations")));
        } finally {
            Arrays.fill(normalized, '\0');
        }
        try {
            if (!MessageDigest.isEqual(hmac(rmaster, "verify"), unb64(p.getProperty("recovery.verifier"), 32))) {
                fail();
                sleeper.sleep(2000); // 복구 코드 대입 지연
                throw new PrivacyKitException(ErrorCode.AUTH_FAILED, "recovery code rejected");
            }
            byte[] pkcs8 = unwrap(hmac(rmaster, "kek"), p.getProperty("recovery.signing.key"));
            String fresh = newRecoveryCode();
            // 새 복구 코드를 먼저 전달한다. 전달 실패 시 기존 비밀번호·복구 코드가 그대로 유효하다(M14).
            if (publish != null) {
                publish.accept(fresh);
            }
            write(next, fresh.toCharArray(), pkcs8);
            // 복구 코드로 인증된 명시 복구는 손상·잠금 상태의 인증 카운터를 정상 상태로 되돌린다.
            resetFailures();
            return fresh;
        } finally {
            Arrays.fill(rmaster, (byte) 0);
        }
    }

    private Session session(byte[] kek, Properties props) {
        byte[] pkcs8 = null;
        try {
            pkcs8 = unwrap(kek, props.getProperty("signing.key"));
            PrivateKey k = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            String id = keyId();
            if (id == null) {
                throw new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "signing public key missing");
            }
            return new Session(this, k, id, props.getProperty("salt"));
        } catch (GeneralSecurityException e) {
            throw new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "signing key damaged");
        } finally {
            if (pkcs8 != null) {
                Arrays.fill(pkcs8, (byte) 0);
            }
            Arrays.fill(kek, (byte) 0);
        }
    }

    // ---------------- 서명 검증(비밀번호 불요) ----------------

    /** @return 공개키(신뢰 기준점, 없으면 null) */
    public PublicKey publicKey() {
        Path f = home.path(Home.ADMIN, "signing.pub");
        if (Files.notExists(f, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        try {
            byte[] der = Base64.getDecoder().decode(new String(Home.readSecret(f, 4096), StandardCharsets.US_ASCII).trim());
            return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "signing public key damaged");
        }
    }

    /** @return 서명키 ID(공개키 SHA-256 앞 16자) */
    public String keyId() {
        PublicKey k = publicKey();
        return k == null ? null : fingerprint(k);
    }

    /** 서명 검증 */
    public boolean verify(byte[] data, byte[] sig) {
        return verify(null, data, sig);
    }

    /** 하나의 공개키 스냅샷에서 키 식별자와 서명을 함께 검증한다. */
    public boolean verify(String expectedKeyId, byte[] data, byte[] sig) {
        PublicKey k = publicKey();
        if (k == null || (expectedKeyId != null && !expectedKeyId.equals(fingerprint(k)))) {
            return false;
        }
        try {
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initVerify(k);
            s.update(data);
            return s.verify(sig);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static String fingerprint(PublicKey key) {
        return hex(sha256(key.getEncoded())).substring(0, 16);
    }

    // ---------------- 실패 제한 ----------------

    /** 실패 상태 */
    public static final class Status {
        public final boolean initialized;
        public final int failures;
        public final long lockedUntil;

        Status(boolean initialized, int failures, long lockedUntil) {
            this.initialized = initialized;
            this.failures = failures;
            this.lockedUntil = lockedUntil;
        }
    }

    /** @return 인증 상태(비밀 없음) */
    public Status status() {
        Properties s = state();
        // 실패 횟수·잠금 시각은 형식·범위를 검증한다. 손상된 값은 0회·잠금 해제로 바꾸지 않고 무결성 오류로 알린다(복구는 admin recover).
        int failures;
        long lockedUntil;
        try {
            failures = Integer.parseInt(s.getProperty("failures", "0").trim());
            lockedUntil = Long.parseLong(s.getProperty("lockedUntil", "0").trim());
        } catch (NumberFormatException e) {
            throw damagedState();
        }
        if (failures < 0 || failures > 1_000_000 || lockedUntil < 0 || lockedUntil > clock.now() + LOCK_MILLIS * 2) {
            throw damagedState();
        }
        return new Status(home.initialized(), failures, lockedUntil);
    }

    private static PrivacyKitException damagedState() {
        return new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "admin authentication state damaged; use admin recover with the recovery code");
    }

    /** 잠금 확인과 연속 실패 지연(3회부터 2^(n-2)초, 최대 30초) */
    private void throttle() {
        Status st = status();
        if (st.lockedUntil > clock.now()) {
            throw new PrivacyKitException(ErrorCode.AUTH_FAILED, "admin temporarily locked after repeated failures;"
                    + " retry later or use the recovery code");
        }
        if (st.failures >= 3) {
            sleeper.sleep(Math.min(30_000L, 1000L << Math.min(5, st.failures - 2)));
        }
    }

    private void fail() {
        Status st;
        try {
            st = status();
        } catch (PrivacyKitException e) {
            if (e.code() != ErrorCode.INTEGRITY_FAILED) throw e;
            // 손상 상태에서의 실패는 잠금 해제가 아니라 잠금으로 기록한다(보수적 복구).
            st = new Status(true, LOCK_AFTER - 1, 0L);
        }
        int n = st.failures + 1;
        Properties s = new Properties();
        s.setProperty("failures", String.valueOf(n));
        s.setProperty("lockedUntil", String.valueOf(n >= LOCK_AFTER ? clock.now() + LOCK_MILLIS : 0L));
        saveState(s);
    }

    private void resetFailures() {
        Properties s = new Properties();
        s.setProperty("failures", "0");
        s.setProperty("lockedUntil", "0");
        saveState(s);
    }

    private Properties state() {
        Path f = home.path(Home.STATE, "auth.properties");
        Properties p = new Properties();
        if (Files.isRegularFile(f)) {
            try {
                p.load(new ByteArrayInputStream(Home.readSecret(f, 4096)));
            } catch (IOException e) {
                throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read auth state");
            }
        }
        return p;
    }

    private void saveState(Properties s) {
        try {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            s.store(b, null);
            Path f = home.path(Home.STATE, "auth.properties");
            Files.createDirectories(f.getParent());
            Home.writeAtomic(f, stripDate(b.toByteArray()));
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot write auth state");
        }
    }

    /** Properties.store의 날짜 주석 줄 제거(재현성) */
    private static byte[] stripDate(byte[] b) {
        String s = new String(b, StandardCharsets.ISO_8859_1);
        StringBuilder out = new StringBuilder();
        for (String line : s.split("\n")) {
            if (!line.startsWith("#")) {
                out.append(line.replace("\r", "")).append('\n');
            }
        }
        return out.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    // ---------------- 보조 ----------------

    private Properties props() {
        requireInitialized();
        Path f = home.path(Home.ADMIN, "admin.properties");
        Properties p = new Properties();
        byte[] bytes = Home.readSecret(f, 16384);
        try {
            p.load(new ByteArrayInputStream(bytes));
        } catch (IOException | IllegalArgumentException e) {
            throw new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "admin verifier damaged");
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        if (!"1".equals(p.getProperty("format.version")) || !KDF.equals(p.getProperty("kdf"))
                || p.getProperty("salt") == null) {
            throw new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "admin verifier damaged or unknown format");
        }
        return p;
    }

    private void requireInitialized() {
        if (!home.initialized()) {
            throw new PrivacyKitException(ErrorCode.AUTH_REQUIRED, "admin is not initialized (run init)");
        }
    }

    private static void rules(char[] p) {
        String v = violations(p);
        if (!v.isEmpty()) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "password rule violation: " + v);
        }
    }

    private static int iterations(String v) {
        try {
            int n = Integer.parseInt(v);
            if (n < MIN_ITERATIONS || n > MAX_ITERATIONS) {
                throw new NumberFormatException();
            }
            return n;
        } catch (RuntimeException e) {
            throw new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "admin verifier damaged (iterations)");
        }
    }

    /** 복구 코드: 160비트 무작위, Base32(혼동 문자 제외) 4자 묶음 */
    static String newRecoveryCode() {
        String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // I·O·0·1 제외
        byte[] r = random(20);
        StringBuilder b = new StringBuilder();
        int buf = 0;
        int bits = 0;
        int n = 0;
        for (byte x : r) {
            buf = (buf << 8) | (x & 0xff);
            bits += 8;
            while (bits >= 5) {
                if (n > 0 && n % 4 == 0) {
                    b.append('-');
                }
                b.append(alphabet.charAt((buf >> (bits - 5)) & 31));
                bits -= 5;
                n++;
            }
        }
        Arrays.fill(r, (byte) 0);
        return b.toString();
    }

    /** 대소문자·공백·하이픈 차이를 무시한 정규형 */
    static char[] normalizeCode(char[] c) {
        StringBuilder b = new StringBuilder();
        for (char x : c) {
            if (x != '-' && x != ' ') {
                b.append(Character.toUpperCase(x));
            }
        }
        char[] out = new char[b.length()];
        b.getChars(0, b.length(), out, 0);
        int n = 0;
        StringBuilder g = new StringBuilder();
        for (char x : out) {
            if (n > 0 && n % 4 == 0) {
                g.append('-');
            }
            g.append(x);
            n++;
        }
        Arrays.fill(out, ' ');
        char[] res = new char[g.length()];
        g.getChars(0, g.length(), res, 0);
        return res;
    }

    private static byte[] derive(char[] password, byte[] purpose, byte[] salt, int iterations) {
        byte[] input = new byte[purpose.length + 1 + salt.length];
        System.arraycopy(purpose, 0, input, 0, purpose.length);
        System.arraycopy(salt, 0, input, purpose.length + 1, salt.length);
        PBEKeySpec spec = new PBEKeySpec(password, input, iterations, 256);
        try {
            return SecretKeyFactory.getInstance(KDF).generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new PrivacyKitException(ErrorCode.UNSUPPORTED_RUNTIME, KDF + " unavailable");
        } finally {
            spec.clearPassword();
        }
    }

    private static byte[] hmac(byte[] key, String label) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(("JPK-ADMIN-" + label + "-v1").getBytes(StandardCharsets.US_ASCII));
        } catch (GeneralSecurityException e) {
            throw new PrivacyKitException(ErrorCode.UNSUPPORTED_RUNTIME, "HmacSHA256 unavailable");
        }
    }

    /** AES-256-GCM 보호: nonce(12B)·암호문을 Base64로 "n.c" 형식 */
    private static String wrap(byte[] kek, byte[] data) {
        try {
            byte[] nonce = random(12);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(128, nonce));
            c.updateAAD("JPK-SIGNING-KEY-v1".getBytes(StandardCharsets.US_ASCII));
            return b64(nonce) + "." + b64(c.doFinal(data));
        } catch (GeneralSecurityException e) {
            throw new PrivacyKitException(ErrorCode.UNSUPPORTED_RUNTIME, "AES-GCM unavailable");
        } finally {
            Arrays.fill(kek, (byte) 0);
        }
    }

    private static byte[] unwrap(byte[] kek, String wrapped) {
        try {
            int dot = wrapped == null ? -1 : wrapped.indexOf('.');
            if (dot < 0) {
                throw new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "signing key damaged");
            }
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"),
                    new GCMParameterSpec(128, unb64(wrapped.substring(0, dot), 12)));
            c.updateAAD("JPK-SIGNING-KEY-v1".getBytes(StandardCharsets.US_ASCII));
            return c.doFinal(Base64.getDecoder().decode(wrapped.substring(dot + 1)));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "signing key damaged");
        }
    }

    static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    static byte[] unb64(String s, int len) {
        try {
            byte[] b = Base64.getDecoder().decode(s == null ? "" : s);
            if (b.length != len) {
                throw new IllegalArgumentException();
            }
            return b;
        } catch (IllegalArgumentException e) {
            throw new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "admin verifier damaged");
        }
    }

    public static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (GeneralSecurityException e) {
            throw new PrivacyKitException(ErrorCode.UNSUPPORTED_RUNTIME, "SHA-256 unavailable");
        }
    }

    public static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) {
            s.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
        }
        return s.toString();
    }
}
