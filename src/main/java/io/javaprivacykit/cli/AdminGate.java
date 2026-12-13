package io.javaprivacykit.cli;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.admin.Admin;
import io.javaprivacykit.internal.admin.Audit;
import io.javaprivacykit.internal.store.Home;

import java.io.Console;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;

/**
 * 관리자 인증 게이트(ADM-02/03, D-15, CLI-04): 영구 설정 변경·관리 작업은 본 처리 전에 이곳에서만 인증한다. 비밀번호는 콘솔
     * 마스킹 입력(3회까지) 또는 {@code --admin-pass-file}(일반 파일, 1KiB 이하, UTF-8 한 줄, 소유자 전용)로만 받는다.
 * 명령행 인자·환경변수 평문은 받지 않는다. 결과는 감사 로그에 남기고 비밀은 출력하지 않는다(JCK 관례).
 */
final class AdminGate {

    static final OptionSpec PASS_FILE = new OptionSpec("admin-pass-file", (char) 0, true, "opt.adminPassFile");
    static final OptionSpec NEW_PASS_FILE = new OptionSpec("new-pass-file", (char) 0, true, "opt.newPassFile");
    static final OptionSpec RECOVERY_FILE = new OptionSpec("recovery-code-file", (char) 0, true, "opt.recoveryFile");
    static final OptionSpec YES = new OptionSpec("yes", 'y', false, "opt.yes");
    static final int ATTEMPTS = 3;
    static final int MAX_FILE_BYTES = 1024;

    private AdminGate() {
    }

    /** 초기화된 홈(없으면 인증 필요 오류) */
    static Home home(Invocation inv) {
        Home h = inv.home();
        if (h == null || !h.initialized()) {
            throw new CliException(ErrorCode.AUTH_REQUIRED, ExitCode.AUTH, "err.notInitialized");
        }
        return h;
    }

    /** 관리자 인증 후 세션 */
    static Admin.Session authenticate(Invocation inv) {
        Home h = home(inv);
        Admin admin = new Admin(h);
        Audit audit = new Audit(h);
        String file = inv.option("admin-pass-file");
        int tries = file != null ? 1 : ATTEMPTS;
        for (int k = 0; k < tries; k++) {
            char[] pw = file != null ? readFile(file) : prompt(inv, "admin.prompt");
            try {
                Admin.Session s = admin.authenticate(pw);
                try {
                    audit.append("auth", -1, "OK", Collections.singletonList(inv.command.name));
                } catch (RuntimeException e) {
                    s.close();
                    throw e;
                }
                return s;
            } catch (PrivacyKitException e) {
                if (e.code() != ErrorCode.AUTH_FAILED) {
                    throw e;
                }
                audit.append("auth", -1, "DENIED", Collections.singletonList(inv.command.name));
                if (k == tries - 1 || e.getMessage().contains("locked")) {
                    throw new CliException(ErrorCode.AUTH_FAILED, ExitCode.AUTH, e.getMessage().contains("locked")
                            ? "err.adminLocked" : "err.adminFailed");
                }
                inv.err.println(inv.msg.get("admin.retry"));
            } finally {
                Arrays.fill(pw, ' ');
            }
        }
        throw new CliException(ErrorCode.AUTH_FAILED, ExitCode.AUTH, "err.adminFailed");
    }

    /** 콘솔 마스킹 입력(콘솔 없으면 파일 옵션 안내) */
    static char[] prompt(Invocation inv, String key) {
        Console c = CliOutput.terminal();
        if (c == null) {
            throw new CliException(ErrorCode.AUTH_REQUIRED, ExitCode.AUTH, "err.noConsole");
        }
        char[] p = c.readPassword("%s", inv.msg.get(key));
        if (p == null || p.length == 0) {
            throw new CliException(ErrorCode.AUTH_REQUIRED, ExitCode.AUTH, "err.adminCancelled");
        }
        return p;
    }

    /** 새 비밀번호: 파일 또는 콘솔 두 번 입력(일치 확인) */
    static char[] newPassword(Invocation inv, String fileOption) {
        String f = inv.option(fileOption);
        if (f != null) {
            return readFile(f);
        }
        char[] a = prompt(inv, "admin.prompt.new");
        char[] b = null;
        try {
            b = prompt(inv, "admin.prompt.confirm");
            if (!Arrays.equals(a, b)) {
                throw new CliException(ErrorCode.INVALID_ARGUMENT, ExitCode.USAGE, "err.passwordMismatch");
            }
            return a;
        } catch (RuntimeException e) {
            Arrays.fill(a, '\0');
            throw e;
        } finally {
            if (b != null) {
                Arrays.fill(b, '\0');
            }
        }
    }

    /**
     * 비밀 파일(비밀번호·복구 코드): 일반 파일, 1KiB 이하, 엄격 UTF-8 한 줄(앞 BOM 1개·끝 줄바꿈 1개 제거). 경로·내용은
     * 오류에 넣지 않는다. POSIX 권한과 Windows ACL에서 소유자 전용 상태를 확인한다.
     */
    static char[] readFile(String path) {
        Path p = Paths.get(path);
        try {
            byte[] raw = Home.readSecret(p, MAX_FILE_BYTES);
            try {
                int off = raw.length >= 3 && (raw[0] & 0xff) == 0xEF && (raw[1] & 0xff) == 0xBB && (raw[2] & 0xff) == 0xBF
                        ? 3 : 0;
                CharBuffer cb = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(raw, off, raw.length - off));
                int end = cb.limit();
                if (end > 0 && cb.get(end - 1) == '\n') {
                    end--;
                }
                if (end > 0 && cb.get(end - 1) == '\r') {
                    end--;
                }
                char[] out = new char[end];
                cb.get(out, 0, end);
                Arrays.fill(cb.array(), ' ');
                for (char ch : out) {
                    if (ch == '\n' || ch == '\r') {
                        Arrays.fill(out, ' ');
                        throw new CliException(ErrorCode.INVALID_ARGUMENT, ExitCode.USAGE, "err.secretFile");
                    }
                }
                return out;
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
        } catch (CharacterCodingException e) {
            throw new CliException(ErrorCode.ENCODING_ERROR, ExitCode.USAGE, "err.secretFile");
        } catch (PrivacyKitException e) {
            throw new CliException(e.code(), ExitCode.USAGE, "err.secretFilePerm");
        }
    }
}
