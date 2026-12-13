package io.javaprivacykit.cli;

import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.internal.admin.Admin;
import io.javaprivacykit.internal.admin.Audit;
import io.javaprivacykit.internal.i18n.Messages;
import io.javaprivacykit.internal.admin.ConfigStore;
import io.javaprivacykit.internal.store.Home;

import java.io.InputStream;
import java.io.PrintStream;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * 해석된 명령 실행 정보: 명령, 위치 인자, 옵션 값, 출력 스트림, 메시지, 출력 형식.
 */
final class Invocation implements AutoCloseable {

    final CommandSpec command;
    final List<String> args;
    /** 옵션 긴 이름 → 값(플래그는 "true") */
    final Map<String, String> options;
    /** 데이터 입력(stdin, 개인정보는 인자 대신 stdin·파일로 받는다, CLI-03) */
    final InputStream in;
    final PrintStream out;
    final PrintStream err;
    final Messages msg;
    final boolean json;
    final boolean quiet;
    final boolean verbose;
    final CommandRegistry registry;
    /** 실제 처리에서 확인된 변경과 검사 완료 상태를 사람용 출력에 전달한다. */
    boolean changed;
    // 한 명령의 인증된 후보 미리보기만 JSON 응답까지 유지한다.
    Map<String,Object> rulePreview;
    Completeness completeness;

    Invocation(CommandSpec command, List<String> args, Map<String, String> options, InputStream in, PrintStream out,
               PrintStream err, Messages msg, CommandRegistry registry) {
        this.in = in;
        this.command = command;
        this.args = Collections.unmodifiableList(args);
        this.options = Collections.unmodifiableMap(options);
        this.out = out;
        this.err = err;
        this.msg = msg;
        this.registry = registry;
        this.json = options.containsKey("json");
        this.quiet = options.containsKey("quiet");
        this.verbose = options.containsKey("verbose");
    }

    private Home home;
    private Admin.Session session;
    private ConfigStore store;
    private ConfigStore.Loaded snapshot;
    io.javaprivacykit.config.JpkConfig apiSnapshot;

    /**
     * JPK 홈(--home > -Djpk.home > JPK_HOME > JAR 옆 jpk-home, D-19). 결정할 수 없으면 null.
     */
    Home home() {
        if (home == null) {
            home = Home.resolve(option("home"));
            if (home != null) {
                home.checkUsable(); // 명시 경로가 잘못되면 다른 위치로 조용히 대체하지 않음
            }
        }
        return home;
    }

    /** 관리자 세션은 중앙 게이트에서 실행 전에 한 번만 설정한다. */
    Admin.Session adminSession() {
        if (session == null) {
            throw new CliException(io.javaprivacykit.exception.ErrorCode.AUTH_REQUIRED, ExitCode.AUTH,
                    "err.adminRequired");
        }
        return session;
    }

    void authenticate() {
        session = AdminGate.authenticate(this);
    }

    ConfigStore store() {
        if (store == null) {
            Home h = AdminGate.home(this);
            store = new ConfigStore(h, new Admin(h), new Audit(h));
        }
        return store;
    }

    /** 한 명령의 모든 단계에서 동일한 서명 검증 설정을 사용한다. */
    ConfigStore.Loaded snapshot() {
        if (snapshot == null) {
            snapshot = store().load();
        }
        return snapshot;
    }

    @Override
    public void close() {
        if (session != null) {
            session.close();
        }
    }

    /** 옵션 값(없으면 null) */
    String option(String name) {
        return options.get(name);
    }
}
