package io.javaprivacykit.cli;

import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.internal.admin.ConfigStore;
import io.javaprivacykit.internal.admin.ConfigTransfer;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** 인증된 운영 설정 이관과 백업·검증·복원 명령(MIG-01~06). */
final class TransferCommands {

    private static final OptionSpec SELECT = new OptionSpec("select", (char) 0, true, "opt.selectSections");
    private static final OptionSpec REPLACE = new OptionSpec("replace", (char) 0, false, "opt.replaceSections");
    private static final OptionSpec ON_CONFLICT = new OptionSpec("on-conflict", (char) 0, true, "opt.importConflict");
    private static final OptionSpec[] EXPORT = {DataCommands.OUTPUT, SELECT, AdminGate.PASS_FILE};
    private static final OptionSpec[] IMPORT = {DataCommands.FILE, SELECT, REPLACE, ON_CONFLICT, DataCommands.DRY_RUN,
        AdminGate.PASS_FILE, AdminGate.YES};

    private TransferCommands() {
    }

    static void register(CommandRegistry registry) {
        registry.register(ManagedCommands.command("export", "exp", Access.ADMIN, TransferCommands::exportSettings, EXPORT));
        registry.register(ManagedCommands.command("import", "imp", Access.ADMIN, TransferCommands::importSettings, IMPORT));
    }

    static CommandSpec exportOperation(String name) {
        return ManagedCommands.operation(name, Access.ADMIN, true, TransferCommands::exportSettings, EXPORT);
    }

    static CommandSpec importOperation(String name) {
        return ManagedCommands.operation(name, Access.ADMIN, true, TransferCommands::importSettings, IMPORT);
    }

    private static ExitCode exportSettings(Invocation inv) {
        DataCommands.noArgs(inv);
        Path target = path(inv, "output", "err.exportOutput");
        ConfigStore.Loaded current = inv.snapshot();
        byte[] bundle = ConfigTransfer.export(current.config, ConfigTransfer.selection(inv.option("select")));
        // 이관 파일에는 운영 규칙이 포함될 수 있으므로 소유자 전용 신규 파일로 내보낸다.
        OutputPaths.write(inv, target, bundle, false);
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("written", true);
        data.put("serverSettings","EXCLUDED_SERVER_LOCAL");
        data.put("sourceRevision", current.revision);
        if (inv.json) {
            data.put("warning", inv.msg.get("warn.exportRules"));
        } else {
            inv.err.println(inv.msg.get("warn.exportRules"));
        }
        return ManagedCommands.output(inv, data);
    }

    private static ExitCode importSettings(Invocation inv) {
        DataCommands.noArgs(inv);
        Path source = path(inv, "file", "err.configFileRequired");
        ConfigStore.Loaded current = inv.snapshot();
        boolean dry = inv.options.containsKey("dry-run");
        // 원본 제품·카탈로그 버전과 호환 판정을 결과에 함께 보고한다(새 버전·미확인 버전 파일은 prepare가 거부, FQA-26).
        Map<String, Object> compatibility = new LinkedHashMap<String, Object>();
        JpkConfig candidate = ConfigTransfer.prepare(source, current.config,
                ConfigTransfer.selection(inv.option("select")), inv.options.containsKey("replace"),
                conflict(inv.option("on-conflict")), compatibility);
        // dry-run과 실제 저장은 관리 모드의 동일한 키 권한과 설정 검증을 거친다.
        List<String> changes = candidate.changedPaths(current.config);
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("paths", changes);
        data.putAll(compatibility);
        data.put("applied", !dry);
        if (dry) {
            inv.store().builder(candidate);
            ManagedCommands.preview(inv,candidate,changes);
            data.put("revision", current.revision);
        } else {
            data.put("revision", ManagedCommands.commit(inv, candidate, "config.import"));
        }
        return ManagedCommands.output(inv, data);
    }

    static ExitCode backup(Invocation inv) {
        DataCommands.noArgs(inv);
        ManagedCommands.confirm(inv);
        String name = inv.store().backup(inv.adminSession(), inv.snapshot().revision);
        inv.changed = true;
        return ManagedCommands.output(inv, Collections.<String, Object>singletonMap("backup", name));
    }

    static ExitCode history(Invocation inv) {
        DataCommands.noArgs(inv);
        return ManagedCommands.output(inv, Collections.<String, Object>singletonMap("backups", inv.store().backups()));
    }

    static ExitCode verify(Invocation inv) {
        long revision = revision(inv);
        inv.store().verifyBackup(revision);
        return ManagedCommands.output(inv, Collections.<String, Object>singletonMap("verifiedRevision", revision));
    }

    static ExitCode restore(Invocation inv) {
        long revision = revision(inv);
        ManagedCommands.confirm(inv);
        JpkConfig restored = inv.store().restore(inv.adminSession(), revision, inv.snapshot().revision);
        inv.changed = true;
        return ManagedCommands.output(inv, Collections.<String, Object>singletonMap("revision", restored.revision()));
    }

    private static long revision(Invocation inv) {
        if (inv.args.size() == 1 && inv.args.get(0).matches("[1-9][0-9]{0,18}")) {
            try {
                return Long.parseLong(inv.args.get(0));
            } catch (NumberFormatException e) {
                // long 범위를 벗어난 값은 아래의 동일한 사용법 오류를 돌려준다.
            }
        }
        throw CliException.usage("err.revisionRequired");
    }

    private static ConfigTransfer.Conflict conflict(String value) {
        if (value == null) {
            return ConfigTransfer.Conflict.ERROR;
        }
        try {
            return ConfigTransfer.Conflict.valueOf(value.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw CliException.usage("err.importConflict");
        }
    }

    private static Path path(Invocation inv, String option, String error) {
        String path = inv.option(option);
        if (path == null) {
            throw CliException.usage(error);
        }
        return Paths.get(path);
    }
}
