package io.javaprivacykit.cli;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeGroup;
import io.javaprivacykit.classification.TypeInfo;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.admin.Admin;
import io.javaprivacykit.internal.admin.Audit;
import io.javaprivacykit.internal.config.ConfigSchema;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.internal.admin.ConfigStore;
import io.javaprivacykit.internal.store.AgentStatus;
import io.javaprivacykit.internal.store.Home;
import io.javaprivacykit.metadata.Version;

import java.io.Console;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** 관리자 초기화·복구와 서명된 운영 설정을 관리하는 명령 및 접근 규칙. */
final class ManagedCommands {

    private static final OptionSpec RECOVERY_OUTPUT = new OptionSpec("recovery-output", (char) 0, true,
            "opt.recoveryOutput");

    private ManagedCommands() {
    }

    static void register(CommandRegistry registry) {
        registry.register(command("init", null, Access.SETUP, ManagedCommands::init,
                AdminGate.NEW_PASS_FILE, RECOVERY_OUTPUT, AdminGate.YES));
        registry.register(command("admin", null, Access.OPEN, null).withSubcommands(Arrays.asList(
                operation("status", Access.OPEN, false, ManagedCommands::status),
                operation("password", Access.ADMIN, true, ManagedCommands::password,
                        AdminGate.PASS_FILE, AdminGate.NEW_PASS_FILE, RECOVERY_OUTPUT, AdminGate.YES),
                operation("recover", Access.OPEN, true, ManagedCommands::recover,
                        AdminGate.RECOVERY_FILE, AdminGate.NEW_PASS_FILE, RECOVERY_OUTPUT, AdminGate.YES))));
        registry.register(command("config", "cfg", Access.OPEN, null).withSubcommands(Arrays.asList(
                operation("default", Access.OPEN, false, ManagedCommands::defaults, DataCommands.OUTPUT, DataCommands.FORCE),
                operation("api-default", Access.OPEN, false, ManagedCommands::apiDefaults, DataCommands.OUTPUT, DataCommands.FORCE),
                operation("schema", Access.OPEN, false, ManagedCommands::schema, DataCommands.OUTPUT, DataCommands.FORCE),
                operation("validate", Access.OPEN, false, ManagedCommands::validate, DataCommands.FILE),
                operation("search", Access.OPEN, false, ManagedCommands::search),
                operation("describe", Access.OPEN, false, ManagedCommands::describe),
                operation("show", Access.ADMIN, true, ManagedCommands::show, AdminGate.PASS_FILE),
                operation("effective", Access.ADMIN, true, ManagedCommands::effective, AdminGate.PASS_FILE),
                operation("get", Access.ADMIN, true, ManagedCommands::get, AdminGate.PASS_FILE),
                operation("minimal", Access.ADMIN, true, ManagedCommands::minimal, AdminGate.PASS_FILE,
                        DataCommands.OUTPUT, DataCommands.FORCE),
                operation("diff", Access.ADMIN, true, ManagedCommands::diff, AdminGate.PASS_FILE,
                        DataCommands.FILE),
                operation("apply", Access.ADMIN, true, ManagedCommands::apply, AdminGate.PASS_FILE,
                        DataCommands.FILE, AdminGate.YES),
                operation("set", Access.ADMIN, true, ManagedCommands::set, AdminGate.PASS_FILE, AdminGate.YES),
                operation("unset", Access.ADMIN, true, ManagedCommands::unset, AdminGate.PASS_FILE, AdminGate.YES),
                operation("reset", Access.ADMIN, true, ManagedCommands::reset, AdminGate.PASS_FILE, AdminGate.YES),
                TransferCommands.exportOperation("export"),
                TransferCommands.importOperation("import"),
                operation("backup", Access.ADMIN, true, TransferCommands::backup, AdminGate.PASS_FILE, AdminGate.YES),
                operation("history", Access.ADMIN, true, TransferCommands::history, AdminGate.PASS_FILE),
                operation("verify-backup", Access.ADMIN, true, TransferCommands::verify, AdminGate.PASS_FILE),
                operation("restore", Access.ADMIN, true, TransferCommands::restore, AdminGate.PASS_FILE, AdminGate.YES),
                operation("reload", Access.ADMIN, true, ManagedCommands::reload, AdminGate.PASS_FILE))));
        registry.register(command("status", "stat", Access.OPEN, ManagedCommands::status));
        registry.register(command("doctor", null, Access.OPEN, ManagedCommands::doctor));
        registry.register(command("report", null, Access.OPEN, ManagedCommands::report));
        registry.register(command("detection", null, Access.OPEN, null).withSubcommands(Arrays.asList(
                operation("status", Access.OPEN, true, ManagedCommands::detectionStatus),
                operation("enable", Access.ADMIN, true, inv -> toggle(inv, true), AdminGate.PASS_FILE, AdminGate.YES),
                operation("disable", Access.ADMIN, true, inv -> toggle(inv, false), AdminGate.PASS_FILE, AdminGate.YES))));
        TransferCommands.register(registry);
    }

    static CommandSpec command(String name, String alias, Access access, CommandSpec.Handler handler,
                                       OptionSpec... options) {
        return new CommandSpec(name, alias == null ? Collections.<String>emptyList() : Collections.singletonList(alias),
                access, Arrays.asList(options), "cmd." + name + ".summary", "cmd." + name + ".usage", handler);
    }

    static CommandSpec operation(String name, Access access, boolean requiresInitialization,
                                         CommandSpec.Handler handler, OptionSpec... options) {
        return operation(name, operationAlias(name), access, requiresInitialization, handler, options);
    }

    /** 이름과 별칭을 같은 등록 항목으로 구성한다. 별칭은 각 부모의 범위 안에서만 해석한다. */
    static CommandSpec operation(String name, String alias, Access access, boolean requiresInitialization,
                                 CommandSpec.Handler handler, OptionSpec... options) {
        return new CommandSpec(name, alias == null ? Collections.<String>emptyList() : Collections.singletonList(alias),
                access, Arrays.asList(options),
                "", "", handler, requiresInitialization);
    }

    private static String operationAlias(String name) {
        switch (name) {
            case "status": return "stat";
            case "password": return "pwd";
            case "validate": return "val";
            case "describe": return "desc";
            case "export": return "exp";
            case "import": return "imp";
            case "history": return "hist";
            case "backup": return "bak";
            case "restore": return "res";
            case "verify-backup": return "verify";
            case "enable": return "on";
            case "disable": return "off";
            case "remove": return "rm";
            case "configured": return "conf";
            case "generate": return "gen";
            case "list": return "ls";
            case "info": return "show";
            default: return null;
        }
    }

    private static ExitCode init(Invocation inv) {
        DataCommands.noArgs(inv);
        confirm(inv);
        Path recoveryOutput = recoveryOutput(inv);
        Home home = inv.home();
        if (home == null) {
            throw CliException.usage("err.homeRequired");
        }
        Admin admin = new Admin(home);
        char[] password = AdminGate.newPassword(inv, AdminGate.NEW_PASS_FILE.name);
        try {
            // 복구 코드는 관리자 상태를 쓰기 전에 전달한다. 전달 실패 시 홈에 관리자 상태가 남지 않는다(M03/M14).
            admin.initialize(password, c -> publishRecovery(inv, recoveryOutput, c));
            try (Admin.Session session = admin.authenticate(password)) {
                JpkConfig config = inv.store().bootstrap(session);
                inv.changed = true;
                return output(inv, Collections.<String, Object>singletonMap("revision", config.revision()));
            } catch (RuntimeException e) {
                // 첫 스냅샷 저장 실패: 관리자 파일과 이번에 쓴 복구 코드 파일을 되돌려 다시 init할 수 있게 한다.
                if (admin.abandonInitialization() && recoveryOutput != null) {
                    try {
                        Files.deleteIfExists(recoveryOutput);
                    } catch (java.io.IOException | RuntimeException ignored) {
                        // 남은 복구 코드 파일은 더 이상 유효하지 않다(관리자 상태 없음).
                    }
                }
                throw e;
            }
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static ExitCode password(Invocation inv) {
        DataCommands.noArgs(inv);
        confirm(inv);
        Path recoveryOutput = recoveryOutput(inv);
        Home home = AdminGate.home(inv);
        char[] next = AdminGate.newPassword(inv, AdminGate.NEW_PASS_FILE.name);
        try {
            Audit audit = new Audit(home);
            audit.append("admin.password", -1, "APPLY", Collections.<String>emptyList());
            new Admin(home).changePassword(inv.adminSession(), next, c -> publishRecovery(inv, recoveryOutput, c));
            audit.append("admin.password", -1, "OK", Collections.<String>emptyList());
            inv.changed = true;
            return output(inv, Collections.<String, Object>singletonMap("changed", true));
        } finally {
            Arrays.fill(next, '\0');
        }
    }

    private static ExitCode recover(Invocation inv) {
        DataCommands.noArgs(inv);
        confirm(inv);
        Path recoveryOutput = recoveryOutput(inv);
        Home home = AdminGate.home(inv);
        String file = inv.option(AdminGate.RECOVERY_FILE.name);
        char[] code = file == null ? AdminGate.prompt(inv, "admin.prompt.recovery") : AdminGate.readFile(file);
        char[] next = null;
        try {
            next = AdminGate.newPassword(inv, AdminGate.NEW_PASS_FILE.name);
            Audit audit = new Audit(home);
            audit.append("admin.recover", -1, "APPLY", Collections.<String>emptyList());
            new Admin(home).recover(code, next, c -> publishRecovery(inv, recoveryOutput, c));
            audit.append("admin.recover", -1, "OK", Collections.<String>emptyList());
            inv.changed = true;
            return output(inv, Collections.<String, Object>singletonMap("changed", true));
        } finally {
            Arrays.fill(code, '\0');
            if (next != null) {
                Arrays.fill(next, '\0');
            }
        }
    }

    /** 무인 변경에서는 확인 옵션과 별도의 복구 코드 출력 경로를 명시한다. */
    static void confirm(Invocation inv) {
        if (inv.option(AdminGate.YES.name) != null) {
            return;
        }
        Console console = inv.json ? null : CliOutput.terminal();
        String response = console == null ? null : console.readLine("%s", inv.msg.get("admin.confirm"));
        if (!"y".equalsIgnoreCase(response)) {
            throw CliException.usage(console == null || inv.json ? "err.confirmRequired" : "err.cancelled");
        }
    }

    private static Path recoveryOutput(Invocation inv) {
        String output = inv.option(RECOVERY_OUTPUT.name);
        if (output == null) {
            if (CliOutput.terminal() == null || inv.json) {
                throw CliException.usage("err.recoveryOutputRequired");
            }
            return null;
        }
        Path path = Paths.get(output).toAbsolutePath().normalize();
        if (!Files.notExists(path, LinkOption.NOFOLLOW_LINKS) || !Files.isDirectory(path.getParent())) {
            throw CliException.usage("err.recoveryOutput");
        }
        return path;
    }

    private static void publishRecovery(Invocation inv, Path path, String code) {
        if (path != null) {
            byte[] bytes = (code + "\n").getBytes(StandardCharsets.US_ASCII);
            try {
                Home.writeNew(path, bytes);
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        } else {
            // 비밀은 일반 결과 스트림이나 JSON 봉투에 넣지 않는다.
            Console console = CliOutput.terminal();
            console.writer().println(inv.msg.get("admin.recoveryCode", code));
            console.writer().flush();
        }
    }

    private static ExitCode defaults(Invocation inv) {
        DataCommands.noArgs(inv);
        return document(inv, "yaml", JpkConfig.defaultYaml(JpkConfig.Scope.CLI,
                Locale.forLanguageTag(inv.msg.lang())));
    }

    private static ExitCode apiDefaults(Invocation inv) {
        DataCommands.noArgs(inv);
        return document(inv, "yaml", JpkConfig.defaultYaml(Locale.forLanguageTag(inv.msg.lang())));
    }

    private static ExitCode schema(Invocation inv) {
        DataCommands.noArgs(inv);
        return document(inv, "schema", JpkConfig.jsonSchema());
    }

    /** YAML·스키마 문서 출력: -o 파일(UTF-8, 기존 파일은 --force일 때만 교체) 또는 표준 출력 */
    static ExitCode document(Invocation inv, String kind, String value) {
        if (inv.option("output") != null) {
            Path target = Paths.get(inv.option("output"));
            OutputPaths.write(inv, target, value.getBytes(StandardCharsets.UTF_8), inv.options.containsKey("force"));
            return output(inv, Collections.<String, Object>singletonMap("written", true));
        }
        if (inv.json) {
            return output(inv, Collections.<String, Object>singletonMap(kind, value));
        }
        inv.out.print(value);
        return ExitCode.OK;
    }

    private static ExitCode validate(Invocation inv) {
        DataCommands.noArgs(inv);
        // 초기화·인증 없이 쓰는 파일 자체 검증: CLI 내장 기본값 위에서만 확인한다. 운영 설정과 합친 결과는 config diff로 본다.
        JpkConfig config = JpkConfig.defaults(JpkConfig.Scope.CLI).withFiles(file(inv));
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("revision", config.revision());
        data.put("base", "cli-default");
        return output(inv, data);
    }

    private static ExitCode describe(Invocation inv) {
        return output(inv, describe(inv, setting(inv, 1)));
    }

    private static ExitCode search(Invocation inv) {
        if (inv.args.size() != 1) {
            throw CliException.usage("err.configArgs");
        }
        List<Object> fields = new ArrayList<Object>();
        for (ConfigSchema.Field field : ConfigSchema.search(inv.args.get(0))) {
            fields.add(describe(inv, field));
        }
        return output(inv, Collections.<String, Object>singletonMap("fields", fields));
    }

    private static Map<String, Object> describe(Invocation inv, ConfigSchema.Field field) {
        Map<String, Object> metadata = new LinkedHashMap<String, Object>();
        metadata.put("path", field.path());
        metadata.put("kind", field.kind());
        metadata.put("description", field.description(Locale.forLanguageTag(inv.msg.lang())));
        metadata.put("default", field.defaultValue());
        metadata.put("allowed", field.allowed());
        metadata.put("example", field.example());
        // 같은 객체의 인접 설정을 스키마에서 찾는다. 현재 설정값은 조회하지 않는다.
        String path=field.path();
        int split=path.lastIndexOf('.');
        String parent=path.substring(0,split+1);
        java.util.List<String> related=new java.util.ArrayList<>();
        for(ConfigSchema.Field other:ConfigSchema.all()){
            String key=other.path();
            if(!key.equals(path)&&key.startsWith(parent)&&key.lastIndexOf('.')==split) related.add(key);
        }
        metadata.put("related",related);
        metadata.put("applyMode",ConfigSchema.operationsOnly(path.split("[.]")[0])?"OPERATIONS_ONLY":"API_OR_OPERATIONS");
        return metadata;
    }

    private static ExitCode show(Invocation inv) {
        DataCommands.noArgs(inv);
        return document(inv, "yaml", inv.snapshot().config.toYaml());
    }

    private static ExitCode effective(Invocation inv) {
        DataCommands.noArgs(inv);
        ConfigStore.Loaded snapshot = inv.snapshot();
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("revision", snapshot.revision);
        data.put("state", snapshot.state);
        data.put("configuration", snapshot.config.tree());
        Map<String, Object> origins = new LinkedHashMap<String, Object>();
        for (ConfigSchema.Field field : ConfigSchema.all()) {
            origins.put(field.path(), snapshot.config.origin(field.path()));
        }
        data.put("origins", origins);
        return output(inv, data);
    }

    private static ExitCode get(Invocation inv) {
        String path = target(inv, 1);
        JpkConfig config = inv.snapshot().config;
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("path", path);
        Object value = config.value(path);
        data.put("value", value);
        data.put("source", config.origin(path));
        data.put("specified", !config.origin(path).equals("default"));
        if (value == null && "detection.mode".equals(path)) {
            io.javaprivacykit.policy.DetectionMode presetMode = config.policy().preferredMode();
            data.put("effectiveValue", presetMode == null ? "BALANCED" : presetMode.name());
        } else if (value == null && (path.startsWith("policy.formats.") || path.startsWith("policy.actions."))) {
            PrivacyType type = DataCommands.type(path.substring(path.lastIndexOf('.') + 1));
            data.put("effectiveValue", path.startsWith("policy.formats.")
                    ? config.policy().effectiveFormat(type) : config.policy().effectiveAction(type, null).name());
        }
        if (value instanceof Map && !((Map<?, ?>) value).isEmpty()) {
            // 유형별 매핑 전체 조회: 키마다 출처가 다를 수 있으므로 키별 출처를 함께 보여 준다.
            Map<String, Object> sources = new LinkedHashMap<String, Object>();
            for (Object key : ((Map<?, ?>) value).keySet()) {
                sources.put(String.valueOf(key), config.origin(path + "." + key));
            }
            data.put("sources", sources);
        }
        data.put("revision", config.revision());
        return output(inv, data);
    }

    private static ExitCode minimal(Invocation inv) {
        DataCommands.noArgs(inv);
        return document(inv, "yaml", inv.snapshot().config.toMinimalYaml());
    }

    private static ExitCode diff(Invocation inv) {
        DataCommands.noArgs(inv);
        JpkConfig current = inv.snapshot().config;
        JpkConfig candidate=fromFile(inv);
        List<String> paths=candidate.changedPaths(current);
        preview(inv,candidate,paths);
        return output(inv, Collections.<String,Object>singletonMap("paths",paths));
    }

    private static ExitCode apply(Invocation inv) {
        DataCommands.noArgs(inv);
        return save(inv, fromFile(inv), "config.apply");
    }

    private static ExitCode reset(Invocation inv) {
        DataCommands.noArgs(inv);
        return save(inv, JpkConfig.defaults(JpkConfig.Scope.CLI), "config.reset");
    }

    private static ExitCode set(Invocation inv) {
        ConfigSchema.Field field = setting(inv, 2);
        String value = inv.args.get(1);
        if (value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
            throw CliException.usage("err.configArgs");
        }
        try {
            // 스키마가 정한 YAML 타입으로 값을 해석한다. 변경 경로는 아래에서 별도로 조립한다.
            Object parsed = ((Map<?, ?>) Yaml.parse("value: " + value + "\n").root()).get("value");
            return update(inv, target(inv, field), parsed, "config.set");
        } catch (Yaml.YamlError e) {
            throw CliException.usage("err.configArgs");
        }
    }

    private static ExitCode unset(Invocation inv) {
        // 지정한 항목만 내장값으로 되돌린다. 유형별 매핑은 해당 유형 키만 해제하고 다른 유형은 유지한다(U04).
        return update(inv, target(inv, 1), null, "config.unset");
    }

    private static ConfigSchema.Field setting(Invocation inv, int operands) {
        if (inv.args.size() != operands) {
            throw CliException.usage("err.configArgs");
        }
        ConfigSchema.Field field = ConfigSchema.find(inv.args.get(0));
        if (field == null || field.path().isEmpty()) {
            throw CliException.usage("err.settingUnknown", JpkCli.safe(inv.args.get(0)));
        }
        return field;
    }

    /** 조회·변경 대상의 실제 경로(get/unset). 유형별 매핑은 부모가 아니라 유형 키까지 포함한 리프다(U02~U04). */
    private static String target(Invocation inv, int operands) {
        return target(inv, setting(inv, operands));
    }

    private static String target(Invocation inv, ConfigSchema.Field field) {
        String requested = inv.args.get(0).trim();
        if (requested.equals(field.path())) {
            return field.path(); // 일반 항목 또는 명시적으로 부모 매핑 전체를 지정한 경우
        }
        // ConfigSchema.find는 ACTION_MAP·FORMAT_MAP의 하위 경로에 부모 필드를 돌려준다. 키는 유형 ID여야 한다.
        String key = requested.substring(field.path().length() + 1).toUpperCase(Locale.ROOT);
        if (!knownType(inv.snapshot().config, key)) {
            throw CliException.usage("err.settingUnknown", JpkCli.safe(requested));
        }
        return field.path() + "." + key;
    }

    /** 내장 유형이거나 현재 설정의 패턴·강제 규칙·사전·레이아웃이 쓰는 사용자 유형인지 */
    private static boolean knownType(JpkConfig config, String id) {
        if (!id.matches("[A-Z][A-Z0-9_]{1,63}")) {
            return false;
        }
        if (PrivacyType.builtIns().containsKey(id)) {
            return true;
        }
        Map<String, Object> tree = config.tree();
        for (String section : Arrays.asList("patterns", "rules", "dictionaries", "layouts")) {
            Object entries = tree.get(section);
            if (!(entries instanceof List)) {
                continue;
            }
            for (Object entry : (List<?>) entries) {
                if (!(entry instanceof Map)) {
                    continue;
                }
                Map<?, ?> m = (Map<?, ?>) entry;
                if (id.equals(m.get("type"))) {
                    return true;
                }
                if (m.get("fields") instanceof List) {
                    for (Object field : (List<?>) m.get("fields")) {
                        if (field instanceof Map && id.equals(((Map<?, ?>) field).get("type"))) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    private static ExitCode update(Invocation inv, String path, Object value, String action) {
        if ("schemaVersion".equals(path) || "revision".equals(path)) {
            throw CliException.usage("err.configArgs");
        }
        String[] parts = path.split("\\.");
        Object tree = value;
        for (int i = parts.length - 1; i >= 0; i--) {
            tree = Collections.<String, Object>singletonMap(parts[i], tree);
        }
        return save(inv, inv.snapshot().config.override(Yaml.write(tree)), action);
    }

    static ExitCode save(Invocation inv, JpkConfig candidate, String action) {
        long revision = commit(inv, candidate, action);
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("revision", revision);
        if (!inv.changed) {
            data.put("changed", false);
        }
        return output(inv, data);
    }

    /**
     * 후보 설정을 인증·확인·revision CAS·서명 경로로 저장하고 결과 revision을 돌려준다(출력 없음). 저장할 변경이 없으면
     * (같은 값 재설정, 빈 YAML 적용 등) revision·서명·백업을 건드리지 않고 현재 revision을 돌려준다.
     */
    static long commit(Invocation inv, JpkConfig candidate, String action) {
        ConfigStore.Loaded snapshot = inv.snapshot();
        if (candidate.declaredTree().equals(snapshot.config.declaredTree())
                && candidate.tree().equals(snapshot.config.tree())) {
            return snapshot.revision;
        }
        // 확인 화면과 CAS 저장에 같은 스냅샷의 변경 경로만 전달한다. 설정 원문은 출력하지 않는다.
        java.util.List<String> paths = candidate.changedPaths(snapshot.config);
        preview(inv,candidate,paths);
        confirm(inv);
        JpkConfig saved = inv.store().save(inv.adminSession(), candidate, snapshot.revision, action,
                paths);
        inv.changed = true;
        return saved.revision();
    }

    /** diff·이관·승인 경로가 같은 후보와 변경 전 revision을 사용한다. 샘플과 패턴은 응답에 넣지 않는다. */
    static void preview(Invocation inv,JpkConfig candidate,List<String> paths){
        JpkConfig current=inv.snapshot().config;
        boolean interactive=inv.option(AdminGate.YES.name)==null&&CliOutput.terminal()!=null;
        if(!inv.json&&interactive)CliOutput.wrapped(inv.out,CliOutput.columns(),"revision "+current.revision()+" → "+String.join(", ",paths));
        Map<String,Map<?,?>> before=ruleRows(current),after=ruleRows(candidate);
        Set<String> changed=new LinkedHashSet<>(after.keySet());
        changed.addAll(before.keySet());
        changed.removeIf(id->java.util.Objects.equals(before.get(id),after.get(id)));
        if(changed.isEmpty())return;
        Map<String,Object> preview=new LinkedHashMap<>();
        preview.put("baseRevision",current.revision());
        preview.put("paths",paths);
        preview.put("rules",new ArrayList<>(changed));
        List<Map<String,String>> warnings=new ArrayList<>();
        preview.put("warnings",warnings);
        inv.rulePreview=preview;
        after.values().removeIf(row->Boolean.FALSE.equals(row.get("enabled"))||
                row.get("expires")!=null&&java.time.LocalDate.parse(row.get("expires").toString()).isBefore(java.time.LocalDate.now()));
        // 쌍과 표본 수에 상한을 둔다. 한도 밖의 교집합은 없음으로 단정하지 않는다.
        if(after.size()>1&&!Collections.disjoint(after.keySet(),changed)){
            Set<String> witnessed=sampleOverlaps(inv,candidate,after);
            outer:for(String left:changed){
                if(!after.containsKey(left))continue;
                for(String right:after.keySet()){
                    if(left.equals(right)||changed.contains(right)&&left.compareTo(right)>0)continue;
                    if(warnings.size()>=128){preview.put("truncated",true);break outer;}
                    String kind=sameSearch(left,right,after)?"CONFIRMED":
                            witnessed.contains(pair(left,right))?"SAMPLE_OVERLAP":"POTENTIAL";
                    Map<String,String> warning=new LinkedHashMap<>();
                    warning.put("kind",kind);
                    warning.put("left",left);
                    warning.put("right",right);
                    warnings.add(warning);
                }
            }
        }
        if(!inv.json){
            java.io.PrintStream stream=interactive?inv.out:inv.err;
            if(!interactive)stream.println("revision "+current.revision()+" → "+String.join(", ",paths));
            stream.println("rules: "+String.join(", ",changed));
            for(Map<String,String> item:warnings)
                stream.println(inv.msg.get("warn.ruleOverlap",item.get("kind")+" "+item.get("left")+" / "+item.get("right")));
            if(preview.containsKey("truncated"))stream.println(inv.msg.get("warn.ruleOverlap","POTENTIAL …"));
        }
    }

    /** 캡처 그룹과 강제 규칙 그룹은 서로 다른 이름 공간이다. 그룹 스위치를 개별 설정에 합성한다. */
    private static Map<String,Map<?,?>> ruleRows(JpkConfig config){
        Map<String,Map<?,?>> result=new LinkedHashMap<>();
        List<?> disabled=(List<?>)config.value("policy.disableRuleGroups");
        for(String section:new String[]{"rules","patterns"}){
            boolean forced=section.equals("rules");
            boolean inactive=Boolean.FALSE.equals(config.value("detection.enabled"))
                    ||Boolean.FALSE.equals(config.value(forced?"detection.forced":"detection.automatic"));
            for(Object item:(List<?>)config.value(section)){
                Map<?,?> row=(Map<?,?>)item;
                if(inactive||forced&&disabled.contains(row.get("group"))){
                    Map<Object,Object> copy=new LinkedHashMap<>(row);
                    copy.put("enabled",false);
                    row=copy;
                }
                result.put((forced?"FORCE:":"USER:")+row.get("id"),row);
            }
        }
        return result;
    }

    private static boolean sameSearch(String left,String right,Map<String,Map<?,?>> rows){
        if(left.startsWith("USER:")!=right.startsWith("USER:"))return false;
        Map<?,?> a=rows.get(left),b=rows.get(right);
        for(String key:new String[]{"pattern","anchor","steps","caseInsensitive","scope","unit","charset","targetGroup",
                "match","maxMatches","validator","context","contextRequired","negative","excludePatterns","score"})
            if(!java.util.Objects.equals(a.get(key),b.get(key)))return false;
        return !left.startsWith("USER:")||java.util.Objects.equals(a.get("group"),b.get("group"));
    }

    private static String pair(String a,String b){return a.compareTo(b)<0?a+"/"+b:b+"/"+a;}

    /** 실제 보호 결과의 반열린 구간만 대조한다. 확인할 수 없는 조합은 잠재 충돌로 남긴다. */
    private static Set<String> sampleOverlaps(Invocation inv,JpkConfig candidate,Map<String,Map<?,?>> rows){
        Set<String> samples=new LinkedHashSet<>(),pairs=new LinkedHashSet<>();
        for(Map<?,?> row:rows.values()){
            if(row.get("tests") instanceof List)for(Object test:(List<?>)row.get("tests")){
                Object input=((Map<?,?>)test).get("input");
                if(input instanceof String&&((String)input).length()<=1024)samples.add((String)input);
                if(samples.size()>=16)break;
            }
            if(samples.size()>=16)break;
        }
        // 별도 생성기 없이 기존 안전 정규식 VM에서 고정 경계 표본을 만든다.
        java.util.Random random=new java.util.Random(105);
        io.javaprivacykit.internal.text.WorkLimit budget=new io.javaprivacykit.internal.text.WorkLimit(65536);
        int tried=0;
        for(Map<?,?> row:rows.values()){
            if(samples.size()>=16||tried>=16)break;
            if(row.get("pattern")==null)continue;
            tried++;
            String sample=io.javaprivacykit.internal.text.RulePattern.compile(row.get("pattern").toString(),
                    Boolean.TRUE.equals(row.get("caseInsensitive"))).syntheticCandidate(random,256,true,false,budget);
            String anchor=row.get("anchor")==null?"":row.get("anchor").toString();
            if(sample!=null&&anchor.length()<=768)samples.add(anchor+sample);
        }
        if(samples.isEmpty())return pairs;
        try(PrivacyKit kit=inv.store().builder(candidate).build()){
            for(String sample:samples){
                List<io.javaprivacykit.detection.Finding> hits=new ArrayList<>();
                for(io.javaprivacykit.ProtectionResult.Item item:kit.protect(sample).items()){
                    io.javaprivacykit.detection.Finding hit=item.finding();
                    if(!rows.containsKey(hit.ruleId())||!item.changed())continue;
                    for(io.javaprivacykit.detection.Finding other:hits)
                        if(other.start()<hit.end()&&hit.start()<other.end()&&!hit.ruleId().equals(other.ruleId()))
                            pairs.add(pair(hit.ruleId(),other.ruleId()));
                    hits.add(hit);
                    if(hits.size()>=64)break;
                }
            }
        }
        return pairs;
    }

    /**
     * config diff/apply의 후보: 현재 운영 설정(서명 검증된 스냅샷) 위에 파일에 적은 항목만 병합한다(U01). 파일에 없는
     * 규칙·사전·레이아웃·프로파일·키 설정은 유지되고, 항목 삭제·교체는 ID 항목의 remove/replace 또는 config reset으로만 한다.
     * diff와 apply가 같은 함수로 같은 후보를 만든다.
     */
    private static JpkConfig fromFile(Invocation inv) {
        return inv.snapshot().config.withFiles(file(inv));
    }

    private static Path file(Invocation inv) {
        if (inv.option("file") == null) {
            throw CliException.usage("err.configFileRequired");
        }
        return Paths.get(inv.option("file"));
    }

    private static ExitCode status(Invocation inv) {
        DataCommands.noArgs(inv);
        return output(inv, safeStatus(inv));
    }

    private static ExitCode reload(Invocation inv) {
        DataCommands.noArgs(inv);
        Home home = AdminGate.home(inv);
        Set<Object> remaining = new LinkedHashSet<Object>();
        Set<String> restartRequired = new LinkedHashSet<String>();
        AgentStatus.Listing listing = AgentStatus.list(home);
        for (Map<String, Object> agent : listing.agents) {
            if ("RECENT".equals(agent.get("heartbeat"))) {
                remaining.add(agent.get("instance"));
            }
        }
        long revision = inv.snapshot().revision;
        String request = inv.store().requestReload(inv.adminSession(), revision);
        int instances = remaining.size();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(4);
        while (!remaining.isEmpty() && System.nanoTime() < deadline) {
            for (Map<String, Object> agent : AgentStatus.read(home)) {
                if (request.equals(agent.get("reloadRequest")) && Long.valueOf(revision).equals(agent.get("activeRevision"))
                        && "OK".equals(agent.get("configState")) && remaining.remove(agent.get("instance"))) {
                    Object restart = agent.get("restartRequired");
                    if (restart instanceof List) {
                        for (Object key : (List<?>) restart) {
                            restartRequired.add((String) key);
                        }
                    }
                }
            }
            if (!remaining.isEmpty()) {
                try {
                    Thread.sleep(100);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("revision", revision);
        data.put("activeInstances", instances);
        data.put("acknowledged", instances - remaining.size());
        // 읽지 못한 상태 파일의 인스턴스는 적용을 확인할 수 없으므로 APPLIED로 보고하지 않는다(M71).
        boolean unverified = !listing.complete();
        data.put("state", instances == 0 && !unverified ? "NO_ACTIVE_INSTANCE" : !remaining.isEmpty() || unverified ? "PENDING"
                : restartRequired.isEmpty() ? "APPLIED" : "RESTART_REQUIRED");
        if (!restartRequired.isEmpty()) {
            data.put("restartRequired", restartRequired);
        }
        putAgentCompleteness(data, listing);
        ExitCode exit = remaining.isEmpty() && restartRequired.isEmpty() && !unverified ? ExitCode.OK : ExitCode.PROCESSING;
        if (inv.json) {
            Commands.ok(inv, inv.command.name, data, exit);
        } else {
            output(inv, data);
        }
        return exit;
    }

    private static ExitCode detectionStatus(Invocation inv) {
        DataCommands.noArgs(inv);
        JpkConfig config = inv.snapshot().config;
        try (PrivacyKit kit = inv.store().builder(config).build()) {
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            boolean enabled = Boolean.TRUE.equals(config.value("detection.enabled"));
            data.put("enabled", enabled);
            data.put("automatic", config.value("detection.automatic"));
            data.put("forced", config.value("detection.forced"));
            data.put("effectiveAutomatic", enabled && Boolean.TRUE.equals(config.value("detection.automatic")));
            data.put("effectiveForced", !kit.rules().isEmpty()
                    && kit.rules().values().stream().anyMatch(rule -> rule.enabled()));
            data.put("mandatory", true);
            data.put("mode", kit.mode());
            List<String> types = new ArrayList<String>();
            for (PrivacyType type : kit.enabledTypes()) {
                types.add(type.id());
            }
            Collections.sort(types);
            data.put("enabledTypes", types);
            data.put("revision", config.revision());
            return output(inv, data);
        }
    }

    private static ExitCode toggle(Invocation inv, boolean enable) {
        if (inv.args.size() == 1) {
            String target = inv.args.get(0);
            switch (target) {
                case "all": return update(inv, "detection.enabled", enable, "detection.toggle");
                case "automatic": return update(inv, "detection.automatic", enable, "detection.toggle");
                case "forced": return update(inv, "detection.forced", enable, "detection.toggle");
                default: throw CliException.usage("err.detectionScope");
            }
        }
        if (inv.args.size() != 2) {
            throw CliException.usage("err.detectionScope");
        }
        List<TypeInfo> targets;
        if ("type".equals(inv.args.get(0))) {
            targets = Collections.singletonList(TypeCatalog.builtIn().get(DataCommands.type(inv.args.get(1))));
        } else if ("group".equals(inv.args.get(0))) {
            try {
                TypeGroup group = TypeGroup.valueOf(inv.args.get(1).toUpperCase(Locale.ROOT));
                targets = TypeCatalog.builtIn().byGroup(group);
            } catch (IllegalArgumentException e) {
                throw CliException.usage("err.detectionScope");
            }
        } else if ("country".equals(inv.args.get(0))) {
            // DET-07 국가별 제어: 카탈로그 컬럼(TYPE-04 고정)을 늘리지 않고 ID 국가 접미사·영문명 국가 표기에서 소속을 도출한다.
            targets = countryTypes(inv.args.get(1));
            if (targets.isEmpty()) {
                throw CliException.usage("err.detectionCountry", inv.args.get(1));
            }
        } else {
            throw CliException.usage("err.detectionScope");
        }
        JpkConfig base = inv.snapshot().config;
        Set<Object> on = new LinkedHashSet<Object>((List<?>) base.value("detection.enable"));
        Set<Object> off = new LinkedHashSet<Object>((List<?>) base.value("detection.disable"));
        for (TypeInfo target : targets) {
            if (!enable && target.mandatory()) {
                if ("type".equals(inv.args.get(0))) {
                    throw CliException.usage("err.mandatoryType");
                }
                continue;
            }
            String id = target.type().id();
            (enable ? off : on).remove(id);
            (enable ? on : off).add(id);
        }
        Map<String, Object> patch = new LinkedHashMap<String, Object>();
        patch.put("enable", new ArrayList<Object>(on));
        patch.put("disable", new ArrayList<Object>(off));
        JpkConfig candidate = base.override(Yaml.write(Collections.<String, Object>singletonMap("detection", patch)));
        return save(inv, candidate, "detection.toggle");
    }

    /**
     * 국가 코드에 속한 내장 유형(DET-07). 소속은 카탈로그 정본의 ID 국가 접미사(예: {@code RRN_KR})나 영문명 국가 표기
     * (예: {@code Road-name address (KR)})로만 정하며 별도 국가 목록을 코드에 중복 저장하지 않는다. 코드는 두 자리 영문만 허용한다.
     */
    static List<TypeInfo> countryTypes(String code) {
        String c = code == null ? "" : code.trim().toUpperCase(Locale.ROOT);
        List<TypeInfo> out = new ArrayList<TypeInfo>();
        // 두 자리 영문이 아닌 값은 접미사 오인(예: 빈 문자열이 모든 ID와 일치)을 막기 위해 빈 목록으로 거부한다.
        if (c.length() != 2 || c.charAt(0) < 'A' || c.charAt(0) > 'Z' || c.charAt(1) < 'A' || c.charAt(1) > 'Z') {
            return out;
        }
        for (TypeInfo info : TypeCatalog.builtIn().all()) {
            if (info.type().id().endsWith("_" + c) || info.nameEn().contains("(" + c + ")")) {
                out.add(info);
            }
        }
        return out;
    }

    /**
     * 운영 통계 보고(M23, OPS-04/102): 관리 홈에 연결된 Agent 인스턴스들의 유형·규칙·정책 revision·오류별 집계를 합산한다.
     * 값·원문·고객 식별값은 없다. 인스턴스별 표본 간격이 다르면 합계는 표본 건수의 합이며 인스턴스 목록에 간격을 함께 보인다.
     */
    private static ExitCode report(Invocation inv) {
        DataCommands.noArgs(inv);
        Home home = inv.home();
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        List<Object> instances = new ArrayList<Object>();
        Map<String, Map<String, Long>> totals = new LinkedHashMap<String, Map<String, Long>>();
        for (String group : Arrays.asList("types", "rules", "policies", "errors")) {
            totals.put(group, new java.util.TreeMap<String, Long>());
        }
        AgentStatus.Listing listing = null;
        if (home != null) {
            listing = AgentStatus.list(home);
            for (Map<String, Object> agent : listing.agents) {
                Object st = agent.get("statistics");
                Map<String, Object> row = new LinkedHashMap<String, Object>();
                row.put("instance", agent.get("instance"));
                row.put("heartbeat", agent.get("heartbeat"));
                row.put("statistics", st instanceof Map ? "ENABLED" : "DISABLED_OR_UNAVAILABLE");
                if (st instanceof Map) {
                    row.put("sampling", ((Map<?, ?>) st).get("sampling"));
                    for (String group : totals.keySet()) {
                        Object counts = ((Map<?, ?>) st).get(group);
                        if (counts instanceof Map) {
                            for (Map.Entry<?, ?> e : ((Map<?, ?>) counts).entrySet()) {
                                totals.get(group).merge(String.valueOf(e.getKey()), (Long) e.getValue(), Long::sum);
                            }
                        }
                    }
                }
                instances.add(row);
            }
        }
        data.put("instances", instances);
        data.putAll(totals);
        if (listing != null) {
            putAgentCompleteness(data, listing); // 합계에서 빠진 인스턴스가 있으면 명시한다(M71).
        }
        return output(inv, data);
    }

    /**
     * Agent 상태 조회가 불완전하면 원인을 출력에 남긴다(M71). 상한을 넘은 상태 파일 수(agentsOmitted)와
     * 상태 디렉터리 읽기 실패(agentStatus=UNREADABLE)를 표시하며, 완전한 조회는 기존 출력 형태를 유지한다.
     */
    static void putAgentCompleteness(Map<String, Object> data, AgentStatus.Listing listing) {
        if (listing.complete()) {
            return;
        }
        data.put("agentStatus", listing.failed ? "UNREADABLE" : "PARTIAL");
        if (listing.omitted > 0) {
            data.put("agentsOmitted", listing.omitted);
        }
    }

    private static ExitCode doctor(Invocation inv) {
        DataCommands.noArgs(inv);
        Map<String, Object> state = safeStatus(inv);
        state.put("java", System.getProperty("java.version"));
        state.put("product", Version.current().product());
        state.put("charsets", Arrays.asList("UTF-8", charsetState("MS949"), charsetState("EUC-KR")));
        // 통합 진단(EXT-01, CO-06): 문자셋·암호 기능 가용성, 실제 로딩된 API 위치(파일 이름만), 홈 권한, 해결 방법 코드.
        state.put("defaultCharset", java.nio.charset.Charset.defaultCharset().name());
        Map<String, Object> crypto = new LinkedHashMap<String, Object>();
        crypto.put("AES_GCM", cryptoState(() -> javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")));
        crypto.put("HMAC_SHA256", cryptoState(() -> javax.crypto.Mac.getInstance("HmacSHA256")));
        crypto.put("SHA_256", cryptoState(() -> java.security.MessageDigest.getInstance("SHA-256")));
        state.put("crypto", crypto);
        state.put("apiLocation", apiLocation());
        // CLI 자신의 클래스/리소스 로딩 경계(M32, CO-06): 같은 JAR이면 SAME_SOURCE, 판정 불가면 UNKNOWN.
        state.put("resourceDelegation", io.javaprivacykit.internal.resource.OwnResources.boundary(Version.class,
                "/io/javaprivacykit/version.properties").name());
        List<String> advice = new ArrayList<String>();
        // 설정 상태 실패는 해결 방법 없이 두지 않는다(M32). 초기화 전 홈과 저장 설정 손상을 구분해 안내한다.
        Home diagnosed = inv.home();
        if (diagnosed != null && !diagnosed.initialized()) {
            advice.add("HOME_NOT_INITIALIZED: run init to create the administrator and the managed configuration,"
                    + " or select an initialized home with --home");
        } else if ("FAILED".equals(state.get("configState"))) {
            advice.add("CONFIG_FAILED: " + state.get("errorCode") + ": run config validate and restore a verified backup"
                    + " with config restore if the stored configuration is damaged");
        }
        if (crypto.containsValue("UNAVAILABLE")) {
            advice.add("CRYPTO_UNAVAILABLE: use a JDK with standard AES-GCM, HmacSHA256 and SHA-256 providers");
        }
        Home home = inv.home();
        if (home != null && home.initialized()) {
            // 설정 권한: 홈과 상태 디렉터리가 소유자 전용인지(권한은 바꾸지 않음)
            boolean owner = home.ownerOnly();
            state.put("homePermissions", owner ? "OWNER_ONLY" : "NOT_PRIVATE");
            if (!owner) {
                advice.add("HOME_PERMISSIONS: restrict the management home to the owner account");
            }
            Audit.Check audit = new Audit(home).verify();
            state.put("audit", audit.ok ? "OK" : "FAILED");
            if (!audit.ok) {
                advice.add("AUDIT_FAILED: keep the home read-only, compare with backups and investigate the audit change");
            }
            try (PrivacyKit kit = inv.store().builder(inv.snapshot().config).build()) {
                // 진단에만 쓰는 합성 값으로 현재 CLI 보호 경로를 확인한다. 원문이 남지 않고 검사가 완전(COMPLETE)할 때만 PROTECTED다.
                // 입력 한도·작업량 초과 등으로 안전 대체된 결과는 원문이 없더라도 정상 보호가 아니다(FQA-45).
                String sample = "Jpk-Diagnostic-Canary!";
                ProtectionResult r = kit.protect("password=" + sample);
                String canary = r.text().contains(sample) ? "FAILED" : r.completeness() == Completeness.COMPLETE ? "PROTECTED" : "PARTIAL";
                state.put("protectionCanary", canary);
                state.put("protectionCompleteness", r.completeness().name());
                if (!"PROTECTED".equals(canary)) {
                    advice.add("PROTECTION_INCOMPLETE: check detection limits (maxInputChars, work budget) and policy with simulate");
                }
            } catch (PrivacyKitException e) {
                state.put("protectionCanary", "FAILED");
                state.put("protectionError", e.code());
                advice.add("PROTECTION_FAILED: run config validate and fix the reported setting");
            }
        }
        // Agent 상태 조회 불완전(M71): 생략·읽기 실패를 해결 방법과 함께 알린다.
        if ("UNREADABLE".equals(state.get("agentStatus"))) {
            advice.add("AGENT_STATUS_UNREADABLE: check the permissions of the JPK home state directory");
        } else if (state.get("agentsOmitted") != null) {
            advice.add("AGENT_STATUS_INCOMPLETE: " + state.get("agentsOmitted")
                    + " agent state files were not read; remove old state files of stopped instances");
        }
        // Agent 상태 해석: 종료·오래된 상태, 제품 버전 차이(서버 Agent와 CLI 버전 정렬 필요)
        Object agents = state.get("agents");
        if (agents instanceof List) {
            for (Object a : (List<?>) agents) {
                if (!(a instanceof Map)) {
                    continue;
                }
                Map<?, ?> agent = (Map<?, ?>) a;
                Object heartbeat = agent.get("heartbeat");
                if ("EXITED".equals(heartbeat) || "STALE".equals(heartbeat)) {
                    advice.add("AGENT_" + heartbeat + ": instance " + agent.get("instance") + " is not running; restart it or remove its old state file");
                }
                if ("SEPARATE_JAR".equals(agent.get("applicationApi"))) {
                    advice.add("AGENT_API_SEPARATE_COPY: instance " + agent.get("instance") + " also loads a separate JPK API JAR; keep the"
                            + " application and -javaagent JPK versions identical or remove the bundled copy");
                }
                if ("MIXED_DELEGATION".equals(agent.get("resourceDelegation"))) {
                    advice.add("AGENT_RESOURCE_DELEGATION_MIXED: instance " + agent.get("instance") + " resolves JPK resources from"
                            + " a different JAR than its classes; use the same class and resource delegation for the JPK JAR");
                }
                if ("MISMATCH".equals(agent.get("versionCompatibility"))) {
                    advice.add("AGENT_API_VERSION_MISMATCH: instance " + agent.get("instance") + " loads JPK API "
                            + agent.get("applicationApiVersion") + "; align it with the -javaagent JPK version");
                }
                Object product = agent.get("product");
                if (product instanceof String && !product.equals(Version.current().product()) && !"UNKNOWN".equals(product)) {
                    advice.add("AGENT_VERSION_MISMATCH: instance " + agent.get("instance") + " runs " + product
                            + "; align the -javaagent JAR and CLI versions");
                }
            }
        }
        state.put("advice", advice);
        return output(inv, state);
    }

    /** 암호 기능 가용성(가능한 생성 여부만 확인, 키·값 사용 없음) */
    private static String cryptoState(java.util.concurrent.Callable<Object> probe) {
        try {
            probe.call();
            return "AVAILABLE";
        } catch (Exception e) {
            return "UNAVAILABLE";
        }
    }

    /** 실제 로딩된 JPK API의 위치(파일 이름만, 디렉터리 경로·사용자 이름 미포함). 확인할 수 없으면 UNKNOWN. */
    private static String apiLocation() {
        try {
            java.security.CodeSource source = PrivacyKit.class.getProtectionDomain().getCodeSource();
            if (source == null || source.getLocation() == null) {
                return "UNKNOWN";
            }
            java.nio.file.Path p = java.nio.file.Paths.get(source.getLocation().toURI()).getFileName();
            return p == null ? "UNKNOWN" : io.javaprivacykit.internal.display.SafeLabels.name(p.toString());
        } catch (Exception e) {
            return "UNKNOWN";
        }
    }

    private static String charsetState(String name) {
        return name + (java.nio.charset.Charset.isSupported(name) ? ":AVAILABLE" : ":UNAVAILABLE");
    }

    private static Map<String, Object> safeStatus(Invocation inv) {
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        Home home = inv.home();
        boolean initialized = home != null && home.initialized();
        data.put("initialized", initialized);
        data.put("homeSource", home == null ? null : home.source());
        if (home != null) {
            AgentStatus.Listing agents = AgentStatus.list(home);
            data.put("agents", agents.agents);
            putAgentCompleteness(data, agents); // 상한 초과·읽기 실패를 조용히 숨기지 않는다(M71).
            try {
                ConfigStore.Loaded loaded = new ConfigStore(home, new Admin(home), new Audit(home)).load();
                data.put("configState", loaded.state);
                data.put("revision", loaded.revision);
            } catch (PrivacyKitException e) {
                data.put("configState", "FAILED");
                data.put("errorCode", e.code());
            }
        } else {
            data.put("configState", "DEFAULT");
        }
        return data;
    }

    static ExitCode output(Invocation inv, Map<String, Object> data) {
        if (inv.json) {
            Commands.ok(inv, inv.command.name, data);
        } else {
            for (Map.Entry<String, Object> entry : data.entrySet()) {
                inv.out.println(entry.getKey() + ": " + Json.write(entry.getValue()));
            }
        }
        return ExitCode.OK;
    }
}
