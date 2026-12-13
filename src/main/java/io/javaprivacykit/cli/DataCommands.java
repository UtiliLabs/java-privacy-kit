package io.javaprivacykit.cli;

import io.javaprivacykit.DetectionResult;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.SimulationResult;
import io.javaprivacykit.ValidationResult;
import io.javaprivacykit.VerifyResult;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.ProtectionState;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.DetectOptions;
import io.javaprivacykit.detection.Finding;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.internal.store.Home;
import io.javaprivacykit.io.FileProtection;
import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.io.StructuredInput;
import io.javaprivacykit.policy.DetectionMode;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.ProtectOptions;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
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

/**
 * 업무 데이터 명령(API-07 동등성): detect·verify·mask·protect·validate·classify·simulate·encrypt. 모든 처리는 공개 API
 * ({@link PrivacyKit})에 위임하고 CLI 전용 탐지·보호 로직을 두지 않는다. 개인정보는 명령행 인자가 아닌 stdin 또는 -f 파일로만
 * 받는다(CLI-03). 결과·진단에 원문을 넣지 않으며(보호된 출력 제외), 데이터 문자셋은 기본 UTF-8(--charset로 지정)이다.
 */
final class DataCommands {

    /** 입력 최대 크기(바이트). 더 큰 데이터는 파일 스캔 명령(Stage 6)으로 처리한다. */
    static final int MAX_INPUT_BYTES = 64 * 1024 * 1024;

    static final OptionSpec FILE = new OptionSpec("file", 'f', true, "opt.file");
    static final OptionSpec OUTPUT = new OptionSpec("output", 'o', true, "opt.output");
    static final OptionSpec FORCE = new OptionSpec("force", (char) 0, false, "opt.force");
    static final OptionSpec CHARSET = new OptionSpec("charset", (char) 0, true, "opt.charset");
    static final OptionSpec PRESET = new OptionSpec("preset", (char) 0, true, "opt.preset");
    static final OptionSpec MODE = new OptionSpec("mode", (char) 0, true, "opt.mode");
    static final OptionSpec ACTION = new OptionSpec("action", (char) 0, true, "opt.action");
    static final OptionSpec TYPE = new OptionSpec("type", 't', true, "opt.type");
    static final OptionSpec FORMAT = new OptionSpec("format", (char) 0, true, "opt.format", "fmt");
    static final OptionSpec INPUT_FORMAT = new OptionSpec("input-format", (char) 0, true, "opt.inputFormat");
    static final OptionSpec EXPLAIN = new OptionSpec("explain", 'e', false, "opt.explain");
    static final OptionSpec DRY_RUN = new OptionSpec("dry-run", 'n', false, "opt.dryRun");
    static final OptionSpec FAIL_OPEN = new OptionSpec("fail-open", (char) 0, false, "opt.failOpen");
    static final OptionSpec KEY_FILE = new OptionSpec("key-file", (char) 0, true, "opt.keyFile");
    static final OptionSpec HMAC_KEY_FILE = new OptionSpec("hmac-key-file", (char) 0, true, "opt.hmacKeyFile");
    static final OptionSpec KEY_ID = new OptionSpec("key-id", (char) 0, true, "opt.keyId");
    static final OptionSpec API = new OptionSpec("api", (char) 0, false, "opt.apiScope");
    static final OptionSpec CONFIG = new OptionSpec("config", (char) 0, true, "opt.apiConfig");
    static final OptionSpec OVERLAY = new OptionSpec("overlay-file", (char) 0, true, "opt.apiOverlay");
    static final OptionSpec PREVIEW_OUTPUT = new OptionSpec("output", 'o', true, "opt.simPreview");
    static final OptionSpec CANDIDATE = new OptionSpec("candidate-file", (char) 0, true, "opt.simCandidate");
    static final OptionSpec BASE_PRESET = new OptionSpec("base-preset", (char) 0, true, "opt.basePreset");
    static final OptionSpec SEED = new OptionSpec("seed", (char) 0, true, "opt.seed");
    static final OptionSpec COUNT = new OptionSpec("count", (char) 0, true, "opt.count");
    static final OptionSpec MAX_LENGTH = new OptionSpec("max-length", (char) 0, true, "opt.maxLength");
    static final OptionSpec KIND = new OptionSpec("kind", (char) 0, true, "opt.kind");
    static final OptionSpec AS = new OptionSpec("as", (char) 0, true, "opt.as");

    private DataCommands() {
    }

    /** 명령 등록(정식 이름·약어는 CLI-04 표) */
    static void register(CommandRegistry r) {
        r.register(spec("detect", "det", "detect", Arrays.asList(FILE, CHARSET, TYPE, MODE, PRESET, EXPLAIN, API, CONFIG, OVERLAY),
                DataCommands::detect));
        r.register(spec("verify", null, "verify", Arrays.asList(FILE, CHARSET, MODE, PRESET, ACTION, API, CONFIG, OVERLAY),
                DataCommands::verify));
        r.register(spec("mask", "m", "mask", Arrays.asList(FILE, OUTPUT, FORCE, CHARSET, TYPE, FORMAT, MODE, PRESET,
                FAIL_OPEN), DataCommands::mask));
        r.register(spec("protect", "prot", "protect", Arrays.asList(FILE, OUTPUT, FORCE, CHARSET, MODE, PRESET, ACTION,
                EXPLAIN, DRY_RUN, FAIL_OPEN, KEY_FILE, HMAC_KEY_FILE, KEY_ID, INPUT_FORMAT, ScanCommand.RECURSIVE,
                ScanCommand.INCLUDE, ScanCommand.EXCLUDE), DataCommands::protect));
        r.register(spec("validate", "val", "validate", Arrays.asList(FILE, CHARSET, TYPE, API, CONFIG, OVERLAY), DataCommands::validate));
        r.register(spec("classify", "cls", "classify", Arrays.asList(TYPE, FILE, CHARSET, API, CONFIG, OVERLAY), DataCommands::classify));
        r.register(spec("simulate", "sim", "simulate", Arrays.asList(FILE, CHARSET, MODE, BASE_PRESET, PRESET, ACTION, API, CONFIG, OVERLAY, CANDIDATE, PREVIEW_OUTPUT),
                DataCommands::simulate));
        r.register(spec("encrypt", "enc", "encrypt", Arrays.asList(FILE, OUTPUT, FORCE, CHARSET, KEY_FILE, KEY_ID),
                DataCommands::encrypt));
        r.register(new CommandSpec("decrypt", Collections.singletonList("dec"), Access.ADMIN,
                Arrays.asList(FILE, OUTPUT, CHARSET, KEY_FILE, KEY_ID, AdminGate.PASS_FILE),
                "cmd.decrypt.summary", "cmd.decrypt.usage", DataCommands::decrypt, true));
        r.register(spec("test", null, "test", Collections.<OptionSpec>emptyList(), null)
                .withSubcommands(Collections.singletonList(ManagedCommands.operation("generate", Access.OPEN, false,
                        DataCommands::test, SEED, COUNT, TYPE, KIND, AS, OUTPUT, FORCE, CHARSET, InfoCommands.PATTERN, InfoCommands.PATTERN_FILE, MAX_LENGTH))));
    }

    private static CommandSpec spec(String name, String alias, String key, List<OptionSpec> opts,
                                    CommandSpec.Handler h) {
        List<String> aliases = alias == null ? new ArrayList<String>() : Arrays.asList(alias);
        return new CommandSpec(name, aliases, Access.OPEN, opts, "cmd." + key + ".summary", "cmd." + key + ".usage",
                h, !"test".equals(name));
    }

    /** Explicit developer scope; never an automatic fallback from a managed configuration. */
    static boolean independent(Invocation inv) {
        return inv.option("api") != null || inv.option("config") != null || inv.option("overlay-file") != null;
    }

    static JpkConfig independentConfig(Invocation inv) {
        if (inv.apiSnapshot != null) { return inv.apiSnapshot; }
        JpkConfig cfg = JpkConfig.defaults();
        if (inv.option("config") != null) { cfg = cfg.withFiles(Paths.get(inv.option("config"))); }
        if (inv.option("overlay-file") != null) { cfg = cfg.withFiles(Paths.get(inv.option("overlay-file"))); }
        inv.apiSnapshot = cfg;
        return cfg;
    }

    private static JpkConfig dataConfig(Invocation inv) {
        return independent(inv) ? independentConfig(inv) : inv.snapshot().config;
    }

    private static void scope(Invocation inv, Map<String, Object> data) {
        if (independent(inv)) { data.put("scope", "api"); }
    }

    private static void scopeLine(Invocation inv) {
        if (independent(inv) && !inv.json) { inv.err.println(inv.msg.get("sim.scope.api")); }
    }

    // ---------------- 명령 ----------------

    /** detect: 탐지 결과(유형·위치·점수·규칙, 원문 없음). 발견 시 종료 코드 1, 검사 불완전 3. */
    static ExitCode detect(Invocation inv) {
        noArgs(inv);
        scopeLine(inv);
        String text = input(inv);
        try (PrivacyKit kit = kit(inv, managedPolicy(inv, PRESET, true))) {
            DetectOptions o = DetectOptions.defaults();
            if (inv.option("type") != null) {
                o = o.only(types(inv.option("type")).toArray(new PrivacyType[0]));
            }
            DetectionResult r = kit.detect(text, o);
            inv.completeness = r.completeness();
            ExitCode exit = r.count() > 0 ? ExitCode.FINDINGS : ExitCode.OK;
            exit = exit.combine(partial(r.completeness()));
            boolean explain = inv.options.containsKey("explain");
            if (inv.json) {
                Map<String, Object> data = new LinkedHashMap<String, Object>();
                scope(inv, data);
                data.put("count", r.count());
                data.put("completeness", r.completeness());
                data.put("inputLength", r.inputLength());
                data.put("findings", findings(r.findings(), explain));
                data.put("diagnostics", r.diagnostics());
                data.put("policyRevision", r.policyRevision());
                Commands.ok(inv, "detect", data, exit);
                return exit;
            }
            for (Finding f : r.findings()) {
                inv.out.println(inv.msg.get("detect.line", f.type().id(), f.start(), f.end(), f.end() - f.start(),
                        f.score(), f.band(), f.ruleId()) + (explain ? "  " + f.evidence() + " " + f.validator() : ""));
            }
            if (!inv.quiet || r.completeness() != Completeness.COMPLETE) {
                inv.err.println(inv.msg.get("detect.summary", r.count(), r.completeness()));
            }
            return exit;
        }
    }

    /** verify: 보호되지 않은 값 검사. 미보호 값이 있으면 종료 코드 1, 검사 불완전 3. */
    static ExitCode verify(Invocation inv) {
        noArgs(inv);
        scopeLine(inv);
        String text = input(inv);
        try (PrivacyKit kit = kit(inv, managedPolicy(inv, PRESET, true))) {
            VerifyResult r = kit.verify(text);
            inv.completeness = r.completeness();
            ExitCode exit = (r.unprotected().isEmpty() ? ExitCode.OK : ExitCode.FINDINGS)
                    .combine(partial(r.completeness()));
            if (inv.json) {
                Map<String, Object> data = new LinkedHashMap<String, Object>();
                scope(inv, data);
                data.put("ok", r.ok());
                data.put("unprotected", findings(r.unprotected(), false));
                data.put("protected", r.protectedCount());
                data.put("completeness", r.completeness());
                // 검사에 쓴 유효 정책 revision(M04): protect 결과의 policyRevision과 대조해 같은 정책 기준인지 확인한다.
                data.put("policyRevision", r.policyRevision());
                Commands.ok(inv, "verify", data, exit);
                return exit;
            }
            for (Finding f : r.unprotected()) {
                inv.out.println(inv.msg.get("verify.line", f.type().id(), f.start(), f.end(), f.state()));
            }
            if (!inv.quiet || r.completeness() != Completeness.COMPLETE) {
                inv.err.println(inv.msg.get("verify.summary", r.unprotected().size(), r.protectedCount(),
                        r.completeness()));
            }
            return exit;
        }
    }

    /**
     * mask: -t가 없으면 텍스트 전체를 마스킹(비가역 마스킹 전용, UX-01), -t가 있으면 줄마다 typed 마스킹(--format).
     */
    static ExitCode mask(Invocation inv) {
        noArgs(inv);
        String text = input(inv);
        try (PrivacyKit kit = kit(inv, managedPolicy(inv, PRESET, true))) {
            String type = inv.option("type");
            if (type != null) {
                PrivacyType t = type(type);
                String fmt = inv.option("format");
                StringBuilder b = new StringBuilder();
                for (String[] line : lines(text)) {
                    b.append(fmt == null ? kit.mask(t, line[0]) : kit.mask(t, line[0], fmt)).append(line[1]);
                }
                emit(inv, "mask", b.toString(), null);
                return ExitCode.OK;
            }
            if (inv.option("format") != null) {
                throw CliException.usage("err.typeRequired", "mask -t PHONE_MOBILE --format KEEP_LAST:4");
            }
            ProtectionResult r = kit.protect(text, options(inv).maskOnly(true));
            emit(inv, "mask", r.text(), r);
            return partial(r.completeness());
        }
    }

    /** protect: 정책 액션 전체 적용. -n은 출력 없이 예상 결과, -e는 처리 근거. BLOCK이면 1, 검사 불완전이면 3. */
    static ExitCode protect(Invocation inv) {
        noArgs(inv);
        String file = inv.option("file");
        if (file != null && (inv.options.containsKey("recursive") || Files.isDirectory(Paths.get(file))
                || inv.options.containsKey("include") || inv.options.containsKey("exclude"))) {
            return protectFiles(inv); // 디렉터리·재귀 보호: Java API FileProtection과 같은 경로(API-10/15 동등성)
        }
        if (inv.options.containsKey("include") || inv.options.containsKey("exclude")) {
            throw CliException.usage("err.protectFilterNeedsDirectory");
        }
        if (inv.option("output") != null) {
            // dry-run은 쓰기 권한까지 확인해 실제 실행과 같은 결과를 예측한다(M22). 실제 실행은 쓰기 단계에서 같은 판정을 받는다.
            if (inv.options.containsKey("dry-run")) {
                OutputPaths.checkDryRun(inv, Paths.get(inv.option("output")), inv.options.containsKey("force"));
            } else {
                OutputPaths.check(inv, Paths.get(inv.option("output")), inv.options.containsKey("force"));
            }
        }
        String text = input(inv);
        Policy p = managedPolicy(inv, PRESET, true);
        try (PrivacyKit kit = kit(inv, p)) {
            StructuredInput.Result processed = StructuredInput.protect(kit, text, inputFormat(inv), options(inv));
            ProtectionResult r = processed.protection();
            ExitCode exit = (r.blocked() ? ExitCode.FINDINGS : ExitCode.OK).combine(partial(r.completeness()));
            boolean dry = inv.options.containsKey("dry-run");
            if (inv.json) {
                boolean fileOutput = inv.option("output") != null;
                if (fileOutput && !dry) {
                    write(inv, r.text());
                }
                Map<String, Object> data = result(r, !dry && !fileOutput, inv.options.containsKey("explain") || dry);
                data.put("dryRun", dry);
                if (dry && fileOutput) {
                    data.put("destinationChecked", true); // 경로 계약과 목적지 쓰기 권한을 확인했다(M22). 이후 경합은 실제 쓰기에서 판정한다.
                }
                data.put("inputFormat", processed.format());
                data.put("structurePreserved", processed.structurePreserved());
                Commands.ok(inv, "protect", data, exit);
                return exit;
            }
            if (inv.options.containsKey("explain") || dry) {
                for (ProtectionResult.Item i : r.items()) {
                    inv.err.println(inv.msg.get("protect.item", i.finding().type().id(), i.finding().start(),
                            i.finding().end(), i.action(), i.reasons()));
                }
            }
            if (!dry) {
                write(inv, r.text());
            }
            if (!inv.quiet || dry || r.completeness() != Completeness.COMPLETE || !r.warnings().isEmpty()
                    || r.blocked()) {
                inv.err.println(inv.msg.get("protect.summary", r.items().size(), r.changedCount(), r.completeness(),
                        r.warnings().isEmpty() ? "" : " " + r.warnings()) + (dry ? " " + inv.msg.get("protect.dryRun")
                        : ""));
            }
            return exit;
        }
    }

    /**
     * 디렉터리(또는 -r) 보호: 원본은 바꾸지 않고 -o 디렉터리에 같은 상대 경로로 쓴다. 기존 출력은 --force일 때만 교체,
     * -n은 아무것도 쓰지 않는다. 파일별 결과를 JSON으로 제공하며 실패·부분이 있으면 종료 코드 3, 차단이 있으면 1.
     */
    private static ExitCode protectFiles(Invocation inv) {
        String out = inv.option("output");
        if (out == null) {
            throw CliException.usage("err.protectOutputRequired");
        }
        OutputPaths.checkTree(inv, Paths.get(out)); // 관리 저장소·키·입력 자료로 향하는 출력은 쓰기 전에 거부(C04)
        Policy p = managedPolicy(inv, PRESET, true);
        FileProtection.Options o = FileProtection.Options.defaults()
                .protectedPaths(OutputPaths.protectedFor(inv))
                .charset(charset(inv))
                .format(inv.option("input-format") == null ? InputFormat.AUTO : inputFormat(inv))
                .recursive(inv.options.containsKey("recursive"))
                .pathPatterns(ScanCommand.pattern(inv.option("include")), ScanCommand.pattern(inv.option("exclude")))
                .overwrite(inv.options.containsKey("force"))
                .dryRun(inv.options.containsKey("dry-run"))
                .protectOptions(options(inv));
        try (PrivacyKit kit = kit(inv, p)) {
            FileProtection.Result r = FileProtection.protect(kit, Paths.get(inv.option("file")), Paths.get(out), o);
            boolean blocked = false;
            boolean explain = inv.options.containsKey("explain");
            List<Object> files = new ArrayList<Object>();
            for (FileProtection.Entry e : r.entries()) {
                blocked |= e.warnings().contains("BLOCKED");
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                m.put("path", e.path());
                m.put("status", e.status());
                m.put("format", e.format());
                m.put("findings", e.findings());
                m.put("changed", e.changed());
                m.put("written", e.written());
                if (e.reason() != null) {
                    m.put("reason", e.reason());
                }
                if (!e.warnings().isEmpty()) {
                    m.put("warnings", e.warnings());
                }
                if (explain) {
                    List<Object> items = new ArrayList<Object>();
                    for (ProtectionResult.Item item : e.items()) {
                        Map<String, Object> detail = new LinkedHashMap<String, Object>();
                        detail.put("ruleId", item.finding().ruleId());
                        detail.put("type", item.finding().type().id());
                        detail.put("action", item.action());
                        detail.put("reasons", item.reasons());
                        items.add(detail);
                    }
                    m.put("items", items);
                    m.put("detailsTruncated", e.findings() > items.size());
                }
                files.add(m);
            }
            Completeness c = r.completeness();
            ExitCode exit = (blocked ? ExitCode.FINDINGS : ExitCode.OK).combine(c == Completeness.PARTIAL
                    || c == Completeness.FAILED ? ExitCode.PROCESSING : ExitCode.OK);
            if (inv.json) {
                Map<String, Object> data = new LinkedHashMap<String, Object>();
                data.put("completeness", c);
                data.put("files", r.entries().size());
                data.put("written", r.written());
                data.put("failed", r.failed());
                data.put("skipped", r.skipped());
                data.put("findings", r.findings());
                data.put("dryRun", o.dryRun());
                data.put("entries", files);
                Commands.ok(inv, "protect", data, exit);
                return exit;
            }
            for (FileProtection.Entry e : r.entries()) {
                inv.out.println(inv.msg.get("protect.file", e.path(), e.status(), e.findings(),
                        e.reason() == null ? "" : " " + e.reason()));
                if (explain) {
                    for (ProtectionResult.Item item : e.items()) {
                        inv.err.println(inv.msg.get("protect.fileDetail", e.path(), item.finding().type().id(),
                                item.finding().ruleId(), item.action(), item.reasons()));
                    }
                    if (e.findings() > e.items().size()) {
                        inv.err.println(inv.msg.get("protect.fileDetailLimit", e.path(), e.items().size()));
                    }
                }
            }
            inv.err.println(inv.msg.get("protect.files", r.entries().size(), r.written(), r.failed(), r.skipped(), c)
                    + (o.dryRun() ? " " + inv.msg.get("protect.dryRun") : ""));
            return exit;
        }
    }

    static InputFormat inputFormat(Invocation inv) {
        String value = inv.option("input-format");
        if (value == null && inv.option("file") != null) {
            String name = inv.option("file").toLowerCase(Locale.ROOT);
            for (InputFormat format : InputFormat.values()) {
                if (format != InputFormat.AUTO && format != InputFormat.TEXT
                        && name.endsWith("." + format.name().toLowerCase(Locale.ROOT))) {
                    return format;
                }
            }
            if (name.endsWith(".yml")) {
                return InputFormat.YAML;
            }
        }
        try {
            return value == null ? InputFormat.AUTO : InputFormat.valueOf(value.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw CliException.usage("err.inputFormat");
        }
    }

    /** validate -t TYPE: 줄마다 형식·검증기 판정(값을 다시 출력하지 않음). 무효 줄이 있으면 1. */
    static ExitCode validate(Invocation inv) {
        noArgs(inv);
        scopeLine(inv);
        String type = inv.option("type");
        if (type == null) {
            throw CliException.usage("err.typeRequired", "validate -t CARD_PAN -f values.txt");
        }
        PrivacyType t = type(type);
        String text = input(inv);
        try (PrivacyKit kit = kit(inv, dataConfig(inv).policy())) {
            List<Object> rows = new ArrayList<Object>();
            boolean allValid = true;
            int n = 0;
            for (String[] line : lines(text)) {
                n++;
                if (line[0].isEmpty() && line[1].isEmpty()) {
                    continue; // 마지막 빈 줄
                }
                ValidationResult v = kit.validate(t, line[0]);
                allValid &= v.valid();
                if (inv.json) {
                    Map<String, Object> m = new LinkedHashMap<String, Object>();
                    m.put("line", n);
                    m.put("valid", v.valid());
                    m.put("validator", v.validator());
                    rows.add(m);
                } else {
                    inv.out.println(inv.msg.get("validate.line", n, inv.msg.get(v.valid() ? "validate.valid"
                            : "validate.invalid"), v.validator()));
                }
            }
            ExitCode exit = allValid ? ExitCode.OK : ExitCode.FINDINGS;
            if (inv.json) {
                Map<String, Object> data = new LinkedHashMap<String, Object>();
                scope(inv, data);
                data.put("type", t.id());
                data.put("results", rows);
                Commands.ok(inv, "validate", data, exit);
            }
            return exit;
        }
    }

    /** classify: 줄마다 보호 상태 외형 분류 */
    static ExitCode classify(Invocation inv) {
        noArgs(inv);
        scopeLine(inv);
        String text = input(inv);
        try (PrivacyKit kit = kit(inv, dataConfig(inv).policy())) {
            List<Object> rows = new ArrayList<Object>();
            int n = 0;
            for (String[] line : lines(text)) {
                n++;
                if (line[0].isEmpty() && line[1].isEmpty()) {
                    continue;
                }
                // -t 유형을 주면 정책 기준 상태(INSUFFICIENT·SUSPECTED 포함, API classify(type, value)와 같음, M09)
                ProtectionState s = inv.option("type") == null ? kit.classify(line[0]) : kit.classify(type(inv.option("type")), line[0]);
                if (inv.json) {
                    Map<String, Object> m = new LinkedHashMap<String, Object>();
                    m.put("line", n);
                    m.put("state", s);
                    rows.add(m);
                } else {
                    inv.out.println(inv.msg.get("classify.line", n, s));
                }
            }
            if (inv.json) {
                Map<String, Object> data = new LinkedHashMap<String, Object>();
                scope(inv, data);
                data.put("results", rows);
                Commands.ok(inv, "classify", data, ExitCode.OK);
            }
            return ExitCode.OK;
        }
    }

    /** simulate: 기준 정책(--base-preset)과 후보 정책(--preset·--action)의 예상 결과 비교(부작용 없음, SIM) */
    static ExitCode simulate(Invocation inv) {
        noArgs(inv);
        String text = input(inv);
        boolean standalone = independent(inv);
        String candidateFile = inv.option("candidate-file");
        if (!standalone && (candidateFile != null || inv.option("output") != null)) {
            throw CliException.usage("err.simApiRequired");
        }
        JpkConfig config = dataConfig(inv);
        JpkConfig candidateConfig = candidateFile == null ? config : config.withFiles(Paths.get(candidateFile));
        Policy base = configuredPolicy(config, inv, BASE_PRESET, false);
        boolean hasCandidate = candidateFile != null || inv.option("preset") != null || inv.option("action") != null;
        Policy cand = hasCandidate ? configuredPolicy(candidateConfig, inv, PRESET, true) : null;
        scopeLine(inv);
        try (PrivacyKit kit = kit(inv, config, base);
             PrivacyKit other = candidateFile == null ? null : kit(inv, candidateConfig, cand)) {
            // 보호(protect AUTO)와 같은 구조 인식으로 시뮬레이션한다(CSV 머리글 열 역할 등, M19).
            CharSequence structured = io.javaprivacykit.io.StructuredInput.recognized(text);
            SimulationResult s = other == null ? kit.simulate(structured, cand) : kit.simulateWith(structured, other);
            ExitCode exit = partial(s.detection().completeness()).combine(simulationExit(s.current()));
            if (s.candidate() != null) {
                exit = exit.combine(simulationExit(s.candidate()));
            }
            boolean preview = inv.option("output") != null;
            if (preview) {
                ProtectionResult selected = s.candidate() == null ? s.current() : s.candidate();
                if (exit != ExitCode.OK || selected.completeness() != Completeness.COMPLETE
                        || selected.blocked() || !selected.residual().isEmpty() || s.nondeterministic()) {
                    throw new CliException(ErrorCode.PROCESSING_FAILED, ExitCode.PROCESSING, "err.simPreviewIncomplete");
                }
                List<Path> paths = new ArrayList<Path>(io.javaprivacykit.internal.store.ReadPaths.of(kit));
                paths.addAll(io.javaprivacykit.internal.store.ReadPaths.of(other));
                paths.addAll(io.javaprivacykit.internal.store.ReadPaths.of(config));
                paths.addAll(io.javaprivacykit.internal.store.ReadPaths.of(candidateConfig));
                ByteBuffer encoded;
                try {
                    encoded = charset(inv).newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                            .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(selected.text()));
                } catch (CharacterCodingException e) {
                    throw new CliException(ErrorCode.ENCODING_ERROR, ExitCode.PROCESSING, "err.badEncoding", charset(inv).name());
                }
                byte[] bytes = new byte[encoded.remaining()]; encoded.get(bytes);
                try { OutputPaths.write(inv, Paths.get(inv.option("output")), bytes, false, paths.toArray(new Path[0])); }
                finally { Arrays.fill(bytes, (byte) 0); }
            }
            if (inv.json) {
                Map<String, Object> data = new LinkedHashMap<String, Object>();
                scope(inv, data);
                if (preview) { data.put("previewWritten", true); data.put("previewMayContainUndetectedValues", true); }
                data.put("detected", s.detection().count());
                data.put("completeness", s.detection().completeness());
                data.put("current", result(s.current(), false, true));
                data.put("candidate", s.candidate() == null ? null : result(s.candidate(), false, true));
                List<Object> ch = new ArrayList<Object>();
                for (SimulationResult.Change c : s.changes()) {
                    Map<String, Object> m = new LinkedHashMap<String, Object>();
                    m.put("type", c.type().id());
                    m.put("current", c.current());
                    m.put("candidate", c.candidate());
                    m.put("count", c.count());
                    ch.add(m);
                }
                data.put("changes", ch);
                data.put("conflicts", s.conflicts());
                data.put("nondeterministic", s.nondeterministic());
                // 시뮬레이션 처리 시간(M68): 공개 API SimulationResult.elapsedNanos와 같은 값(밀리초, 소수 셋째 자리)
                data.put("elapsedMillis", millis(s.elapsedNanos()));
                Commands.ok(inv, "simulate", data, exit);
                return exit;
            }
            if (preview) { inv.err.println(inv.msg.get("sim.previewWritten")); }
            inv.out.println(inv.msg.get("sim.detected", s.detection().count(), s.detection().completeness()));
            inv.out.println(inv.msg.get("sim.current"));
            inv.out.println(inv.msg.get("protect.summary", s.current().items().size(), s.current().changedCount(),
                    s.current().completeness(), ""));
            simulationTypes(inv, s.current());
            simulationDetails(inv, s.current());
            if (s.candidate() != null) {
                inv.out.println(inv.msg.get("sim.candidate"));
                inv.out.println(inv.msg.get("protect.summary", s.candidate().items().size(), s.candidate().changedCount(),
                        s.candidate().completeness(), ""));
                simulationTypes(inv, s.candidate());
                simulationDetails(inv, s.candidate());
                for (SimulationResult.Change c : s.changes()) {
                    inv.out.println(inv.msg.get("sim.change", c.type().id(), c.current(), c.candidate(), c.count()));
                }
            }
            for (String c : s.conflicts()) {
                inv.out.println(inv.msg.get("sim.conflict", c));
            }
            if (s.nondeterministic()) {
                inv.out.println(inv.msg.get("sim.nondeterministic"));
            }
            inv.out.println(elapsed(inv.msg, s.elapsedNanos())); // 처리 시간(M68)
            return exit;
        }
    }

    /** 나노초를 밀리초(소수 셋째 자리, 로캘 무관)로 바꾼다. 음수는 0으로 표시한다. */
    static String elapsed(io.javaprivacykit.internal.i18n.Messages messages, long nanos) {
        // MessageFormat의 숫자 재포맷을 막고 JSON에서는 기존 숫자형을 유지한다.
        return messages.get("sim.elapsed", millis(nanos).toPlainString());
    }

    static java.math.BigDecimal millis(long nanos) {
        return java.math.BigDecimal.valueOf(Math.max(0L, nanos), 6).setScale(3, java.math.RoundingMode.HALF_UP);
    }

    /** 현재/후보의 실제 유형·액션·가림 형식을 원문 없이 집계한다. */
    private static void simulationTypes(Invocation inv, ProtectionResult result) {
        Map<List<String>, Integer> counts = new LinkedHashMap<List<String>, Integer>();
        for (ProtectionResult.Item item : result.items()) {
            List<String> key = Arrays.asList(item.finding().type().id(), item.action().name(),
                    item.format() == null ? "-" : item.format());
            Integer count = counts.get(key);
            counts.put(key, count == null ? 1 : count + 1);
        }
        for (Map.Entry<List<String>, Integer> row : counts.entrySet()) {
            List<String> key = row.getKey();
            inv.out.println(inv.msg.get("sim.type", key.get(0), key.get(1), displayFormat(key.get(2)), row.getValue()));
        }
    }


    // 공개 지시어와 수치만 표시한다. 치환 원문이나 정규식 본문은 노출하지 않는다.
    static String displayFormat(String format) {
        if (format==null || "-".equals(format)) return "-";
        String command=format.toUpperCase(Locale.ROOT);
        if(command.matches("(ALL|NAME|PHONE_MIDDLE|EMAIL_LOCAL|ADDRESS_DETAIL|PLATE_SERIAL|DETECT_ONLY|REDACT|KEEP_(FIRST|LAST):[0-9]+|MASK_(FIRST|LAST):[0-9]+|(KEEP|RANGE):[0-9]+,[0-9]+)(;SEPARATORS:(KEEP|MASK)|;CHAR:[*#●•])*"))
            return format;
        for(String kind:new String[]{"REGEX","REPLACE","TEMPLATE","REDACT"})
            if(command.startsWith(kind+":"))return kind+":…";
        return "(...)";
    }

    /** 최종 적용된 규칙 ID와 처리 사유를 원문 없이 연결한다. */
    private static void simulationDetails(Invocation inv, ProtectionResult result) {
        for (ProtectionResult.Item item : result.items()) {
            Finding f = item.finding();
            inv.out.println(inv.msg.get("sim.detail", f.ruleId(), f.type().id(),
                    f.start(), f.end(), f.score(), item.action(), displayFormat(item.format()),
                    item.changed(), item.reasons()));
        }
    }

    private static ExitCode simulationExit(ProtectionResult result) {
        return partial(result.completeness()).combine(result.blocked() ? ExitCode.FINDINGS : ExitCode.OK);
    }

    /** encrypt: 줄마다 JPK1 봉투(키 파일 필수, 키는 인자로 받지 않음) */
    static ExitCode encrypt(Invocation inv) {
        noArgs(inv);
        if (inv.option("key-file") == null && inv.snapshot().config.value("keys.encryption.file") == null) {
            throw CliException.usage("err.keyFileRequired");
        }
        String text = input(inv);
        try (PrivacyKit kit = kit(inv, inv.snapshot().config.policy())) {
            StringBuilder b = new StringBuilder();
            for (String[] line : lines(text)) {
                b.append(line[0].isEmpty() ? "" : kit.encrypt(line[0])).append(line[1]);
            }
            emit(inv, "encrypt", b.toString(), null);
            return ExitCode.OK;
        }
    }

    /** 복호화는 중앙 인증 뒤 명시한 신규 비밀 파일로만 평문을 전달한다. */
    static ExitCode decrypt(Invocation inv) {
        noArgs(inv);
        if (inv.option("output") == null) {
            throw CliException.usage("err.decryptOutput");
        }
        Path path = Paths.get(inv.option("output"));
        if (!Files.notExists(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            throw CliException.usage("err.decryptOutput");
        }
        try (PrivacyKit kit = kit(inv, inv.snapshot().config.policy())) {
            StringBuilder plain = new StringBuilder();
            for (String[] line : lines(input(inv))) {
                plain.append(line[0].isEmpty() ? "" : kit.decrypt(line[0])).append(line[1]);
            }
            ByteBuffer encoded = charset(inv).newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(plain));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            try {
                OutputPaths.write(inv, path, bytes, false);
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        } catch (CharacterCodingException e) {
            throw new CliException(ErrorCode.ENCODING_ERROR, ExitCode.PROCESSING, "err.badEncoding", charset(inv).name());
        }
        if (inv.json) {
            Commands.ok(inv, "decrypt", Collections.<String, Object>singletonMap("written", true));
        }
        return ExitCode.OK;
    }

    /**
     * test generate: seed 기반 합성 데이터(EXT-19). --as text(기본)|jsonl, -t 유형과 --kind 종류를 주면 그 값만 줄마다 생성한다.
     * 실제 개인정보가 아닌 테스트 전용 범위 값이며 저장하지 않는다(사용자가 -o로 지정한 경우만 파일로 씀).
     */
    static ExitCode test(Invocation inv) {
        noArgs(inv);
        long seed = number(inv, "seed", 1, Long.MIN_VALUE, Long.MAX_VALUE);
        int count = (int) number(inv, "count", 10, 1, 10000);
        io.javaprivacykit.simulation.SyntheticData g = io.javaprivacykit.simulation.SyntheticData.seed(seed);
        String as = inv.option("as") == null ? "text" : inv.option("as").toLowerCase(Locale.ROOT);
        // 출력 형식은 생성 경로와 무관하게 먼저 검증한다(M55): text 또는 jsonl 외 값은 명시 오류(rc2).
        if (!"text".equals(as) && !"jsonl".equals(as)) {
            throw CliException.usage("err.badAs");
        }
        String out;
        String pattern=inv.option("pattern"), patternFile=inv.option("pattern-file");
        if(pattern!=null||patternFile!=null){
            if(pattern!=null&&patternFile!=null)throw CliException.usage("err.patternRequired");
            if(patternFile!=null){
                try(java.io.InputStream in=Files.newInputStream(Paths.get(patternFile))){
                    byte[] bytes=new byte[16385];int n=0,k;while(n<bytes.length&&(k=in.read(bytes,n,bytes.length-n))!=-1){if(k==0)throw new java.io.IOException("input made no progress");n+=k;}
                    if(n==bytes.length)throw new io.javaprivacykit.exception.PrivacyKitException(io.javaprivacykit.exception.ErrorCode.LIMIT_EXCEEDED,"pattern file too large");
                    pattern=StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes,0,n)).toString();
                    if(pattern.endsWith("\r\n"))pattern=pattern.substring(0,pattern.length()-2);else if(pattern.endsWith("\n"))pattern=pattern.substring(0,pattern.length()-1);
                }catch(java.io.IOException ex){throw new io.javaprivacykit.exception.PrivacyKitException(io.javaprivacykit.exception.ErrorCode.IO_FAILED,"cannot read pattern file");}
                if(inv.option("output")!=null&&Paths.get(patternFile).toAbsolutePath().normalize().equals(Paths.get(inv.option("output")).toAbsolutePath().normalize()))throw new io.javaprivacykit.exception.PrivacyKitException(io.javaprivacykit.exception.ErrorCode.INVALID_ARGUMENT,"output must not overwrite pattern file");
            }
            int length=(int)number(inv,"max-length",128,1,4096);
            java.util.List<String> samples;
            if(inv.option("type")!=null){try(PrivacyKit kit=PrivacyKit.create()){samples=g.regex(pattern,count,length,kind(inv.option("kind")),kit,type(inv.option("type")));}}
            else samples=g.regex(pattern,count,length,kind(inv.option("kind")));
            StringBuilder b=new StringBuilder();
            for(String v:samples){if("jsonl".equals(as))b.append(io.javaprivacykit.internal.json.Json.write(v));else if("text".equals(as))b.append(v);else throw CliException.usage("err.badAs");b.append('\n');}
            out=b.toString();
        } else if (inv.option("type") != null) {
            PrivacyType t = type(inv.option("type"));
            if (!io.javaprivacykit.simulation.SyntheticData.supportedTypes().contains(t)) {
                throw CliException.usage("err.syntheticType", t.id());
            }
            io.javaprivacykit.simulation.SyntheticData.Kind k = kind(inv.option("kind"));
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < count; i++) {
                // jsonl은 줄마다 JSON 값 하나(정규식 생성 경로와 같은 JSON 문자열)로 써서 그대로 파싱되게 한다(M55).
                b.append("text".equals(as) ? g.sentence(t, k)
                        : io.javaprivacykit.internal.json.Json.write(g.value(t, k))).append('\n');
            }
            out = b.toString();
        } else if ("jsonl".equals(as)) {
            out = g.jsonLines(count);
        } else if ("text".equals(as)) {
            out = g.text(count);
        } else {
            throw CliException.usage("err.badAs");
        }
        if (inv.json) {
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            data.put("seed", seed);
            data.put("count", count);
            data.put("text", out);
            Commands.ok(inv, "test", data);
            return ExitCode.OK;
        }
        write(inv, out);
        return ExitCode.OK;
    }

    private static io.javaprivacykit.simulation.SyntheticData.Kind kind(String k) {
        if (k == null) {
            return io.javaprivacykit.simulation.SyntheticData.Kind.VALID;
        }
        try {
            return io.javaprivacykit.simulation.SyntheticData.Kind.valueOf(k.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw CliException.usage("err.badKind", JpkCli.safe(k));
        }
    }

    private static long number(Invocation inv, String name, long def, long min, long max) {
        String v = inv.option(name);
        if (v == null) {
            return def;
        }
        try {
            long n = Long.parseLong(v.trim());
            if (n < min || n > max) {
                throw new NumberFormatException();
            }
            return n;
        } catch (NumberFormatException e) {
            throw CliException.usage("err.badNumber", "--" + name, min == Long.MIN_VALUE ? "long" : min + ".." + max);
        }
    }

    // ---------------- 설정 해석 ----------------

    /** 정책: --preset(또는 지정 옵션) + --action TYPE=ACTION,... */
    static Policy policy(Invocation inv, OptionSpec presetOpt, boolean withActions) {
        return policyFrom(inv.option(presetOpt.name), withActions || inv.option("action") != null
                ? inv.option("action") : null);
    }

    static Policy policyFrom(String preset, String actions) {
        Policy.Builder b = Policy.builder();
        if (preset != null) {
            b.preset(preset(preset));
        }
        if (actions != null) {
            for (String pair : actions.split(",")) {
                int eq = pair.indexOf('=');
                if (eq <= 0) {
                    throw CliException.usage("err.badAction");
                }
                try {
                    b.action(type(pair.substring(0, eq).trim()),
                            ProtectionAction.valueOf(pair.substring(eq + 1).trim().toUpperCase(Locale.ROOT)));
                } catch (IllegalArgumentException e) {
                    throw CliException.usage("err.badAction");
                }
            }
        }
        return b.build();
    }

    /** 호출 옵션은 서명 설정을 기반으로 필요한 정책 필드만 덮어쓴다. */
    private static Policy managedPolicy(Invocation inv, OptionSpec presetOption, boolean withActions) {
        return configuredPolicy(dataConfig(inv), inv, presetOption, withActions);
    }

    static Policy configuredPolicy(JpkConfig config, Invocation inv, OptionSpec presetOption, boolean withActions) {
        String preset = inv.option(presetOption.name);
        String actions = withActions ? inv.option("action") : null;
        if (preset == null && actions == null) {
            return config.policy();
        }
        Map<String, Object> layer = new LinkedHashMap<String, Object>();
        if (preset != null) {
            layer.put("preset", preset(preset).name());
        }
        if (actions != null) {
            Map<String, Object> overrides = new LinkedHashMap<String, Object>();
            for (Map.Entry<PrivacyType, ProtectionAction> e : policyFrom(null, actions).actions().entrySet()) {
                overrides.put(e.getKey().id(), e.getValue().name());
            }
            layer.put("actions", overrides);
        }
        return config.override(Yaml.write(Collections.<String, Object>singletonMap("policy", layer))).policy();
    }

    static Policy.Preset preset(String name) {
        try {
            return Policy.Preset.valueOf(name.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw CliException.usage("err.badPreset", JpkCli.safe(name), Arrays.toString(Policy.Preset.values()));
        }
    }

    static DetectionMode mode(String name) {
        try {
            return DetectionMode.valueOf(name.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw CliException.usage("err.badMode", JpkCli.safe(name));
        }
    }

    static PrivacyType type(String id) {
        String t = id.trim().toUpperCase(Locale.ROOT);
        if (!t.matches("[A-Z][A-Z0-9_]{1,63}") || TypeCatalog.builtIn().find(PrivacyType.of(t)) == null) {
            throw CliException.usage("err.unknownType", JpkCli.safe(id));
        }
        return PrivacyType.of(t);
    }

    static Set<PrivacyType> types(String list) {
        Set<PrivacyType> s = new LinkedHashSet<PrivacyType>();
        for (String t : list.split(",")) {
            s.add(type(t));
        }
        return s;
    }

    /** 인스턴스: 모드·정책·키(키는 파일에서만 읽고 출력하지 않음) */
    static PrivacyKit kit(Invocation inv, Policy p) {
        return kit(inv, dataConfig(inv), p);
    }

    private static PrivacyKit kit(Invocation inv, JpkConfig cfg, Policy p) {
        PrivacyKit.Builder b = (independent(inv) ? PrivacyKit.builder(cfg) : inv.store().builder(cfg)).policy(p);
        if (inv.option("mode") != null) {
            DetectionMode requested = mode(inv.option("mode"));
            Object storedMode = cfg.value("detection.mode");
            DetectionMode baseline = storedMode == null ? cfg.policy().preferredMode()
                    : DetectionMode.valueOf((String) storedMode);
            if (baseline == null) {
                baseline = DetectionMode.BALANCED;
            }
            // 호출 옵션이 운영 설정의 탐지 민감도를 낮추지 않게 한다.
            if (!independent(inv) && requested.compareTo(baseline) < 0) {
                throw CliException.usage("err.modeDenied");
            }
            b.mode(requested);
        }
        String id = inv.option("key-id") == null ? "k1" : inv.option("key-id");
        if (inv.option("key-file") != null) {
            byte[] k = key(inv.option("key-file"));
            try {
                b.encryptionKey(id, k);
            } finally {
                Arrays.fill(k, (byte) 0);
            }
        }
        if (inv.option("hmac-key-file") != null) {
            byte[] k = key(inv.option("hmac-key-file"));
            try {
                b.hmacKey(id, k);
            } finally {
                Arrays.fill(k, (byte) 0);
            }
        }
        return b.build();
    }

    static ProtectOptions options(Invocation inv) {
        JpkConfig config = inv.snapshot().config;
        boolean signedFailOpen = Boolean.FALSE.equals(config.value("protect.failClosed"));
        if (inv.options.containsKey("fail-open") && !signedFailOpen) {
            throw CliException.usage("err.failOpenDenied");
        }
        ProtectOptions o = ProtectOptions.defaults().failClosed(!signedFailOpen)
                .recheck(!Boolean.FALSE.equals(config.value("protect.recheck")));
        return o;
    }

    /** 키 파일: 32바이트 원본 또는 32바이트의 Base64(앞뒤 공백 허용) */
    static byte[] key(String path) {
        try {
            return Home.readKey(Paths.get(path));
        } catch (PrivacyKitException | IllegalArgumentException e) {
            throw CliException.usage("err.keyFile");
        }
    }

    // ---------------- 입출력 ----------------

    static Charset charset(Invocation inv) {
        String cs = inv.option("charset");
        if (cs == null) {
            return StandardCharsets.UTF_8; // 데이터 기본 문자셋(UTF-8 원칙, OS 기본값 미사용)
        }
        try {
            return Charset.forName(cs);
        } catch (RuntimeException e) {
            throw CliException.usage("err.badCharset", JpkCli.safe(cs));
        }
    }

    /** -f 파일 또는 stdin 전체(크기 제한, 잘못된 인코딩은 명시 오류) */
    static String input(Invocation inv) {
        return input(inv, MAX_INPUT_BYTES);
    }

    static String input(Invocation inv, int limit) {
        byte[] bytes = inputBytes(inv, limit);
        Charset cs = charset(inv);
        try {
            return cs.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw new CliException(ErrorCode.ENCODING_ERROR, ExitCode.PROCESSING, "err.badEncoding", cs.name());
        }
    }

    /** 레이아웃 명시 선택에서 같은 읽기 한도와 오류 계약을 사용하고 문자셋 판정은 레이아웃에 맡긴다. */
    static byte[] inputBytes(Invocation inv) {
        return inputBytes(inv, MAX_INPUT_BYTES);
    }

    private static byte[] inputBytes(Invocation inv, int limit) {
        try {
            String f = inv.option("file");
            if (f != null) {
                return Home.read(Paths.get(f), limit);
            } else {
                return readAll(inv.in, limit);
            }
        } catch (IOException e) {
            throw new CliException(ErrorCode.IO_FAILED, ExitCode.PROCESSING, "err.readFailed",
                    e.getClass().getSimpleName());
        } catch (PrivacyKitException e) {
            if (e.code() == ErrorCode.LIMIT_EXCEEDED) {
                throw new CliException(e.code(), ExitCode.PROCESSING, "err.inputTooLarge", limit);
            }
            throw new CliException(e.code(), ExitCode.PROCESSING, "err.readFailed", e.code().name());
        }
    }

    private static byte[] readAll(InputStream in, int limit) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        // read가 0을 돌려주는 무진행 입력(계약 위반 스트림)을 EOF로 보고 일부만 처리하지 않는다(M21).
        while ((n = in.read(buf)) != -1) {
            if (n == 0) {
                throw new IOException("input stream made no progress");
            }
            if (b.size() + n > limit) {
                throw new CliException(ErrorCode.LIMIT_EXCEEDED, ExitCode.PROCESSING, "err.inputTooLarge",
                        limit);
            }
            b.write(buf, 0, n);
        }
        return b.toByteArray();
    }

    /** 줄 분리: {내용, 줄 끝(\n 또는 \r\n, 마지막 줄은 빈 문자열)} */
    static List<String[]> lines(String text) {
        List<String[]> out = new ArrayList<String[]>();
        int i = 0;
        while (i <= text.length()) {
            int nl = text.indexOf('\n', i);
            if (nl < 0) {
                if (i < text.length()) {
                    out.add(new String[] {text.substring(i), ""});
                }
                break;
            }
            int end = nl > i && text.charAt(nl - 1) == '\r' ? nl - 1 : nl;
            out.add(new String[] {text.substring(i, end), text.substring(end, nl + 1)});
            i = nl + 1;
        }
        return out;
    }

    /** 결과 텍스트 출력: JSON 봉투 또는 -o 파일·stdout */
    private static void emit(Invocation inv, String command, String text, ProtectionResult r) {
        if (inv.json) {
            boolean fileOutput = inv.option("output") != null;
            if (fileOutput) {
                write(inv, text);
            }
            Map<String, Object> data = r == null ? new LinkedHashMap<String, Object>() : result(r, !fileOutput, false);
            if (!fileOutput) {
                data.put("text", text);
            } else {
                data.put("written", true);
            }
            Commands.ok(inv, command, data, r == null ? ExitCode.OK : partial(r.completeness()));
            return;
        }
        write(inv, text);
    }

    /** -o 파일(데이터 문자셋, 원자적 교체, --force 없으면 덮어쓰기 거부) 또는 stdout(터미널 문자셋, CLI-06) */
    static void write(Invocation inv, String text) {
        String o = inv.option("output");
        if (o == null) {
            inv.out.print(text);
            inv.out.flush();
            return;
        }
        Charset cs = charset(inv);
        try {
            ByteBuffer bb = cs.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(text));
            byte[] bytes = new byte[bb.remaining()];
            bb.get(bytes);
            try {
                OutputPaths.write(inv, Paths.get(o), bytes, inv.options.containsKey("force"));
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        } catch (CharacterCodingException e) {
            throw new CliException(ErrorCode.ENCODING_ERROR, ExitCode.PROCESSING, "err.badEncoding", cs.name());
        }
    }

    // ---------------- 결과 표현(원문 없음) ----------------

    static List<Object> findings(List<Finding> fs, boolean explain) {
        List<Object> out = new ArrayList<Object>();
        for (Finding f : fs) {
            Map<String, Object> m = new LinkedHashMap<String, Object>();
            m.put("type", f.type().id());
            m.put("start", f.start());
            m.put("end", f.end());
            m.put("length", f.end() - f.start());
            // 탐지와 잔존 검사 모두 해당 결과의 원래 좌표 단위와 정책 동작을 전달한다.
            m.put("offsetUnit", f.offsetUnit());
            m.put("action", f.action());
            m.put("score", f.score());
            m.put("band", f.band());
            m.put("ruleId", f.ruleId());
            m.put("state", f.state());
            if (explain) {
                m.put("evidence", f.evidence());
                m.put("validator", f.validator());
            }
            out.add(m);
        }
        return out;
    }

    static Map<String, Object> result(ProtectionResult r, boolean withText, boolean items) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("policyRevision", r.policyRevision());
        if (withText) {
            m.put("text", r.text());
        }
        m.put("findings", r.items().size());
        m.put("changed", r.changedCount());
        m.put("blocked", r.blocked());
        m.put("completeness", r.completeness());
        m.put("warnings", r.warnings());
        m.put("residual", r.residual().size());
        if (items) {
            List<Object> list = new ArrayList<Object>();
            for (ProtectionResult.Item i : r.items()) {
                Map<String, Object> x = new LinkedHashMap<String, Object>();
                x.put("type", i.finding().type().id());
                x.put("ruleId", i.finding().ruleId());
                x.put("score", i.finding().score());
                x.put("band", i.finding().band());
                x.put("offsetUnit", i.finding().offsetUnit());
                x.put("evidence", i.finding().evidence());
                x.put("start", i.finding().start());
                x.put("end", i.finding().end());
                x.put("action", i.action());
                x.put("format", i.format());
                x.put("reasons", i.reasons());
                x.put("changed", i.changed());
                list.add(x);
            }
            m.put("items", list);
        }
        return m;
    }

    static ExitCode partial(Completeness c) {
        return c == Completeness.PARTIAL || c == Completeness.FAILED ? ExitCode.PROCESSING : ExitCode.OK;
    }

    /** 제품 오류 코드 → 종료 코드(CLI-02) */
    static ExitCode exitFor(ErrorCode c) {
        switch (c) {
            case INVALID_ARGUMENT:
            case INVALID_CONFIG:
            case UNSUPPORTED_TYPE:
                return ExitCode.USAGE;
            case AUTH_REQUIRED:
            case AUTH_FAILED:
                return ExitCode.AUTH;
            case UNSUPPORTED_RUNTIME:
                return ExitCode.UNSUPPORTED;
            case POLICY_BLOCKED:
                return ExitCode.FINDINGS;
            default:
                return ExitCode.PROCESSING;
        }
    }

    static void noArgs(Invocation inv) {
        if (!inv.args.isEmpty()) {
            throw CliException.usage("err.tooManyArguments", inv.msg.get(inv.command.usageKey));
        }
    }
}
