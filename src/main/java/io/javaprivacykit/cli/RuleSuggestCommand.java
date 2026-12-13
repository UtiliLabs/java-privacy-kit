package io.javaprivacykit.cli;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.advisor.RuleAdvisor;
import io.javaprivacykit.advisor.RuleSuggestion;
import io.javaprivacykit.advisor.RuleSuggestionRequest;
import io.javaprivacykit.advisor.RuleSuggestionResult;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeInfo;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.admin.ConfigStore;
import io.javaprivacykit.internal.store.Home;

import java.io.Console;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * {@code rule suggest}: 샘플 기반 규칙 추천 CLI(ADV-03A·09·10·12·12A). 추천은 읽기 전용이며 설정 변경은 {@code --apply}
 * (관리자 인증·확인·revision CAS) 또는 대화형 "추천 사용"에서만 한다.
 *
 * <p>평가 기준: {@code --config}를 주면 독립 API 기본값 + 그 YAML, 초기화된 운영 홈이면 서명 검증된 운영 설정, 그 밖에는
 * 독립 API 기본값(api-default)이다. 기준은 결과에 항상 표시하며 운영 설정 오류 시 기본값으로 바꾸지 않는다.
 * 출력 미리보기는 좌표에 해당하는 기호만 사용한다. 사용자가 읽은 샘플은 JSON·저장 YAML에 들어가지 않는다.</p>
 */
final class RuleSuggestCommand {

    static final OptionSpec MARKED = new OptionSpec("marked", (char) 0, false, "opt.marked");
    static final OptionSpec TARGET_FILE = new OptionSpec("target-file", (char) 0, true, "opt.targetFile");
    static final OptionSpec SELECT = new OptionSpec("select", (char) 0, true, "opt.select");
    static final OptionSpec NEGATIVE_FILE = new OptionSpec("negative-file", (char) 0, true, "opt.negativeFile");
    static final OptionSpec CONFIG = DataCommands.CONFIG;
    static final OptionSpec APPLY = new OptionSpec("apply", (char) 0, false, "opt.suggestApply");
    static final OptionSpec PICK = new OptionSpec("pick", (char) 0, true, "opt.pick");
    static final OptionSpec FIXED_WIDTH = new OptionSpec("fixed-width", (char) 0, true, "opt.suggestFixedWidth");

    /** 저장 파일 기본 이름(값과 무관) */
    private static final String DEFAULT_FILE = "recommended.yml";
    private static final int INPUT_BYTES = RuleSuggestionRequest.MAX_TOTAL_CHARS * 4;

    private RuleSuggestCommand() {
    }

    static CommandSpec spec() {
        return ManagedCommands.operation("suggest", Access.OPEN, false, RuleSuggestCommand::run, DataCommands.FILE,
                DataCommands.CHARSET, DataCommands.INPUT_FORMAT, MARKED, TARGET_FILE, SELECT, NEGATIVE_FILE, DataCommands.TYPE, DataCommands.FORMAT,
                DataCommands.OUTPUT, DataCommands.FORCE, DataCommands.EXPLAIN, CONFIG, DataCommands.API, DataCommands.OVERLAY, APPLY, PICK, FIXED_WIDTH, AdminGate.PASS_FILE,
                AdminGate.YES);
    }

    /** 평가 기준: 설정·기준 인스턴스·후보 인스턴스 생성 방법 */
    private static final class Basis implements AutoCloseable {
        final JpkConfig config;
        final PrivacyKit kit;
        final Function<JpkConfig, PrivacyKit> factory;
        final String name;
        final boolean managed;
        final long revision;

        Basis(JpkConfig config, Function<JpkConfig, PrivacyKit> factory, String name, boolean managed, long revision) {
            this.config = config;
            // 읽기 전용 추천에는 키 파일이 필요하지 않다. 키에 의존하는 보호는 불완전 상태로 남긴다.
            this.factory = c -> factory.apply(c.override("keys: null\n"));
            this.kit = this.factory.apply(config);
            this.name = name;
            this.managed = managed;
            this.revision = revision;
        }

        @Override
        public void close() {
            kit.close();
        }
    }

    private static Basis basis(Invocation inv) {
        if (DataCommands.independent(inv)) {
            JpkConfig cfg = DataCommands.independentConfig(inv);
            return new Basis(cfg, c -> PrivacyKit.builder(c).build(), inv.option("config") == null && inv.option("overlay-file") == null
                    ? "api-default" : "config", false, cfg.revision());
        }
        Home home = inv.home();
        if (home == null || !home.initialized()) {
            // 초기화 전: 독립 API 기본값으로만 추천(운영 적용 불가를 화면에 표시)
            return new Basis(JpkConfig.defaults(), c -> PrivacyKit.builder(c).build(), "api-default", false, 0L);
        }
        // 초기화된 홈: 서명 검증된 운영 설정. 손상·검증 실패는 오류로 전파하고 기본값으로 바꾸지 않는다.
        ConfigStore.Loaded snapshot = inv.snapshot();
        ConfigStore store = inv.store();
        return new Basis(snapshot.config, c -> store.builder(c).build(), "managed", true, snapshot.revision);
    }

    static ExitCode run(Invocation inv) {
        DataCommands.noArgs(inv);
        if (inv.option(APPLY.name) != null && inv.option("output") != null) {
            throw CliException.usage("err.suggestSaveOrApply");
        }
        if (inv.option(PICK.name) != null && !inv.option(PICK.name).matches("[1-3]")) {
            throw CliException.usage("err.suggestPick");
        }
        try (Basis basis = basis(inv)) {
            Console console = inv.json ? null : CliOutput.terminal();
            boolean explicit = inv.option(MARKED.name) != null || inv.option(TARGET_FILE.name) != null
                    || inv.option(SELECT.name) != null;
            if (console != null && inv.option("file") == null && !explicit) {
                if (inv.option(APPLY.name) != null || inv.option("output") != null || inv.option(PICK.name) != null
                        || inv.option("force") != null) {
                    throw CliException.usage("err.suggestInteractiveOptions");
                }
                return interactive(inv, console, basis);
            }
            if (!explicit) {
                // 비대화형: 프롬프트를 내거나 입력을 기다리지 않는다(ADV-03A).
                throw CliException.usage("err.suggestTargetRequired");
            }
            String text = DataCommands.input(inv, INPUT_BYTES);
            RuleSuggestionRequest.Builder b = RuleSuggestionRequest.builder();
            if (inv.option(MARKED.name) != null) {
                b.marked(text);
                text = b.build().samples().get(0).text();
            }
            if (inv.option(TARGET_FILE.name) != null) {
                for (String value : lines(inv, inv.option(TARGET_FILE.name))) {
                    b.value(text, value);
                }
            }
            if (inv.option(SELECT.name) != null) {
                for (int[] span : select(text, inv.option(SELECT.name))) {
                    b.target(text, span[0], span[1]);
                }
            }
            options(inv, b);
            RuleSuggestionRequest request = b.build();
            RuleSuggestionResult result = RuleAdvisor.suggest(basis.kit, basis.config, basis.factory, request);
            RuleSuggestion chosen = pick(inv, result);
            Map<String, Object> extra = new LinkedHashMap<String, Object>();
            if (chosen != null) {
                extra.put("selectedRank", result.suggestions().indexOf(chosen) + 1);
            }
            if (inv.option("output") != null) {
                requireVerified(chosen);
                writeYaml(inv, Paths.get(inv.option("output")), chosen, inv.options.containsKey("force"));
                extra.put("written", true);
                extra.put("output", JpkCli.displayPath(inv.option("output")));
            }
            if (inv.option(APPLY.name) != null) {
                extra.putAll(apply(inv, basis, chosen, request));
            }
            ExitCode status = result.status() == RuleSuggestionResult.Status.NEEDS_REVIEW
                    || result.status() == RuleSuggestionResult.Status.UNAVAILABLE
                    || chosen != null && chosen.status() != RuleSuggestion.Status.VERIFIED
                    ? ExitCode.PROCESSING : ExitCode.OK;
            render(inv, basis, result, request, extra, status);
            return status;
        }
    }

    private static void options(Invocation inv, RuleSuggestionRequest.Builder b) {
        if (inv.option(DataCommands.INPUT_FORMAT.name) != null) b.inputFormat(DataCommands.inputFormat(inv));
        if (inv.option(NEGATIVE_FILE.name) != null) {
            b.negative(read(inv, inv.option(NEGATIVE_FILE.name)));
        }
        if (inv.option("type") != null) {
            b.type(suggestionType(inv.option("type")));
        }
        if (inv.option("format") != null) {
            b.format(inv.option("format"));
        }
        if (inv.option(FIXED_WIDTH.name) != null) {
            String value = inv.option(FIXED_WIDTH.name);
            if (!"BYTE".equalsIgnoreCase(value) && !"CODE_POINT".equalsIgnoreCase(value)) {
                throw CliException.usage("err.suggestWidthUnit");
            }
            b.fixedWidth(DataCommands.charset(inv),
                    io.javaprivacykit.detection.OffsetUnit.valueOf(value.toUpperCase(java.util.Locale.ROOT)));
        }
    }

    private static RuleSuggestion pick(Invocation inv, RuleSuggestionResult result) {
        int n = inv.option(PICK.name) == null ? 1 : Integer.parseInt(inv.option(PICK.name));
        if (inv.option(PICK.name) != null && n > result.suggestions().size()) {
            throw CliException.usage("err.suggestPick");
        }
        return result.suggestions().isEmpty() ? null : result.suggestions().get(n - 1);
    }

    private static void requireVerified(RuleSuggestion s) {
        if (s == null || s.status() != RuleSuggestion.Status.VERIFIED) {
            // 검증되지 않은 후보는 적용 가능한 추천으로 오인되지 않도록 저장·적용하지 않는다(ADV-08).
            throw new CliException(ErrorCode.INVALID_ARGUMENT, ExitCode.PROCESSING, "err.suggestNotVerified");
        }
    }

    /** 선택한 후보를 운영 설정에 적용하고 같은 샘플로 다시 검증한다(ADV-12·12A). */
    private static Map<String, Object> apply(Invocation inv, Basis basis, RuleSuggestion s,
                                             RuleSuggestionRequest request) {
        if (!basis.managed) {
            throw new CliException(ErrorCode.INVALID_ARGUMENT, ExitCode.USAGE, "err.suggestApplyManaged");
        }
        requireVerified(s);
        inv.authenticate();
        JpkConfig candidate = s.applyTo(basis.config);
        try (PrivacyKit kit = basis.factory.apply(candidate)) {
            requireVerifiedApply(RuleAdvisor.suggest(kit, candidate, basis.factory, request));
        }
        long revision = ManagedCommands.commit(inv, candidate, "rule.suggest");
        ConfigStore.Loaded after = inv.store().load();
        if (after.revision != revision) {
            throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED, "managed revision changed after save");
        }
        RuleSuggestionResult recheck;
        try (PrivacyKit kit = basis.factory.apply(after.config)) {
            recheck = RuleAdvisor.suggest(kit, after.config, basis.factory, request);
            requireVerifiedApply(recheck);
        } catch (RuntimeException failure) {
            // 같은 리비전일 때만 원래 서명 설정을 복원한다. 이후 관리자의 변경은 CAS가 보호한다.
            inv.store().restore(inv.adminSession(), basis.revision, revision);
            throw new PrivacyKitException(ErrorCode.PROCESSING_FAILED,
                    "post-apply verification failed; previous managed configuration restored");
        }
        Map<String, Object> applied = new LinkedHashMap<String, Object>();
        applied.put("revision", revision);
        applied.put("recheck", recheck.status().name());
        applied.put("protectedTargets", recheck.protectedNow());
        applied.put("activeRevision", null); // 관리형 저장의 검증과 별도로 연결된 JVM이 리비전을 수신한다.
        io.javaprivacykit.internal.store.AgentStatus.Listing agents = io.javaprivacykit.internal.store.AgentStatus.list(inv.home());
        applied.put("agents", agents.agents);
        ManagedCommands.putAgentCompleteness(applied, agents); // 생략·읽기 실패 명시(M71)
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("applied", applied);
        return out;
    }

    private static void requireVerifiedApply(RuleSuggestionResult result) {
        if (result.status() != RuleSuggestionResult.Status.ALREADY_PROTECTED) {
            throw new CliException(ErrorCode.PROCESSING_FAILED, ExitCode.PROCESSING, "err.suggestNotVerified");
        }
    }

    private static void writeYaml(Invocation inv, Path target, RuleSuggestion s, boolean force, Path... sources) {
        OutputPaths.write(inv, target, s.yaml().getBytes(StandardCharsets.UTF_8), force, sources);
    }

    // ------------------------------------------------------------ 결과 표시

    private static void render(Invocation inv, Basis basis, RuleSuggestionResult r, RuleSuggestionRequest request,
                               Map<String, Object> extra, ExitCode status) {
        if (inv.json) {
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            data.put("status", r.status().name());
            data.put("basis", basis.name);
            data.put("revision", basis.revision);
            List<Object> targets = new ArrayList<Object>();
            for (RuleSuggestionResult.TargetResult t : r.targets()) {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                String text = request.samples().get(t.sample()).text();
                int[] lc = lineColumn(text, t.start());
                m.put("sample", t.sample() + 1);
                m.put("line", lc[0]);
                m.put("column", lc[1]);
                m.put("length", text.codePointCount(t.start(), t.end()));
                m.put("state", t.current().name());
                m.put("detectedType", t.detectedType());
                m.put("requestedType", t.requestedType());
                m.put("requestedFormat", t.requestedFormat());
                m.put("typeConflict", t.typeConflict());
                if (t.typeValidation() != null) {
                    Map<String, Object> validation = new LinkedHashMap<String, Object>();
                    validation.put("type", t.typeValidation().type().id());
                    validation.put("recognized", t.typeValidation().valid());
                    validation.put("validator", t.typeValidation().validator().name());
                    m.put("typeValidation", validation);
                } else { m.put("typeValidation", null); }
                m.put("group", t.group());
                targets.add(m);
            }
            data.put("targets", targets);
            List<Object> suggestions = new ArrayList<Object>();
            int rank = 0;
            for (RuleSuggestion s : r.suggestions()) {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                m.put("rank", ++rank);
                m.put("kind", s.kind().name());
                m.put("status", s.status().name());
                m.put("type", s.type());
                m.put("ruleIds", s.ruleIds());
                m.put("protectedTargets", s.protectedTargets());
                m.put("targets", s.targets());
                m.put("extraProtected", s.extraProtected());
                m.put("negativeChanged", s.negativeChanged());
                m.put("reducedProtection", s.reducedProtection());
                m.put("reasons", s.reasons());
            m.put("details", s.details());
                m.put("regexExplanation", s.regexExplanations(java.util.Locale.forLanguageTag(inv.msg.lang())));
                m.put("yaml", s.yaml()); // 실제 값 미포함 확인을 거친 최소 변경(미리보기 원문은 JSON에 넣지 않음)
                suggestions.add(m);
            }
            data.put("suggestions", suggestions);
            data.put("reasons", r.reasons());
            data.putAll(extra);
            Commands.ok(inv, "rule", data, status);
            return;
        }
        Messages m = new Messages(inv);
        m.line("suggest.basis." + basis.name, basis.revision, inv.option(CONFIG.name) == null ? ""
                : JpkCli.safe(String.valueOf(Paths.get(inv.option(CONFIG.name)).getFileName())));
        int partial = 0;
        int none = 0;
        for (RuleSuggestionResult.TargetResult t : r.targets()) {
            partial += t.current() == RuleSuggestionResult.TargetState.PARTIAL ? 1 : 0;
            none += t.current() == RuleSuggestionResult.TargetState.UNPROTECTED ? 1 : 0;
        }
        m.line("suggest.targets", r.targets().size(), r.protectedNow(), partial, none);
        renderTargets(m, r, request);
        m.line("suggest.status." + r.status().name());
        if (r.suggestions().isEmpty()) {
            for (String reason : r.reasons()) { m.line("suggest.reason." + reason); }
        }
        int shown = inv.option("explain") != null ? r.suggestions().size() : Math.min(1, r.suggestions().size());
        int first = shown == 1 && extra.containsKey("selectedRank") ? (Integer) extra.get("selectedRank") - 1 : 0;
        for (int i = first; i < first + shown; i++) {
            RuleSuggestion s = r.suggestions().get(i);
            inv.out.println();
            renderCandidate(inv,m,s,i+1,r.suggestions().size());
        }
        if (shown < r.suggestions().size()) {
            m.line("suggest.more", r.suggestions().size() - shown);
        }
        if (extra.containsKey("written")) {
            m.line("suggest.written", JpkCli.displayPath(inv.option("output")));
        }
        if (extra.get("applied") instanceof Map) {
            Map<?, ?> a = (Map<?, ?>) extra.get("applied");
            m.line("suggest.applied", a.get("revision"), inv.msg.get("suggest.status." + a.get("recheck")));
        } else if (r.status() == RuleSuggestionResult.Status.VERIFIED) {
            inv.out.println();
            nextSteps(m, basis, extra.containsKey("written") ? inv.option("output") : null);
        }
        if (r.status() != RuleSuggestionResult.Status.ALREADY_PROTECTED) {
            m.line("suggest.note");
        }
    }

    /** 미리보기 줄: 샘플 끝 줄바꿈으로 생기는 빈 줄은 표시하지 않는다 */
    private static List<String> previewLines(String text) {
        List<String> out = new ArrayList<String>(java.util.Arrays.asList(text.split("\r?\n", -1)));
        while (!out.isEmpty() && out.get(out.size() - 1).isEmpty()) {
            out.remove(out.size() - 1);
        }
        return out;
    }

    /** 메시지 한 줄 출력 도우미 */
    private static final class Messages {
        private final Invocation inv;

        Messages(Invocation inv) {
            this.inv = inv;
        }

        void line(String key, Object... args) {
            CliOutput.wrapped(inv.out,CliOutput.listColumns(),inv.msg.get(key,args));
        }
    }

    // ------------------------------------------------------------ 대화형 흐름

    private static ExitCode interactive(Invocation inv, Console console, Basis basis) {
        Messages m = new Messages(inv);
        m.line("suggest.heading",RuleSuggestionRequest.MAX_SAMPLES,RuleSuggestionRequest.MAX_TARGETS,RuleSuggestionRequest.MAX_TOTAL_CHARS);
        m.line("suggest.basis." + basis.name, basis.revision, "");
        Path sampleFile;
        String text;
        RuleSuggestionRequest.Builder b = RuleSuggestionRequest.builder();
        options(inv, b);
        String sample;
        while (true) {
            String name = prompt(inv, console, "suggest.prompt.source");
            if (name == null) {
                m.line("suggest.cancelled");
                return ExitCode.OK;
            }
            // 잘못된 경로·읽기 실패·문자셋 오류는 대화형에서 다시 입력받는다(CLI-UX-05, M33). 경로 원문은 출력하지 않는다.
            try {
                sampleFile = name.trim().isEmpty() ? null : Paths.get(name.trim());
                text = sampleFile == null ? readLines(inv, console, "suggest.prompt.paste") : read(inv, sampleFile.toString());
                // 첫 샘플과 추가 샘플 모두 표시자 해석 전에 동의받고 형식 오류는 재입력한다.
                sample=text;
                if(text!=null && text.contains("[[") && yes(prompt(inv,console,"suggest.prompt.useMarks"),true)){
                    b.marked(text);
                    RuleSuggestionRequest marked=b.build();
                    sample=marked.samples().get(marked.samples().size()-1).text();
                }else if(text!=null && !text.isEmpty() && !addTargets(inv,console,b,text)){
                    m.line("suggest.noTargets");
                    return ExitCode.OK;
                }
                break;
            } catch (java.nio.file.InvalidPathException | io.javaprivacykit.exception.PrivacyKitException | CliException e) {
                m.line("suggest.source.retry");
            }
        }
        if (text == null || text.isEmpty()) {
            m.line("suggest.cancelled");
            return ExitCode.OK;
        }
        if (inv.option("type") == null) {
            m.line("suggest.type.initial");
            b.type(chooseType(inv, console));
        }
        int shown = 0;
        while (true) {
            RuleSuggestionRequest request = b.build();
            RuleSuggestionResult result = RuleAdvisor.suggest(basis.kit, basis.config, basis.factory, request);
            renderOne(inv, basis, result, request, shown);
            m.line("suggest.menu");
            String choice = prompt(inv, console, "suggest.prompt.menu");
            if (choice == null || "5".equals(choice.trim()) || choice.trim().isEmpty()) {
                m.line("suggest.cancelled");
                return ExitCode.OK;
            }
            RuleSuggestion current = result.suggestions().isEmpty() ? null
                    : result.suggestions().get(Math.min(shown, result.suggestions().size() - 1));
            switch (choice.trim()) {
                case "1":
                    if (current == null || current.status() != RuleSuggestion.Status.VERIFIED) {
                        m.line("err.suggestNotVerified");
                        break;
                    }
                    if (!basis.managed) {
                        // 독립 API용 추천은 같은 동작에서 저장 확인으로 이어진다.
                        if (saveInteractive(inv, console, m, basis, current, sampleFile)) {
                            return ExitCode.OK;
                        }
                        break;
                    }
                    Map<String, Object> applied = apply(inv, basis, current, request);
                    Map<?, ?> a = (Map<?, ?>) applied.get("applied");
                    m.line("suggest.applied", a.get("revision"), inv.msg.get("suggest.status." + a.get("recheck")));
                    return ExitCode.OK;
                case "2":
                    shown = result.suggestions().isEmpty() ? 0 : (shown + 1) % result.suggestions().size();
                    break;
                case "3":
                    String add = prompt(inv, console, "suggest.prompt.addMode");
                    if ("1".equals(add)) {
                        chooseGroup(inv, console, b);
                        addTargets(inv, console, b, sample);
                    } else if ("2".equals(add)) {
                        chooseGroup(inv, console, b);
                        while (true) {
                        try {
                            String positive = readLines(inv, console, "suggest.prompt.paste");
                            if (positive == null || positive.isEmpty()) break;
                            if (positive.contains("[[") && yes(prompt(inv,console,"suggest.prompt.useMarks"),true)) b.marked(positive);
                            else addTargets(inv, console, b, positive);
                            break;
                        } catch (io.javaprivacykit.exception.PrivacyKitException | CliException invalid) {
                            m.line("suggest.source.retry");
                        }
                    }
                } else if ("3".equals(add)) {
                        String negative = readLines(inv, console, "suggest.prompt.negative");
                        if (!negative.isEmpty()) {
                            b.negative(negative);
                        }
                    }
                    shown = 0;
                    break;
                case "4":
                    if (current == null || current.status() != RuleSuggestion.Status.VERIFIED) {
                        m.line("err.suggestNotVerified");
                        break;
                    }
                    if (saveInteractive(inv, console, m, basis, current, sampleFile)) {
                        return ExitCode.OK;
                    }
                    break;
                case "7":
                    if (changeIntent(inv, console, b, request)) { shown = 0; }
                    break;
                case "6": {
                    String format = chooseFormat(inv, console);
                    if (format != null) {
                        b.format(format);
                        shown = 0;
                    }
                    break;
                }
                default:
                    break;
            }
        }
    }

    private static boolean saveInteractive(Invocation inv, Console console, Messages m, Basis basis,
                                           RuleSuggestion current, Path sampleFile) {
        while (true) {
            String chosen = prompt(inv, console, "suggest.prompt.file");
            if (chosen == null) {
                m.line("suggest.cancelled");
                return true;
            }
            if (":back".equals(chosen.trim())) {
                return false;
            }
            Path target;
            try {
                target = Paths.get(chosen.trim().isEmpty() ? DEFAULT_FILE : chosen);
                boolean exists = Files.exists(target, LinkOption.NOFOLLOW_LINKS);
                if (exists && !Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS)) {
                    m.line("err.unsafeOutput");
                    m.line("suggest.save.retry");
                    continue;
                }
                if (exists) {
                    String answer = prompt(inv, console, "suggest.prompt.overwrite");
                    if (answer == null) {
                        m.line("suggest.cancelled");
                        return true;
                    }
                    if (!yes(answer, false)) {
                        m.line("suggest.save.retry");
                        continue;
                    }
                }
                writeYaml(inv, target, current, exists, sampleFile);
            } catch (InvalidPathException e) {
                m.line("err.unsafeOutput");
                m.line("suggest.save.retry");
                continue;
            } catch (CliException e) {
                // 목적지 오류만 복구한다. 인증·정책·기타 오류는 기존 종료 규칙을 유지한다.
                if (!"err.unsafeOutput".equals(e.messageKey) && !"err.outputExists".equals(e.messageKey)
                        && !"err.writeFailed".equals(e.messageKey)) {
                    throw e;
                }
                m.line(e.messageKey, e.args);
                m.line("suggest.save.retry");
                continue;
            } catch (PrivacyKitException e) {
                // SafeFileOutput의 사전 경로 검사에서 전달되는 안전 거부/IO 오류.
                if (e.code() != ErrorCode.INVALID_ARGUMENT && e.code() != ErrorCode.IO_FAILED) {
                    throw e;
                }
                m.line(e.code() == ErrorCode.INVALID_ARGUMENT ? "err.unsafeOutput" : "err.writeFailed");
                m.line("suggest.save.retry");
                continue;
            }
            m.line("suggest.written", JpkCli.displayPath(target.toString()));
            nextSteps(m, basis, target.toString());
            return true;
        }
    }

    /** 저장한 실제 경로를 Java 문자열 리터럴과 셸 인자로 각각 표현한다. */
    private static void nextSteps(Messages m, Basis basis, String saved) {
        if (saved == null) {
            m.line("suggest.next.save");
            m.line(basis.managed ? "suggest.next.applyUnsaved" : "suggest.next.apiUnsaved");
            return;
        }
        if (!basis.managed) {
            if (saved.length() > 1024) {
                m.line("suggest.next.apiUnsaved");
                return;
            }
            List<String> layers = new ArrayList<String>();
            if (m.inv.option("config") != null) { layers.add(m.inv.option("config")); }
            if (m.inv.option("overlay-file") != null) { layers.add(m.inv.option("overlay-file")); }
            layers.add(saved);
            StringBuilder java = new StringBuilder();
            for (String layer : layers) {
                if (java.length() > 0) { java.append(", "); }
                java.append("Paths.get(").append(javaPathLiteral(layer)).append(")");
            }
            if (layers.size() == 1) { m.line("suggest.next.api", javaPathLiteral(saved)); }
            else { m.line("suggest.next.apiLayers", java.toString()); }
            m.line("suggest.next.sim");
            return;
        }
        String quoted = shellPath(saved, java.io.File.separatorChar == '\\');
        if (quoted == null) {
            m.line("suggest.next.pathManual");
        } else {
            m.line("suggest.next.apply", quoted);
        }
    }

    /** 경로를 손상시키지 않고 Java 소스에 복사할 수 있는 리터럴을 생성한다. */
    static String javaPathLiteral(String path) {
        StringBuilder result = new StringBuilder(path.length() + 2).append('"');
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == '\\' || c == '"') {
                result.append('\\').append(c);
            } else if (Character.isISOControl(c)) {
                // 3자리 8진수 escape: Java Unicode 전처리나 터미널 제어문자로 해석되지 않는다.
                result.append('\\').append((char) ('0' + (c >> 6)))
                        .append((char) ('0' + ((c >> 3) & 7))).append((char) ('0' + (c & 7)));
            } else {
                result.append(c);
            }
        }
        return result.append('"').toString();
    }

    /** Windows PowerShell / POSIX shell. 제어 문자가 있는 경로는 실행 가능한 명령으로 출력하지 않는다. */
    static String shellPath(String path, boolean windows) {
        if (path.length() > 1024) {
            return null;
        }
        for (int i = 0; i < path.length(); i++) {
            if (Character.isISOControl(path.charAt(i))) {
                return null;
            }
        }
        // Windows 8.3 디렉터리의 물결표는 일반 문자다. 공백이 있는 경로도 기존 큰따옴표 형식을 유지한다.
        String safe = windows ? "[\\p{L}\\p{N}_.:/\\\\~ -]+" : "[\\p{L}\\p{N}_.:/ -]+";
        if (path.matches(safe)) {
            return path.indexOf(' ') < 0 ? path : "\"" + path + "\"";
        }
        return "'" + path.replace("'", windows ? "''" : "'\"'\"'") + "'";
    }

    private static final String[] COMMON_TYPES = {"PHONE_MOBILE", "PHONE_LANDLINE", "EMAIL", "NAME_KR", "NAME_INTL",
            "RRN_KR", "CARD_PAN", "BANK_ACCOUNT", "PASSWORD", "CUSTOMER_ID", "EMPLOYEE_ID"};

    /** 기존 타입 코드 또는 명시적인 사용자 정의 ID. 카탈로그 밖의 오타를 사용자 유형으로 오인하지 않는다. */
    private static PrivacyType suggestionType(String value) {
        String id = value.trim().toUpperCase(java.util.Locale.ROOT);
        if (id.startsWith("CUSTOM:")) {
            return PrivacyType.of(id.substring(7));
        }
        return DataCommands.type(id);
    }

    private static String typeName(Invocation inv, TypeInfo info) {
        return "ko".equals(inv.msg.lang()) ? info.nameKo() : info.nameEn();
    }

    private static PrivacyType chooseType(Invocation inv, Console console) {
        Messages m = new Messages(inv);
        for (int i = 0; i < COMMON_TYPES.length; i++) {
            TypeInfo info = TypeCatalog.builtIn().get(PrivacyType.of(COMMON_TYPES[i]));
            inv.out.println("  " + (i + 1) + ") " + typeName(inv, info) + " (" + COMMON_TYPES[i] + ")");
        }
        while (true) {
            String value = prompt(inv, console, "suggest.type.choose");
            if (value == null || value.trim().isEmpty() || "0".equals(value.trim())) { return null; }
            String id = value.trim();
            if ("?".equals(id)) {
                for (TypeInfo info : TypeCatalog.builtIn().all()) {
                    inv.out.println("  " + info.type().id() + " - " + typeName(inv, info));
                }
                continue;
            }
            try {
                if (id.matches("[0-9]{1,2}")) {
                    int n = Integer.parseInt(id);
                    if (n >= 1 && n <= COMMON_TYPES.length) { return PrivacyType.of(COMMON_TYPES[n - 1]); }
                } else { return suggestionType(id); }
            } catch (CliException | PrivacyKitException ignored) { /* 다시 선택 */ }
            m.line("err.suggestTypeChoice");
        }
    }

    /** 결과 번호로 처음 등록한 대상도 다시 선택한다. 원문/좌표를 변경하지 않는다. */
    private static boolean changeIntent(Invocation inv, Console console, RuleSuggestionRequest.Builder b,
                                        RuleSuggestionRequest request) {
        Messages m = new Messages(inv);
        List<int[]> indexes = new ArrayList<int[]>();
        for (int i = 0; i < request.samples().size(); i++) {
            for (int k = 0; k < request.samples().get(i).targets().size(); k++) { indexes.add(new int[]{i, k}); }
        }
        while (true) {
            String n = prompt(inv, console, "suggest.type.target");
            if (n == null || n.trim().isEmpty()) { return false; }
            if (n.trim().matches("[0-9]{1,3}")) {
                int index = Integer.parseInt(n.trim());
                if (index >= 0 && index <= indexes.size()) {
                    PrivacyType type = chooseType(inv, console);
                    String format = chooseFormat(inv, console);
                    if (index == 0) {
                        b.type(type);
                        if (format != null) { b.format(format); }
                        for (int[] pos : indexes) { b.targetIntent(pos[0], pos[1], null, format); }
                    } else {
                        int[] pos = indexes.get(index - 1);
                        b.targetIntent(pos[0], pos[1], type, format);
                    }
                    return true;
                }
            }
            m.line("err.suggestSelect");
        }
    }

    /** 원문 없는 대상 번호·요청 유형·현재 탐지 유형·요청 형식. 자동 선택은 명시 선택과 구별한다. */
    private static void renderTargets(Messages m, RuleSuggestionResult r, RuleSuggestionRequest request) {
        int n = 0;
        for (RuleSuggestionResult.TargetResult t : r.targets()) {
            String text = request.samples().get(t.sample()).text();
            int[] lc = lineColumn(text, t.start());
            m.line("suggest.target", ++n, lc[0], lc[1], text.codePointCount(t.start(), t.end()),
                    m.inv.msg.get("suggest.state." + t.current().name()), t.detectedType() == null ? "-" : t.detectedType());
            m.line("suggest.type.intent", t.sample() + 1, t.requestedType() == null
                    ? m.inv.msg.get("suggest.type.auto") : t.requestedType(), JpkCli.safe(t.requestedFormat()));
            if (t.typeConflict()) { m.line("suggest.type.conflict"); }
            if (t.typeValidation() != null) {
                m.line("suggest.type.validation", t.typeValidation().type().id(),
                        m.inv.msg.get(t.typeValidation().valid() ? "suggest.type.recognized" : "suggest.type.notRecognized"),
                        t.typeValidation().validator().name());
            }
        }
    }

    /** 그룹은 선택 사항이다. 새 대상은 같은 그룹 안에서 유형과 형식을 공유한다. */
    private static void chooseGroup(Invocation inv, Console console, RuleSuggestionRequest.Builder builder) {
        Messages m = new Messages(inv);
        while (true) {
            String value = prompt(inv, console, "suggest.prompt.group");
            if (value == null || value.trim().isEmpty()) {
                builder.group(0, null, null);
                return;
            }
            if (!value.trim().matches("[1-9]|10")) {
                m.line("err.suggestGroup"); // 잘못된 번호: 다시 묻는다
                continue;
            }
            PrivacyType type = chooseType(inv, console);
            builder.group(Integer.parseInt(value.trim()), type, chooseFormat(inv, console));
            return;
        }
    }

    /**
     * 가림 방식 선택(C06). 흔한 앞·뒤 보존 길이와 가림 문자는 번호와 숫자만으로 고르고, 상세 형식(DSL)은 선택 사항이다.
     * 잘못 입력하면 다시 묻고, Enter·EOF는 기존 선택을 유지한다(null).
     */
    private static String chooseFormat(Invocation inv, Console console) {
        Messages m = new Messages(inv);
        while (true) {
            String choice = prompt(inv, console, "suggest.prompt.format");
            if (choice == null || choice.trim().isEmpty() || "0".equals(choice.trim())) {
                return null;
            }
            String format;
            switch (choice.trim()) {
                case "1": format = RuleSuggestionRequest.DEFAULT_FORMAT; break;
                case "2": format = "DEFAULT"; break;
                case "3": case "4": case "5": {
                    Integer n = count(inv, console);
                    if (n == null) {
                        continue;
                    }
                    format = "3".equals(choice.trim()) ? "KEEP_FIRST:" + n
                            : "4".equals(choice.trim()) ? "KEEP_LAST:" + n : "KEEP:" + n + "," + n;
                    String c = prompt(inv, console, "suggest.prompt.maskChar");
                    if (c != null && !c.trim().isEmpty()) {
                        if (!c.trim().matches("[*#xX]")) {
                            m.line("err.suggestMaskChar");
                            continue;
                        }
                        format = format + ";CHAR:" + c.trim();
                    }
                    break;
                }
                case "6": {
                    String custom = prompt(inv, console, "suggest.prompt.formatCustom");
                    if (custom == null || custom.trim().isEmpty()) {
                        continue;
                    }
                    format = custom.trim();
                    break;
                }
                default:
                    m.line("err.suggestFormatChoice");
                    continue;
            }
            try {
                // 기존 마스킹 DSL로 검증해 잘못된 형식은 추천 전에 다시 묻는다.
                io.javaprivacykit.internal.rule.MaskPlan.parse(format,
                        io.javaprivacykit.classification.PrivacyType.of(RuleAdvisor.NEUTRAL_TYPE));
                return format;
            } catch (RuntimeException e) {
                m.line("err.suggestFormatInvalid");
            }
        }
    }

    /** 보존할 글자 수(1~32, Enter는 4) */
    private static Integer count(Invocation inv, Console console) {
        String n = prompt(inv, console, "suggest.prompt.keepCount");
        if (n == null || n.trim().isEmpty()) {
            return 4;
        }
        if (!n.trim().matches("[1-9]|[12][0-9]|3[0-2]")) {
            new Messages(inv).line("err.suggestKeepCount");
            return null;
        }
        return Integer.parseInt(n.trim());
    }

    /** 대화형과 일괄 추천에 같은 후보별 판정·좌표·검증 결과를 표시한다. */
    private static void renderCandidate(Invocation inv, Messages m, RuleSuggestion s, int rank, int count) {
        m.line("suggest.candidate", rank, count, inv.msg.get("suggest.kind." + s.kind().name()),
                inv.msg.get("suggest.check." + s.status().name()));
        List<String> reasons = new ArrayList<String>();
        for (String code : s.reasons()) {
            reasons.add(inv.msg.get("suggest.reason." + code));
        }
        m.line("suggest.reasons", String.join(" · ", reasons));
        m.line("suggest.check", s.protectedTargets(), s.targets(), s.extraProtected(), s.negativeChanged(),
                s.reducedProtection());
        if (!s.details().isEmpty()) m.line("suggest.detailHeader");
        for (String detail : s.details()) CliOutput.wrapped(inv.out,CliOutput.listColumns(),"    "+detail);
        if (!s.preview().isEmpty()) {
            m.line("suggest.preview");
            for (String p : s.preview()) {
                for (String line : previewLines(p)) {
                    inv.out.println("    " + line);
                }
            }
        }
        for(String explanation:s.regexExplanations(java.util.Locale.forLanguageTag(inv.msg.lang())))inv.out.println("    " + explanation);
        m.line("suggest.yaml");
        for (String line : s.yaml().split("\n")) {
            inv.out.println("    " + line);
        }
    }

    /** 대화형 결과: 한 후보씩 보여 준다 */
    private static void renderOne(Invocation inv, Basis basis, RuleSuggestionResult r, RuleSuggestionRequest request,
                                  int index) {
        Messages m = new Messages(inv);
        int partial = 0;
        int none = 0;
        for (RuleSuggestionResult.TargetResult t : r.targets()) {
            partial += t.current() == RuleSuggestionResult.TargetState.PARTIAL ? 1 : 0;
            none += t.current() == RuleSuggestionResult.TargetState.UNPROTECTED ? 1 : 0;
        }
        inv.out.println();
        m.line("suggest.targets", r.targets().size(), r.protectedNow(), partial, none);
        renderTargets(m, r, request);
        m.line("suggest.status." + r.status().name());
        if (r.suggestions().isEmpty()) {
            for (String reason : r.reasons()) { m.line("suggest.reason." + reason); }
        }
        if (r.suggestions().isEmpty()) {
            return;
        }
        RuleSuggestion s = r.suggestions().get(Math.min(index, r.suggestions().size() - 1));
        renderCandidate(inv,m,s,Math.min(index,r.suggestions().size()-1)+1,r.suggestions().size());
        m.line("suggest.note");
    }

    /**
     * 한 줄 입력(M87, ADV-12A). 입력 종료(EOF: Ctrl+D/Ctrl+Z 또는 입력 스트림 끝)는 메뉴의 명시 취소와 구분해
     * 설정을 바꾸지 않고 명시 오류(err.inputEnded, 종료 코드 2)로 끝낸다. 빈 줄은 각 단계의 기본 선택으로 처리한다.
     */
    private static String prompt(Invocation inv, Console console, String key) {
        String line = console.readLine("%s", inv.msg.get(key));
        if (line == null) {
            throw new CliException(ErrorCode.INVALID_ARGUMENT, ExitCode.USAGE, "err.inputEnded");
        }
        return line;
    }

    /** 여러 줄 입력: '.'만 있는 줄 또는 EOF에서 끝난다. Ctrl+C는 JVM 기본 동작으로 취소된다. */
    private static String readLines(Invocation inv, Console console, String promptKey) {
        inv.out.println(inv.msg.get(promptKey));
        StringBuilder b = new StringBuilder();
        boolean started = false;
        while (true) {
            String line = console.readLine();
            if (line == null || ".".equals(line)) {
                break;
            }
            if (b.length() + line.length() + (started ? 1 : 0) > RuleSuggestionRequest.MAX_TOTAL_CHARS) {
                throw new CliException(ErrorCode.LIMIT_EXCEEDED, ExitCode.PROCESSING, "err.inputTooLarge",
                        RuleSuggestionRequest.MAX_TOTAL_CHARS);
            }
            if (started) {
                b.append('\n');
            }
            b.append(line);
            started = true;
        }
        return b.toString();
    }

    /**
     * 값 또는 위치로 대상을 추가한다. 값이 여러 곳에 있으면 모두·특정 발생·취소를 고르게 하고, 원문 대신 줄·열로 구별한다.
     *
     * @return 대상을 하나 이상 추가했으면 true
     */
    private static boolean addTargets(Invocation inv, Console console, RuleSuggestionRequest.Builder b, String sample) {
        Messages m = new Messages(inv);
        boolean added = false;
        while (true) {
            String value = prompt(inv, console, "suggest.prompt.value");
            if (value == null || value.isEmpty()) {
                return added;
            }
            if (value.matches("\\d+:\\d+-\\d+:\\d+")) {
                try {
                    for (int[] span : select(sample, value)) {
                        b.target(sample, span[0], span[1]);
                    }
                    added = true;
                    m.line("suggest.prompt.added");
                } catch (CliException | PrivacyKitException e) {
                    m.line("err.suggestSelect"); // 범위·겹침 오류: 다시 입력
                }
                continue;
            }
            if (value.startsWith("field ") || value.matches("record [1-9][0-9]{0,5}")) {
                try {
                    if (value.startsWith("field ")) {
                        b.field(sample, value.substring(6).trim());
                    } else {
                        b.record(sample, Integer.parseInt(value.substring(7)));
                    }
                    added = true;
                    m.line("suggest.prompt.added");
                } catch (PrivacyKitException e) {
                    if (e.code() != ErrorCode.INVALID_ARGUMENT) {
                        throw e;
                    }
                    m.line("suggest.prompt.notFound");
                }
                continue;
            }
            List<Integer> shown = new ArrayList<Integer>();
            int count = 0;
            for (int at = sample.indexOf(value); at >= 0; at = sample.indexOf(value, at + value.length())) {
                count++;
                if (shown.size() < 20) {
                    shown.add(at);
                }
            }
            if (count == 0) {
                m.line("suggest.prompt.notFound");
                continue;
            }
            int occurrence = 0;
            if (count > 1) {
                StringBuilder where = new StringBuilder();
                for (int i = 0; i < shown.size(); i++) {
                    int[] lc = lineColumn(sample, shown.get(i));
                    where.append(i == 0 ? "" : ", ").append(i + 1).append(") ").append(lc[0]).append(':').append(lc[1]);
                }
                m.line("suggest.prompt.occurrences", count, where);
                String pick = prompt(inv, console, "suggest.prompt.occurrenceChoice");
                if (pick == null || "c".equalsIgnoreCase(pick.trim())) {
                    continue;
                }
                if (!"a".equalsIgnoreCase(pick.trim())) {
                    try {
                        occurrence = Integer.parseInt(pick.trim());
                    } catch (NumberFormatException e) {
                        continue;
                    }
                    if (occurrence < 1 || occurrence > count) {
                        continue;
                    }
                }
            }
            try {
                b.value(sample, value, occurrence);
                added = true;
                m.line("suggest.prompt.added");
            } catch (PrivacyKitException e) {
                if (e.code() != ErrorCode.INVALID_ARGUMENT) {
                    throw e; // 한도 초과 등은 기존 안전 실패 계약
                }
                m.line("err.suggestTargetConflict"); // 겹치는 대상·중복 의도: 다시 입력
            }
        }
    }

    private static boolean yes(String answer, boolean defaultYes) {
        if (answer == null || answer.trim().isEmpty()) {
            return defaultYes;
        }
        return "y".equalsIgnoreCase(answer.trim()) || "yes".equalsIgnoreCase(answer.trim());
    }

    // ------------------------------------------------------------ 입력 도우미

    private static String read(Invocation inv, String file) {
        byte[] bytes = Home.read(Paths.get(file), INPUT_BYTES);
        java.nio.charset.Charset charset = DataCommands.charset(inv);
        try {
            return charset.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(bytes)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            throw new CliException(ErrorCode.ENCODING_ERROR, ExitCode.PROCESSING, "err.badEncoding", charset.name());
        }
    }

    /** 대상 값 목록 파일: 한 줄에 값 하나(빈 줄 무시, 줄 끝 CR 제거) */
    private static List<String> lines(Invocation inv, String file) {
        List<String> out = new ArrayList<String>();
        for (String line : read(inv, file).split("\n")) {
            String v = line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
            if (!v.isEmpty()) {
                out.add(v);
            }
        }
        if (out.isEmpty()) {
            throw CliException.usage("err.suggestTargetRequired");
        }
        return out;
    }

    /**
     * 위치 목록 {@code 줄:열-줄:열[,...]}(1부터, Unicode code point, 끝 열 포함)을 UTF-16 반개구간으로 바꾼다.
     * CRLF의 CR은 열에 세지 않는다.
     */
    static List<int[]> select(String text, String spec) {
        List<int[]> out = new ArrayList<int[]>();
        for (String part : spec.split(",", RuleSuggestionRequest.MAX_TARGETS + 1)) {
            if (out.size() == RuleSuggestionRequest.MAX_TARGETS) {
                throw new CliException(ErrorCode.LIMIT_EXCEEDED, ExitCode.PROCESSING, "err.suggestSelect");
            }
            String[] ends = part.trim().split("-");
            if (ends.length != 2) {
                throw CliException.usage("err.suggestSelect");
            }
            int start = offset(text, ends[0], false);
            int end = offset(text, ends[1], true);
            if (start < 0 || end < 0 || end <= start) {
                throw CliException.usage("err.suggestSelect");
            }
            out.add(new int[] {start, end});
        }
        return out;
    }

    private static int offset(String text, String lineColumn, boolean inclusiveEnd) {
        String[] lc = lineColumn.trim().split(":");
        int line;
        int column;
        try {
            line = Integer.parseInt(lc[0]);
            column = lc.length == 2 ? Integer.parseInt(lc[1]) : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
        if (lc.length != 2 || line < 1 || column < 1) {
            return -1;
        }
        int i = 0;
        for (int l = 1; l < line; l++) {
            i = text.indexOf('\n', i);
            if (i < 0) {
                return -1;
            }
            i++;
        }
        int lineEnd = text.indexOf('\n', i);
        lineEnd = lineEnd < 0 ? text.length() : lineEnd;
        if (lineEnd > i && text.charAt(lineEnd - 1) == '\r') {
            lineEnd--;
        }
        int at = i;
        for (int c = 1; c < column; c++) {
            if (at >= lineEnd) {
                return -1;
            }
            at += Character.charCount(text.codePointAt(at));
        }
        if (at >= lineEnd) {
            return -1;
        }
        return inclusiveEnd ? at + Character.charCount(text.codePointAt(at)) : at;
    }

    /** UTF-16 위치를 1부터 시작하는 줄·열(code point)로 바꾼다 */
    static int[] lineColumn(String text, int offset) {
        int line = 1;
        int lineStart = 0;
        for (int i = 0; i < offset; i++) {
            if (text.charAt(i) == '\n') {
                line++;
                lineStart = i + 1;
            }
        }
        return new int[] {line, text.codePointCount(lineStart, offset) + 1};
    }
}
