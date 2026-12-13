package io.javaprivacykit.cli;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeInfo;
import io.javaprivacykit.detection.DetectionPattern;
import io.javaprivacykit.detection.RuleCatalog;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.i18n.Messages;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.policy.Policy;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 설정 조회·검증 명령(API-07): format(포맷 목록·조회·미리보기·검사), policy(프리셋·정책 조회·차이·설명), rule(내장 규칙·검증기
 * 조회, 정규식 검증 도우미). 영구 설정을 바꾸지 않으므로 관리자 인증이 필요 없다. 처리는 공개 API와 공통 엔진에 위임한다.
 */
final class InfoCommands {

    static final OptionSpec PATTERN = new OptionSpec("pattern", (char) 0, true, "opt.pattern");
    static final OptionSpec PATTERN_FILE = new OptionSpec("pattern-file", (char) 0, true, "opt.patternFile");

    /** 포맷 표현식 지시어 목록(설명 메시지 키 fmt.d.이름) */
    private static final String[] DIRECTIVES = {"DEFAULT", "ALL", "MASK_FIRST:n", "MASK_LAST:n", "KEEP_FIRST:n",
        "KEEP_LAST:n", "KEEP:a,b", "RANGE:start,length", "CHAR:c", "SEPARATORS:KEEP|MASK", "BYTES:charset", "NAME",
        "PHONE_MIDDLE", "EMAIL_LOCAL", "ADDRESS_DETAIL", "PLATE_SERIAL", "DETECT_ONLY", "TEMPLATE:T", "REDACT[:label]",
        "REPLACE:value", "REGEX:pattern", "GROUPS:list", "KEEP_GROUPS:list", "REPLACE_WITH:template"};

    private InfoCommands() {
    }

    static void register(CommandRegistry r) {
        List<CommandSpec> formats = new ArrayList<CommandSpec>(Arrays.asList(
                open("list", inv -> format(inv, "list")),
                ManagedCommands.operation("get", "show", Access.OPEN, false, inv -> format(inv, "get"),
                        DataCommands.TYPE, DataCommands.PRESET),
                open("check", inv -> format(inv, "check"), DataCommands.TYPE, DataCommands.FORMAT),
                open("preview", inv -> format(inv, "preview"), DataCommands.TYPE, DataCommands.FORMAT,
                        DataCommands.FILE, DataCommands.CHARSET, DataCommands.PRESET, DataCommands.API, DataCommands.CONFIG, DataCommands.OVERLAY)));
        formats.addAll(RuleManagement.formats());
        r.register(group("format", Arrays.asList("fmt"), formats));
        r.register(group("policy", Arrays.asList("pol"), Arrays.asList(
                open("presets", inv -> policy(inv, "presets")),
                open("show", inv -> policy(inv, "show"), DataCommands.PRESET, DataCommands.BASE_PRESET),
                open("diff", inv -> policy(inv, "diff"), DataCommands.PRESET, DataCommands.BASE_PRESET),
                open("explain", inv -> policy(inv, "explain"), DataCommands.PRESET, DataCommands.TYPE))));
        List<CommandSpec> rules = new ArrayList<CommandSpec>(Arrays.asList(
                open("list", inv -> rule(inv, "list"), DataCommands.TYPE, ListQuery.SORT, ListQuery.LIMIT, ListQuery.PAGE),
                open("search", inv -> rule(inv, "search"), ListQuery.SORT, ListQuery.LIMIT, ListQuery.PAGE),
                open("info", inv -> rule(inv, "info")),
                open("validators", inv -> rule(inv, "validators")),
                open("check", InfoCommands::check, DataCommands.TYPE, PATTERN, PATTERN_FILE,
                        DataCommands.FORMAT, DataCommands.FILE, DataCommands.CHARSET)));
        rules.add(RuleSuggestCommand.spec()); // 샘플 기반 규칙 추천(ADV, 읽기 전용, 적용은 명시 옵션·인증)
        rules.addAll(RuleManagement.rules());
        r.register(group("rule", Arrays.asList("r", "rules"), rules));
    }

    private static CommandSpec group(String name, List<String> aliases, List<CommandSpec> children) {
        return new CommandSpec(name, aliases, Access.OPEN, java.util.Collections.<OptionSpec>emptyList(),
                "cmd." + name + ".summary", "cmd." + name + ".usage", null).withSubcommands(children);
    }

    private static CommandSpec open(String name, CommandSpec.Handler handler, OptionSpec... options) {
        return ManagedCommands.operation(name, Access.OPEN, false, handler, options);
    }

    /** CLI 표시 언어(ko/en)에 맞는 Locale. 프로파일·프리셋 이름 표시에서 공통으로 쓴다. */
    static Locale locale(Invocation inv) {
        return Messages.KO.equals(inv.msg.lang()) ? Locale.KOREAN : Locale.ENGLISH;
    }

    // ---------------- format ----------------

    private static ExitCode format(Invocation inv, String s) {
        // 도움말 구문 밖의 위치 인자는 조용히 무시하지 않는다(M93): list는 인자 없음, 그 밖은 유형 ID 하나까지.
        if ("list".equals(s)) {
            DataCommands.noArgs(inv);
        } else if (inv.args.size() > 1) {
            throw CliException.usage("err.tooManyArguments", inv.msg.get(inv.command.usageKey));
        }
        switch (s) {
            case "list": {
                if (inv.json) {
                    List<Object> rows = new ArrayList<Object>();
                    for (String d : DIRECTIVES) {
                        Map<String, Object> m = new LinkedHashMap<String, Object>();
                        m.put("syntax", d);
                        m.put("description", inv.msg.get("fmt.d." + key(d)));
                        rows.add(m);
                    }
                    Map<String, Object> data = new LinkedHashMap<String, Object>();
                    data.put("separator", ";");
                    data.put("directives", rows);
                    Commands.ok(inv, "format", data);
                    return ExitCode.OK;
                }
                // 설명이 터미널 폭을 넘으면 지시어 아래에 줄을 바꿔 표시한다(M25).
                int columns = CliOutput.listColumns();
                CliOutput.wrapped(inv.out, columns, inv.msg.get("fmt.header"));
                for (String d : DIRECTIVES) {
                    CliOutput.row(inv.out, columns, d, 24, inv.msg.get("fmt.d." + key(d)));
                }
                CliOutput.wrapped(inv.out, columns, inv.msg.get("fmt.example"));
                return ExitCode.OK;
            }
            case "get": {
                PrivacyType t = typeArg(inv);
                Policy p = DataCommands.policy(inv, DataCommands.PRESET, false);
                Map<String, Object> data = new LinkedHashMap<String, Object>();
                data.put("type", t.id());
                data.put("action", p.effectiveAction(t, null));
                data.put("format", p.effectiveFormat(t));
                data.put("mandatory", TypeCatalog.builtIn().get(t).mandatory());
                data.put("basis", previewBasis(inv));
                data.put("preset", p.preset().name());
                if (inv.json) {
                    Commands.ok(inv, "format", data);
                } else {
                    inv.out.println(inv.msg.get("preview.basis", previewBasis(inv), p.preset().name()));
                    inv.out.println(inv.msg.get("fmt.get", t.id(), data.get("action"), data.get("format"),
                            yes(inv, (Boolean) data.get("mandatory"))));
                }
                return ExitCode.OK;
            }
            case "check": {
                PrivacyType t = typeArg(inv);
                String f = inv.option("format");
                if (f == null) {
                    throw CliException.usage("err.formatRequired");
                }
                try {
                    io.javaprivacykit.policy.Policy.builder().format(t, f); // 같은 검증(문법·충돌·노출 상한)
                } catch (PrivacyKitException e) {
                    return reportInvalid(inv, "format", e.getMessage());
                }
                okLine(inv, "format", inv.msg.get("fmt.valid", t.id()));
                return ExitCode.OK;
            }
            case "preview": {
                PrivacyType t = typeArg(inv);
                String text = DataCommands.input(inv);
                String f = inv.option("format");
                io.javaprivacykit.config.JpkConfig cfg = DataCommands.independent(inv)
                        ? DataCommands.independentConfig(inv) : null;
                Policy previewPolicy = cfg == null ? DataCommands.policy(inv, DataCommands.PRESET, false)
                        : DataCommands.configuredPolicy(cfg, inv, DataCommands.PRESET, false);
                try (PrivacyKit kit = (cfg == null ? PrivacyKit.builder() : PrivacyKit.builder(cfg)).policy(previewPolicy).build()) {
                    if (!inv.json && !inv.quiet) {
                        inv.err.println(inv.msg.get("preview.basis", previewBasis(inv), previewPolicy.preset().name()));
                    }
                    List<Object> rows = new ArrayList<Object>();
                    for (String[] line : DataCommands.lines(text)) {
                        if (line[0].isEmpty() && line[1].isEmpty()) {
                            continue;
                        }
                        String masked = f == null ? kit.mask(t, line[0]) : kit.mask(t, line[0], f);
                        if (inv.json) {
                            rows.add(masked);
                        } else {
                            inv.out.print(masked + line[1]); // 입력 원문은 다시 출력하지 않고 줄 끝은 입력과 같게 유지
                        }
                    }
                    if (inv.json) {
                        Map<String, Object> data = new LinkedHashMap<String, Object>();
                        data.put("type", t.id());
                        data.put("format", f == null ? previewPolicy.effectiveFormat(t) : f);
                        data.put("basis", previewBasis(inv));
                        data.put("preset", previewPolicy.preset().name());
                        data.put("results", rows);
                        Commands.ok(inv, "format", data);
                    }
                }
                return ExitCode.OK;
            }
            default:
                throw CliException.usage("err.unknownSubcommand", inv.msg.get(inv.command.usageKey));
        }
    }

    private static String previewBasis(Invocation inv) {
        return DataCommands.independent(inv) ? "JAVA_API_CONFIG" : inv.option("preset") == null ? "JAVA_API_DEFAULT" : "EXPLICIT_PRESET";
    }

    private static String key(String syntax) {
        int c = syntax.indexOf(':');
        int b = syntax.indexOf('[');
        int end = c > 0 ? c : b > 0 ? b : syntax.length();
        return syntax.substring(0, end);
    }

    private static PrivacyType typeArg(Invocation inv) {
        String t = inv.option("type") != null ? inv.option("type") : inv.args.isEmpty() ? null : inv.args.get(0);
        if (t == null) {
            throw CliException.usage("err.typeRequired", inv.msg.get(inv.command.usageKey));
        }
        return DataCommands.type(t);
    }

    // ---------------- policy ----------------

    private static ExitCode policy(Invocation inv, String s) {
        DataCommands.noArgs(inv); // policy 하위 명령은 옵션만 받는다(M93).
        Locale loc = locale(inv);
        switch (s) {
            case "presets": {
                List<Object> rows = new ArrayList<Object>();
                for (Policy.Preset p : Policy.Preset.values()) {
                    if (inv.json) {
                        Map<String, Object> m = new LinkedHashMap<String, Object>();
                        m.put("preset", p.name());
                        m.put("name", p.displayName(loc));
                        m.put("description", p.description(loc));
                        m.put("useCase", p.useCase(loc));
                        m.put("protecting", p.protecting());
                        m.put("differencesFromDefault", Policy.of(p).differencesFrom(null).size());
                        rows.add(m);
                    } else {
                        inv.out.println(Commands.pad(p.name(), 10) + p.displayName(loc) + " - " + p.description(loc));
                        inv.out.println("           " + inv.msg.get("policy.useCase", p.useCase(loc))
                                + (p.protecting() ? "" : "  " + inv.msg.get("policy.detectOnly")));
                    }
                }
                if (inv.json) {
                    Map<String, Object> data = new LinkedHashMap<String, Object>();
                    data.put("presets", rows);
                    Commands.ok(inv, "policy", data);
                }
                return ExitCode.OK;
            }
            case "show":
            case "diff": {
                Policy p = DataCommands.policy(inv, DataCommands.PRESET, false);
                Policy base = DataCommands.policyFrom(inv.option("base-preset"), null);
                List<Policy.Difference> diffs = p.differencesFrom(base);
                int reductions = 0;
                List<Object> rows = new ArrayList<Object>();
                for (Policy.Difference d : diffs) {
                    reductions += d.reduction() ? 1 : 0;
                    Map<String, Object> m = new LinkedHashMap<String, Object>();
                    m.put("type", d.type().id());
                    m.put("item", d.item());
                    m.put("from", d.from());
                    m.put("to", d.to());
                    m.put("reduction", d.reduction());
                    rows.add(m);
                }
                if (inv.json) {
                    Map<String, Object> data = new LinkedHashMap<String, Object>();
                    data.put("preset", p.preset().name());
                    data.put("base", base.preset().name());
                    data.put("basis", previewBasis(inv));
                    data.put("preferredMode", p.preferredMode());
                    data.put("extraTypes", ids(p.extraTypes()));
                    data.put("strengthened", p.strengthenedTypes().size());
                    data.put("differences", rows);
                    data.put("reductions", reductions);
                    Commands.ok(inv, "policy", data);
                    return ExitCode.OK;
                }
                inv.out.println(inv.msg.get("preview.basis", previewBasis(inv), p.preset().name()));
                inv.out.println(inv.msg.get("policy.summary", p.preset().name(), p.preset().displayName(loc),
                        base.preset().name(), diffs.size(), reductions));
                if ("diff".equals(s) || inv.verbose) {
                    for (Policy.Difference d : diffs) {
                        inv.out.println("  " + d);
                    }
                }
                return ExitCode.OK;
            }
            case "explain": {
                PrivacyType t = typeArg(inv);
                Policy p = DataCommands.policy(inv, DataCommands.PRESET, false);
                TypeInfo i = TypeCatalog.builtIn().get(t);
                Map<String, Object> data = new LinkedHashMap<String, Object>();
                data.put("type", t.id());
                data.put("preset", p.preset().name());
                data.put("action", p.effectiveAction(t, null));
                data.put("format", p.effectiveFormat(t));
                data.put("mandatory", i.mandatory());
                data.put("enabled", i.enabledByDefault() || p.extraTypes().contains(t));
                data.put("strengthened", p.strengthenedTypes().contains(t));
                data.put("legal", i.legalCategory());
                if (inv.json) {
                    Commands.ok(inv, "policy", data);
                } else {
                    inv.out.println(inv.msg.get("policy.explain", t.id(), data.get("action"), data.get("format"),
                            yes(inv, i.mandatory()), yes(inv, (Boolean) data.get("enabled")),
                            yes(inv, (Boolean) data.get("strengthened")), i.legalCategory()));
                }
                return ExitCode.OK;
            }
            default:
                throw CliException.usage("err.unknownSubcommand", inv.msg.get(inv.command.usageKey));
        }
    }

    private static List<String> ids(Iterable<PrivacyType> ts) {
        List<String> out = new ArrayList<String>();
        for (PrivacyType t : ts) {
            out.add(t.id());
        }
        return out;
    }

    // ---------------- rule ----------------

    /** 내장 규칙 목록의 정렬 가능 필드(JSON 키와 같음) */
    private static final List<String> RULE_SORTABLE = Arrays.asList("id", "type", "method", "validator", "mandatory");

    /** 내장 규칙 JSON 표현 목록(카탈로그 순서) */
    private static List<Map<String, Object>> ruleMaps(List<RuleCatalog.RuleInfo> rules) {
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        for (RuleCatalog.RuleInfo r : rules) {
            out.add(ruleMap(r));
        }
        return out;
    }

    private static ExitCode rule(Invocation inv, String s) {
        // list·validators는 인자 없음, info는 규칙 ID 하나만 받는다(M93).
        if ("list".equals(s) || "validators".equals(s)) {
            DataCommands.noArgs(inv);
        } else if ("info".equals(s) && inv.args.size() > 1) {
            throw CliException.usage("err.tooManyArguments", inv.msg.get(inv.command.usageKey));
        }
        switch (s) {
            case "list": {
                List<RuleCatalog.RuleInfo> rules = inv.option("type") == null ? RuleCatalog.builtIn().all()
                        : RuleCatalog.builtIn().byType(DataCommands.type(inv.option("type")));
                // 공통 정렬·페이지/제한(CLI-103): 필터 결과를 정렬한 뒤 잘라 내고 total·count를 함께 알린다.
                ListQuery.Result page = ListQuery.apply(inv, ruleMaps(rules), RULE_SORTABLE);
                if (inv.json) {
                    Map<String, Object> data = new LinkedHashMap<String, Object>();
                    page.describe(data);
                    data.put("rules", page.items);
                    Commands.ok(inv, "rule", data);
                    return ExitCode.OK;
                }
                // 표가 터미널 폭을 넘으면 규칙 ID 아래에 방식·검증기·필수 여부를 들여 쓰는 세로형으로 표시한다(M25).
                int columns = CliOutput.listColumns();
                int idWidth = 34;
                int tail = 0;
                for (Map<String, Object> r : page.items) {
                    idWidth = Math.max(idWidth, CliOutput.width(String.valueOf(r.get("id"))));
                    tail = Math.max(tail, CliOutput.width(Boolean.TRUE.equals(r.get("mandatory"))
                            ? inv.msg.get("rule.mandatory") : inv.msg.get("rule.replaceable")));
                }
                boolean table = idWidth + 1 + 19 + 17 + tail <= columns;
                for (Map<String, Object> r : page.items) {
                    String validator = String.valueOf(r.get("validator")).isEmpty() ? "-" : String.valueOf(r.get("validator"));
                    String need = Boolean.TRUE.equals(r.get("mandatory")) ? inv.msg.get("rule.mandatory") : inv.msg.get("rule.replaceable");
                    if (table) {
                        inv.out.println(Commands.pad(String.valueOf(r.get("id")), idWidth) + Commands.pad(String.valueOf(r.get("method")), 18)
                                + Commands.pad(validator, 16) + need);
                    } else {
                        CliOutput.row(inv.out, columns, String.valueOf(r.get("id")), 0,
                                r.get("method") + " · " + validator + " · " + need);
                    }
                }
                if (!inv.quiet) {
                    inv.err.println(inv.msg.get("rule.count", page.total));
                }
                page.note(inv);
                return ExitCode.OK;
            }
            case "search": {
                // FORCE-03 검색: 규칙 ID·유형 ID·유형 이름(한/영)·탐지 방식·검증기에 키워드가 포함된 내장 규칙
                if (inv.args.size() != 1 || inv.args.get(0).trim().length() < 2) {
                    throw CliException.usage("err.missingArgument", inv.msg.get(inv.command.usageKey));
                }
                String k = inv.args.get(0).trim().toLowerCase(Locale.ROOT);
                List<RuleCatalog.RuleInfo> found = new ArrayList<RuleCatalog.RuleInfo>();
                for (RuleCatalog.RuleInfo r : RuleCatalog.builtIn().all()) {
                    io.javaprivacykit.classification.TypeInfo t =
                            io.javaprivacykit.classification.TypeCatalog.builtIn().find(r.type());
                    String hay = (r.id() + " " + r.type().id() + " " + r.method() + " " + r.validator() + " "
                            + r.detector() + " " + (t == null ? "" : t.nameKo() + " " + t.nameEn()))
                            .toLowerCase(Locale.ROOT);
                    if (hay.contains(k)) {
                        found.add(r);
                    }
                }
                ListQuery.Result page = ListQuery.apply(inv, ruleMaps(found), RULE_SORTABLE);
                if (inv.json) {
                    Map<String, Object> data = new LinkedHashMap<String, Object>();
                    page.describe(data);
                    data.put("rules", page.items);
                    Commands.ok(inv, "rule", data);
                    return ExitCode.OK;
                }
                // 검색 결과도 목록과 같은 폭 규칙을 쓴다(M25): 넘치면 ID 아래 유형·필수 여부를 세로형으로 표시한다.
                int columns = CliOutput.listColumns();
                int idWidth = 34;
                int tail = 0;
                for (Map<String, Object> r : page.items) {
                    idWidth = Math.max(idWidth, CliOutput.width(String.valueOf(r.get("id"))));
                    tail = Math.max(tail, CliOutput.width(Boolean.TRUE.equals(r.get("mandatory"))
                            ? inv.msg.get("rule.mandatory") : inv.msg.get("rule.replaceable")));
                }
                boolean table = idWidth + 1 + 21 + tail <= columns;
                for (Map<String, Object> r : page.items) {
                    String need = Boolean.TRUE.equals(r.get("mandatory")) ? inv.msg.get("rule.mandatory") : inv.msg.get("rule.replaceable");
                    if (table) {
                        inv.out.println(Commands.pad(String.valueOf(r.get("id")), idWidth) + Commands.pad(String.valueOf(r.get("type")), 20)
                                + need);
                    } else {
                        CliOutput.row(inv.out, columns, String.valueOf(r.get("id")), 0, r.get("type") + " · " + need);
                    }
                }
                if (!inv.quiet) {
                    inv.err.println(inv.msg.get("rule.count", page.total));
                }
                page.note(inv);
                return ExitCode.OK;
            }
            case "info": {
                if (inv.args.isEmpty()) {
                    throw CliException.usage("err.missingArgument", inv.msg.get(inv.command.usageKey));
                }
                RuleCatalog.RuleInfo r = RuleCatalog.builtIn().find(inv.args.get(0));
                if (r == null) {
                    throw new CliException(ErrorCode.INVALID_ARGUMENT, ExitCode.USAGE, "err.builtInRule",
                            JpkCli.safe(inv.args.get(0)));
                }
                if (inv.json) {
                    Commands.ok(inv, "rule", ruleMap(r));
                } else {
                    inv.out.println(inv.msg.get("rule.info", r.id(), r.type().id(), r.method(),
                            r.validator().isEmpty() ? "-" : r.validator(), r.detector(),
                            r.mandatory() ? inv.msg.get("rule.mandatory") : inv.msg.get("rule.replaceable")));
                    inv.out.println(inv.msg.get("rule.legal", r.legalCategory() == null ? "-" : r.legalCategory().name(),
                            r.legalBasis().isEmpty() ? "-" : String.join(", ", r.legalBasis())));
                    // 규칙별 근거의 시행일·대조일·검증 상태와 카탈로그 버전(KR-01, M24)
                    io.javaprivacykit.classification.TypeCatalog cat = io.javaprivacykit.classification.TypeCatalog.builtIn();
                    for (String id : r.legalBasis()) {
                        io.javaprivacykit.classification.LegalBasis b = cat.legalBasis(id);
                        inv.out.println("    " + inv.msg.get("type.info.basisLine", b.id(), b.title(), b.article(),
                                b.status().name(), TypeCommand.effectiveLabel(b), b.checkedDate()));
                    }
                    inv.out.println(inv.msg.get("rule.version", cat.version()));
                }
                return ExitCode.OK;
            }
            case "validators": {
                List<Object> rows = new ArrayList<Object>();
                for (DetectionPattern.Validator v : DetectionPattern.Validator.values()) {
                    String d = v.description(locale(inv));
                    if (inv.json) {
                        Map<String, Object> m = new LinkedHashMap<String, Object>();
                        m.put("name", v.name());
                        m.put("description", d);
                        rows.add(m);
                    } else {
                        inv.out.println(Commands.pad(v.name(), 14) + d);
                    }
                }
                if (inv.json) {
                    Map<String, Object> data = new LinkedHashMap<String, Object>();
                    data.put("validators", rows);
                    Commands.ok(inv, "rule", data);
                }
                return ExitCode.OK;
            }
            default:
                throw CliException.usage("err.unknownSubcommand", inv.msg.get(inv.command.usageKey));
        }
    }

    private static Map<String, Object> ruleMap(RuleCatalog.RuleInfo r) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("id", r.id());
        m.put("type", r.type().id());
        m.put("method", r.method());
        m.put("validator", r.validator());
        m.put("detector", r.detector());
        m.put("mandatory", r.mandatory());
        // 규칙별 법적 분류·근거 ID(M24): 유형 카탈로그와 같은 근거를 규칙 조회에서도 제공한다.
        m.put("legal", r.legalCategory());
        m.put("legalBasis", r.legalBasis());
        // 근거별 시행일·대조일·검증 상태와 규칙 카탈로그 버전(KR-01, M24). rule list --json의 Export에도 같은 값이 들어간다.
        io.javaprivacykit.classification.TypeCatalog cat = io.javaprivacykit.classification.TypeCatalog.builtIn();
        List<Object> details = new ArrayList<Object>();
        for (String id : r.legalBasis()) {
            io.javaprivacykit.classification.LegalBasis b = cat.legalBasis(id);
            Map<String, Object> d = new LinkedHashMap<String, Object>();
            d.put("id", b.id());
            d.put("article", b.article());
            d.put("checkedDate", b.checkedDate());
            d.put("effectiveDate", TypeCommand.effectiveLabel(b));
            d.put("status", b.status());
            details.add(d);
        }
        m.put("legalBasisDetails", details);
        m.put("catalogVersion", cat.version());
        return m;
    }

    /**
     * rule check: 정규식 호환성·안전성 검증 도우미(RX-06). 문법·미지원 문법(위치·대체 안내)·그룹, 입력이 있으면 일치 위치와
     * (-t·--format 지정 시) 예상 마스킹 결과. 정규식을 자동으로 고쳐 의미를 바꾸지 않는다.
     */
    /** rule check가 나열하는 최대 일치 수 */
    static final int MAX_CHECK_MATCHES = 1000;

    private static ExitCode check(Invocation inv) {
        String pattern = inv.option("pattern");
        // 도움말의 (--pattern REGEX | --pattern-file FILE)는 둘 중 하나만 허용한다. 동시 지정은 어느 쪽을 쓸지 모호하므로 거부한다(M86).
        if (pattern != null && inv.option("pattern-file") != null) {
            throw CliException.usage("err.patternConflict");
        }
        if (pattern == null && inv.option("pattern-file") != null) {
            try {
                pattern = new String(Files.readAllBytes(Paths.get(inv.option("pattern-file"))), StandardCharsets.UTF_8)
                        .replaceAll("[\\r\\n]+$", "");
            } catch (IOException e) {
                throw new CliException(ErrorCode.IO_FAILED, ExitCode.PROCESSING, "err.readFailed",
                        e.getClass().getSimpleName());
            }
        }
        if (pattern == null) {
            throw CliException.usage("err.patternRequired");
        }
        RulePattern re;
        try {
            re = RulePattern.compile(pattern, 0);
        } catch (RulePattern.RegexRejected e) {
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            data.put("valid", false);
            data.put("code", e.code());
            data.put("position", e.position());
            data.put("hint", e.hint());
            if (inv.json) {
                Commands.ok(inv, "rule", data, ExitCode.USAGE);
            } else {
                inv.out.println(inv.msg.get("rule.check.invalid", e.code(), e.position(), e.hint()));
            }
            return ExitCode.USAGE;
        }
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("valid", true);
        data.put("groups", re.groupCount());
        data.put("groupNames", re.groupNames().keySet());
        // -f를 생략하면 다른 데이터 명령과 같이 표준 입력을 검사한다. 대화형 터미널에서는 입력 대기로 멈추지 않도록 읽지 않는다(M85).
        boolean hasInput = inv.option("file") != null || inv.in != System.in || CliOutput.terminal() == null;
        List<Object> matches = new ArrayList<Object>();
        boolean truncated = false;
        if (hasInput) {
            String text = DataCommands.input(inv);
            PrivacyType t = inv.option("type") == null ? null : DataCommands.type(inv.option("type"));
            String fmt = inv.option("format");
            int from = 0;
            try (PrivacyKit kit = PrivacyKit.create()) {
                while (from <= text.length()) {
                    RulePattern.Match m = re.search(text, from, (long) (text.length() - from + 1) * 64 + 1000);
                    if (m == null) {
                        break;
                    }
                    if (matches.size() >= MAX_CHECK_MATCHES) {
                        // 표시 상한을 넘는 일치가 더 있으면 결과가 불완전함을 명시한다(M84).
                        truncated = true;
                        break;
                    }
                    Map<String, Object> x = new LinkedHashMap<String, Object>();
                    x.put("start", m.start());
                    x.put("end", m.end());
                    x.put("length", m.end() - m.start());
                    if (t != null) {
                        String v = text.substring(m.start(), m.end());
                        x.put("masked", fmt == null ? kit.mask(t, v) : kit.mask(t, v, fmt));
                    }
                    matches.add(x);
                    from = m.end() > m.start() ? m.end() : m.end() + 1;
                }
            } catch (RulePattern.BudgetExceeded e) {
                data.put("budgetExceeded", true);
            }
            data.put("matches", matches);
            // 일치 목록이 상한·작업 한도로 잘렸으면 불완전 결과다(CLI-06 종료 코드 3, M84).
            data.put("matchLimit", MAX_CHECK_MATCHES);
            data.put("truncated", truncated);
            data.put("complete", !truncated && !data.containsKey("budgetExceeded"));
        }
        ExitCode code = Boolean.FALSE.equals(data.get("complete")) ? ExitCode.PROCESSING : ExitCode.OK;
        if (inv.json) {
            Commands.ok(inv, "rule", data, code);
            return code;
        }
        inv.out.println(inv.msg.get("rule.check.valid", re.groupCount(), re.groupNames().keySet()));
        for (Object o : matches) {
            @SuppressWarnings("unchecked")
            Map<String, Object> x = (Map<String, Object>) o;
            inv.out.println("  " + x.get("start") + "-" + x.get("end") + " len=" + x.get("length")
                    + (x.containsKey("masked") ? "  " + x.get("masked") : ""));
        }
        if (data.containsKey("budgetExceeded")) {
            inv.out.println(inv.msg.get("rule.check.budget"));
        }
        if (truncated) {
            inv.out.println(inv.msg.get("rule.check.truncated", MAX_CHECK_MATCHES));
        }
        return code;
    }

    // ---------------- 공통 ----------------

    private static ExitCode reportInvalid(Invocation inv, String cmd, String why) {
        if (inv.json) {
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            data.put("valid", false);
            data.put("reason", why);
            Commands.ok(inv, cmd, data, ExitCode.USAGE);
        } else {
            inv.out.println(inv.msg.get("fmt.invalid", why));
        }
        return ExitCode.USAGE;
    }

    private static void okLine(Invocation inv, String cmd, String line) {
        if (inv.json) {
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            data.put("valid", true);
            Commands.ok(inv, cmd, data);
        } else {
            inv.out.println(line);
        }
    }

    private static String yes(Invocation inv, boolean b) {
        return inv.msg.get(b ? "value.yes" : "value.no");
    }
}
