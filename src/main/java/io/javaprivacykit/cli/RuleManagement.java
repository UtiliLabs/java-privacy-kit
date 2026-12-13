package io.javaprivacykit.cli;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.RuleCatalog;
import io.javaprivacykit.internal.yaml.Yaml;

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

/** 규칙·패턴·마스킹 포맷의 인증된 변경을 동일한 서명 설정 저장소에 연결한다. */
final class RuleManagement {

    private static final OptionSpec KIND = new OptionSpec("kind", (char) 0, true, "opt.ruleKind");

    private RuleManagement() {
    }

    static List<CommandSpec> formats() {
        return Arrays.asList(operation("set", inv -> format(inv, false), DataCommands.TYPE, DataCommands.FORMAT),
                operation("reset", inv -> format(inv, true), DataCommands.TYPE),
                ManagedCommands.operation("effective", Access.ADMIN, true, RuleManagement::effectiveFormat,
                        DataCommands.TYPE, AdminGate.PASS_FILE));
    }

    static List<CommandSpec> rules() {
        return Arrays.asList(
                operation("add", inv -> writeRules(inv, false), DataCommands.FILE, KIND),
                operation("edit", inv -> writeRules(inv, true), DataCommands.FILE, KIND),
                operation("enable", inv -> toggle(inv, true), KIND),
                operation("disable", inv -> toggle(inv, false), KIND),
                operation("remove", RuleManagement::remove, KIND),
                operation("clone", RuleManagement::clone, KIND),
                operation("replace", RuleManagement::replace, DataCommands.FILE),
                operation("reset", RuleManagement::reset, KIND),
                ManagedCommands.operation("test", Access.ADMIN, true, RuleManagement::test, AdminGate.PASS_FILE),
                ManagedCommands.operation("configured", Access.ADMIN, true, RuleManagement::configured,
                        KIND, AdminGate.PASS_FILE, ListQuery.SORT, ListQuery.LIMIT, ListQuery.PAGE));
    }

    private static CommandSpec operation(String name, CommandSpec.Handler handler, OptionSpec... options) {
        List<OptionSpec> all = new ArrayList<OptionSpec>(Arrays.asList(options));
        all.add(AdminGate.PASS_FILE);
        all.add(AdminGate.YES);
        return ManagedCommands.operation(name, Access.ADMIN, true, handler, all.toArray(new OptionSpec[0]));
    }

    private static ExitCode format(Invocation inv, boolean reset) {
        String type = inv.option("type");
        String format = inv.option("format");
        if (!inv.args.isEmpty() || type == null || !reset && format == null) {
            throw CliException.usage("err.manageFormat");
        }
        Map<String, Object> formats = Collections.<String, Object>singletonMap(DataCommands.type(type).id(), format);
        return save(inv, singleton("policy", singleton("formats", formats)), reset ? "format.reset" : "format.set");
    }

    private static ExitCode effectiveFormat(Invocation inv) {
        DataCommands.noArgs(inv);
        String type = inv.option("type");
        if (type == null) {
            throw CliException.usage("err.manageFormat");
        }
        JpkConfig config = inv.snapshot().config;
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("type", DataCommands.type(type).id());
        data.put("format", config.policy().effectiveFormat(DataCommands.type(type)));
        data.put("basis", "MANAGED_EFFECTIVE");
        data.put("source", config.origin("policy.formats." + DataCommands.type(type).id()));
        data.put("revision", config.revision());
        return ManagedCommands.output(inv, data);
    }

    private static ExitCode configured(Invocation inv) {
        if (inv.args.size() > 1) {
            throw CliException.usage("err.manageRule");
        }
        List<Object> rules = new ArrayList<Object>();
        JpkConfig config = inv.snapshot().config;
        String requested = inv.args.isEmpty() ? null : id(inv.args.get(0));
        List<String> sections = requested != null && inv.option("kind") == null
                ? Arrays.asList("rules", "patterns") : Collections.singletonList(section(inv));
        for (String section : sections) {
            configuredEntries(config, section, requested, rules);
        }
        if (requested != null && rules.isEmpty()) {
            throw CliException.usage("err.unknownRule", JpkCli.safe(requested));
        }
        // 공통 정렬·페이지/제한(CLI-103, FQA-34): 기본은 설정 순서 전체, 정렬·제한은 선택 사항이다.
        List<Map<String, Object>> maps = new ArrayList<Map<String, Object>>();
        for (Object o : rules) {
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) o;
            maps.add(m);
        }
        ListQuery.Result page = ListQuery.apply(inv, maps, Arrays.asList("id", "type", "enabled", "priority"));
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put(sections.size() == 1 ? sections.get(0) : "entries", page.items);
        page.describe(out);
        out.put("basis", "MANAGED_EFFECTIVE");
        out.put("revision", config.revision());
        page.note(inv);
        return ManagedCommands.output(inv, out);
    }

    private static void configuredEntries(JpkConfig config, String section, String requested, List<Object> rules) {
        for (Object value : (List<?>) config.value(section)) {
            Map<?, ?> setting = (Map<?, ?>) value;
            if (requested != null && !requested.equals(setting.get("id"))) {
                continue;
            }
            Map<String, Object> safe = new LinkedHashMap<String, Object>();
            safe.put("id", setting.get("id"));
            safe.put("type", setting.get("type"));
            // 저장된 개별 스위치와 그룹 비활성화를 합산하되 원래 설정값은 바꾸지 않는다.
            boolean groupDisabled="rules".equals(section)&&setting.get("group")!=null
                    && ((List<?>)config.value("policy.disableRuleGroups")).contains(setting.get("group"));
            safe.put("enabled", !Boolean.FALSE.equals(setting.get("enabled"))&&!groupDisabled);
            if(groupDisabled) safe.put("groupDisabled",true);
            safe.put("priority", setting.get("priority"));
            // 규칙별 이력과 설명만 조회한다. 정규식·테스트 입력·제외 리터럴 원문은 반환하지 않는다.
            for(String key:Arrays.asList("name","description")){
                Object label=setting.get(key);
                if(label!=null)safe.put(key,safeLabel(label.toString()));
            }
            safe.put("createdRevision",setting.get("createdRevision"));
            safe.put("updatedRevision",setting.get("updatedRevision"));
            safe.put("source",setting.containsKey("source")?setting.get("source"):config.origin(section+"#"+setting.get("id")));
            if("rules".equals(section)&&setting.containsKey("group"))safe.put("group",setting.get("group"));
            if (requested != null) {
                for (String key : Arrays.asList("action", "format", "scope", "validator", "group", "maxMatches", "match", "expires", "unit", "charset", "caseInsensitive", "targetGroup")) {
                    if (setting.containsKey(key)) {
                        safe.put(key, setting.get(key));
                    }
                }
                safe.put("testCases", setting.get("tests") instanceof List ? ((List<?>) setting.get("tests")).size() : 0);
                safe.put("section", section);
                Map<String,Object> exclusions=new LinkedHashMap<>();
                for(String key:Arrays.asList("excludePatterns","negative")){
                    Object list=setting.get(key);
                    if(list instanceof List)exclusions.put(key,((List<?>)list).size());
                }
                if(setting.get("steps") instanceof List){
                    int index=0;
                    for(Object item:(List<?>)setting.get("steps")){
                        Map<?,?> step=(Map<?,?>)item;
                        if(step.containsKey("notExpect"))exclusions.put("steps["+index+"].notExpect","[hidden]");
                        if(step.containsKey("notClass"))exclusions.put("steps["+index+"].notClass",step.get("notClass"));
                        index++;
                    }
                }
                safe.put("exclusions",exclusions);
            }
            rules.add(safe);
        }
    }

    /** 설명에는 식별용 짧은 단어만 표시하고 값·제어 문자·긴 토큰은 숨긴다. */
    private static String safeLabel(String text){
        if(text.length()>160||!text.matches("[가-힣A-Za-z _-]+"))return "[hidden]";
        for(String word:text.split("[ _-]+"))if(word.length()>24)return "[hidden]";
        return text;
    }

    private static ExitCode writeRules(Invocation inv, boolean edit) {
        DataCommands.noArgs(inv);
        String section = section(inv);
        List<Map<String, Object>> patch = edit ? editPatch(inv,section) : file(inv, section);
        JpkConfig base = inv.snapshot().config;
        for (Map<String, Object> rule : patch) {
            String id = (String) rule.get("id");
            if (RuleCatalog.builtIn().find(id) != null || (find(base, section, id) != null) != edit) {
                throw CliException.usage("err.ruleIdConflict", JpkCli.safe(id));
            }
        }
        JpkConfig candidate = base.override(Yaml.write(singleton(section, patch)));
        // 명시 합성 시험 사례가 실패하는 강제 규칙은 저장 전에 거부한다(M37). 실패 사례 번호만 알리고 값은 출력하지 않는다.
        if ("rules".equals(section)) {
            Set<String> ids = new LinkedHashSet<String>();
            for (Map<String, Object> rule : patch) {
                ids.add((String) rule.get("id"));
            }
            List<String> failed = new ArrayList<String>();
            try (io.javaprivacykit.PrivacyKit kit = inv.store().builder(candidate).build()) {
                for (String f : kit.testRules()) {
                    if (ids.contains(f.substring(0, Math.max(0, f.lastIndexOf('#'))))) {
                        failed.add(f);
                    }
                }
            }
            if (!failed.isEmpty()) {
                throw CliException.usage("err.ruleTestFailed", String.join(", ", failed));
            }
        }
        return ManagedCommands.save(inv, candidate, edit ? "rule.edit" : "rule.add");
    }

    private static ExitCode replace(Invocation inv) {
        String id = value(inv);
        RuleCatalog.RuleInfo builtIn = RuleCatalog.builtIn().find(id);
        if (builtIn == null || builtIn.mandatory()) {
            throw CliException.usage("err.ruleReplace");
        }
        List<Map<String, Object>> patch = file(inv, "patterns");
        if (patch.size() != 1) {
            throw CliException.usage("err.ruleReplace");
        }
        Map<String, Object> replacement = patch.get(0);
        String replacementId = (String) replacement.get("id");
        if (!builtIn.type().id().equals(replacement.get("type")) || RuleCatalog.builtIn().find(replacementId) != null
                || find(inv.snapshot().config, "patterns", replacementId) != null) {
            throw CliException.usage("err.ruleReplace");
        }
        // 내장 규칙 비활성화와 대체 패턴 추가를 한 revision으로 적용한다.
        Map<String, Object> change = new LinkedHashMap<String, Object>();
        change.put("policy", builtinToggle(inv.snapshot().config, id, false));
        change.put("patterns", patch);
        return save(inv, change, "rule.replace");
    }

    private static ExitCode toggle(Invocation inv, boolean enable) {
        if (inv.args.size() == 2 && "group".equals(inv.args.get(0)) && inv.option("kind") == null) {
            return toggleGroup(inv, inv.args.get(1), enable);
        }
        String id = value(inv);
        RuleCatalog.RuleInfo rule = RuleCatalog.builtIn().find(id);
        JpkConfig base = inv.snapshot().config;
        if (rule != null && inv.option("kind") == null) {
            if (!enable && rule.mandatory()) {
                throw CliException.usage("err.mandatoryType");
            }
            return save(inv, singleton("policy", builtinToggle(base, id, enable)), "rule.toggle");
        }
        id = id(id);
        String section = section(inv);
        require(base, section, id);
        return single(inv, section, id, "enabled", enable, "rule.toggle");
    }

    private static ExitCode remove(Invocation inv) {
        String section = section(inv);
        String id = operand(inv);
        require(inv.snapshot().config, section, id);
        return single(inv, section, id, "remove", true, "rule.remove");
    }

    /**
     * 규칙 초기화(FORCE-03): 옵션 없으면 내장 규칙 설정(ID별 설정·보호 제외·그룹 비활성)을 기본값으로 되돌리고,
     * --kind forced|automatic이면 해당 사용자 규칙 전체를 삭제한다. 다른 설정은 바꾸지 않는다(CFG-20 선택 범위 reset).
     */
    private static ExitCode reset(Invocation inv) {
        DataCommands.noArgs(inv);
        Map<String, Object> patch = new LinkedHashMap<String, Object>();
        if (inv.option("kind") == null) {
            Map<String, Object> policy = new LinkedHashMap<String, Object>();
            policy.put("ruleOverrides", null); // null = 운영 기본값(빈 목록)으로 복원
            policy.put("excludeRules", null);
            policy.put("disableRuleGroups", null);
            patch.put("policy", policy);
        } else {
            patch.put(section(inv), null);
        }
        return save(inv, patch, "rule.reset");
    }

    /** 운영 설정에 등록된 강제 규칙의 합성 테스트 케이스를 실행한다(결과에 원문 없음, 실패 ID만). */
    private static ExitCode test(Invocation inv) {
        DataCommands.noArgs(inv);
        List<String> failed;
        int rules;
        int cases = 0;
        int untested = 0;
        JpkConfig config = inv.snapshot().config;
        try (io.javaprivacykit.PrivacyKit kit = inv.store().builder(config).build()) {
            failed = kit.testRules();
            rules = kit.rules().size();
            for (io.javaprivacykit.detection.ForcedRule rule : kit.rules().values()) {
                int count = rule.testCases().size();
                cases += count;
                untested += count == 0 ? 1 : 0;
            }
        }
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("rules", rules);
        data.put("failed", failed);
        data.put("executed", cases);
        data.put("passed", cases - failed.size());
        data.put("untestedRules", untested);
        data.put("basis", "MANAGED_EFFECTIVE");
        data.put("revision", config.revision());
        ExitCode exit = (failed.isEmpty() ? ExitCode.OK : ExitCode.FINDINGS)
                .combine(cases == 0 || untested > 0 ? ExitCode.PROCESSING : ExitCode.OK);
        if (inv.json) {
            Commands.ok(inv, "rule", data, exit);
        } else {
            inv.out.println(inv.msg.get("rule.testResult", rules, failed.size(), failed.isEmpty() ? "" : " " + failed));
            inv.out.println(inv.msg.get("rule.testCoverage", cases, cases - failed.size(), untested, config.revision()));
        }
        return exit;
    }

    private static ExitCode clone(Invocation inv) {
        if (inv.args.size() != 2) {
            throw CliException.usage("err.manageRule");
        }
        String source = id(inv.args.get(0));
        String target = id(inv.args.get(1));
        String section = section(inv);
        JpkConfig base = inv.snapshot().config;
        Map<String, Object> copy = new LinkedHashMap<String, Object>(require(base, section, source));
        if (find(base, section, target) != null || RuleCatalog.builtIn().find(target) != null) {
            throw CliException.usage("err.ruleIdConflict", JpkCli.safe(target));
        }
        copy.put("id", target);
        return save(inv, singleton(section, Collections.singletonList(copy)), "rule.clone");
    }

    /** 기존 보호 제외 목록을 보존하면서 정확한 내장 ID의 탐지 상태를 변경한다. */
    private static Map<String, Object> builtinToggle(JpkConfig base, String id, boolean enable) {
        List<Object> ids = new ArrayList<Object>((List<?>) base.value("policy.excludeRules"));
        ids.remove(id);
        Map<String, Object> rule = new LinkedHashMap<String, Object>();
        rule.put("id", id);
        rule.put("enabled", enable);
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("excludeRules", ids);
        result.put("ruleOverrides", Collections.singletonList(rule));
        return result;
    }

    private static ExitCode toggleGroup(Invocation inv, String group, boolean enable) {
        // 재활성화할 때 개별 규칙의 원래 enabled 설정을 유지한다.
        boolean known = Arrays.asList("NUMBER", "TOKEN", "SYSTEM", "FIELD", "KOREAN").contains(group);
        for (Object row : (List<?>) inv.snapshot().config.value("rules"))
                known |= group.equals(((Map<?,?>) row).get("group"));
        if (!known) {
            throw CliException.usage("err.ruleGroup");
        }
        List<Object> groups = new ArrayList<Object>((List<?>) inv.snapshot().config.value("policy.disableRuleGroups"));
        groups.remove(group);
        if (!enable) {
            groups.add(group);
        }
        return save(inv, singleton("policy", singleton("disableRuleGroups", groups)), "rule.group.toggle");
    }

    private static ExitCode single(Invocation inv, String section, String id, String key, Object value, String action) {
        Map<String, Object> rule = new LinkedHashMap<String, Object>();
        rule.put("id", id);
        rule.put(key, value);
        return save(inv, singleton(section, Collections.singletonList(rule)), action);
    }

    private static ExitCode save(Invocation inv, Map<String, Object> patch, String action) {
        return ManagedCommands.save(inv, inv.snapshot().config.override(Yaml.write(patch)), action);
    }

    private static Map<String, Object> singleton(String key, Object value) {
        return Collections.singletonMap(key, value);
    }

    private static String operand(Invocation inv) {
        return id(value(inv));
    }

    private static String value(Invocation inv) {
        if (inv.args.size() != 1) {
            throw CliException.usage("err.manageRule");
        }
        return inv.args.get(0);
    }

    private static String id(String value) {
        return PrivacyType.of(value.toUpperCase(Locale.ROOT)).id();
    }

    private static String section(Invocation inv) {
        String kind = inv.option("kind");
        if (kind == null || "forced".equals(kind)) {
            return "rules";
        }
        if ("automatic".equals(kind)) {
            return "patterns";
        }
        throw CliException.usage("err.manageRule");
    }

    /** 수정은 기존 ID 위에 명시 필드만 병합한다. 누락된 설정이 기본값으로 덮이기 전에 원본 층만 읽는다. */
    @SuppressWarnings("unchecked")
    private static List<Map<String,Object>> editPatch(Invocation inv,String section){
        if(inv.option("file")==null)throw CliException.usage("err.configFileRequired");
        try{
            Object root=Yaml.parse(io.javaprivacykit.internal.store.Home.read(Paths.get(inv.option("file")),Yaml.MAX_BYTES)).root();
            Object items=root instanceof Map?((Map<?,?>)root).get(section):null;
            if(!(items instanceof List)||((List<?>)items).isEmpty())throw CliException.usage("err.manageRule");
            for(Object item:(List<?>)items){
                if(!(item instanceof Map)||!(((Map<?,?>)item).get("id") instanceof String)
                        ||Boolean.TRUE.equals(((Map<?,?>)item).get("remove")))throw CliException.usage("err.manageRule");
            }
            // 검증·컴파일은 writeRules의 공통 override에서 병합된 규칙을 대상으로 수행한다.
            return (List<Map<String,Object>>)items;
        }catch(Yaml.YamlError invalid){throw CliException.usage("err.manageRule");}
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> file(Invocation inv, String section) {
        if (inv.option("file") == null) {
            throw CliException.usage("err.configFileRequired");
        }
        List<Map<String, Object>> rules = (List<Map<String, Object>>) JpkConfig.defaults(JpkConfig.Scope.CLI)
                .withFiles(Paths.get(inv.option("file"))).value(section);
        if (rules.isEmpty()) {
            throw CliException.usage("err.manageRule");
        }
        return rules;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> find(JpkConfig config, String section, String id) {
        for (Map<String, Object> rule : (List<Map<String, Object>>) config.value(section)) {
            if (id.equals(rule.get("id"))) {
                return rule;
            }
        }
        return null;
    }

    private static Map<String, Object> require(JpkConfig config, String section, String id) {
        Map<String, Object> rule = find(config, section, id);
        if (rule == null) {
            throw CliException.usage("err.ruleIdConflict", JpkCli.safe(id));
        }
        return rule;
    }
}
