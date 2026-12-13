package io.javaprivacykit.cli;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.config.JpkConfig.Section;
import io.javaprivacykit.policy.Policy;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 사전·전문 레이아웃·업무 프로파일을 공통 설정과 서명 저장소로 관리한다(CFG-04, API-07, MIG-01). */
final class BusinessSettingsCommands {
    private BusinessSettingsCommands() {
    }

    static void register(CommandRegistry registry) {
        group(registry, "dictionary", "dict",
                read("list", inv -> list(inv, Section.DICTIONARIES)),
                change("add", inv -> load(inv, Section.DICTIONARIES, null), DataCommands.FILE),
                change("remove", inv -> remove(inv, Section.DICTIONARIES)),
                change("import", inv -> load(inv, Section.DICTIONARIES, null), DataCommands.FILE),
                read("export", BusinessSettingsCommands::exportDictionary, DataCommands.OUTPUT),
                read("validate", BusinessSettingsCommands::validateDictionary, DataCommands.FILE),
                change("reset", inv -> save(inv, config(inv).reset(Section.DICTIONARIES))));
        group(registry, "layout", null,
                read("list", inv -> list(inv, Section.LAYOUTS)),
                change("add", inv -> load(inv, Section.LAYOUTS, null), DataCommands.FILE),
                read("test", BusinessSettingsCommands::testLayout, DataCommands.FILE, DataCommands.CHARSET),
                change("remove", inv -> remove(inv, Section.LAYOUTS)));
        group(registry, "profile", "prof",
                read("list", inv -> list(inv, Section.PROFILES)),
                read("show", BusinessSettingsCommands::showProfile),
                change("create", inv -> load(inv, Section.PROFILES, Boolean.FALSE), DataCommands.FILE),
                change("edit", inv -> load(inv, Section.PROFILES, Boolean.TRUE), DataCommands.FILE),
                change("clone", inv -> save(inv, config(inv).cloneProfile(id(inv, 0, 2), id(inv, 1, 2)))),
                change("activate", inv -> save(inv, config(inv).withProfile(id(inv, 0, 1)))),
                read("validate", BusinessSettingsCommands::validateProfile, DataCommands.FILE),
                read("diff", inv -> output(inv, "paths", config(inv).compareProfiles(id(inv, 0, 2), id(inv, 1, 2)))));
    }

    private static void group(CommandRegistry registry, String name, String alias, CommandSpec... operations) {
        registry.register(ManagedCommands.command(name, alias, Access.OPEN, null).withSubcommands(Arrays.asList(operations)));
    }

    private static CommandSpec read(String name, CommandSpec.Handler handler, OptionSpec... options) {
        return operation(name, handler, false, options);
    }

    private static CommandSpec change(String name, CommandSpec.Handler handler, OptionSpec... options) {
        return operation(name, handler, true, options);
    }

    private static CommandSpec operation(String name, CommandSpec.Handler handler, boolean change, OptionSpec... options) {
        List<OptionSpec> accepted = new ArrayList<OptionSpec>(Arrays.asList(options));
        accepted.add(AdminGate.PASS_FILE);
        if (change) {
            accepted.add(AdminGate.YES);
        }
        // 조회·검증에서는 저장 세션으로의 쓰기 진입점을 열지 않는다.
        return "list".equals(name)
                ? ManagedCommands.operation(name, "ls", Access.ADMIN, true, handler, accepted.toArray(new OptionSpec[0]))
                : ManagedCommands.operation(name, Access.ADMIN, true, handler, accepted.toArray(new OptionSpec[0]));
    }

    private static JpkConfig config(Invocation inv) {
        return inv.snapshot().config;
    }

    private static ExitCode list(Invocation inv, Section section) {
        DataCommands.noArgs(inv);
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        List<Object> summaries = new ArrayList<Object>();
        for (Map<String, Object> entry : config(inv).entries(section)) {
            Map<String, Object> summary = new LinkedHashMap<String, Object>();
            summary.put("id", entry.get("id"));
            summary.put("enabled", !Boolean.FALSE.equals(entry.get("enabled")));
            for (String key : Arrays.asList("name", "type", "purpose", "charset", "recordLength", "extends")) {
                if (entry.containsKey(key)) {
                    summary.put(key, entry.get(key));
                }
            }
            if (entry.get("entries") instanceof List) {
                summary.put("entryCount", ((List<?>) entry.get("entries")).size());
            }
            summaries.add(summary);
        }
        data.put("entries", summaries);
        if (section == Section.PROFILES) {
            // 내장 프로파일(프리셋)은 JSON 직렬화 가능한 목록으로 전달한다(배열 직접 전달 시 INTERNAL, R06).
            java.util.Locale loc = InfoCommands.locale(inv);
            List<Object> presets = new ArrayList<Object>();
            for (Policy.Preset preset : Policy.Preset.values()) {
                Map<String, Object> row = new LinkedHashMap<String, Object>();
                row.put("id", preset.name());
                row.put("name", preset.displayName(loc));
                row.put("description", preset.description(loc));
                presets.add(row);
            }
            data.put("presets", presets);
            data.put("activeProfile", config(inv).value("activeProfile"));
        }
        if (inv.json) {
            return ManagedCommands.output(inv, data);
        }
        // 사람용 출력: 항목을 한 줄씩 보여 준다(긴 JSON 한 줄 대신, 좁은 터미널에서도 읽을 수 있게).
        for (Map.Entry<String, Object> field : data.entrySet()) {
            Object value = field.getValue();
            if (!(value instanceof List)) {
                inv.out.println(field.getKey() + ": " + (value == null ? "-" : String.valueOf(value)));
                continue;
            }
            List<?> rows = (List<?>) value;
            inv.out.println(field.getKey() + " (" + rows.size() + "):");
            for (Object row : rows) {
                StringBuilder line = new StringBuilder("  ");
                for (Map.Entry<?, ?> cell : ((Map<?, ?>) row).entrySet()) {
                    if ("id".equals(cell.getKey())) {
                        line.append(Commands.pad(String.valueOf(cell.getValue()), 10));
                    } else if ("name".equals(cell.getKey()) || "description".equals(cell.getKey())) {
                        line.append(cell.getValue()).append("  ");
                    } else {
                        line.append(cell.getKey()).append('=').append(cell.getValue()).append("  ");
                    }
                }
                inv.out.println(line.toString().trim().isEmpty() ? "  -" : ("  " + line.toString().trim()));
            }
        }
        return ExitCode.OK;
    }

    private static ExitCode load(Invocation inv, Section section, Boolean existing) {
        DataCommands.noArgs(inv);
        JpkConfig candidate = config(inv).withSection(section, path(inv, "file", "err.configFileRequired"), existing);
        return save(inv, candidate);
    }

    private static ExitCode remove(Invocation inv, Section section) {
        return save(inv, config(inv).withoutEntry(section, id(inv, 0, 1)));
    }

    private static ExitCode exportDictionary(Invocation inv) {
        DataCommands.noArgs(inv);
        Path target = path(inv, "output", "err.exportOutput");
        OutputPaths.write(inv, target, config(inv).sectionYaml(Section.DICTIONARIES).getBytes(StandardCharsets.UTF_8), false);
        return output(inv, "written", true);
    }

    private static ExitCode validateDictionary(Invocation inv) {
        DataCommands.noArgs(inv);
        config(inv).withSection(Section.DICTIONARIES, path(inv, "file", "err.configFileRequired"));
        return output(inv, "valid", true);
    }

    private static ExitCode showProfile(Invocation inv) {
        String id = id(inv, 0, 1);
        JpkConfig current = config(inv);
        JpkConfig selected = current.withProfile(id);
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("id", id);
        data.put("preset", selected.policy().preset().name());
        Map<String, Object> entry = current.entry(Section.PROFILES, id);
        if (entry != null) {
            for (String key : Arrays.asList("name", "description", "enabled", "extends")) {
                data.put(key, entry.get(key));
            }
        }
        data.put("paths", selected.changedPaths(current));
        return ManagedCommands.output(inv, data);
    }

    private static ExitCode validateProfile(Invocation inv) {
        if (inv.option("file") != null) {
            DataCommands.noArgs(inv);
            config(inv).withSection(Section.PROFILES, Paths.get(inv.option("file")));
        } else {
            config(inv).withProfile(id(inv, 0, 1));
        }
        return output(inv, "valid", true);
    }

    private static ExitCode testLayout(Invocation inv) {
        String explicit = inv.args.isEmpty() ? null : id(inv, 0, 1);
        try (PrivacyKit kit = inv.store().builder(config(inv)).build()) {
            ProtectionResult result;
            String id = explicit;
            if (id == null) {
                String input = DataCommands.input(inv);
                id = kit.selectLayout(input);
                if (id == null) {
                    throw CliException.usage("err.layoutMatch");
                }
                result = kit.protectRecord(input, id, null);
            } else {
                if (inv.option("charset") != null) {
                    throw CliException.usage("err.layoutCharset");
                }
                result = kit.protectRecordBytes(DataCommands.inputBytes(inv), id, null);
            }
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            data.put("layout", id);
            data.put("findings", result.items().size());
            data.put("completeness", result.completeness().name());
            data.put("blocked", result.blocked());
            data.put("warnings", result.warnings());
            ExitCode status = result.blocked() || result.completeness() != io.javaprivacykit.detection.Completeness.COMPLETE
                    ? ExitCode.PROCESSING : ExitCode.OK;
            Commands.ok(inv, "layout test", data, status);
            return status;
        }
    }

    private static ExitCode save(Invocation inv, JpkConfig candidate) {
        return ManagedCommands.save(inv, candidate, "business-settings." + inv.command.name);
    }

    private static ExitCode output(Invocation inv, String key, Object value) {
        return ManagedCommands.output(inv, Collections.singletonMap(key, value));
    }

    private static String id(Invocation inv, int index, int size) {
        if (inv.args.size() != size || !inv.args.get(index).matches("[A-Z][A-Z0-9_]{1,63}")) {
            throw CliException.usage("err.businessId");
        }
        return inv.args.get(index);
    }

    private static Path path(Invocation inv, String key, String error) {
        String option = inv.option(key);
        if (option == null) {
            throw CliException.usage(error);
        }
        return Paths.get(option);
    }
}
