package io.javaprivacykit.cli;

import io.javaprivacykit.classification.LegalBasis;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.SupportStatus;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeGroup;
import io.javaprivacykit.classification.TypeInfo;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.i18n.Messages;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * {@code type} 명령: 유형 카탈로그 조회(KR-12). 읽기 전용이며 설정·상태를 바꾸지 않는다.
 * 하위 명령: list|ls(기본) [--group 그룹] [--search 검색어] [--legal 법적분류] [--status 지원상태] [--enabled true|false]
 * [--sort 필드] [--limit N] [--page N], info|show 유형ID. Java API {@link TypeCatalog#search}와 같은 데이터·조건을 쓴다(API-07, EXT-21).
 */
final class TypeCommand {

    private TypeCommand() {
    }

    static List<CommandSpec> operations() {
        return Arrays.asList(
                ManagedCommands.operation("list", Access.OPEN, false, TypeCommand::list,
                        new OptionSpec("group", (char) 0, true, "opt.group"), SEARCH, LEGAL, STATUS, ENABLED,
                        ListQuery.SORT, ListQuery.LIMIT, ListQuery.PAGE),
                ManagedCommands.operation("info", Access.OPEN, false, TypeCommand::show));
    }

    /** 이름·코드 부분 검색어 */
    static final OptionSpec SEARCH = new OptionSpec("search", (char) 0, true, "opt.search");
    /** 법적 분류 필터 */
    static final OptionSpec LEGAL = new OptionSpec("legal", (char) 0, true, "opt.legal");
    /** 현재 지원 상태 필터 */
    static final OptionSpec STATUS = new OptionSpec("status", (char) 0, true, "opt.status");
    /** 기본 활성 여부 필터 */
    static final OptionSpec ENABLED = new OptionSpec("enabled", (char) 0, true, "opt.enabled");
    /** 정렬 가능한 필드(JSON 키와 같음) */
    private static final List<String> SORTABLE = Arrays.asList("id", "group", "legal", "risk", "enabled", "mandatory", "method",
            "status", "target");

    private static ExitCode show(Invocation inv) {
        if (inv.args.size() != 1) {
            throw CliException.usage(inv.args.isEmpty() ? "err.missingArgument" : "err.tooManyArguments",
                    inv.msg.get("cmd.type.usage"));
        }
        return info(inv, inv.args.get(0));
    }

    /** 목록: 그룹·법적 분류·지원 상태·기본 활성 필터, 이름·코드 검색, 정렬·페이지/제한(EXT-21, CLI-103) */
    static ExitCode list(Invocation inv) {
        DataCommands.noArgs(inv);
        TypeCatalog cat = TypeCatalog.builtIn();
        String g = inv.option("group");
        List<TypeInfo> matched = cat.search(inv.option("search"), g == null ? null : group(inv, g),
                choice(inv, "legal", io.javaprivacykit.classification.LegalCategory.class),
                choice(inv, "status", SupportStatus.class), flag(inv, "enabled"));
        List<Map<String, Object>> maps = new ArrayList<Map<String, Object>>();
        Map<Object, TypeInfo> byId = new LinkedHashMap<Object, TypeInfo>();
        for (TypeInfo i : matched) {
            Map<String, Object> m = toMap(i);
            maps.add(m);
            byId.put(m.get("id"), i);
        }
        ListQuery.Result page = ListQuery.apply(inv, maps, SORTABLE);
        List<TypeInfo> items = new ArrayList<TypeInfo>();
        for (Map<String, Object> m : page.items) {
            items.add(byId.get(m.get("id")));
        }
        // 요약 수치는 필터 결과 전체 기준이다(페이지와 무관).
        int enabled = 0;
        int mandatory = 0;
        int implemented = 0;
        for (TypeInfo i : matched) {
            enabled += i.enabledByDefault() ? 1 : 0;
            mandatory += i.mandatory() ? 1 : 0;
            implemented += i.supportStatus() != SupportStatus.NOT_IMPLEMENTED ? 1 : 0;
        }
        if (inv.json) {
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            data.put("catalogVersion", cat.version());
            page.describe(data);
            data.put("enabledByDefault", enabled);
            data.put("mandatory", mandatory);
            data.put("implemented", implemented);
            data.put("types", page.items);
            Commands.ok(inv, "type", data);
            return ExitCode.OK;
        }
        int w = 4;
        for (TypeInfo i : items) {
            w = Math.max(w, i.type().id().length());
        }
        Messages m = inv.msg;
        // 터미널 폭에 맞춰 넓은 표 → 간략 표(ID·상태·이름) → 세로형 순으로 고른다(M25, CLI-UX-02). 상세는 type info로 안내한다.
        int columns = CliOutput.listColumns();
        int names = CliOutput.width(m.get("type.col.name"));
        for (TypeInfo i : items) {
            names = Math.max(names, CliOutput.width(name(inv, i)));
        }
        boolean wide = w + 1 + 22 + 20 + 9 + 13 + 15 + 34 + names <= columns;
        if (!wide && w + 1 + 13 + names <= columns) {
            inv.out.println(Commands.pad(m.get("type.col.id"), w) + Commands.pad(m.get("type.col.flags"), 12) + m.get("type.col.name"));
            for (TypeInfo i : items) {
                String flags = (i.enabledByDefault() ? m.get("type.flag.enabled") : m.get("type.flag.disabled"))
                        + (i.mandatory() ? "," + m.get("type.flag.mandatory") : "");
                inv.out.println(Commands.pad(i.type().id(), w) + Commands.pad(flags, 12) + name(inv, i));
            }
            if (!inv.quiet) {
                inv.out.println();
                CliOutput.wrapped(inv.out, CliOutput.listColumns(), m.get("type.summary", matched.size(), enabled, mandatory, implemented));
            }
            page.note(inv);
            return ExitCode.OK;
        }
        if (!wide) {
            // 세로형: ID 줄 아래에 상태·이름을 들여 쓰며 폭을 넘으면 단어 단위로 줄을 바꾼다.
            for (TypeInfo i : items) {
                String flags = (i.enabledByDefault() ? m.get("type.flag.enabled") : m.get("type.flag.disabled"))
                        + (i.mandatory() ? "," + m.get("type.flag.mandatory") : "");
                CliOutput.row(inv.out, columns, i.type().id(), 0, flags + " · " + name(inv, i));
            }
            if (!inv.quiet) {
                inv.out.println();
                CliOutput.wrapped(inv.out, CliOutput.listColumns(), m.get("type.summary", matched.size(), enabled, mandatory, implemented));
            }
            page.note(inv);
            return ExitCode.OK;
        }
        inv.out.println(Commands.pad(m.get("type.col.id"), w) + Commands.pad(m.get("type.col.group"), 21)
                + Commands.pad(m.get("type.col.legal"), 19) + Commands.pad(m.get("type.col.risk"), 8)
                + Commands.pad(m.get("type.col.flags"), 12) + Commands.pad(m.get("type.col.format"), 14)
                + Commands.pad(m.get("type.col.status"), 33) + m.get("type.col.name"));
        for (TypeInfo i : items) {
            String flags = (i.enabledByDefault() ? m.get("type.flag.enabled") : m.get("type.flag.disabled"))
                    + (i.mandatory() ? "," + m.get("type.flag.mandatory") : "");
            inv.out.println(Commands.pad(i.type().id(), w) + Commands.pad(i.group().name(), 21)
                    + Commands.pad(i.legalCategory().name(), 19) + Commands.pad(i.riskLevel().name(), 8)
                    + Commands.pad(flags, 12) + Commands.pad(i.defaultFormat(), 14)
                    + Commands.pad(i.targetSupport() + "/" + i.supportStatus(), 33) + name(inv, i));
        }
        if (!inv.quiet) {
            inv.out.println();
            CliOutput.wrapped(inv.out, CliOutput.listColumns(), m.get("type.summary", matched.size(), enabled, mandatory, implemented));
        }
        page.note(inv);
        return ExitCode.OK;
    }

    /** 열거형 필터 값(대소문자 무시). 잘못되면 사용 가능한 값을 안내한다. */
    private static <E extends Enum<E>> E choice(Invocation inv, String option, Class<E> type) {
        String v = inv.option(option);
        if (v == null) {
            return null;
        }
        try {
            return Enum.valueOf(type, v.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            List<String> names = new ArrayList<String>();
            for (E c : type.getEnumConstants()) {
                names.add(c.name());
            }
            throw CliException.usage("err.badChoice", "--" + option, JpkCli.safe(v), Commands.join(names));
        }
    }

    /** true/false 필터 */
    private static Boolean flag(Invocation inv, String option) {
        String v = inv.option(option);
        if (v == null) {
            return null;
        }
        if ("true".equalsIgnoreCase(v.trim()) || "false".equalsIgnoreCase(v.trim())) {
            return Boolean.valueOf(v.trim().toLowerCase(Locale.ROOT));
        }
        throw CliException.usage("err.badChoice", "--" + option, JpkCli.safe(v), "true, false");
    }

    /** 상세: 법적 분류·근거·한계 정보 */
    private static ExitCode info(Invocation inv, String id) {
        TypeCatalog cat = TypeCatalog.builtIn();
        TypeInfo i;
        try {
            i = cat.find(PrivacyType.of(id));
        } catch (PrivacyKitException e) {
            i = null; // id 형식 오류도 "카탈로그에 없음"으로 안내
        }
        if (i == null) {
            throw new CliException(io.javaprivacykit.exception.ErrorCode.UNSUPPORTED_TYPE, ExitCode.USAGE,
                    "err.unknownType", JpkCli.safe(id));
        }
        List<LegalBasis> bases = new ArrayList<LegalBasis>();
        for (String b : i.legalBasis()) {
            bases.add(cat.legalBasis(b));
        }
        if (inv.json) {
            List<Object> bl = new ArrayList<Object>();
            for (LegalBasis b : bases) {
                Map<String, Object> bm = new LinkedHashMap<String, Object>();
                bm.put("id", b.id());
                bm.put("title", b.title());
                bm.put("article", b.article());
                bm.put("sourceUrl", b.sourceUrl());
                bm.put("checkedDate", b.checkedDate());
                // 시행일(M24): 확인하지 못한 값은 비워 두지 않고 UNVERIFIED로 명시한다.
                bm.put("effectiveDate", effectiveLabel(b));
                bm.put("status", b.status());
                bl.add(bm);
            }
            Map<String, Object> data = new LinkedHashMap<String, Object>();
            Map<String, Object> type = toMap(i);
            type.put("inputFormats", cat.inputFormats(i.type()));
            data.put("type", type);
            data.put("legalBasis", bl);
            Commands.ok(inv, "type", data);
            return ExitCode.OK;
        }
        Messages m = inv.msg;
        String yes = m.get("value.yes");
        String no = m.get("value.no");
        line(inv, m.get("type.col.id"), i.type().id());
        line(inv, m.get("type.col.name"), name(inv, i));
        line(inv, m.get("type.col.group"), i.group().name());
        line(inv, m.get("type.col.legal"), i.legalCategory().name());
        line(inv, m.get("type.col.risk"), i.riskLevel().name());
        line(inv, m.get("type.info.enabled"), i.enabledByDefault() ? yes : no);
        line(inv, m.get("type.info.mandatory"), i.mandatory() ? yes : no);
        line(inv, m.get("type.info.method"), i.detectionMethod().name());
        line(inv, m.get("type.col.format"), i.defaultFormat());
        line(inv, m.get("type.info.target"), i.targetSupport().name());
        line(inv, m.get("type.info.status"), i.supportStatus().name());
        List<String> formats = cat.inputFormats(i.type());
        line(inv, m.get("type.info.formats"), formats.isEmpty() ? m.get("type.info.formatsExplicit") : Commands.join(formats));
        inv.out.println(m.get("type.info.basis"));
        for (LegalBasis b : bases) {
            inv.out.println("  " + m.get("type.info.basisLine", b.id(), b.title(), b.article(), b.status().name(),
                    effectiveLabel(b), b.checkedDate()));
        }
        if (!inv.quiet) {
            inv.out.println(m.get("type.info.note"));
        }
        return ExitCode.OK;
    }

    /** 근거 시행일 표시값: 확인된 날짜, 법정 근거 아님 "-", 미확인 UNVERIFIED(KR-01, M24) */
    static String effectiveLabel(LegalBasis b) {
        return b.effectiveDate().isEmpty() ? "UNVERIFIED" : b.effectiveDate();
    }

    private static void line(Invocation inv, String label, String value) {
        inv.out.println("  " + Commands.pad(label, 14) + ": " + value);
    }

    private static String name(Invocation inv, TypeInfo i) {
        return Messages.EN.equals(inv.msg.lang()) ? i.nameEn() : i.nameKo();
    }

    /** 그룹 이름 해석(대소문자 무시). 잘못되면 사용 가능한 값을 안내한다. */
    private static TypeGroup group(Invocation inv, String g) {
        try {
            return TypeGroup.valueOf(g.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            List<String> names = new ArrayList<String>();
            for (TypeGroup t : TypeGroup.values()) {
                names.add(t.name());
            }
            throw CliException.usage("err.unknownGroup", JpkCli.safe(g), Commands.join(names));
        }
    }

    /** JSON 표현(언어 독립 키) */
    private static Map<String, Object> toMap(TypeInfo i) {
        Map<String, Object> t = new LinkedHashMap<String, Object>();
        t.put("id", i.type().id());
        t.put("nameKo", i.nameKo());
        t.put("nameEn", i.nameEn());
        t.put("group", i.group());
        t.put("legal", i.legalCategory());
        t.put("risk", i.riskLevel());
        t.put("enabled", i.enabledByDefault());
        t.put("mandatory", i.mandatory());
        t.put("method", i.detectionMethod());
        t.put("format", i.defaultFormat());
        t.put("target", i.targetSupport());
        t.put("status", i.supportStatus());
        t.put("basis", i.legalBasis());
        return t;
    }
}
