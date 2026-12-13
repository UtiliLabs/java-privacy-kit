package io.javaprivacykit.internal.admin;

import io.javaprivacykit.internal.store.Home;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.config.ConfigSchema;
import io.javaprivacykit.internal.config.ConfigTree;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.metadata.Version;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 버전 및 체크섬을 포함한 운영 설정 이관 파일(MIG-01~04).
 * 키와 관리자 상태는 선택 대상에 포함하지 않으며, 실제 적용은 관리 설정 저장소에서 다시 검증하고 서명한다.
 */
public final class ConfigTransfer {

    private static final String FORMAT = "jpk.config-export/1";
    private static final int MAX_BYTES = 8 * Yaml.MAX_BYTES;
    private static final Set<String> SECTIONS = Collections.unmodifiableSet(new LinkedHashSet<String>(
            Arrays.asList("detection", "policy", "protect", "patterns", "rules", "dictionaries", "layouts",
                    "profiles", "activeProfile", "scopes")));
    // 업무 범위 정책(scopes)도 ID 항목 섹션으로 내보내기·가져오기·충돌 처리한다(M26).
    private static final List<String> ID_SECTIONS = Arrays.asList("patterns", "rules", "dictionaries", "layouts", "profiles", "scopes");
    private static final Set<String> MANIFEST = new LinkedHashSet<String>(
            Arrays.asList("format", "product", "catalog", "schemaVersion", "sourceRevision", "settings", "sha256"));

    /** 대상에 같은 ID의 다른 내용이 있을 때의 동작. */
    public enum Conflict {
        ERROR, KEEP, REPLACE
    }

    private ConfigTransfer() {
    }

    /** 선택 문자열은 운영 설정 섹션의 정확한 이름만 받는다. */
    public static Set<String> selection(String value) {
        if (value == null) {
            return SECTIONS;
        }
        Set<String> selected = new LinkedHashSet<String>();
        for (String section : value.split(",", -1)) {
            String trimmed = section.trim();
            if (!SECTIONS.contains(trimmed) || !selected.add(trimmed)) {
                throw invalid("unknown or repeated export section");
            }
        }
        return selected;
    }

    /** 내보내는 설정과 버전 정보 전체를 체크섬에 함께 묶는다. */
    public static byte[] export(JpkConfig config, Set<String> selected) {
        Map<String, Object> settings = new LinkedHashMap<String, Object>();
        for (String section : SECTIONS) {
            if (selected.contains(section)) {
                if ("activeProfile".equals(section) && !selected.contains("profiles")) {
                    throw invalid("activeProfile export requires profiles");
                }
                // 프로파일을 같이 이관할 때 상속 결과를 사용자 Override로 굳히지 않는다.
                Map<String, Object> declarations = config.declaredTree();
                if (!selected.contains("profiles") || declarations.containsKey(section)) {
                    settings.put(section, selected.contains("profiles") ? declarations.get(section) : config.value(section));
                }
            }
        }
        if (selected.contains("profiles") && !settings.containsKey("profiles")) {
            settings.put("profiles", Collections.emptyList());
        }
        if (settings.isEmpty()) {
            throw invalid("empty export selection");
        }
        Version v = Version.current();
        Map<String, Object> manifest = new LinkedHashMap<String, Object>();
        manifest.put("format", FORMAT);
        manifest.put("product", v.product());
        manifest.put("catalog", v.catalog());
        manifest.put("schemaVersion", ConfigSchema.VERSION);
        manifest.put("sourceRevision", config.revision());
        manifest.put("settings", settings);
        manifest.put("sha256", checksum(manifest));
        byte[] bytes = (Json.write(manifest) + "\n").getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_BYTES) {
            throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED, "export exceeds size limit");
        }
        return bytes;
    }

    /**
     * 이관 파일을 검증하고 병합 후보를 만든다. 후보 생성과 저장을 분리해 미리보기에서도 같은 검증을 수행한다.
     */
    public static JpkConfig prepare(Path path, JpkConfig base, Set<String> selected, boolean replace,
                                    Conflict conflict) {
        return prepare(path, base, selected, replace, conflict, null);
    }

    /**
     * {@link #prepare(Path, JpkConfig, Set, boolean, Conflict)}와 같고, report(null 허용)에 원본 제품·카탈로그 버전과
     * 호환 판정(SAME: 같은 버전, UPGRADE: 이전 버전에서 만든 파일)을 기록한다(FQA-26).
     */
    @SuppressWarnings("unchecked")
    public static JpkConfig prepare(Path path, JpkConfig base, Set<String> selected, boolean replace,
                                    Conflict conflict, Map<String, Object> report) {
        Map<String, Object> imported = read(path, report);
        imported.keySet().retainAll(selected);
        if (imported.isEmpty()) {
            throw invalid("no selected sections in import file");
        }
        Map<String, Object> original = base.declaredTree();
        if (report != null) {
            report.put("serverSettings", "EXCLUDED_SERVER_LOCAL");
            Map<String,Object> conflicts=new LinkedHashMap<>();
            for (String section:ID_SECTIONS) {
                Map<String,Object> prior=index(original.get(section));
                for(Map.Entry<String,Object> row:index(imported.get(section)).entrySet())
                    if(prior.containsKey(row.getKey())&&!prior.get(row.getKey()).equals(row.getValue()))
                        conflicts.put(section+"."+row.getKey(),replace?"REPLACE":conflict.name());
            }
            report.put("conflicts",conflicts);
        }
        if (replace) {
            for (String section : imported.keySet()) {
                original.remove(section);
            }
        } else {
            for (String section : ID_SECTIONS) {
                if (imported.get(section) instanceof List && original.get(section) instanceof List) {
                    resolveConflicts((List<Map<String, Object>>) original.get(section),
                            (List<Map<String, Object>>) imported.get(section), conflict);
                }
            }
        }
        // 프로파일 정의와 선택을 같은 스냅샷에서 검증한다. 중간 파일은 저장하지 않는다.
        Map<String, Object> combined = ConfigTree.declarations(original, imported,
                ConfigTree.deepCopyMap(base.tree()));
        JpkConfig candidate=JpkConfig.parse(Yaml.write(combined), JpkConfig.Scope.CLI);
        if(report!=null) report.put("ruleChanges",changes(base,candidate));
        return candidate;
    }

    // 실제 병합·검증 결과를 ID별로 비교한다. 규칙 본문과 사용자 사전 원문은 내보내지 않는다.
    private static Map<String,Object> index(Object rows){
        Map<String,Object> result=new LinkedHashMap<>();
        if(rows instanceof List)for(Object row:(List<?>)rows)
            result.put((String)((Map<?,?>)row).get("id"),row);
        return result;
    }

    private static Map<String,String> changes(JpkConfig before,JpkConfig after){
        Map<String,String> changes=new LinkedHashMap<>();
        for(String section:ID_SECTIONS){
            Map<String,Object> old=index(before.value(section)),next=index(after.value(section));
            for(String id:old.keySet()){
                if(!next.containsKey(id))changes.put(section+"."+id,"REMOVED");
                else if(!old.get(id).equals(next.get(id))){
                    Map<?,?> a=(Map<?,?>)old.get(id),b=(Map<?,?>)next.get(id);
                    changes.put(section+"."+id,java.util.Objects.equals(a.get("name"),b.get("name"))?"CHANGED":"RENAMED");
                }
            }
            for(String id:next.keySet())if(!old.containsKey(id))changes.put(section+"."+id,"ADDED");
        }
        return changes;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> read(Path path, Map<String, Object> report) {
        byte[] bytes = Home.read(path, MAX_BYTES);
        Map<String, Object> manifest;
        try {
            String text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            Object data = Json.parse(text);
            if (!(data instanceof Map)) {
                throw invalid("invalid import manifest");
            }
            manifest = (Map<String, Object>) data;
        } catch (CharacterCodingException | IllegalArgumentException e) {
            throw invalid("invalid import encoding or JSON");
        }
        Object version = manifest.get("schemaVersion");
        Object storedHash = manifest.get("sha256");
        if (!MANIFEST.equals(manifest.keySet()) || !FORMAT.equals(manifest.get("format"))
                || !Long.valueOf(ConfigSchema.VERSION).equals(version) || !(storedHash instanceof String)
                || !metadata(manifest.get("product")) || !metadata(manifest.get("catalog"))
                || !(manifest.get("sourceRevision") instanceof Long)
                || (Long) manifest.get("sourceRevision") < 0) {
            throw invalid("unsupported or incomplete import manifest");
        }
        manifest.remove("sha256");
        try {
            if (!checksum(manifest).equals(storedHash)) {
                throw new PrivacyKitException(ErrorCode.INTEGRITY_FAILED, "import checksum mismatch");
            }
        } catch (IllegalArgumentException e) {
            throw invalid("unsupported import value");
        }
        // 신규 버전 호환성(CFG-07 unknown version 자동 무시 금지, MIG-03): 체크섬이 맞아도 현재보다 새롭거나 해석할 수 없는
        // 제품·카탈로그 버전에서 만든 파일은 거부한다. 같은 버전 또는 이전 버전(정상 업그레이드)은 허용한다.
        int product = compare("product", (String) manifest.get("product"), Version.current().product());
        int catalog = compare("catalog", (String) manifest.get("catalog"), Version.current().catalog());
        if (report != null) {
            report.put("sourceProduct", manifest.get("product"));
            report.put("sourceCatalog", manifest.get("catalog"));
            report.put("compatibility", product == 0 && catalog == 0 ? "SAME" : "UPGRADE");
        }
        Object settings = manifest.get("settings");
        if (!(settings instanceof Map) || !SECTIONS.containsAll(((Map<?, ?>) settings).keySet())) {
            throw invalid("import contains disallowed configuration");
        }
        // 완전한 입력을 먼저 검증하여 선택하지 않은 섹션의 손상도 발견한다.
        Map<String, Object> sections = (Map<String, Object>) settings;
        JpkConfig.parse(Yaml.write(sections), JpkConfig.Scope.CLI);
        return ConfigTree.deepCopyMap(sections);
    }

    /**
     * 이관 원본 버전과 현재 버전 비교(-1: 이전, 0: 같음). 점으로 나뉜 숫자 구간(제품 0.1.0, 카탈로그 2026.11.27.1)을 앞에서부터
     * 비교하고 없는 구간은 0으로 본다. 숫자 구간으로 시작하지 않거나 현재보다 새로우면 거부한다. 숫자 뒤 접미사(-SNAPSHOT 등)는
     * 비교하지 않는다.
     */
    private static int compare(String field, String source, String current) {
        long[] a = numbers(source), b = numbers(current);
        if (a == null) {
            throw invalid("import " + field + " version not recognized; export again with a supported version");
        }
        if (b == null) {
            throw invalid("installed " + field + " version not recognized");
        }
        for (int i = 0; i < Math.max(a.length, b.length); i++) {
            long x = i < a.length ? a[i] : 0, y = i < b.length ? b[i] : 0;
            if (x != y) {
                if (x > y) {
                    throw invalid("import created by a newer " + field + " version (" + source + ") than this installation ("
                            + current + "); upgrade before importing");
                }
                return -1;
            }
        }
        return 0;
    }

    /** 점으로 나뉜 숫자 구간 2~6개(각 1~9자리)와 선택 접미사("-", "+"로 시작). 형식이 아니면 null */
    private static long[] numbers(String v) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(\\d{1,9}(?:\\.\\d{1,9}){1,5})([-+][A-Za-z0-9.+_-]{0,40})?").matcher(v);
        if (!m.matches()) {
            return null;
        }
        String[] parts = m.group(1).split("\\.");
        long[] out = new long[parts.length];
        for (int i = 0; i < parts.length; i++) {
            out[i] = Long.parseLong(parts[i]);
        }
        return out;
    }

    private static boolean metadata(Object value) {
        return value instanceof String && ((String) value).matches("[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}");
    }

    private static String checksum(Map<String, Object> manifest) {
        return Admin.hex(Admin.sha256(Json.write(manifest).getBytes(StandardCharsets.UTF_8)));
    }

    private static void resolveConflicts(List<Map<String, Object>> current, List<Map<String, Object>> incoming,
                                         Conflict conflict) {
        Map<Object, Map<String, Object>> ids = new LinkedHashMap<Object, Map<String, Object>>();
        for (Map<String, Object> existing : current) {
            ids.put(existing.get("id"), existing);
        }
        java.util.Iterator<Map<String, Object>> additions = incoming.iterator();
        while (additions.hasNext()) {
            Map<String, Object> candidate = additions.next();
            Map<String, Object> existing = ids.get(candidate.get("id"));
            if (existing == null || existing.equals(candidate)) {
                continue;
            }
            switch (conflict) {
                case KEEP: additions.remove(); break;
                case REPLACE: current.remove(existing); break;
                default: throw invalid("conflicting rule or pattern ID");
            }
        }
    }

    private static PrivacyKitException invalid(String detail) {
        return new PrivacyKitException(ErrorCode.INVALID_CONFIG, detail);
    }
}
