package io.javaprivacykit.internal.config;

import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.internal.text.SafeTokens;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.TypeCatalog;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 설정 트리 검증·정규화·병합·차이 계산(CFG-03/07, RX-06, UX-05/06). 값은 오류 메시지에 넣지 않는다(경로·코드·허용값만).
 * 트리는 Map(키 순서 유지)·List·String·Long·Boolean·null로 이루어진다.
 */
public final class ConfigTree {

    private ConfigTree() {
    }

    /** 검증 오류 1건(원문 값 없음) */
    public static final class Problem {
        public final String path;
        public final String code;
        public final String detail;
        public final int line;
        public final int column;

        Problem(String path, String code, String detail, int[] pos) {
            this.path = path;
            this.code = code;
            this.detail = detail;
            this.line = pos == null ? 0 : pos[0];
            this.column = pos == null ? 0 : pos[1];
        }

        @Override
        public String toString() {
            return (line > 0 ? line + ":" + column + " " : "") + path + " " + code + (detail == null ? "" : " (" + detail
                    + ")");
        }
    }

    /**
     * 트리를 스키마로 검증하고 정규화한 사본을 돌려준다(열거형 대문자화, 스칼라→문자열 변환). 오류는 problems에 쌓는다.
     *
     * @param root     파싱 결과 루트(null 허용)
     * @param doc      위치 정보(없으면 null)
     * @param problems 오류 목록
     * @return 정규화된 트리(오류가 있어도 가능한 범위의 사본)
     */
    public static Map<String, Object> validate(Object root, Yaml.Document doc, List<Problem> problems) {
        if (root == null) {
            return new LinkedHashMap<String, Object>();
        }
        if (!(root instanceof Map)) {
            problems.add(new Problem("", "ROOT_NOT_MAPPING", "top level must be key: value", pos(doc, "")));
            return new LinkedHashMap<String, Object>();
        }
        return object(ConfigSchema.root(), root, "", doc, problems);
    }

    private static int[] pos(Yaml.Document doc, String path) {
        return doc == null ? null : doc.position(path);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(ConfigSchema.Field f, Object v, String path, Yaml.Document doc,
                                              List<Problem> problems) {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        if (!(v instanceof Map)) {
            problems.add(new Problem(path, "EXPECTED_MAPPING", null, pos(doc, path)));
            return out;
        }
        for (Map.Entry<String, Object> e : ((Map<String, Object>) v).entrySet()) {
            String p = path.isEmpty() ? e.getKey() : path + "." + e.getKey();
            ConfigSchema.Field c = f.child(e.getKey());
            if (c == null) {
                String hint = ConfigSchema.suggest(p);
                // 미등록 키는 사용자 입력이므로 식별자 형태만 경로에 표시한다(비밀값일 수 있는 토큰은 숨김, 위치·제안은 유지, FQA-25).
                String shown = SafeTokens.token(e.getKey());
                String sp = path.isEmpty() ? shown : path + "." + shown;
                problems.add(new Problem(sp, "UNKNOWN_KEY", hint == null ? "see config search" : "did you mean "
                        + hint + "?", pos(doc, p)));
                continue;
            }
            if (e.getValue() == null) {
                out.put(e.getKey(), null); // null = 앞 설정·기본값으로 되돌림
                continue;
            }
            Object n = value(c, e.getValue(), p, doc, problems);
            if (n != null) {
                out.put(e.getKey(), n);
            }
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Object value(ConfigSchema.Field c, Object v, String p, Yaml.Document doc, List<Problem> problems) {
        switch (c.kind()) {
            case PROFILE_OVERRIDES:
                return object(ConfigSchema.profileOverrides(), v, p, doc, problems);
            case SCOPE_POLICY:
                // 범위 정책 오버레이는 최상위 policy와 같은 하위 스키마로 검증한다.
                return object(ConfigSchema.root().child("policy"), v, p, doc, problems);
            case OBJECT:
                return object(c, v, p, doc, problems);
            case STRING:
                if (v instanceof Map || v instanceof List) {
                    problems.add(new Problem(p, "EXPECTED_STRING", null, pos(doc, p)));
                    return null;
                }
                return String.valueOf(v);
            case INT:
                if (!(v instanceof Long)) {
                    problems.add(new Problem(p, "EXPECTED_INTEGER", c.min() + ".." + c.max(), pos(doc, p)));
                    return null;
                }
                if ((Long) v < c.min() || (Long) v > c.max()) {
                    problems.add(new Problem(p, "OUT_OF_RANGE", c.min() + ".." + c.max(), pos(doc, p)));
                    return null;
                }
                return v;
            case BOOL:
                if (!(v instanceof Boolean)) {
                    problems.add(new Problem(p, "EXPECTED_BOOLEAN", "true or false", pos(doc, p)));
                    return null;
                }
                return v;
            case ENUM: {
                String s = String.valueOf(v).trim().toUpperCase(Locale.ROOT);
                if (!c.allowed().contains(s)) {
                    problems.add(new Problem(p, "UNKNOWN_VALUE", "allowed: " + c.allowed(), pos(doc, p)));
                    return null;
                }
                return s;
            }
            case STRING_LIST:
            case TYPE_LIST: {
                if (!(v instanceof List)) {
                    problems.add(new Problem(p, "EXPECTED_LIST", "[a, b] or - a", pos(doc, p)));
                    return null;
                }
                List<Object> out = new ArrayList<Object>();
                int k = 0;
                for (Object o : (List<Object>) v) {
                    String ip = p + "[" + k++ + "]";
                    if (o == null || o instanceof Map || o instanceof List) {
                        problems.add(new Problem(ip, "EXPECTED_STRING", null, pos(doc, ip)));
                        continue;
                    }
                    String s = String.valueOf(o).trim();
                    if ("entries".equals(c.name()) && p.startsWith("dictionaries[")) {
                        s = String.valueOf(o); // 사전 원문 공백은 정확 일치의 일부다.
                    }
                    if (c.kind() == ConfigSchema.Kind.TYPE_LIST) {
                        s = s.toUpperCase(Locale.ROOT);
                        // 사용자 유형은 다른 층(patterns·rules·사전·레이아웃)에서 등록될 수 있으므로 형식만 여기서 확인하고
                        // 등록 여부는 최종 합성 설정에서 검사한다(M53). 배포 프리셋 정의는 내장 유형만 허용한다.
                        boolean preset = p.startsWith("presetDefinitions");
                        if (!s.matches("[A-Z][A-Z0-9_]{1,63}") || preset && !builtInType(s)) {
                            problems.add(new Problem(ip, "UNKNOWN_TYPE", s.matches("[A-Z][A-Z0-9_]{1,63}") ? typeHint(s)
                                    : "[A-Z][A-Z0-9_]{1,63}", pos(doc, p)));
                            continue;
                        }
                    }
                    out.add(s);
                }
                return out;
            }
            case ACTION_MAP:
            case FORMAT_MAP: {
                if (!(v instanceof Map)) {
                    problems.add(new Problem(p, "EXPECTED_MAPPING", "TYPE: value", pos(doc, p)));
                    return null;
                }
                Map<String, Object> out = new LinkedHashMap<String, Object>();
                for (Map.Entry<String, Object> e : ((Map<String, Object>) v).entrySet()) {
                    String kp = p + "." + e.getKey();
                    String t = e.getKey().trim().toUpperCase(Locale.ROOT);
                    if (!t.matches("[A-Z][A-Z0-9_]{1,63}")) {
                        // 유형 ID가 아닌 키는 원문을 진단에 되돌리지 않는다(위치는 원래 경로로 찾는다, FQA-25).
                        problems.add(new Problem(p + "." + SafeTokens.HIDDEN, "INVALID_TYPE_ID", "[A-Z][A-Z0-9_]{1,63}", pos(doc, kp)));
                        continue;
                    }
                    // 같은 입력 층 안에서 대소문자·공백 정규화 후 같은 유형이 두 번 나오면(EMAIL과 email) 어느 값이 이길지 모호하므로
                    // 조용히 덮어쓰지 않고 거부한다. 서로 다른 설정 층의 명시 병합은 merge 단계가 처리한다(FQA-24).
                    if (out.containsKey(t)) {
                        problems.add(new Problem(p + "." + t, "DUPLICATE_KEY", "same type after case normalization", pos(doc, kp)));
                        continue;
                    }
                    if (e.getValue() == null) {
                        out.put(t, null);
                        continue;
                    }
                    if (c.kind() == ConfigSchema.Kind.ACTION_MAP) {
                        String a = String.valueOf(e.getValue()).trim().toUpperCase(Locale.ROOT);
                        if (!c.allowed().contains(a)) {
                            problems.add(new Problem(kp, "UNKNOWN_VALUE", "allowed: " + c.allowed(), pos(doc, kp)));
                            continue;
                        }
                        out.put(t, a);
                    } else {
                        if (e.getValue() instanceof Map || e.getValue() instanceof List) {
                            problems.add(new Problem(kp, "EXPECTED_STRING", "mask expression", pos(doc, kp)));
                            continue;
                        }
                        out.put(t, String.valueOf(e.getValue()));
                    }
                }
                return out;
            }
            default: {
                if (!(v instanceof List)) {
                    problems.add(new Problem(p, "EXPECTED_LIST", "- key: value", pos(doc, p)));
                    return null;
                }
                List<Object> out = new ArrayList<Object>();
                Set<String> ids = new HashSet<String>();
                int k = 0;
                for (Object o : (List<Object>) v) {
                    String ip = p + "[" + k++ + "]";
                    Map<String, Object> m = object(c, o, ip, doc, problems);
                    if (c.kind() == ConfigSchema.Kind.ID_LIST) {
                        Object id = m.get("id");
                        if (id == null) {
                            problems.add(new Problem(ip, "ID_REQUIRED", null, pos(doc, ip)));
                            continue;
                        }
                        if (!ids.add(String.valueOf(id))) {
                            problems.add(new Problem(ip + ".id", "DUPLICATE_ID", null, pos(doc, ip + ".id")));
                            continue;
                        }
                        if (c.child("replace") != null && (!String.valueOf(id).matches("[A-Z][A-Z0-9_]{1,63}")
                                || Boolean.TRUE.equals(m.get("remove")) && Boolean.TRUE.equals(m.get("replace")))) {
                            problems.add(new Problem(ip, "INVALID_ID_OPERATION", null, pos(doc, ip)));
                        }
                    }
                    out.add(m);
                }
                return out;
            }
        }
    }

    /** @return 내장 카탈로그 유형 ID 여부 */
    public static boolean builtInType(String id) {
        return id.matches("[A-Z][A-Z0-9_]{1,63}") && TypeCatalog.builtIn().find(PrivacyType.of(id)) != null;
    }

    /** @return 가장 가까운 내장 유형 안내(편집 거리 3 미만) */
    public static String typeHint(String id) {
        String best = null;
        int bestD = 3;
        for (io.javaprivacykit.classification.TypeInfo i : TypeCatalog.builtIn().all()) {
            int d = ConfigSchema.distance(id, i.type().id());
            if (d < bestD) {
                bestD = d;
                best = i.type().id();
            }
        }
        return best == null ? "see type list" : "did you mean " + best + "?";
    }

    // ---------------- 병합 ----------------

    /**
     * override를 base 위에 병합한 새 트리(입력 불변). origins에 바뀐 잎 경로의 출처를 기록한다.
     *
     * @param base     기준 트리(정규화됨)
     * @param override 덮어쓸 트리(정규화됨)
     * @param source   출처 이름(파일 이름 등, 원문 아님)
     * @param origins  경로 → 출처(갱신됨, null 허용)
     */
    public static Map<String, Object> merge(Map<String, Object> base, Map<String, Object> override, String source,
                                            Map<String, String> origins) {
        return merge(base, override, source, origins, ConfigSchema.defaults());
    }

    /** null에 의한 초기화는 현재 실행 영역의 기본값으로 복원한다. */
    public static Map<String, Object> merge(Map<String, Object> base, Map<String, Object> override, String source,
                                            Map<String, String> origins, Map<String, Object> defaults) {
        return mergeObject(ConfigSchema.root(), base, override, "", source, origins, defaults);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> mergeObject(ConfigSchema.Field f, Map<String, Object> base,
                                                   Map<String, Object> over, String path, String source,
                                                   Map<String, String> origins, Map<String, Object> defaults) {
        Map<String, Object> out = deepCopyMap(base);
        for (Map.Entry<String, Object> e : over.entrySet()) {
            String p = path.isEmpty() ? e.getKey() : path + "." + e.getKey();
            ConfigSchema.Field c = f.child(e.getKey());
            Object ov = e.getValue();
            if (c == null) {
                continue;
            }
            if (ov == null) {
                // null: 이 층의 지정을 지우고 기본값으로(기본값이 있는 필드만 유지)
                Object d = get(defaults, p);
                if (d == null) {
                    out.remove(e.getKey());
                } else {
                    out.put(e.getKey(), deepCopy(d));
                }
                if (origins != null) origins.keySet().removeIf(k -> k.startsWith(p + "."));
                note(origins, p, "default");
                continue;
            }
            Object bv = out.get(e.getKey());
            switch (c.kind()) {
                case OBJECT:
                    out.put(e.getKey(), mergeObject(c, bv instanceof Map ? (Map<String, Object>) bv
                            : new LinkedHashMap<String, Object>(), (Map<String, Object>) ov, p, source, origins,
                            defaults));
                    break;
                case ACTION_MAP:
                case FORMAT_MAP: {
                    Map<String, Object> m = bv instanceof Map ? deepCopyMap((Map<String, Object>) bv)
                            : new LinkedHashMap<String, Object>();
                    for (Map.Entry<String, Object> x : ((Map<String, Object>) ov).entrySet()) {
                        if (x.getValue() == null) {
                            Object original = get(defaults, p + "." + x.getKey());
                            if (original == null) m.remove(x.getKey());
                            else m.put(x.getKey(), deepCopy(original)); // 내장 포맷으로 돌아감
                        } else {
                            m.put(x.getKey(), x.getValue());
                        }
                        // 해제한 키는 내장값으로 돌아가므로 출처도 default로 표시한다.
                        note(origins, p + "." + x.getKey(), x.getValue() == null ? "default" : source);
                    }
                    out.put(e.getKey(), m);
                    break;
                }
                case ID_LIST:
                    out.put(e.getKey(), mergeById(c, p, bv instanceof List ? (List<Object>) bv : new ArrayList<Object>(),
                            (List<Object>) ov));
                    note(origins, p, source);
                    // 목록 전체가 아니라 ID 항목의 각 필드에 출처를 기록한다(CFG-101, M99). 순번은 병합으로 바뀌므로 ID로 기록한다.
                    noteElements(origins, p, (List<Object>) ov, source);
                    break;
                default:
                    out.put(e.getKey(), deepCopy(ov)); // 스칼라·일반 목록: 교체
                    note(origins, p, source);
            }
        }
        if (path.isEmpty()) {
            for (Map.Entry<String, Object> d : defaults.entrySet()) {
                if (!out.containsKey(d.getKey())) {
                    out.put(d.getKey(), deepCopy(d.getValue()));
                }
            }
        }
        return out;
    }

    private static void note(Map<String, String> origins, String path, String source) {
        if (origins != null) {
            origins.put(path, source);
        }
    }

    /**
     * ID 목록 층의 항목별 출처를 {@code 목록#ID.필드} 키로 기록한다(M99). 삭제 항목은 출처를 지우고, 교체 항목은 이전 필드 출처를
     * 지운 뒤 다시 기록한다. 항목 자체의 출처({@code 목록#ID})는 항목이 처음 생기거나 교체될 때만 기록한다.
     */
    private static void noteElements(Map<String, String> origins, String list, List<Object> layer, String source) {
        if (origins == null) {
            return;
        }
        for (Object o : layer) {
            if (!(o instanceof Map) || map(o).get("id") == null) {
                continue;
            }
            Map<String, Object> m = map(o);
            String prefix = list + "#" + m.get("id");
            boolean remove = Boolean.TRUE.equals(m.get("remove"));
            boolean replace = Boolean.TRUE.equals(m.get("replace"));
            if (remove || replace) {
                origins.keySet().removeIf(k -> k.equals(prefix) || k.startsWith(prefix + "."));
            }
            if (remove) {
                continue;
            }
            if (!origins.containsKey(prefix)) {
                origins.put(prefix, source);
            }
            for (Map.Entry<String, Object> field : m.entrySet()) {
                String key = field.getKey();
                if ("id".equals(key) || "remove".equals(key) || "replace".equals(key)) {
                    continue;
                }
                String path = prefix + "." + key;
                origins.keySet().removeIf(k -> k.startsWith(path + "."));
                if (field.getValue() instanceof Map) {
                    recordOrigins(map(field.getValue()), path + ".", source, origins);
                } else {
                    origins.put(path, field.getValue() == null ? "default" : source);
                }
            }
        }
    }

    /** 병합 결과를 바꾸지 않고 사용자 층의 출처를 기록한다. */
    public static void recordOrigins(Map<String, Object> layer, String source, Map<String, String> origins) {
        recordOrigins(layer, "", source, origins);
    }

    @SuppressWarnings("unchecked")
    private static void recordOrigins(Map<String, Object> layer, String prefix, String source,
                                      Map<String, String> origins) {
        for (Map.Entry<String, Object> entry : layer.entrySet()) {
            String path = prefix + entry.getKey();
            Object value = entry.getValue();
            if (value instanceof Map) {
                recordOrigins(map(value), path + ".", source, origins);
            } else {
                origins.keySet().removeIf(p -> p.startsWith(path + "."));
                origins.put(path, value == null ? "default" : source);
                if (value instanceof List) {
                    // ID 항목 목록은 항목·필드 단위 출처도 함께 기록한다(M99).
                    noteElements(origins, path, (List<Object>) value, source);
                }
            }
        }
    }

    /**
     * id별 병합: 같은 id는 필드 병합, remove: true는 삭제, 새 id는 뒤에 추가.
     *
     * @throws IllegalArgumentException 없는 id 삭제(REMOVE_MISSING, 값 원문 없음)
     */
    @SuppressWarnings("unchecked")
    static List<Object> mergeById(ConfigSchema.Field schema, String path, List<Object> base, List<Object> over) {
        Map<String, Map<String, Object>> byId = new LinkedHashMap<String, Map<String, Object>>();
        for (Object o : base) {
            Map<String, Object> m = (Map<String, Object>) o;
            byId.put(String.valueOf(m.get("id")), deepCopyMap(m));
        }
        for (Object o : over) {
            Map<String, Object> m = (Map<String, Object>) o;
            String id = String.valueOf(m.get("id"));
            if (Boolean.TRUE.equals(m.get("remove"))) {
                // 삭제는 앞 층에 실제로 있는 id만 허용한다(CFG-20). 오타·순서 오류로 조용히 성공하지 않게 적용 전에 거부.
                if (byId.remove(id) == null) {
                    throw new IllegalArgumentException(path + "[id=" + id + "] REMOVE_MISSING"
                            + " (no existing entry with this id; use enabled: false to keep it disabled)");
                }
                continue;
            }
            Map<String, Object> cur = byId.get(id);
            if (schema.child("replace") != null) {
                // 새 항목과 교체는 이전 필드를 물려받지 않는다. 필드 목록과 선택 조건은 같은 스키마로 재귀 병합한다.
                Map<String, Object> fields = deepCopyMap(m);
                fields.remove("remove");
                boolean replace = Boolean.TRUE.equals(fields.remove("replace"));
                // 교체는 추가와 달리 현재 유효한 ID가 있어야 한다.
                if (replace && cur == null) throw new IllegalArgumentException(path + "[id=" + id + "] REPLACE_MISSING");
                for (Map.Entry<String, Object> field : fields.entrySet()) {
                    if (schema.child(field.getKey()).kind() == ConfigSchema.Kind.PROFILE_OVERRIDES
                            && field.getValue() instanceof Map && cur != null && !replace) {
                        field.setValue(compose(ConfigSchema.profileOverrides(), map(cur.get("overrides")),
                                map(field.getValue()), Collections.<String, Object>emptyMap(), true));
                    }
                }
                byId.put(id, mergeObject(schema, cur == null || replace ? Collections.<String, Object>emptyMap() : cur,
                        fields, path + "[]", "", null, Collections.<String, Object>emptyMap()));
            } else if (cur == null) {
                Map<String, Object> n = deepCopyMap(m);
                n.remove("remove"); // 병합 지시 키는 결과에 남기지 않음
                byId.put(id, n);
            } else {
                for (Map.Entry<String, Object> e : m.entrySet()) {
                    if ("remove".equals(e.getKey())) {
                        continue;
                    }
                    if (e.getValue() == null) {
                        cur.remove(e.getKey());
                    } else {
                        cur.put(e.getKey(), deepCopy(e.getValue()));
                    }
                }
            }
        }
        return new ArrayList<Object>(byId.values());
    }

    /** 사용자 층만 합친다. 활성 프로파일 변경 후에도 명시값과 삭제 지시를 같은 우선순위로 재적용한다. */
    public static Map<String, Object> declarations(Map<String, Object> prior, Map<String, Object> layer,
                                                    Map<String, Object> profileBase) {
        return compose(ConfigSchema.root(), prior, layer, profileBase, false);
    }

    private static Map<String, Object> compose(ConfigSchema.Field schema, Map<String, Object> prior,
                                                Map<String, Object> layer, Map<String, Object> lower,
                                                boolean deferred) {
        Map<String, Object> result = deepCopyMap(prior);
        for (Map.Entry<String, Object> e : layer.entrySet()) {
            String key = e.getKey();
            ConfigSchema.Field field = schema.child(key);
            Object next = e.getValue();
            Object previous = result.get(key);
            if (field.kind() == ConfigSchema.Kind.ID_LIST && next instanceof List) {
                Map<String, Object> entries = indexed(previous);
                Map<String, Object> inherited = indexed(lower.get(key));
                for (Object item : (List<?>) next) {
                    Map<String, Object> patch = map(item);
                    String id = (String) patch.get("id");
                    Map<String, Object> old = map(entries.get(id));
                    if (Boolean.TRUE.equals(patch.get("remove"))) {
                        if (!deferred && inherited.get(id) == null) {
                            if (old.isEmpty() || Boolean.TRUE.equals(old.get("remove"))) {
                                throw new IllegalArgumentException(key + " REMOVE_MISSING");
                            }
                            entries.remove(id);
                            continue;
                        }
                    } else if (!Boolean.TRUE.equals(patch.get("replace"))) {
                        Map<String, Object> combined = compose(field, old, patch, map(inherited.get(id)), deferred);
                        if (Boolean.TRUE.equals(combined.remove("remove")) && field.child("replace") != null) {
                            combined.put("replace", Boolean.TRUE);
                        }
                        entries.put(id, combined);
                        continue;
                    }
                    // 사용자 층에만 있던 항목의 전체 교체는 이전 필드를 버린 새 선언으로 보존한다.
                if (!deferred && Boolean.TRUE.equals(patch.get("replace"))) {
                    if (Boolean.TRUE.equals(old.get("remove")) || inherited.get(id) == null && old.isEmpty())
                        throw new IllegalArgumentException(key + " REPLACE_MISSING");
                    if (inherited.get(id) == null) {
                        Map<String,Object> replacement = deepCopyMap(patch);
                        replacement.remove("replace");
                        entries.put(id, replacement);
                        continue;
                    }
                }
                entries.put(id, deepCopy(patch));
                }
                result.put(key, new ArrayList<Object>(entries.values()));
            } else if (next instanceof Map && (field.kind() == ConfigSchema.Kind.OBJECT
                    || field.kind() == ConfigSchema.Kind.PROFILE_OVERRIDES)) {
                boolean profile = field.kind() == ConfigSchema.Kind.PROFILE_OVERRIDES;
                result.put(key, compose(profile ? ConfigSchema.profileOverrides() : field, map(previous),
                        map(next), map(lower.get(key)), deferred || profile));
            } else if (next instanceof Map) {
                Map<String, Object> merged = deepCopyMap(map(previous));
                merged.putAll(map(deepCopy(next)));
                result.put(key, merged);
            } else {
                result.put(key, deepCopy(next));
            }
        }
        return result;
    }

    private static Map<String, Object> indexed(Object value) {
        Map<String, Object> entries = new LinkedHashMap<String, Object>();
        if (value instanceof List) {
            for (Object item : (List<?>) value) {
                entries.put((String) map(item).get("id"), item);
            }
        }
        return entries;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return value instanceof Map ? (Map<String, Object>) value : Collections.<String, Object>emptyMap();
    }

    // ---------------- 차이(최소 YAML, 변경 영향) ----------------

    /**
     * effective에서 base와 다른 부분만 남긴 트리(최소 YAML). 다시 base 위에 병합하면 effective와 같아진다.
     */
    public static Map<String, Object> diff(Map<String, Object> effective, Map<String, Object> base) {
        return diffObject(ConfigSchema.root(), effective, base);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> diffObject(ConfigSchema.Field f, Map<String, Object> eff,
                                                  Map<String, Object> base) {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        for (Map.Entry<String, Object> e : eff.entrySet()) {
            ConfigSchema.Field c = f.child(e.getKey());
            if (c == null || "revision".equals(e.getKey()) && f == ConfigSchema.root()) {
                continue;
            }
            Object bv = base == null ? null : base.get(e.getKey());
            Object ev = e.getValue();
            if (c.kind() == ConfigSchema.Kind.OBJECT && ev instanceof Map) {
                Map<String, Object> d = diffObject(c, (Map<String, Object>) ev, bv instanceof Map
                        ? (Map<String, Object>) bv : null);
                if (!d.isEmpty()) {
                    out.put(e.getKey(), d);
                }
            } else if ((c.kind() == ConfigSchema.Kind.ACTION_MAP || c.kind() == ConfigSchema.Kind.FORMAT_MAP)
                    && ev instanceof Map) {
                Map<String, Object> d = new LinkedHashMap<String, Object>();
                Map<String, Object> bm = bv instanceof Map ? (Map<String, Object>) bv
                        : Collections.<String, Object>emptyMap();
                for (Map.Entry<String, Object> x : ((Map<String, Object>) ev).entrySet()) {
                    if (!x.getValue().equals(bm.get(x.getKey()))) {
                        d.put(x.getKey(), x.getValue());
                    }
                }
                for (String k : bm.keySet()) {
                    if (!((Map<String, Object>) ev).containsKey(k)) {
                        d.put(k, null); // 기준에 있던 지정을 해제
                    }
                }
                if (!d.isEmpty()) {
                    out.put(e.getKey(), d);
                }
            } else if (ev == null ? bv != null : !ev.equals(bv)) {
                out.put(e.getKey(), ev);
            }
        }
        return out;
    }

    // ---------------- 경로 조회 ----------------

    /** 점 경로(목록은 [n])의 값(없으면 null) */
    public static Object get(Map<String, Object> tree, String path) {
        Object cur = tree;
        for (String part : path.split("\\.")) {
            String key = part;
            int idx = -1;
            int b = part.indexOf('[');
            if (b > 0 && part.endsWith("]")) {
                key = part.substring(0, b);
                try {
                    idx = Integer.parseInt(part.substring(b + 1, part.length() - 1));
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            if (!(cur instanceof Map)) {
                return null;
            }
            cur = ((Map<?, ?>) cur).get(key);
            if (idx >= 0) {
                if (!(cur instanceof List) || idx >= ((List<?>) cur).size()) {
                    return null;
                }
                cur = ((List<?>) cur).get(idx);
            }
        }
        return cur;
    }

    /**
     * 점 경로 하나만 담은 트리(config set 용): "policy.actions.EMAIL" + "HMAC" → {policy:{actions:{EMAIL:HMAC}}}.
     * 목록 색인 경로는 지원하지 않는다(목록은 config merge로 변경).
     */
    public static Map<String, Object> single(String path, Object value) {
        String[] parts = path.split("\\.");
        Map<String, Object> root = new LinkedHashMap<String, Object>();
        Map<String, Object> cur = root;
        for (int k = 0; k < parts.length - 1; k++) {
            Map<String, Object> n = new LinkedHashMap<String, Object>();
            cur.put(parts[k], n);
            cur = n;
        }
        cur.put(parts[parts.length - 1], value);
        return root;
    }

    @SuppressWarnings("unchecked")
    public static Object deepCopy(Object v) {
        if (v instanceof Map) {
            return deepCopyMap((Map<String, Object>) v);
        }
        if (v instanceof List) {
            List<Object> l = new ArrayList<Object>();
            for (Object o : (List<Object>) v) {
                l.add(deepCopy(o));
            }
            return l;
        }
        return v;
    }

    public static Map<String, Object> deepCopyMap(Map<String, Object> m) {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        if (m != null) {
            for (Map.Entry<String, Object> e : m.entrySet()) {
                out.put(e.getKey(), deepCopy(e.getValue()));
            }
        }
        return out;
    }
}
