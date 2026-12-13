package io.javaprivacykit.internal.config;

import io.javaprivacykit.policy.Policy;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** 업무 프로파일 상속을 설정 로딩 시 해석한다. 실행 요청에는 유효 설정만 전달한다(CFG-08/11). */
public final class Profiles {
    private static final int MAX_DEPTH = 8;
    private static final int MAX_PROFILES = 32;
    private final Map<String, Object> defaults;
    private final Map<String, Map<String, Object>> definitions = new LinkedHashMap<String, Map<String, Object>>();
    private final Map<String, List<String>> chains = new LinkedHashMap<String, List<String>>();

    public Profiles(Object profiles, Map<String, Object> defaults) {
        this.defaults = defaults;
        if (!(profiles instanceof List)) {
            return;
        }
        List<?> entries = (List<?>) profiles;
        if (entries.size() > MAX_PROFILES) {
            throw new IllegalArgumentException("PROFILE_COUNT_LIMIT");
        }
        for (Object entry : entries) {
            Map<String, Object> definition = map(entry);
            String id = checkedSelection((String) definition.get("id"));
            if (id == null || preset(id) || definitions.put(id, definition) != null) {
                throw new IllegalArgumentException("PROFILE_ID_CONFLICT");
            }
        }
        for (String id : definitions.keySet()) {
            chain(id, new LinkedHashSet<String>());
        }
    }

    public boolean isEmpty() {
        return definitions.isEmpty();
    }

    /** ID는 출력과 상속 진단에 사용되므로 안정적인 공개 ID 형식으로 제한한다. */
    public static String checkedSelection(String id) {
        if (id != null && !id.matches("[A-Z][A-Z0-9_]{1,63}")) {
            throw new IllegalArgumentException("INVALID_PROFILE_ID");
        }
        return id;
    }

    private static boolean preset(String id) {
        for (Policy.Preset preset : Policy.Preset.values()) {
            if (preset.name().equals(id)) {
                return true;
            }
        }
        return false;
    }

    private List<String> chain(String id, Set<String> parents) {
        if (preset(id)) {
            return Collections.singletonList(id);
        }
        List<String> cached = chains.get(id);
        if (cached != null) {
            if (cached.size() - 1 + parents.size() > MAX_DEPTH) {
                throw new IllegalArgumentException("PROFILE_DEPTH_LIMIT");
            }
            return cached;
        }
        Map<String, Object> profile = definitions.get(id);
        if (profile == null) {
            throw new IllegalArgumentException("PROFILE_NOT_FOUND");
        }
        if (parents.size() >= MAX_DEPTH || !parents.add(id)) {
            throw new IllegalArgumentException(parents.contains(id) ? "PROFILE_CYCLE" : "PROFILE_DEPTH_LIMIT");
        }
        String parent = checkedSelection((String) profile.get("extends"));
        if (enabled(id) && definitions.containsKey(parent) && !enabled(parent)) {
            throw new IllegalArgumentException("PROFILE_PARENT_DISABLED");
        }
        List<String> path = new ArrayList<String>(chain(parent == null ? "DEFAULT" : parent, parents));
        parents.remove(id);
        path.add(id);
        chains.put(id, path);
        return path;
    }

    /** 선택된 프리셋과 상속 계층을 기본 설정 위에 순서대로 적용한다. */
    public Map<String, Object> resolve(String selected, Map<String, String> origins) {
        if (selected == null) {
            return defaults;
        }
        checkedSelection(selected);
        if (definitions.containsKey(selected) && !enabled(selected)) {
            throw new IllegalArgumentException("PROFILE_DISABLED");
        }
        return effective(selected, origins);
    }

    public List<Map<String, Object>> configurations() {
        List<Map<String, Object>> results = new ArrayList<Map<String, Object>>();
        for (String id : definitions.keySet()) {
            results.add(effective(id, null));
        }
        return results;
    }

    private Map<String, Object> effective(String id, Map<String, String> origins) {
        List<String> path = chain(id, new LinkedHashSet<String>());
        String preset = path.get(0);
        Map<String, Object> tree = ConfigTree.merge(defaults, ConfigTree.single("policy.preset", preset),
                "profile:" + preset, origins, defaults);
        for (int i = 1; i < path.size(); i++) {
            String node = path.get(i);
            tree = ConfigTree.merge(tree, map(definitions.get(node).get("overrides")), "profile:" + node,
                    origins, defaults);
        }
        return tree;
    }

    private boolean enabled(String id) {
        return !Boolean.FALSE.equals(definitions.get(id).get("enabled"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return value instanceof Map ? (Map<String, Object>) value : Collections.<String, Object>emptyMap();
    }
}
