package io.javaprivacykit.internal.store;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;

/**
 * 설정 스냅샷·인스턴스가 실제로 읽은 파일 경로(YAML·overlay·section import·해석된 키 파일, C03). 공개 API를 늘리지 않고
 * 내부에서 출력 안전 맥락으로 전달하기 위한 약한 참조 등록소다. 값은 경로만 담고 소유 객체를 참조하지 않으므로 소유 객체가
 * 해제되면 함께 사라진다. 경로 문자열은 결과·로그에 쓰지 않는다.
 */
public final class ReadPaths {

    private static final Map<Object, List<Path>> PATHS = new WeakHashMap<Object, List<Path>>();

    private ReadPaths() {
    }

    /**
     * owner가 읽은 경로를 기록한다(기존 기록에 더함, 중복 제거, 절대 정규화).
     *
     * @param owner 설정 스냅샷 또는 인스턴스
     * @param paths 읽은 경로
     */
    public static void add(Object owner, Collection<Path> paths) {
        if (owner == null || paths == null || paths.isEmpty()) {
            return;
        }
        synchronized (PATHS) {
            Set<Path> merged = new LinkedHashSet<Path>();
            List<Path> old = PATHS.get(owner);
            if (old != null) {
                merged.addAll(old);
            }
            for (Path p : paths) {
                if (p != null) {
                    merged.add(p.toAbsolutePath().normalize());
                }
            }
            PATHS.put(owner, Collections.unmodifiableList(new ArrayList<Path>(merged)));
        }
    }

    /**
     * @param owner 설정 스냅샷 또는 인스턴스
     * @return 기록된 경로(없으면 빈 목록)
     */
    public static List<Path> of(Object owner) {
        if (owner == null) {
            return Collections.emptyList();
        }
        synchronized (PATHS) {
            List<Path> paths = PATHS.get(owner);
            return paths == null ? Collections.<Path>emptyList() : paths;
        }
    }
}
