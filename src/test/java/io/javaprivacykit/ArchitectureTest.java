package io.javaprivacykit;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 아키텍처·의존성 경계 검증(ARCH-01, BASE-03, P-07). Gradle 테스트 작업 디렉터리(프로젝트 루트) 기준으로 소스를 읽는다.
     * - 제품 소스는 JDK 표준 패키지(java.*, javax.*, org.xml.sax.*)와 io.javaprivacykit.*만 import한다.
 * - 공개 API·internal 패키지는 cli·agent·integration 패키지를 참조하지 않는다.
 * - 모든 제품 소스는 UTF-8로 읽히고 한글 파일 설명 주석(첫 클래스 주석)을 가진다(AGENTS.md 구현 규율).
 * - 컴파일된 제품 클래스의 패키지 의존 그래프에 직·간접 순환이 없다(M90: 강한 연결 요소가 모두 패키지 1개).
 */
class ArchitectureTest {

    private static final Pattern IMPORT = Pattern.compile("^import\\s+(static\\s+)?([\\w.]+)", Pattern.MULTILINE);
    private static final Pattern HANGUL = Pattern.compile("[가-힣]");

    private static List<Path> sources() throws IOException {
        Path root = Paths.get("src", "main", "java");
        assertTrue(Files.isDirectory(root), "run from the project root");
        try (Stream<Path> s = Files.walk(root)) {
            return s.filter(p -> p.toString().endsWith(".java")).collect(Collectors.toList());
        }
    }

    @Test
    void importsStayInsideJdkAndProduct() throws IOException {
        List<String> violations = new ArrayList<String>();
        for (Path p : sources()) {
            String src = new String(Files.readAllBytes(p), StandardCharsets.UTF_8);
            String pkg = packageOf(src);
            boolean core = !pkg.startsWith("io.javaprivacykit.cli") && !pkg.startsWith("io.javaprivacykit.agent")
                    && !pkg.startsWith("io.javaprivacykit.internal.agent") && !pkg.startsWith("io.javaprivacykit.integration");
            Matcher m = IMPORT.matcher(src);
            while (m.find()) {
                String imp = m.group(2);
                if (!(imp.startsWith("java.") || imp.startsWith("javax.") || imp.startsWith("org.xml.sax.")
                        || imp.startsWith("io.javaprivacykit."))) {
                    violations.add(p + " imports external " + imp);
                }
                if (core && (imp.startsWith("io.javaprivacykit.cli") || imp.startsWith("io.javaprivacykit.agent")
                        || imp.startsWith("io.javaprivacykit.integration"))) {
                    violations.add(p + " (core) imports " + imp);
                }
            }
            // 정규화된 이름으로 우회 참조하는 경우도 막는다.
            if (core && (src.contains("io.javaprivacykit.cli.") || src.contains("io.javaprivacykit.agent."))) {
                violations.add(p + " (core) references cli/agent by qualified name");
            }
        }
        assertEquals(new ArrayList<String>(), violations);
    }

    /** 클래스 상수 풀의 형식 기술자·서명 안 제품 클래스 참조("Lio/javaprivacykit/...;" 또는 제네릭 "<") */
    private static final Pattern DESCRIPTOR = Pattern.compile("L(io/javaprivacykit/[\\w/$]+)[;<]");

    @Test
    void packageDependenciesHaveNoCycles() throws Exception {
        // 시험 실행기가 불러온 제품 클래스 위치(Gradle 클래스 디렉터리 또는 JAR)에서 모든 클래스 파일을 읽는다.
        Path location = Paths.get(PrivacyKit.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        Map<String, Set<String>> edges = new TreeMap<String, Set<String>>();
        Map<String, String> sample = new HashMap<String, String>();
        int classes = 0;
        if (Files.isDirectory(location)) {
            List<Path> files;
            try (Stream<Path> s = Files.walk(location)) {
                files = s.filter(f -> f.toString().endsWith(".class")).collect(Collectors.toList());
            }
            for (Path f : files) {
                classes += addClass(Files.readAllBytes(f), edges, sample) ? 1 : 0;
            }
        } else {
            try (ZipInputStream zip = new ZipInputStream(Files.newInputStream(location))) {
                for (ZipEntry e; (e = zip.getNextEntry()) != null; ) {
                    if (e.getName().endsWith(".class")) {
                        classes += addClass(readAll(zip), edges, sample) ? 1 : 0;
                    }
                }
            }
        }
        assertTrue(classes > 100, "product classes not found at " + location);
        List<String> violations = new ArrayList<String>();
        for (Set<String> component : stronglyConnected(edges)) {
            if (component.size() > 1) {
                StringBuilder why = new StringBuilder("package cycle " + component + ":");
                for (String a : component) {
                    for (String b : edges.get(a)) {
                        if (component.contains(b)) {
                            why.append(' ').append(sample.get(a + ">" + b));
                        }
                    }
                }
                violations.add(why.toString());
            }
        }
        assertEquals(new ArrayList<String>(), violations);
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        for (int n; (n = in.read(buf)) > 0; ) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    /** 클래스 파일 하나의 패키지 간 참조를 그래프에 더한다(제품 패키지만, 문자열 상수는 제외). */
    private static boolean addClass(byte[] bytes, Map<String, Set<String>> edges, Map<String, String> sample) throws IOException {
        DataInputStream in = new DataInputStream(new java.io.ByteArrayInputStream(bytes));
        if (in.readInt() != 0xCAFEBABE) {
            return false;
        }
        in.readUnsignedShort();
        in.readUnsignedShort();
        int count = in.readUnsignedShort();
        String[] utf8 = new String[count];
        int[] classNames = new int[count];
        Set<Integer> stringConstants = new HashSet<Integer>();
        for (int i = 1; i < count; i++) {
            int tag = in.readUnsignedByte();
            switch (tag) {
                case 1: utf8[i] = in.readUTF(); break;
                case 7: classNames[i] = in.readUnsignedShort(); break;
                case 8: stringConstants.add(in.readUnsignedShort()); break;
                case 16: case 19: case 20: in.readUnsignedShort(); break;
                case 15: in.readUnsignedByte(); in.readUnsignedShort(); break;
                case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18: in.readInt(); break;
                case 5: case 6: in.readLong(); i++; break;
                default: throw new IOException("unknown constant pool tag " + tag);
            }
        }
        in.readUnsignedShort();
        String self = utf8[classNames[in.readUnsignedShort()]];
        String from = classPackage(self.replace('/', '.'));
        Set<String> referenced = new TreeSet<String>();
        for (int i = 1; i < count; i++) {
            if (classNames[i] != 0) {
                String name = utf8[classNames[i]];
                Matcher array = DESCRIPTOR.matcher(name);
                if (name.startsWith("io/javaprivacykit/")) {
                    referenced.add(name);
                } else if (array.find()) {
                    referenced.add(array.group(1));
                }
            } else if (utf8[i] != null && !stringConstants.contains(i)) {
                Matcher m = DESCRIPTOR.matcher(utf8[i]);
                while (m.find()) {
                    referenced.add(m.group(1));
                }
            }
        }
        Set<String> out = edges.computeIfAbsent(from, k -> new TreeSet<String>());
        for (String r : referenced) {
            String to = classPackage(r.replace('/', '.'));
            if (!to.equals(from)) {
                out.add(to);
                edges.computeIfAbsent(to, k -> new TreeSet<String>());
                sample.putIfAbsent(from + ">" + to, self.substring(self.lastIndexOf('/') + 1) + "->" + r.substring(r.lastIndexOf('/') + 1));
            }
        }
        return true;
    }

    /** Tarjan 강한 연결 요소(반복 구현, 재귀 깊이 제한 없음) */
    private static List<Set<String>> stronglyConnected(Map<String, Set<String>> edges) {
        Map<String, Integer> index = new HashMap<String, Integer>();
        Map<String, Integer> low = new HashMap<String, Integer>();
        Deque<String> stack = new ArrayDeque<String>();
        Set<String> onStack = new HashSet<String>();
        List<Set<String>> result = new ArrayList<Set<String>>();
        int[] counter = {0};
        for (String root : edges.keySet()) {
            if (index.containsKey(root)) {
                continue;
            }
            Deque<Object[]> work = new ArrayDeque<Object[]>();
            work.push(new Object[] {root, new ArrayList<String>(edges.get(root)).iterator()});
            index.put(root, counter[0]);
            low.put(root, counter[0]++);
            stack.push(root);
            onStack.add(root);
            while (!work.isEmpty()) {
                Object[] frame = work.peek();
                String v = (String) frame[0];
                @SuppressWarnings("unchecked")
                java.util.Iterator<String> it = (java.util.Iterator<String>) frame[1];
                if (it.hasNext()) {
                    String w = it.next();
                    if (!index.containsKey(w)) {
                        index.put(w, counter[0]);
                        low.put(w, counter[0]++);
                        stack.push(w);
                        onStack.add(w);
                        work.push(new Object[] {w, new ArrayList<String>(edges.get(w)).iterator()});
                    } else if (onStack.contains(w)) {
                        low.put(v, Math.min(low.get(v), index.get(w)));
                    }
                } else {
                    work.pop();
                    if (!work.isEmpty()) {
                        String parent = (String) work.peek()[0];
                        low.put(parent, Math.min(low.get(parent), low.get(v)));
                    }
                    if (low.get(v).equals(index.get(v))) {
                        Set<String> component = new TreeSet<String>();
                        String w;
                        do {
                            w = stack.pop();
                            onStack.remove(w);
                            component.add(w);
                        } while (!w.equals(v));
                        result.add(component);
                    }
                }
            }
        }
        return result;
    }

    @Test
    void everySourceHasKoreanFileComment() throws IOException {
        List<String> missing = new ArrayList<String>();
        for (Path p : sources()) {
            String src = new String(Files.readAllBytes(p), StandardCharsets.UTF_8);
            int start = src.indexOf("/**");
            int end = start < 0 ? -1 : src.indexOf("*/", start);
            if (start < 0 || end < 0 || !HANGUL.matcher(src.substring(start, end)).find()) {
                missing.add(p.toString());
            }
        }
        assertEquals(new ArrayList<String>(), missing);
    }

    private static String packageOf(String src) {
        Matcher m = Pattern.compile("^package\\s+([\\w.]+);", Pattern.MULTILINE).matcher(src);
        return m.find() ? m.group(1) : "";
    }

    /** 정규화된 클래스 이름의 패키지(중첩 클래스 포함) */
    private static String classPackage(String className) {
        int dot = className.lastIndexOf('.');
        return dot < 0 ? "" : className.substring(0, dot);
    }
}
