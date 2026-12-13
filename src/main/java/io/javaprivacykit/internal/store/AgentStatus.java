package io.javaprivacykit.internal.store;

import io.javaprivacykit.internal.json.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 관리 CLI가 읽을 수 있는 제한된 Agent 적용 상태. 상태 파일의 임의 값은 보고하지 않는다. */
public final class AgentStatus {
    private static final List<String> STARTUP_FIELDS = Arrays.asList("agent.enabled", "agent.required", "agent.hotReload",
            "agent.pollMillis", "agent.maxConcurrentProtections", "agent.overloadAction", "agent.maxConcurrentFallbacks", "agent.accessLog", "agent.stdio",
            "agent.statistics", "agent.statisticsSampling");

    private AgentStatus() {
    }

    /** 한 번에 해석하는 상태 파일 수 상한. 넘는 파일은 버리지 않고 생략 수로 명시한다(M71). */
    static final int MAX_INSTANCES = 256;
    private static final java.util.regex.Pattern NAME =
            java.util.regex.Pattern.compile("agent-(?:[0-9]{1,20}|jvm)-([0-9]{1,20})\\.json");

    /** 상태 조회 결과: 해석한 인스턴스 목록, 상한으로 생략한 상태 파일 수, 상태 디렉터리 읽기 실패 여부. */
    public static final class Listing {
        public final List<Map<String, Object>> agents;
        public final int omitted;
        public final boolean failed;

        Listing(List<Map<String, Object>> agents, int omitted, boolean failed) {
            this.agents = Collections.unmodifiableList(agents);
            this.omitted = omitted;
            this.failed = failed;
        }

        /** @return 모든 상태 파일을 읽고 해석했으면 true */
        public boolean complete() {
            return omitted == 0 && !failed;
        }
    }

    /** @return 각 인스턴스의 저장 revision, 실제 적용 revision과 확인 시각(생략·실패 여부는 {@link #list(Home)}로 확인) */
    public static List<Map<String, Object>> read(Home home) {
        return list(home).agents;
    }

    /**
     * 모든 Agent 상태 파일을 조회한다(M71). 디렉터리 순서와 무관하게 최근 기록 순으로 정렬하고, 상한을 넘는 파일과
     * 디렉터리 읽기 실패는 조용히 버리지 않고 생략 수·실패 표시로 돌려준다.
     */
    public static Listing list(Home home) {
        Path state = home.root().resolve(Home.STATE);
        if (!Files.isDirectory(state, LinkOption.NOFOLLOW_LINKS)) {
            return new Listing(new ArrayList<Map<String, Object>>(), 0, false);
        }
        List<Path> files = new ArrayList<Path>();
        try (DirectoryStream<Path> paths = Files.newDirectoryStream(state, "agent-*.json")) {
            for (Path file : paths) {
                if (NAME.matcher(file.getFileName().toString()).matches()) {
                    files.add(file);
                }
            }
        } catch (IOException | RuntimeException e) {
            return new Listing(new ArrayList<Map<String, Object>>(), 0, true);
        }
        // 파일 이름의 기록 시각이 큰(최근) 인스턴스부터 해석한다. 같은 시각은 이름순으로 고정한다.
        Collections.sort(files, (a, b) -> {
            java.util.regex.Matcher x = NAME.matcher(a.getFileName().toString());
            java.util.regex.Matcher y = NAME.matcher(b.getFileName().toString());
            x.matches();
            y.matches();
            int c = new java.math.BigInteger(y.group(1)).compareTo(new java.math.BigInteger(x.group(1)));
            return c != 0 ? c : a.getFileName().toString().compareTo(b.getFileName().toString());
        });
        int omitted = Math.max(0, files.size() - MAX_INSTANCES);
        List<Map<String, Object>> statuses = new ArrayList<Map<String, Object>>();
        for (Path file : files.subList(0, files.size() - omitted)) {
            String name = file.getFileName().toString();
            Map<String, Object> status = new LinkedHashMap<String, Object>();
            status.put("instance", name.substring(6, name.length() - 5));
            try {
                Object decoded = Json.parse(new String(Home.readSecret(file, 256 * 1024), StandardCharsets.UTF_8));
                if (!(decoded instanceof Map)) {
                    throw new IllegalArgumentException("invalid state object");
                }
                Map<?, ?> values = (Map<?, ?>) decoded;
                long checked = number(values, "checked");
                status.put("savedRevision", number(values, "savedRevision"));
                status.put("activeRevision", number(values, "activeRevision"));
                status.put("julFormatters", number(values, "julFormatters"));
                if (values.containsKey("logbackEncoders")) {
                    status.put("logbackEncoders", number(values, "logbackEncoders"));
                }
                if (values.containsKey("log4jAppenders")) {
                    status.put("log4jAppenders", number(values, "log4jAppenders"));
                }
                for (String counter : Arrays.asList("processed", "failed", "processingNanos", "accessLogEvents", "overloadSkipped", "overloadDegraded")) {
                    if (values.containsKey(counter)) {
                        status.put(counter, number(values, counter));
                    }
                }
                Object accessLog = values.get("accessLogState");
                if (Arrays.asList("UNKNOWN", "UNSUPPORTED", "FAILED", "HOOKED", "DISABLED").contains(accessLog)) {
                    status.put("accessLogState", accessLog);
                }
                // JUL 출력 시작부·표준 출력 보호 연동 상태(AGENT-02/11): 허용된 값만 표시
                for (String hook : Arrays.asList("julOutputHook", "julRegistrationHook", "juliOutputHook", "stdio")) {
                    Object v = values.get(hook);
                    if (Arrays.asList("INSTALLED", "UNAVAILABLE", "NOT_PRESENT", "FAILED", "PARTIAL", "DISABLED",
                            "UNSUPPORTED_CHARSET")
                            .contains(v)) {
                        status.put(hook, v);
                    }
                }
                for (String counter : Arrays.asList("julDynamicWraps", "unsupportedHandlers", "suppressedHandlers",
                        "logbackUnverifiedAppenders", "logbackRejectedAppenders")) {
                    if (values.get(counter) instanceof Long) {
                        status.put(counter, number(values, counter));
                    }
                }
                // Agent 상태 생산자(AgentRuntime.acknowledge)가 기록하는 진단 필드 중 값 집합·형식이 확정된 것만 표시한다(FQA-28).
                // 알 수 없는 값은 버리지 않고 UNKNOWN으로 표시해 구버전·잘린 상태를 구별한다.
                for (String hook : Arrays.asList("logbackOutputHook", "log4jOutputHook")) {
                    if (values.containsKey(hook)) {
                        status.put(hook, Arrays.asList("HOOKED", "NOT_PRESENT", "UNSUPPORTED", "FAILED").contains(values.get(hook))
                                ? values.get(hook) : "UNKNOWN");
                    }
                }
                if (values.containsKey("julFormatterHook")) {
                    status.put("julFormatterHook", Arrays.asList("INSTALLED", "NOT_REQUIRED_OR_UNAVAILABLE")
                            .contains(values.get("julFormatterHook")) ? values.get("julFormatterHook") : "UNKNOWN");
                }
                if (values.containsKey("protectionPoint")) {
                    status.put("protectionPoint", "JUL_FORMATTED_OUTPUT".equals(values.get("protectionPoint"))
                            ? values.get("protectionPoint") : "UNKNOWN");
                }
                Object product = values.get("product");
                if (product != null) {
                    status.put("product", product instanceof String && ((String) product).matches("[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}")
                            ? product : "UNKNOWN");
                }
                // 운영 통계(M23): 정해진 네 분류와 형식이 맞는 키·음이 아닌 정수만 표시한다.
                if (values.get("statistics") instanceof Map) {
                    Map<?, ?> st = (Map<?, ?>) values.get("statistics");
                    Map<String, Object> safe = new LinkedHashMap<String, Object>();
                    if (st.get("sampling") instanceof Long) {
                        safe.put("sampling", st.get("sampling"));
                    }
                    for (String group : Arrays.asList("types", "rules", "policies", "errors")) {
                        Map<String, Object> counts = new java.util.TreeMap<String, Object>();
                        if (st.get(group) instanceof Map) {
                            for (Map.Entry<?, ?> e : ((Map<?, ?>) st.get(group)).entrySet()) {
                                if (counts.size() < 300 && e.getKey() instanceof String && ((String) e.getKey()).matches("[A-Za-z0-9_.:\\-]{1,80}")
                                        && e.getValue() instanceof Long && (Long) e.getValue() >= 0) {
                                    counts.put((String) e.getKey(), e.getValue());
                                }
                            }
                        }
                        safe.put(group, counts);
                    }
                    status.put("statistics", safe);
                }
                if (values.get("started") instanceof Long) {
                    status.put("started", number(values, "started"));
                }
                // 실행 환경 진단(CO-06): Java 버전 형식, WAS 종류·로더 격리 값 집합만 표시한다.
                Object java = values.get("javaVersion");
                if (java != null) {
                    status.put("javaVersion", java instanceof String && ((String) java).matches("[0-9][0-9A-Za-z._+-]{0,31}") ? java : "UNKNOWN");
                }
                if (values.containsKey("server")) {
                    status.put("server", Arrays.asList("TOMCAT", "JBOSS_WILDFLY", "WEBLOGIC", "WEBSPHERE", "JETTY", "JEUS",
                            "STANDALONE_OR_UNKNOWN").contains(values.get("server")) ? values.get("server") : "UNKNOWN");
                }
                if (values.containsKey("applicationApi")) {
                    status.put("applicationApi", Arrays.asList("NOT_PRESENT", "SAME_JAR", "SEPARATE_JAR", "UNKNOWN")
                            .contains(values.get("applicationApi")) ? values.get("applicationApi") : "UNKNOWN");
                }
                // 실제 로딩된 API 사본 버전·호환 상태·로더 종류·클래스/리소스 위임 일치(M32, CO-06): 허용 형식만 표시한다.
                if(values.containsKey("apiCopies"))status.put("apiCopies",number(values,"apiCopies"));
                status.put("apiLoader",Arrays.asList("SYSTEM","APPLICATION").contains(values.get("apiLoader"))?values.get("apiLoader"):"UNKNOWN");
                if (values.containsKey("applicationApiVersion")) {
                    Object v = values.get("applicationApiVersion");
                    status.put("applicationApiVersion", v instanceof String
                            && ((String) v).matches("[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}") ? v : "UNKNOWN");
                }
                if (values.containsKey("versionCompatibility")) {
                    status.put("versionCompatibility", Arrays.asList("COMPATIBLE", "MISMATCH", "NOT_APPLICABLE", "UNKNOWN")
                            .contains(values.get("versionCompatibility")) ? values.get("versionCompatibility") : "UNKNOWN");
                }
                if (values.containsKey("agentLoaderClass")) {
                    Object v = values.get("agentLoaderClass");
                    status.put("agentLoaderClass", v instanceof String
                            && ((String) v).matches("[A-Za-z_$][A-Za-z0-9_$.]{0,199}") ? v : "UNKNOWN");
                }
                if (values.containsKey("resourceDelegation")) {
                    status.put("resourceDelegation", Arrays.asList("SAME_SOURCE", "MIXED_DELEGATION", "UNKNOWN")
                            .contains(values.get("resourceDelegation")) ? values.get("resourceDelegation") : "UNKNOWN");
                }
                if (values.containsKey("agentLoader")) {
                    status.put("agentLoader", Arrays.asList("SYSTEM", "ISOLATED").contains(values.get("agentLoader"))
                            ? values.get("agentLoader") : "UNKNOWN");
                }
                for (String flag : Arrays.asList("required", "hotReload", "enabled", "accessLogEnabled",
                        "stdioEnabled", "generalAutomaticRequested")) {
                    if (values.get(flag) instanceof Boolean) {
                        status.put(flag, values.get(flag));
                    }
                }
                Object automaticMode = values.get("automaticMode");
                if (Arrays.asList("GENERAL", "MANDATORY_ONLY", "DISABLED").contains(automaticMode)) {
                    status.put("automaticMode", automaticMode);
                }
                if (values.containsKey("startupRevision")) {
                    status.put("startupRevision", number(values, "startupRevision"));
                }
                if (values.get("restartRequired") instanceof List) {
                    List<String> restart = new ArrayList<String>();
                    for (String field : STARTUP_FIELDS) {
                        if (((List<?>) values.get("restartRequired")).contains(field)) {
                            restart.add(field);
                        }
                    }
                    status.put("restartRequired", restart);
                }
                long pollMillis = values.containsKey("pollMillis") ? number(values, "pollMillis") : 500L;
                pollMillis = Math.max(100L, Math.min(60_000L, pollMillis));
                status.put("pollMillis", pollMillis);
                if (values.containsKey("maxConcurrentProtections")) {
                    long limit = number(values, "maxConcurrentProtections");
                    if (limit <= 1024L) { status.put("maxConcurrentProtections", limit); }
                }
                if (Arrays.asList("MARKER", "MANDATORY_ONLY").contains(values.get("overloadAction"))) {
                    status.put("overloadAction", values.get("overloadAction"));
                }
                if (values.containsKey("maxConcurrentFallbacks")) {
                    long limit = number(values, "maxConcurrentFallbacks");
                    if (limit >= 1 && limit <= 1024L) { status.put("maxConcurrentFallbacks", limit); }
                }
                status.put("checked", checked);
                for (String stamp : Arrays.asList("lastSuccess","lastReload"))
                    if (values.containsKey(stamp)) status.put(stamp,number(values,stamp));
                status.put("async","CLASS_OBSERVED".equals(values.get("async"))?"CLASS_OBSERVED":"UNKNOWN");
                String coverage = Arrays.asList("PARTIAL", "DEGRADED", "STOPPED", "DISABLED")
                        .contains(values.get("coverage")) ? (String) values.get("coverage") : "UNKNOWN";
                status.put("coverage", coverage);
                Object request = values.get("reloadRequest");
                if (request instanceof String && ((String) request).matches("[0-9a-f]{32}")) {
                    status.put("reloadRequest", request);
                }
                Object config = values.get("configState");
                // PENDING_RELOAD: Hot Reload가 꺼져 저장 revision이 아직 적용되지 않음(CFG-21)
                status.put("configState", Arrays.asList("OK", "DEGRADED", "REJECTED", "PENDING_RELOAD")
                        .contains(config) ? config : "UNKNOWN");
                long age = System.currentTimeMillis() - checked;
                // 한 번의 정상 폴링이 최대 60초라 고정 30초 기준으로는 가동 중인 JVM을 오진한다.
                long heartbeatLimit = Math.max(30_000L, 3L * pollMillis + 10_000L);
                // 같은 호스트에서 확인할 수 있는 PID가 이미 종료됐으면 최근 기록이어도 EXITED다(FQA-45). 확인할 수 없으면 시각으로만 판단한다.
                // 잠금 확인이 불가능한 이전 형식에만 PID 확인을 보조 수단으로 사용한다.
                Boolean locked = Home.agentAlive(state.resolve(name.substring(0,name.length()-5)+".lock"));
                status.put("fileLock", locked==null?"UNKNOWN":locked?"HELD":"RELEASED");
                Boolean alive = locked==null ? alive(name, values) : locked;
                status.put("heartbeat", coverage.equals("STOPPED") || coverage.equals("DISABLED") ? coverage
                        : Boolean.FALSE.equals(alive) ? "EXITED"
                        : age >= 0 && age < heartbeatLimit ? "RECENT" : "STALE");
            } catch (RuntimeException e) {
                status.put("coverage", "UNKNOWN");
            }
            statuses.add(status);
        }
        return new Listing(statuses, omitted, false);
    }

    /**
     * 현재 호스트의 식별 해시(SHA-256 앞 16자, 호스트 이름 원문 없음). Agent 상태 기록과 관리 CLI 조회가 같은 값을 쓴다.
     * 확인할 수 없으면 "unknown"이다.
     */
    public static String hostId() {
        try {
            String vm = java.lang.management.ManagementFactory.getRuntimeMXBean().getName();
            int at = vm.indexOf('@');
            if (at < 0 || at == vm.length() - 1) {
                return "unknown";
            }
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(("jpk-host:" + vm.substring(at + 1)).getBytes(StandardCharsets.UTF_8));
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 8; i++) {
                b.append(String.format("%02x", digest[i] & 0xff));
            }
            return b.toString();
        } catch (java.security.NoSuchAlgorithmException | RuntimeException e) {
            return "unknown";
        }
    }

    /**
     * 상태 파일 이름(agent-PID-시각.json)의 PID 생존 여부. 같은 호스트에서 기록한 상태이고 실행 JDK가 ProcessHandle(Java 9+)을
     * 제공할 때만 판단하며, 그 밖에는 null(판단 불가 → 시각 기준)이다. PID 재사용 시 살아 있음으로 보일 수 있으므로 EXITED는
     * 확실히 종료된 경우에만 쓴다.
     */
    private static Boolean alive(String fileName, Map<?, ?> values) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("agent-([0-9]{1,18})-[0-9]{1,20}\\.json").matcher(fileName);
        Object host = values.get("hostId");
        if (!m.matches() || !(host instanceof String) || "unknown".equals(host) || !host.equals(hostId())) {
            return null;
        }
        try {
            Class<?> handle = Class.forName("java.lang.ProcessHandle");
            Object optional = handle.getMethod("of", long.class).invoke(null, Long.parseLong(m.group(1)));
            Object present = optional.getClass().getMethod("isPresent").invoke(optional);
            if (!Boolean.TRUE.equals(present)) {
                return Boolean.FALSE;
            }
            Object value = optional.getClass().getMethod("get").invoke(optional);
            if (!Boolean.TRUE.equals(handle.getMethod("isAlive").invoke(value))) {
                return Boolean.FALSE;
            }
            // PID 재사용: 그 PID 프로세스의 시작 시각이 Agent가 기록한 시작 시각보다 늦으면 기록한 JVM은 이미 종료됐다.
            Object started = values.get("started");
            Object info = handle.getMethod("info").invoke(value);
            // 구현 클래스는 공개되지 않았으므로 공개 인터페이스(ProcessHandle.Info)의 메서드로 호출한다.
            Object instant = Class.forName("java.lang.ProcessHandle$Info").getMethod("startInstant").invoke(info);
            Object present2 = instant.getClass().getMethod("isPresent").invoke(instant);
            if (started instanceof Long && Boolean.TRUE.equals(present2)) {
                Object when = instant.getClass().getMethod("get").invoke(instant);
                long processStart = (Long) when.getClass().getMethod("toEpochMilli").invoke(when);
                if (processStart > (Long) started + 1000L) {
                    return Boolean.FALSE;
                }
            }
            return Boolean.TRUE;
        } catch (ReflectiveOperationException | RuntimeException e) {
            return null;
        }
    }

    private static long number(Map<?, ?> values, String key) {
        Object value = values.get(key);
        if (!(value instanceof Long) || (Long) value < 0) {
            throw new IllegalArgumentException("invalid state field");
        }
        return (Long) value;
    }
}
