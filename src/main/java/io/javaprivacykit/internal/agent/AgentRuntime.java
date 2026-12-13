package io.javaprivacykit.internal.agent;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.internal.admin.Admin;
import io.javaprivacykit.internal.admin.Audit;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.internal.admin.ManagedProtection;
import io.javaprivacykit.internal.admin.ConfigStore;
import io.javaprivacykit.internal.store.Home;
import io.javaprivacykit.metadata.Version;

import java.io.CharArrayWriter;
import java.io.IOException;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.FileTime;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;
import java.util.logging.Formatter;
import java.util.logging.Handler;
import java.util.logging.LogManager;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * 격리 로더에서 실행되는 Agent 설정 수명주기와 JUL/JULI Formatter 보호 경로(AGENT-01~13, CFG-10/13/16/21).
 *
 * <p>설정 출처는 명시적이고 상호 배타적이다: A(옵션 없음) cli-default.yml, B(config=) cli-default.yml + 독립 YAML,
 * C(home=) 명시 연결한 검증 관리 홈. CLI 홈이 있어도 A/B가 C로 바뀌지 않으며 C 실패는 A/B로 전환하지 않는다.
 * Agent 전용 옵션은 같은 설정의 {@code agent} 영역(enabled·required·hotReload·pollMillis·maxConcurrentProtections·accessLog)에서 읽고 시작 시에만
 * 적용한다. JVM 옵션 {@code required=true}는 보호를 강화하는 방향으로만 덮어쓴다.</p>
 */
public final class AgentRuntime {

    private static final String SAFE_EVENT = "[JPK:LOG_PROTECTION_FAILED]";
    /** 필수 보호 연동 확보 실패를 JpkAgent(시스템 로더)에 알리는 표식(JDK 타입 메시지만 교환) */
    static final String REQUIRED_FAILURE = "JPK_REQUIRED_COVERAGE_UNAVAILABLE";
    private static final int MAX_CONTEXTS = 128;
    private static final String ACCESS_VALVE = "org/apache/catalina/valves/AccessLogValve";
    // 실제 연동을 검증한 공식 배포 Tomcat 빌드의 AccessLogValve 클래스만 변환한다(AGENT-12). 새 빌드는 실제 검증 후 추가한다.
    // 11.0.29(Stage 0·Codex 검증), 10.1.62(공식 tomcat:10.1-jdk21-temurin 이미지, 2026-11-28 실연동 검증).
    private static final java.util.Set<String> ACCESS_VALVE_SHA = java.util.Collections.unmodifiableSet(
            new java.util.HashSet<String>(java.util.Arrays.asList(
                    "737c6dfe414b23343976b6715e7c5529e826850acf663c592db4fc69d74bdfd5",
                    "9807d2518d29d756706df649c0a728e4ed5d692533a9e7bc1191028f5ca6e8fd")));
    private static final String BRIDGE = "io.javaprivacykit.agent.JpkAgent";
    /** Logback 공유 출력부·등록부와 Log4j2 Appender 호출부(첫 출력 이전 보호, C01) */
    static final String LOGBACK_OUTPUT = "ch/qos/logback/core/OutputStreamAppender";
    static final String LOGBACK_REGISTRATION = "ch/qos/logback/core/spi/AppenderAttachableImpl";
    static final String LOG4J_OUTPUT = "org/apache/logging/log4j/core/config/AppenderControl";

    private final Instrumentation instrumentation;
    private final Home home;
    private final ConfigStore store;
    private final ScheduledExecutorService executor;
    private final String instance;
    private final long started = System.currentTimeMillis();
    private final ThreadLocal<Boolean> formatting = new ThreadLocal<Boolean>();
    private final LongAdder processed = new LongAdder();
    private final LongAdder failed = new LongAdder();
    private final LongAdder overloadSkipped = new LongAdder();
    private final LongAdder overloadDegraded = new LongAdder();
    private final Semaphore fallbackSlots;
    // null은 기존 무제한 동작이며 모든 지원 로그 경로가 이 단일 admission gate를 공유한다.
    private final Semaphore protectionSlots;
    private final LongAdder nanos = new LongAdder();
    private final LongAdder accessLogEvents = new LongAdder();
    private final Set<ClassLoader> loaders = Collections.newSetFromMap(new WeakHashMap<ClassLoader, Boolean>());
    private final Set<ClassLoader> logbackLoaders = Collections.newSetFromMap(new WeakHashMap<ClassLoader, Boolean>());
    private final Set<ClassLoader> log4jLoaders = Collections.newSetFromMap(new WeakHashMap<ClassLoader, Boolean>());
    private final LogbackAdapter logback = new LogbackAdapter(this::protect);
    /** writeBytes 시작부를 변환한 Logback core 로더(첫 출력부터 보호, 주기 Encoder 래핑 불필요) */
    private final Set<ClassLoader> logbackOutputHooked = Collections.newSetFromMap(new WeakHashMap<ClassLoader, Boolean>());
    /** addAppender 시작부를 변환한 Logback core 로더(필수 모드 미검증 Appender 거부) */
    private final Set<ClassLoader> logbackRegistrationHooked =
            Collections.newSetFromMap(new WeakHashMap<ClassLoader, Boolean>());
    /** tryCallAppender 시작부를 변환한 Log4j2 core 로더(모든 Appender에 보호 사본 전달) */
    private final Set<ClassLoader> log4jOutputHooked = Collections.newSetFromMap(new WeakHashMap<ClassLoader, Boolean>());
    private volatile String logbackHookState = "NOT_PRESENT";
    private volatile String log4jHookState = "NOT_PRESENT";
    private final LongAdder logbackRejected = new LongAdder();
    private final LongAdder logbackUnverified = new LongAdder();
    private final Log4j2Adapter log4j2 = new Log4j2Adapter(this::protect, this::outputFailed);
    private final ClassFileTransformer observer;
    private final JulOutputHook jul;
    private final Settings settings;
    private final long startupRevision;
    private final LongAdder julDynamic = new LongAdder();
    /** 출력 방식을 검증할 수 없는 사용자 JUL Handler(약한 참조, 상태 표시·필수 모드 차단 대상) */
    private final Set<Handler> unsupported = Collections.newSetFromMap(new WeakHashMap<Handler, Boolean>());
    private final LongAdder suppressed = new LongAdder();
    // 상태 기록 주기와 실제 보호 성공·설정 교체 시각은 독립적으로 관리한다.
    private volatile long lastSuccess, lastReload;
    private volatile boolean asyncObserved;
    private Home.Lock lifetime;
    private volatile ProtectionSnapshot current;

    /** Full and reduced engines are published atomically from the same revision. */
    private static final class ProtectionSnapshot {
        final PrivacyKit full, reduced;
        ProtectionSnapshot(PrivacyKit full, PrivacyKit reduced) { this.full = full; this.reduced = reduced; }
    }

    private static ProtectionSnapshot snapshot(ConfigStore store, JpkConfig config, Settings settings) {
        PrivacyKit full = (store != null ? store.builder(config)
                : ManagedProtection.retainUnderAutomaticOff(PrivacyKit.builder(config), config)).build();
        if (settings.maxConcurrentProtections == 0 || !settings.overloadAction.equals("MANDATORY_ONLY")) {
            return new ProtectionSnapshot(full, null);
        }
        if (!ManagedProtection.generalAutomaticRequested(config)) { return new ProtectionSnapshot(full, full); }
        PrivacyKit.Builder builder = store != null ? store.builder(config) : PrivacyKit.builder(config);
        return new ProtectionSnapshot(full, ManagedProtection.mandatoryOnly(builder, config).build());
    }
    private volatile String configState;
    private volatile boolean generalAutomatic;
    private volatile String accessLogState = "UNKNOWN";
    private volatile String stdioState = "DISABLED";
    private Runnable finishStdio = () -> { };
    private long savedRevision;
    private String lastStatus;
    private long lastHeartbeat;
    private int logbackEncoders;
    private int log4jAppenders;
    private FileTime observedConfigTime;
    private long checkedRevision;
    private List<String> restartRequired = Collections.emptyList();
    private String appliedRequest;

    /** 시작 시 한 번 읽는 Agent 전용 옵션(agent 영역). 실행 중 변경은 다음 시작부터 적용한다. */
    static final class Settings {
        final boolean enabled;
        final boolean required;
        final boolean hotReload;
        final long pollMillis;
        final int maxConcurrentProtections;
        final String overloadAction;
        final int maxConcurrentFallbacks;
        final boolean accessLog;
        final boolean stdio;
        final boolean statistics;
        final int statisticsSampling;

        Settings(JpkConfig config, Map<String, String> args) {
            this.enabled = !Boolean.FALSE.equals(config.value("agent.enabled"));
            // JVM 옵션 required=true는 강화만 허용(설정의 false가 옵션의 true를 약화하지 못함)
            this.required = Boolean.TRUE.equals(config.value("agent.required")) || "true".equals(args.get("required"));
            this.hotReload = !Boolean.FALSE.equals(config.value("agent.hotReload"));
            Object poll = config.value("agent.pollMillis");
            this.pollMillis = poll instanceof Long ? Math.max(100L, Math.min(60000L, (Long) poll)) : 500L;
            Object limit = config.value("agent.maxConcurrentProtections");
            this.maxConcurrentProtections = limit instanceof Number ? ((Number) limit).intValue() : 0;
            this.overloadAction = "MANDATORY_ONLY".equals(config.value("agent.overloadAction")) ? "MANDATORY_ONLY" : "MARKER";
            Object fallback = config.value("agent.maxConcurrentFallbacks");
            this.maxConcurrentFallbacks = fallback instanceof Number ? ((Number) fallback).intValue() : 1;
            this.accessLog = !Boolean.FALSE.equals(config.value("agent.accessLog"));
            this.stdio = Boolean.TRUE.equals(config.value("agent.stdio"));
            this.statistics = !Boolean.FALSE.equals(config.value("agent.statistics"));
            Object sampling = config.value("agent.statisticsSampling");
            this.statisticsSampling = sampling instanceof Number ? (int) Math.max(1, Math.min(1000, ((Number) sampling).longValue())) : 1;
        }

        List<String> changedFrom(Settings active) {
            List<String> fields = new ArrayList<String>();
            if (enabled != active.enabled) { fields.add("agent.enabled"); }
            if (required != active.required) { fields.add("agent.required"); }
            if (hotReload != active.hotReload) { fields.add("agent.hotReload"); }
            if (pollMillis != active.pollMillis) { fields.add("agent.pollMillis"); }
            if (maxConcurrentProtections != active.maxConcurrentProtections) { fields.add("agent.maxConcurrentProtections"); }
            if (!overloadAction.equals(active.overloadAction)) { fields.add("agent.overloadAction"); }
            if (maxConcurrentFallbacks != active.maxConcurrentFallbacks) { fields.add("agent.maxConcurrentFallbacks"); }
            if (accessLog != active.accessLog) { fields.add("agent.accessLog"); }
            if (stdio != active.stdio) { fields.add("agent.stdio"); }
            if (statistics != active.statistics) { fields.add("agent.statistics"); }
            if (statisticsSampling != active.statisticsSampling) { fields.add("agent.statisticsSampling"); }
            return fields;
        }
    }

    private AgentRuntime(Instrumentation instrumentation, Home home, ConfigStore store, ProtectionSnapshot current,
                         String initialState, Settings settings, JulOutputHook jul, boolean generalAutomatic) {
        this.instrumentation = instrumentation;
        this.settings = settings;
        this.protectionSlots = settings.maxConcurrentProtections == 0 ? null : new Semaphore(settings.maxConcurrentProtections);
        this.fallbackSlots = protectionSlots != null && settings.overloadAction.equals("MANDATORY_ONLY")
                ? new Semaphore(settings.maxConcurrentFallbacks) : null;
        this.jul = jul;
        this.home = home;
        this.store = store;
        this.current = current;
        this.configState = initialState;
        this.generalAutomatic = generalAutomatic;
        this.savedRevision = current.full.policy().revision();
        this.startupRevision = this.savedRevision;
        this.checkedRevision = this.savedRevision;
        this.observedConfigTime = store == null ? null : store.currentFileTime();
        String vm = ManagementFactory.getRuntimeMXBean().getName();
        String pid = vm.split("@", 2)[0];
        this.instance = (pid.matches("[0-9]{1,20}") ? pid : "jvm") + "-" + started;
        this.executor = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "jpk-agent");
            thread.setDaemon(true);
            thread.setContextClassLoader(ClassLoader.getSystemClassLoader());
            return thread;
        });
        this.observer = new ClassFileTransformer() {
            @Override
            public byte[] transform(ClassLoader loader, String name, Class<?> defined, ProtectionDomain domain,
                                    byte[] bytes) {
                if (loader != null) {
                    if ("ch/qos/logback/core/AsyncAppenderBase".equals(name)
                            || "org/apache/logging/log4j/core/appender/AsyncAppender".equals(name)
                            || "org/apache/logging/log4j/core/async/AsyncLogger".equals(name)
                            || "org/apache/juli/AsyncFileHandler".equals(name)) asyncObserved=true;
                    synchronized (loaders) {
                        if (loaders.size() < MAX_CONTEXTS) {
                            loaders.add(loader); // 재배포되는 앱의 로더는 약하게 참조한다.
                        }
                        if ("org/slf4j/LoggerFactory".equals(name) && logbackLoaders.size() < MAX_CONTEXTS) {
                            logbackLoaders.add(loader);
                        }
                        if ("org/apache/logging/log4j/core/LoggerContext".equals(name)
                                && log4jLoaders.size() < MAX_CONTEXTS) {
                            log4jLoaders.add(loader);
                        }
                    }
                }
                if (defined == null && ACCESS_VALVE.equals(name)) {
                    return accessValve(loader, domain, bytes);
                }
                if (defined == null && loader != null && (LOGBACK_OUTPUT.equals(name) || LOGBACK_REGISTRATION.equals(name)
                        || LOG4J_OUTPUT.equals(name))) {
                    return backend(loader, name, bytes);
                }
                return null;
            }
        };
    }

    /**
     * 중복 등록 전에 추가 설정의 필수 여부만 확인한다(CO-05, AGENT-103). 읽기 전용이며 hook, 엔진, 상태를 생성하지 않는다.
     * 유효하지 않은 외부 설정이나 검증할 수 없는 관리 홈은 예외로 전달하여 기동을 안전하게 거부한다.
     */
    public static boolean duplicateRequiresProtection(String options) {
        Map<String, String> args = arguments(options);
        if ("true".equals(args.get("required"))) {
            return true;
        }
        JpkConfig config;
        if (args.containsKey("home")) {
            Home home = Home.resolve(args.get("home"));
            home.checkUsable();
            ConfigStore.Loaded loaded = new ConfigStore(home, new Admin(home), new Audit(home)).load();
            if (loaded.state == ConfigStore.State.DEFAULT) {
                throw new IllegalArgumentException("explicit managed home is not initialized");
            }
            config = loaded.config;
        } else if (args.containsKey("config")) {
            config = JpkConfig.defaults(JpkConfig.Scope.AGENT).withFiles(Paths.get(args.get("config")));
        } else {
            config = JpkConfig.defaults(JpkConfig.Scope.AGENT);
        }
        return Boolean.TRUE.equals(config.value("agent.required"));
    }

    /** Agent 전용 로더에서 호출하며 운영 모드와 독립 모드의 설정 경계를 구분한다. */
    public static void start(String options, Instrumentation instrumentation,
                             Consumer<UnaryOperator<CharArrayWriter>> registerAccessLog,
                             java.util.function.BiConsumer<String, Object> registerBridge) {
        Map<String, String> args = arguments(options);
        // 필수 보호 여부: JVM 옵션 → 설정 → (설정을 읽지 못한 경우) 원문 선언 순으로 확정하며, 한 번 필수로 확인되면
        // 이후 키·엔진·hook 초기화 실패도 필수 실패로 전파한다(C02, AGENT-08: 실패로 일반 모드로 내려가지 않음).
        boolean required = "true".equals(args.get("required"));
        // JUL 출력 시작부 변환기는 설정 로딩·엔진 초기화보다 먼저 등록한다(초기화 중 JUL 적재로 변환 기회를 잃지 않게).
        JulOutputHook jul = JulOutputHook.register(instrumentation);
        try {
            // Agent는 JVM 속성·환경 변수·JAR 인접 CLI 홈을 탐색하지 않는다. 관리형 연동은 home=으로 명시한다.
            Home home = args.containsKey("home") ? Home.resolve(args.get("home")) : null;
            ConfigStore store = home == null ? null : new ConfigStore(home, new Admin(home), new Audit(home));
            JpkConfig config;
            String state;
            if (store != null) {
                home.checkUsable();
                ConfigStore.Loaded loaded;
                try {
                    loaded = store.load();
                } catch (RuntimeException e) {
                    // 현재 설정과 LKG를 모두 신뢰할 수 없으면 원문 선언으로만 필수 여부를 판단한다(보수적).
                    required |= declaresRequired(store.file()) || declaresRequired(home.path(Home.STATE, "lkg.yml"));
                    throw e;
                }
                if (loaded.state == ConfigStore.State.DEFAULT) {
                    throw new IllegalArgumentException("explicit managed home is not initialized");
                }
                config = loaded.config;
                state = loaded.state.name();
            } else if (args.containsKey("config")) {
                Path file = Paths.get(args.get("config"));
                try {
                    config = JpkConfig.defaults(JpkConfig.Scope.AGENT).withFiles(file);
                } catch (RuntimeException e) {
                    required |= declaresRequired(file);
                    throw e;
                }
                state = "INDEPENDENT";
            } else {
                config = JpkConfig.defaults(JpkConfig.Scope.AGENT);
                state = "BUILT_IN";
            }
            Settings settings = new Settings(config, args);
            required |= settings.required;
            if (!settings.enabled) {
                if (settings.required) {
                    System.err.println("[JPK:AGENT_REQUIRED_COVERAGE_UNAVAILABLE]");
                    throw new IllegalStateException(REQUIRED_FAILURE);
                }
                // 명시 비활성화: 어떤 연동도 설치하지 않고 상태만 남긴다(보호 중으로 표시하지 않음).
                jul.disconnect(instrumentation);
                if (home != null) {
                    disabledStatus(home, config.revision(), settings);
                }
                System.err.println("[JPK:AGENT_DISABLED]");
                return;
            }
            // 관리형 홈과 독립 설정(config=·내장 기본값)은 같은 정책·실행 조건에서 같은 결과를 낸다. 자동 탐지 OFF여도
            // 로그 출력에서 내장 필수 보호층과 강제 규칙은 유지한다(KR-09, DET-06). 독립 Java API 계약은 바꾸지 않는다.
            ProtectionSnapshot initial = snapshot(store, config, settings);
            AgentRuntime runtime = new AgentRuntime(instrumentation, home, store, initial, state, settings, jul,
                    ManagedProtection.generalAutomaticRequested(config));
            if (settings.accessLog) {
                registerAccessLog.accept(runtime::protectAccessLog);
            }
            // 로깅 backend 출력 시작부 브리지(C01): 변환한 클래스가 첫 출력부터 이 함수들을 호출한다.
            registerBridge.accept("logbackBytes", (java.util.function.BiFunction<Object, byte[], byte[]>)
                    runtime::protectLogbackBytes);
            registerBridge.accept("logbackAppender", (Consumer<Object>) runtime::checkLogbackAppender);
            registerBridge.accept("log4jEvent", (UnaryOperator<Object>) runtime::protectLog4jEvent);
            runtime.activate();
        } catch (RuntimeException | LinkageError e) {
            jul.disconnect(instrumentation);
            if (required && !(e instanceof IllegalStateException && REQUIRED_FAILURE.equals(e.getMessage()))) {
                // 필수 정책을 확인한 뒤의 설정·키·서명·엔진·hook 실패: 원인 종류와 무관하게 main 실행 전에 기동을 거부한다.
                System.err.println("[JPK:AGENT_REQUIRED_START_FAILED]");
                throw new IllegalStateException(REQUIRED_FAILURE, e);
            }
            throw e;
        }
    }

    /**
     * 읽거나 검증하지 못한 설정 파일이 필수 보호를 선언했는지 원문으로 확인한다(구문 오류·서명 실패 파일 대비).
     * {@code agent} 영역의 {@code required: true} 선언만 찾으며, 판단할 수 없으면 false(일반 모드의 명확한 실패 진단).
     */
    static boolean declaresRequired(Path file) {
        try {
            if (file == null || !Files.isRegularFile(file) || Files.size(file) > 4 * 1024 * 1024) {
                return false;
            }
            byte[] bytes = Files.readAllBytes(file);
            try {
                Object root = Yaml.parse(bytes).root();
                if (root instanceof Map) {
                    Object agent = ((Map<?, ?>) root).get("agent");
                    return agent instanceof Map && requiredScalar(((Map<?, ?>) agent).get("required"));
                }
                return false;
            } catch (RuntimeException malformed) {
                // 문서 전체가 잘못되어도 식별 가능한 필수 선언은 원문 줄 단위로 보존해 판단한다.
            }
            String text = new String(bytes, StandardCharsets.UTF_8);
            if (text.startsWith("\uFEFF")) { text = text.substring(1); }
            String[] lines = text.split("\n");
            int rootIndent = Integer.MAX_VALUE;
            for (String line : lines) {
                String body = line.trim();
                if (!body.isEmpty() && !body.startsWith("#") && !body.startsWith("---")
                        && !body.startsWith("...") && !body.startsWith("%")) {
                    rootIndent = Math.min(rootIndent, indentation(line));
                }
            }
            boolean agent = false;
            int childIndent = -1;
            for (String line : lines) {
                String body = line.trim();
                if (body.isEmpty() || body.startsWith("#")) { continue; }
                int indent = indentation(line);
                if (indent == rootIndent) {
                    int colon = declarationColon(body);
                    agent = colon >= 0 && "agent".equals(declarationKey(body.substring(0, colon)));
                    childIndent = -1;
                    if (agent) {
                        String value = body.substring(colon + 1).trim();
                        if (value.startsWith("{") && flowDeclaresRequired(value)) { return true; }
                        agent = value.isEmpty() || value.startsWith("#");
                    }
                } else if (agent && indent > rootIndent) {
                    if (childIndent < 0) { childIndent = indent; }
                    if (indent == childIndent && requiredEntry(body)) { return true; }
                }
            }
        } catch (java.io.IOException | RuntimeException e) {
            return false;
        }
        return false;
    }

    private static int indentation(String line) {
        int i = 0;
        while (i < line.length() && (line.charAt(i) == ' ' || line.charAt(i) == '\t')) { i++; }
        return i;
    }

    // 관련 키는 Unicode escape 형태여도 짧으므로 키 구분자 탐색은 128자로 제한한다(무제한 스캔 금지).
    private static int declarationColon(String body) {
        char quote = 0;
        for (int i = 0; i < Math.min(body.length(), 128); i++) {
            char c = body.charAt(i);
            if (quote != 0) {
                if (quote == '"' && c == '\\') { i++; continue; }
                if (c == quote) {
                    if (quote == '\'' && i + 1 < body.length() && body.charAt(i + 1) == '\'') { i++; }
                    else { quote = 0; }
                }
            } else if (c == '\'' || c == '"') { quote = c; }
            else if (c == ':') { return i; }
        }
        return -1;
    }

    private static String declarationKey(String key) {
        try {
            Object root = Yaml.parse(key.trim() + ": true").root();
            if (root instanceof Map && ((Map<?, ?>) root).size() == 1) {
                return String.valueOf(((Map<?, ?>) root).keySet().iterator().next());
            }
        } catch (RuntimeException e) { /* 식별할 수 없는 키는 빈 문자열로 처리 */ }
        return "";
    }

    private static boolean requiredScalar(Object value) {
        return Boolean.TRUE.equals(value) || (value instanceof String && "true".equalsIgnoreCase((String) value));
    }

    private static boolean requiredEntry(String body) {
        int colon = declarationColon(body);
        if (colon < 0 || !"required".equals(declarationKey(body.substring(0, colon)))) { return false; }
        try {
            Object root = Yaml.parse("v: " + body.substring(colon + 1).trim()).root();
            return root instanceof Map && requiredScalar(((Map<?, ?>) root).get("v"));
        } catch (RuntimeException e) { return false; }
    }

    // flow map은 제품 파서가 거부하므로 agent 바로 아래 required: true 선언만 인식한다.
    private static boolean flowDeclaresRequired(String value) {
        int start = 1;
        char quote = 0;
        int depth = 0;
        for (int i = 1; i < value.length(); i++) {
            char c = value.charAt(i);
            if (quote != 0) {
                if (quote == '"' && c == '\\') { i++; continue; }
                if (c == quote) {
                    if (quote == '\'' && i + 1 < value.length() && value.charAt(i + 1) == '\'') { i++; }
                    else { quote = 0; }
                }
                continue;
            }
            if (c == '"' || c == '\'') { quote = c; continue; }
            if (c == '{' || c == '[') { depth++; continue; }
            if ((c == '}' || c == ',') && depth == 0) {
                if (requiredEntry(value.substring(start, i).trim())) { return true; }
                if (c == '}') { return false; }
                start = i + 1;
            } else if (c == '}' || c == ']') { depth--; }
        }
        return depth == 0 && quote == 0 && requiredEntry(value.substring(start).trim());
    }

    private static void disabledStatus(Home home, long revision, Settings settings) {
        try {
            Map<String, Object> status = new LinkedHashMap<String, Object>();
            long now = System.currentTimeMillis();
            String pid = ManagementFactory.getRuntimeMXBean().getName().split("@", 2)[0];
            String instance = (pid.matches("[0-9]{1,20}") ? pid : "jvm") + "-" + now;
            status.put("instance", instance);
            status.put("product", Version.current().product());
            status.put("savedRevision", revision);
            status.put("activeRevision", 0L);
            status.put("startupRevision", revision);
            status.put("enabled", false);
            status.put("pollMillis", settings.pollMillis);
            status.put("maxConcurrentProtections", (long) settings.maxConcurrentProtections);
            status.put("overloadAction", settings.overloadAction);
            status.put("maxConcurrentFallbacks", (long) settings.maxConcurrentFallbacks);
            status.put("julFormatters", 0L);
            status.put("coverage", "DISABLED");
            status.put("automaticMode", "DISABLED");
            status.put("configState", "OK");
            status.put("checked", now);
            Home.writeAtomic(home.path(Home.STATE, "agent-" + instance + ".json"),
                    (Json.write(status) + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            // 상태 기록 실패는 기동을 막지 않는다
        }
    }

    /**
     * Logback·Log4j2 공유 출력부를 최초 정의 시 변환한다. 해당 로더에서 브리지(JpkAgent)가 시스템 로더의 같은 클래스로 보일 때만
     * 변환하며, 메서드 서명이 다른 버전·처리할 수 없는 구조는 원본을 유지하고 상태를 UNSUPPORTED로 남긴다(원본 유지 ≠ 보호).
     */
    private byte[] backend(ClassLoader loader, String name, byte[] bytes) {
        boolean logbackClass = !LOG4J_OUTPUT.equals(name);
        try {
            if (Class.forName(BRIDGE, false, loader).getClassLoader() != ClassLoader.getSystemClassLoader()) {
                return unprotected(logbackClass, "UNSUPPORTED", name); // 브리지를 볼 수 없는 로더
            }
            byte[] out = LOGBACK_OUTPUT.equals(name) ? PrologueInjector.logbackOutput(bytes)
                    : LOGBACK_REGISTRATION.equals(name) ? PrologueInjector.logbackRegistration(bytes)
                    : PrologueInjector.log4jOutput(bytes);
            if (out == null) {
                return unprotected(logbackClass, "UNSUPPORTED", name); // 지원하지 않는 버전·구조
            }
            synchronized (loaders) {
                (LOGBACK_OUTPUT.equals(name) ? logbackOutputHooked : LOGBACK_REGISTRATION.equals(name)
                        ? logbackRegistrationHooked : log4jOutputHooked).add(loader);
            }
            backendState(logbackClass, "HOOKED");
            return out;
        } catch (IOException | ClassNotFoundException | RuntimeException | LinkageError e) {
            return unprotected(logbackClass, "FAILED", name);
        }
    }

    /** 필수 모드에서 정의를 거부할 때 돌려주는 잘못된 클래스 바이트(정의 시 ClassFormatError) */
    private static final byte[] BLOCKED_CLASS = {(byte) 0xca, (byte) 0xfe, (byte) 0xba, (byte) 0xbe, 0, 0, 0, 0x34};

    /**
     * 출력부를 연결하지 못한 backend 클래스. 일반 모드는 원본을 유지하고 상태에 표시(보조 주기 검사 사용)한다. 필수 모드는
     * 원문이 나갈 수 있는 경로를 열지 않도록 해당 클래스 정의를 실패시킨다(backend 사용 전 차단, AGENT-08/10 fail-closed).
     */
    private byte[] unprotected(boolean logbackClass, String state, String name) {
        backendState(logbackClass, state);
        if (settings.required) {
            System.err.println("[JPK:AGENT_REQUIRED_BACKEND_BLOCKED] " + name.replace('/', '.'));
            return BLOCKED_CLASS.clone();
        }
        return null;
    }

    private void backendState(boolean logbackClass, String state) {
        if (!"HOOKED".equals(state) && settings.required) {
            // 필수 모드에서 지원 backend의 출력부를 연결하지 못함: 해당 경로는 보호를 보장하지 않으므로 명확히 알린다.
            System.err.println("[JPK:AGENT_REQUIRED_BACKEND_" + state + "]");
        }
        if (logbackClass) {
            logbackHookState = "HOOKED".equals(state) && !"HOOKED".equals(logbackHookState)
                    && !"NOT_PRESENT".equals(logbackHookState) ? logbackHookState : state;
        } else {
            log4jHookState = state;
        }
    }

    /** Logback 출력 바이트 보호: Encoder 문자셋으로 엄격 해석 → 보호 → 같은 문자셋으로 다시 쓴다(Encoder·레이아웃 유지). */
    private byte[] protectLogbackBytes(Object appender, byte[] bytes) {
        java.nio.charset.Charset charset = LogbackAdapter.charset(appender);
        String text;
        try {
            text = charset.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(bytes)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            // 문자열로 해석할 수 없는 Encoder 출력(이진 등): 원문 확인 불가 → 안전 이벤트(정상 로그를 원문으로 넘기지 않음)
            failed.increment();
            return (SAFE_EVENT + System.lineSeparator()).getBytes(charset);
        }
        return protect(text).getBytes(charset);
    }

    /**
     * Logback Appender 등록 확인. OutputStreamAppender 계열(출력부 변환 완료 로더)과 Logback AsyncAppender는 검증 경로다.
     * 그 밖의 Appender는 일반 모드에서 상태에 표시하고, 필수 모드에서는 원문 노출 대신 등록을 거부한다.
     */
    private void checkLogbackAppender(Object appender) {
        if (appender == null || verifiedLogbackAppender(appender.getClass())) {
            return;
        }
        logbackUnverified.increment();
        if (settings.required) {
            logbackRejected.increment();
            throw new SecurityException("JPK required protection rejected an unverified Logback appender: "
                    + appender.getClass().getName());
        }
    }

    private boolean verifiedLogbackAppender(Class<?> type) {
        boolean async = false;
        for (Class<?> c = type; c != null; c = c.getSuperclass()) {
            String n = c.getName();
            if (n.equals("ch.qos.logback.core.AsyncAppenderBase")) {
                async = true; // 하위 Appender도 같은 등록 확인을 거친다
            }
            if (n.equals("ch.qos.logback.core.OutputStreamAppender")) {
                synchronized (loaders) {
                    if (!logbackOutputHooked.contains(c.getClassLoader())) {
                        return false; // 출력부 변환이 없는 로더
                    }
                }
                // 출력 경로를 재정의한 Logback 밖 하위 클래스는 writeBytes를 거치는지 알 수 없다.
                return !overridesOutsideLogback(type, "subAppend") && !overridesOutsideLogback(type, "writeOut");
            }
        }
        return async && type.getName().startsWith("ch.qos.logback.");
    }

    private static boolean overridesOutsideLogback(Class<?> type, String method) {
        for (Class<?> c = type; c != null && !c.getName().startsWith("ch.qos.logback."); c = c.getSuperclass()) {
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().equals(method) && m.getParameterTypes().length == 1) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Log4j2 이벤트 보호 사본(원본 이벤트·업무 객체 불변). 실패 시 안전 이벤트, 이벤트 생성도 불가하면 예외. */
    private Object protectLog4jEvent(Object event) {
        return log4j2.protectEvent(event);
    }

    private byte[] accessValve(ClassLoader loader, ProtectionDomain domain, byte[] bytes) {
        if (!settings.accessLog) {
            accessLogState = "DISABLED";
            return null;
        }
        try {
            java.security.CodeSource source = domain == null ? null : domain.getCodeSource();
            if (loader == null || source == null || source.getLocation() == null
                    || !"file".equals(source.getLocation().getProtocol())
                    || !source.getLocation().getPath().endsWith("/catalina.jar")
                    || source.getCodeSigners() != null || bytes.length > 1024 * 1024
                    || !ACCESS_VALVE_SHA.contains(Admin.hex(Admin.sha256(bytes)))
                    || Class.forName(BRIDGE, false, loader).getClassLoader() != ClassLoader.getSystemClassLoader()) {
                accessLogState = "UNSUPPORTED";
                return requiredAccessLog();
            }
            byte[] transformed = PrologueInjector.accessLog(bytes);
            accessLogState = transformed == null ? "UNSUPPORTED" : "HOOKED";
            return transformed == null ? requiredAccessLog() : transformed;
        } catch (IOException | ClassNotFoundException | RuntimeException | LinkageError e) {
            accessLogState = "FAILED";
            return requiredAccessLog();
        }
    }

    /**
     * 검증하지 않은 Tomcat 빌드의 AccessLogValve: 일반 모드는 원본을 유지하고 상태에 표시한다. 필수 모드는 접근 로그가 원문으로
     * 나가지 않도록 해당 클래스 정의를 거부한다(접근 로그 연동을 끄려면 agent.accessLog: false를 명시).
     */
    private byte[] requiredAccessLog() {
        if (!settings.required) {
            return null;
        }
        System.err.println("[JPK:AGENT_REQUIRED_BACKEND_BLOCKED] org.apache.catalina.valves.AccessLogValve");
        return BLOCKED_CLASS.clone();
    }

    private CharArrayWriter protectAccessLog(CharArrayWriter line) {
        String safe;
        if (line == null || line.size() > 1024 * 1024) {
            failed.increment();
            safe = SAFE_EVENT;
        } else {
            // Valve가 소유한 버퍼에는 손대지 않고 CR/LF를 중화한 한 줄만 새 버퍼에 담는다.
            safe = protect(line.toString()).replace("\r", "\\r").replace("\n", "\\n");
        }
        CharArrayWriter output = new CharArrayWriter(safe.length());
        output.write(safe, 0, safe.length());
        accessLogEvents.increment();
        return output;
    }

    private static Map<String, String> arguments(String options) {
        Map<String, String> args = new LinkedHashMap<String, String>();
        if (options == null || options.trim().isEmpty()) {
            return args;
        }
        for (String option : options.split(",", -1)) {
            int eq = option.indexOf('=');
            if (eq < 1) {
                throw new IllegalArgumentException("invalid agent option");
            }
            String key = option.substring(0, eq).trim();
            String value = option.substring(eq + 1).trim();
            if ((!key.equals("home") && !key.equals("config") && !key.equals("required"))
                    || value.isEmpty() || args.put(key, value) != null
                    || key.equals("required") && !value.equals("true") && !value.equals("false")) {
                throw new IllegalArgumentException("invalid agent option");
            }
        }
        if (args.containsKey("home") && args.containsKey("config")) {
            throw new IllegalArgumentException("agent config modes are mutually exclusive");
        }
        return args;
    }

    private void activate() {
        instrumentation.addTransformer(observer);
        try {
            // 출력 시작부 콜백 연결: 이후 publish마다 해당 Handler의 Formatter 보호를 먼저 보장한다(AGENT-11).
            jul.connect(this::ensureJul, this::onRegister, settings.required ? this::protectFormatter : null);
            if (settings.required && !(jul.streamInstalled() && jul.loggerInstalled() && jul.formatterInstalled())) {
                // 필수 보호 모드 기동 조건(R05): JUL 출력 시작부와 Handler 등록 시점 연동이 모두 설치되어야 한다.
                // 다른 Agent가 JUL을 먼저 적재하는 등으로 확보하지 못하면 미보호 상태로 정상 기동하지 않는다(AGENT-08).
                System.err.println("[JPK:AGENT_REQUIRED_COVERAGE_UNAVAILABLE]");
                throw new IllegalStateException(REQUIRED_FAILURE);
            }
            if (settings.stdio) {
                // 선택적 표준 출력 보호(AGENT-02): 설정으로 명시한 경우에만 System.out/err를 감싼다.
                stdioState = StdioProtection.install(this::protectLine, this::outputFailed, finish -> finishStdio = finish);
                if (settings.required && !"INSTALLED".equals(stdioState)) {
                    // 필수 보호 모드에서 명시 요청한 표준 출력 보호를 설치하지 못하면(예: 줄 경계를 1바이트로 표현할 수 없는
                    // UTF-16 계열 stdout/stderr) 미보호 표준 출력으로 기동하지 않는다(AGENT-08, FQA-27). 선택 모드는 상태만 알린다.
                    System.err.println("[JPK:AGENT_REQUIRED_STDIO_UNAVAILABLE]");
                    throw new IllegalStateException(REQUIRED_FAILURE);
                }
            }
            if (home != null) lifetime = home.agentLock(instance);
            int handlers = scan();
            acknowledge(handlers, "PARTIAL");
            listenForConfiguration();
            executor.scheduleWithFixedDelay(this::poll, settings.pollMillis, settings.pollMillis,
                    TimeUnit.MILLISECONDS);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                executor.shutdownNow();
                instrumentation.removeTransformer(observer);
                // 미완성 표준 출력의 안전 대체와 장치 상태를 최종 통계에 포함한다.
                try {
                    finishStdio.run();
                    acknowledge(0, "STOPPED");
                } finally {
                    if (lifetime != null) lifetime.close();
                }
            }, "jpk-agent-shutdown"));
        } catch (RuntimeException | LinkageError e) {
            executor.shutdownNow();
            if (lifetime != null) lifetime.close();
            instrumentation.removeTransformer(observer);
            throw e;
        }
        System.err.println("[JPK:AGENT_PARTIAL_COVERAGE]");
        if (!generalAutomatic) {
            System.err.println("[JPK:AGENT_AUTOMATIC_OFF_MANDATORY_ACTIVE]");
        }
    }

    /**
     * JUL 출력 시작부 콜백. 필수 환경에서는 Formatter 보호를 확인하지 못하면 해당 출력을 중단한다.
     */
    private void ensureJul(Object target) {
        if (!(target instanceof Handler)) {
            return;
        }
        Handler handler = (Handler) target;
        if (settings.required && !verifiedStandard(handler) && !verifiedJuli(handler)) {
            rejectJul();
        }
        try {
            Formatter formatter = handler.getFormatter();
            if (formatter != null && !(formatter instanceof MaskingFormatter)) {
                handler.setFormatter(new MaskingFormatter(formatter));
                julDynamic.increment();
            }
            if (settings.required && !(handler.getFormatter() instanceof MaskingFormatter)) {
                rejectJul();
            }
            if (!supported(handler) && !delegating(handler)) {
                // 출력 방식을 검증할 수 없는 사용자 Handler: Formatter는 감쌌지만(최선 보호) 실제 출력이 그것을 쓰는지
                // 알 수 없으므로 보호 경로로 세지 않고 상태에 표시한다(AGENT-07).
                synchronized (unsupported) {
                    unsupported.add(handler);
                }
            }
        } catch (RuntimeException | LinkageError e) {
            failed.increment();
            if (settings.required) {
                rejectJul();
            }
        }
    }

    /**
     * Logger.addHandler 등록 시점 콜백(R05). 지원 경로는 첫 출력 전에 보호 래핑하고, 필수 보호 모드에서 출력 방식을 검증할 수
     * 없는 사용자 Handler 등록은 원문 노출 대신 SecurityException(addHandler의 선언 예외)으로 거부한다(AGENT-08/11 안전 실패).
     * 일반 모드에서는 Formatter만 감싸고 PARTIAL(unsupportedHandlers)로 표시한다.
     */
    private void onRegister(Object target) {
        ensureJul(target);
    }

    private void rejectJul() {
        suppressed.increment();
        throw new SecurityException("JPK required protection rejected an unverified JUL handler");
    }

    private Object protectFormatter(Object formatter) {
        return formatter == null || formatter instanceof MaskingFormatter ? formatter
                : new MaskingFormatter((Formatter) formatter);
    }

    /**
     * 다른 로깅 backend로 레코드를 넘기기만 하는 JUL 브리지(SLF4J·Log4j2). 넘겨받는 backend의 출력은 각 연동이 보호하므로
     * 필수 보호 모드에서도 차단하지 않는다. backend 출력 경로의 보호 여부는 상태의 logbackEncoders·log4jAppenders로 확인한다.
     */
    private boolean delegating(Handler handler) {
        String n = handler.getClass().getName();
        ClassLoader loader = handler.getClass().getClassLoader();
        // 브리지 이름만으로 허용하지 않는다: 넘겨받는 backend의 출력부 연동이 같은 로더 계층에서 설치되어야 한다.
        return n.equals("org.slf4j.bridge.SLF4JBridgeHandler") && hookedFrom(loader, logbackOutputHooked)
                || n.equals("org.apache.logging.log4j.jul.Log4jBridgeHandler") && hookedFrom(loader, log4jOutputHooked);
    }

    /** loader 또는 그 부모가 출력부를 변환한 로더인지(backend 라이브러리를 부모 로더에 둔 구성 포함) */
    private boolean hookedFrom(ClassLoader loader, Set<ClassLoader> hooked) {
        synchronized (loaders) {
            for (ClassLoader l = loader; l != null; l = l.getParent()) {
                if (hooked.contains(l)) {
                    return true;
                }
            }
        }
        return false;
    }

    private void listenForConfiguration() {
        try {
            Method add = LogManager.class.getMethod("addConfigurationListener", Runnable.class);
            add.invoke(LogManager.getLogManager(), (Runnable) this::scan);
        } catch (ReflectiveOperationException | RuntimeException e) {
            // Java 8과 리스너 미지원 환경은 주기 확인으로 처리한다.
        }
    }

    private void poll() {
        try {
            jul.connectPending();
            if (store != null) {
                reload();
            }
            acknowledge(scan(), "PARTIAL");
        } catch (RuntimeException | LinkageError e) {
            configState = "REJECTED";
            acknowledge(0, "DEGRADED");
        }
    }

    private void reload() {
        savedRevision = store.highest();
        long activeRevision = current.full.policy().revision();
        FileTime fileTime = store.currentFileTime();
        String request = store.reloadRequest();
        if (savedRevision < activeRevision) {
            configState = "REJECTED";
            return;
        }
        if (savedRevision == checkedRevision && Objects.equals(fileTime, observedConfigTime)
                && Objects.equals(request, appliedRequest)) {
            return;
        }
        ConfigStore.Loaded loaded = store.load();
        restartRequired = new Settings(loaded.config, Collections.<String, String>emptyMap()).changedFrom(settings);
        if (!settings.hotReload && Objects.equals(request, appliedRequest) && loaded.revision != activeRevision) {
            // Hot Reload 끔: 저장만 된 변경은 적용하지 않는다(재시작 또는 config reload 요청 시 적용, CFG-17/21).
            configState = "PENDING_RELOAD";
            observedConfigTime = fileTime;
            checkedRevision = loaded.revision;
            return;
        }
        if (loaded.revision != activeRevision) {
            ProtectionSnapshot replacement = snapshot(store, loaded.config, settings);
            // 진행 중인 포맷 작업은 이미 잡은 불변 인스턴스를 사용한다.
            current = replacement;
                lastReload = System.currentTimeMillis();
            boolean nextAutomatic = ManagedProtection.generalAutomaticRequested(loaded.config);
            if (generalAutomatic && !nextAutomatic) {
                System.err.println("[JPK:AGENT_AUTOMATIC_OFF_MANDATORY_ACTIVE]");
            }
            generalAutomatic = nextAutomatic;
        }
        configState = loaded.state.name();
        observedConfigTime = fileTime;
        checkedRevision = loaded.revision;
        appliedRequest = request;
    }

    private synchronized int scan() {
        List<ClassLoader> contexts;
        List<ClassLoader> slf4j;
        List<ClassLoader> log4j;
        synchronized (loaders) {
            contexts = new ArrayList<ClassLoader>(loaders);
            slf4j = new ArrayList<ClassLoader>(logbackLoaders);
            log4j = new ArrayList<ClassLoader>(log4jLoaders);
        }
        ClassLoader server = ClassLoader.getSystemClassLoader();
        if (!contexts.contains(server)) {
            contexts.add(server);
        }
        Thread thread = Thread.currentThread();
        ClassLoader previous = thread.getContextClassLoader();
        Set<Handler> wrappers = Collections.newSetFromMap(new java.util.IdentityHashMap<Handler, Boolean>());
        try {
            for (ClassLoader context : contexts) {
                thread.setContextClassLoader(context);
                LogManager manager = LogManager.getLogManager();
                Enumeration<String> names = manager.getLoggerNames();
                while (names.hasMoreElements()) {
                    Logger logger = manager.getLogger(names.nextElement());
                    if (logger != null) {
                        wrap(logger, wrappers);
                    }
                }
            }
            int encoders = 0;
            for (ClassLoader loader : slf4j) {
                if (!hookedFrom(loader, logbackOutputHooked)) {
                    encoders += logback.scan(loader); // 출력부 연동이 없는 로더만 보조 Encoder 래핑
                }
            }
            logbackEncoders = encoders;
            int appenders = 0;
            for (ClassLoader loader : log4j) {
                if (!hookedFrom(loader, log4jOutputHooked)) {
                    appenders += log4j2.scan(loader);
                }
            }
            log4jAppenders = appenders;
        } finally {
            thread.setContextClassLoader(previous);
        }
        return wrappers.size();
    }

    private void wrap(Logger logger, Set<Handler> wrappers) {
        for (Handler handler : logger.getHandlers()) {
            if (settings.required) {
                ensureJul(handler);
                wrappers.add(handler);
                continue;
            }
            if (!supported(handler)) {
                ensureJul(handler); // 등록 시점 연동 이전에 붙은 사용자 Handler도 같은 정책(래핑·상태 표시)
                if (settings.required && !delegating(handler)) {
                    // 필수 보호 모드: 검증할 수 없는 출력 경로는 Logger에서 분리한다(Handler 구현이 필터를 무시해도 효과).
                    try {
                        logger.removeHandler(handler);
                        suppressed.increment();
                    } catch (RuntimeException e) {
                        failed.increment();
                    }
                }
                continue;
            }
            Formatter formatter = handler.getFormatter();
            if (formatter == null) {
                continue;
            }
            if (!(formatter instanceof MaskingFormatter)) {
                handler.setFormatter(new MaskingFormatter(formatter));
            }
            wrappers.add(handler);
        }
    }

    private static boolean supported(Handler handler) {
        return verifiedStandard(handler) || "org.apache.juli.FileHandler".equals(handler.getClass().getName())
                || "org.apache.juli.AsyncFileHandler".equals(handler.getClass().getName());
    }

    /**
     * 필수 모드에서 확인한 실제 JDK 클래스만 허용한다. 상속된 publish나 동일 클래스 이름만으로 Formatter 호출을 보장할 수 없다.
     */
    /**
     * Tomcat JULI 파일 Handler(정확한 FileHandler·AsyncFileHandler 클래스)이고 그 로더에서 publish 시작부를 실제로 변환했으면
     * 검증 경로다. 출력은 Formatter 결과만 쓰고 등록·Formatter 교체 시점에 보호 래퍼를 적용하므로 첫 레코드부터 보호된다.
     * 하위 클래스·변환하지 못한 로더는 검증 경로가 아니다(필수 모드에서 거부).
     */
    private boolean verifiedJuli(Handler handler) {
        String name = handler.getClass().getName();
        if (!name.equals("org.apache.juli.FileHandler") && !name.equals("org.apache.juli.AsyncFileHandler")) {
            return false;
        }
        Class<?> file = handler.getClass();
        while (file != null && !file.getName().equals("org.apache.juli.FileHandler")) {
            file = file.getSuperclass();
        }
        return file != null && jul.juliTransformed(file.getClassLoader());
    }

    private static boolean verifiedStandard(Handler handler) {
        Class<?> type = handler.getClass();
        return type == java.util.logging.StreamHandler.class || type == java.util.logging.ConsoleHandler.class
                || type == java.util.logging.FileHandler.class || type == java.util.logging.SocketHandler.class;
    }

    private final class MaskingFormatter extends Formatter {
        private final Formatter delegate;

        MaskingFormatter(Formatter delegate) {
            this.delegate = delegate;
        }

        @Override
        public String format(LogRecord record) {
            if (Boolean.TRUE.equals(formatting.get())) {
                outputFailed("JUL_FORMATTER_REENTRY");
                return SAFE_EVENT + "\n";
            }
            formatting.set(Boolean.TRUE);
            try {
                // Formatter가 생성한 메시지·인자·예외 출력 전체를 보호하고 원본 레코드는 변경하지 않는다.
                // 비신뢰 메시지·문자열 인자의 줄바꿈은 사본 레코드에서 이스케이프해 위조 행을 만들지 않는다(FQA-40, EXT-16).
                return protect(delegate.format(LineBreaks.neutral(record)), record.getLoggerName());
            } catch (RuntimeException | LinkageError | AssertionError e) {
                outputFailed("JUL_FORMATTER_FAILED");
                return SAFE_EVENT + "\n";
            } finally {
                formatting.remove();
            }
        }

        @Override
        public String getHead(Handler handler) {
            try {
                return protect(delegate.getHead(handler));
            } catch (RuntimeException | LinkageError e) {
                outputFailed("JUL_FORMATTER_HEAD_FAILED");
                return SAFE_EVENT + "\n";
            }
        }

        @Override
        public String getTail(Handler handler) {
            try {
                return protect(delegate.getTail(handler));
            } catch (RuntimeException | LinkageError e) {
                outputFailed("JUL_FORMATTER_TAIL_FAILED");
                return SAFE_EVENT + "\n";
            }
        }
    }

    /** 표준 출력 한 줄 보호(안전 실패 표식에는 줄바꿈을 붙이지 않는다: 호출자가 원래 줄 끝을 유지) */
    private String protectLine(String line) {
        String safe = protect(line);
        return safe.endsWith("\n") && !line.endsWith("\n") ? safe.substring(0, safe.length() - 1) : safe;
    }

    private String protect(String output) {
        return protect(output, null);
    }

    /**
     * 보호 호출. logger는 JUL LogRecord가 가진 신뢰된 logger 이름이며(로그 본문 값이 아님), 업무 범위 정책이 등록된 경우에만
     * 범위 정보로 전달한다(POL-01/03, FQA-31).
     */
    private String protect(String output, String logger) {
        // Admission is per call. No global OFF switch, queue, blocking or raw fallback.
        boolean full = protectionSlots == null || protectionSlots.tryAcquire();
        Semaphore slot = full ? protectionSlots : fallbackSlots;
        if (!full) {
            overloadSkipped.increment();
            if (slot == null || !slot.tryAcquire()) {
                failed.increment();
                return SAFE_EVENT + "\n";
            }
        }
        long start = System.nanoTime();
        try {
            ProtectionSnapshot active = current;
            PrivacyKit kit = full ? active.full : active.reduced;
            ProtectionResult result = logger == null || logger.isEmpty() || kit.scopes().isEmpty() ? kit.protect(output)
                    : kit.protect(output, kit.defaultOptions().context(scope(logger)));
            statistics(result);
            if (result.completeness() == Completeness.EMPTY || result.completeness() == Completeness.COMPLETE) {
                processed.increment();
                if (full && !result.blocked()) lastSuccess = System.currentTimeMillis();
                if (!full) {
                    overloadDegraded.increment();
                    // Explicitly flag output that has not received general automatic inspection.
                    return "[JPK:AUTOMATIC_SKIPPED] " + result.text();
                }
                return result.text();
            }
        } catch (RuntimeException | LinkageError e) {
            // 연동 오류가 업무 스레드로 전파되거나 원문 반환으로 이어지지 않게 한다.
        } finally {
            nanos.add(System.nanoTime() - start);
            if (slot != null) { slot.release(); }
        }
        failed.increment();
        return SAFE_EVENT + "\n";
    }

    /** 운영 통계 집계 상한(유형·규칙·오류 키 수). 넘으면 OTHER로 묶는다(고객 식별값을 라벨로 쓰지 않음). */
    private static final int STAT_KEYS = 256;
    private final StatCounts statTypes = new StatCounts(), statRules = new StatCounts(), statPolicies = new StatCounts(),
            statErrors = new StatCounts();

    /**
     * 키 수 상한을 원자적으로 지키는 통계 집계(M23). 새 키는 먼저 자리를 예약한 요청만 추가하므로 동시 요청에서도
     * OTHER를 포함한 키 수가 STAT_KEYS + 1을 넘지 않는다.
     */
    static final class StatCounts {
        final java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.atomic.LongAdder> map =
                new java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.atomic.LongAdder>();
        private final java.util.concurrent.atomic.AtomicInteger slots = new java.util.concurrent.atomic.AtomicInteger();
    }
    private final java.util.concurrent.atomic.AtomicLong statEvents = new java.util.concurrent.atomic.AtomicLong();

    /** 보호 결과를 만들기 전 실패는 샘플링 통계와 별도로 빠짐없이 집계한다. */
    private void outputFailed(String code) {
        failed.increment();
        if (settings.statistics) { count(statErrors, code); }
    }

    /**
     * 운영 통계(M23, OPS-04/102): 보호 결과의 유형 ID·규칙 ID·정책 revision·완전성/경고 코드별 건수. 설정 표본 간격마다 1건을 집계하고
     * 키 수는 상한을 둔다. 값·원문·위치는 저장하지 않는다.
     */
    private void statistics(ProtectionResult result) {
        Settings s = settings;
        if (!s.statistics || statEvents.incrementAndGet() % s.statisticsSampling != 0) {
            return;
        }
        for (ProtectionResult.Item item : result.items()) {
            count(statTypes, item.finding().type().id());
            count(statRules, item.finding().ruleId());
        }
        count(statPolicies, "r" + result.policyRevision());
        if (result.completeness() != Completeness.COMPLETE && result.completeness() != Completeness.EMPTY) {
            count(statErrors, result.completeness().name());
        }
        for (String w : result.warnings()) {
            count(statErrors, w);
        }
    }

    static void count(StatCounts counts, String key) {
        String k = key == null || !key.matches("[A-Za-z0-9_.:\\-]{1,80}") ? "OTHER" : key;
        java.util.concurrent.atomic.LongAdder a = counts.map.get(k);
        if (a == null && !"OTHER".equals(k)) {
            // 크기 확인 후 추가하는 방식은 동시 요청이 함께 통과해 상한을 넘으므로 자리 예약 성공 시에만 새 키를 만든다.
            if (counts.slots.getAndIncrement() < STAT_KEYS) {
                java.util.concurrent.atomic.LongAdder created = new java.util.concurrent.atomic.LongAdder();
                a = counts.map.putIfAbsent(k, created);
                if (a == null) {
                    a = created;
                } else {
                    counts.slots.decrementAndGet(); // 같은 키를 다른 요청이 먼저 추가했으면 예약한 자리를 돌려준다.
                }
            } else {
                counts.slots.decrementAndGet();
                k = "OTHER";
            }
        }
        if (a == null) {
            a = counts.map.computeIfAbsent(k, x -> new java.util.concurrent.atomic.LongAdder());
        }
        a.increment();
    }

    private static Map<String, Object> snapshot(StatCounts counts) {
        Map<String, Object> out = new java.util.TreeMap<String, Object>();
        for (Map.Entry<String, java.util.concurrent.atomic.LongAdder> e : counts.map.entrySet()) {
            out.put(e.getKey(), e.getValue().sum());
        }
        return out;
    }

    /** JUL logger 이름의 범위 정보. 허용되지 않는 logger 이름(제어 문자·과도한 길이)은 범위 없이 기본 정책을 쓴다. */
    private static io.javaprivacykit.policy.ScopeContext scope(String logger) {
        try {
            return io.javaprivacykit.policy.ScopeContext.builder().logger(logger).build();
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * 시스템 클래스 로더에서 보이는 JPK 공개 API의 출처(CO-06). Agent 자신의 JAR와 같으면 SAME_JAR, 다른 위치면 SEPARATE_JAR,
     * 없으면 NOT_PRESENT, 판단할 수 없으면 UNKNOWN. 경로는 기록하지 않는다(웹 애플리케이션 전용 로더는 여기서 보이지 않는다).
     */
    /**
     * 시스템 클래스 로더에서 보이는 별도 JPK API JAR의 제품 버전(CO-06). 그 JAR의 버전 리소스만 캐시 없이 읽고 클래스는 초기화하지 않는다.
     * 표준 file: JAR가 아니거나 읽을 수 없으면 UNKNOWN이다.
     */
    private static String applicationApiVersion(Class<?> api) {
        try {
            java.security.CodeSource source = api.getProtectionDomain().getCodeSource();
            String location = source == null || source.getLocation() == null ? null : source.getLocation().toExternalForm();
            if (location == null || !location.startsWith("file:") || location.endsWith("/")) {
                return "UNKNOWN";
            }
            java.net.URLConnection c = new java.net.URL("jar:" + location + "!/io/javaprivacykit/version.properties")
                    .openConnection();
            c.setUseCaches(false); // 애플리케이션 JAR에 파일 잠금을 남기지 않는다.
            java.util.Properties p = new java.util.Properties();
            try (java.io.Reader r = new java.io.InputStreamReader(c.getInputStream(), java.nio.charset.StandardCharsets.UTF_8)) {
                p.load(r);
            }
            String version = p.getProperty("product.version");
            return version != null && version.matches("[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}") ? version : "UNKNOWN";
        } catch (java.io.IOException | RuntimeException | LinkageError e) {
            return "UNKNOWN";
        }
    }

    private static String applicationApi(Class<?> api) {
        if(api==null)return "NOT_PRESENT";
        try {
            java.security.CodeSource a = api.getProtectionDomain().getCodeSource();
            java.security.CodeSource b = AgentRuntime.class.getProtectionDomain().getCodeSource();
            if (a == null || b == null || a.getLocation() == null || b.getLocation() == null) {
                return "UNKNOWN";
            }
            return a.getLocation().equals(b.getLocation()) ? "SAME_JAR" : "SEPARATE_JAR";
        } catch (RuntimeException | LinkageError e) {
            return "UNKNOWN";
        }
    }

    /** 시스템 속성으로 확인한 WAS 종류(경로·값은 기록하지 않음). 확인할 수 없으면 STANDALONE_OR_UNKNOWN. */
    private static String serverKind() {
        if (System.getProperty("catalina.base") != null || System.getProperty("catalina.home") != null) {
            return "TOMCAT";
        }
        if (System.getProperty("jboss.home.dir") != null || System.getProperty("jboss.server.base.dir") != null) {
            return "JBOSS_WILDFLY";
        }
        if (System.getProperty("weblogic.Name") != null) {
            return "WEBLOGIC";
        }
        if (System.getProperty("was.install.root") != null) {
            return "WEBSPHERE";
        }
        if (System.getProperty("jetty.home") != null || System.getProperty("jetty.base") != null) {
            return "JETTY";
        }
        if (System.getProperty("jeus.home") != null) {
            return "JEUS";
        }
        return "STANDALONE_OR_UNKNOWN";
    }

    private Map<String,Object> apiStatus;
    private long apiObservedAt;

    private Map<String,Object> loadedApis(){
        Map<String,Object> status=new LinkedHashMap<>();
        try {
            // 애플리케이션 클래스패스의 JPK API 사본(CO-06): 없음·Agent와 같은 JAR·별도 JAR(버전 충돌 가능)
            // 실제로 로딩된 사본만 관측한다. 조회가 웹앱 클래스를 로드하거나 로더를 붙잡지 않게 한다.
            Class<?> loadedApi=null;
            int copies=0;
            for(Class<?> type:instrumentation.getAllLoadedClasses()){
                if(!type.getName().equals("io.javaprivacykit.PrivacyKit") || type.getClassLoader()==AgentRuntime.class.getClassLoader())continue;
                loadedApi=type;
                copies++;
            }
            status.put("apiCopies",(long)copies);
            status.put("apiLoader",copies!=1?"UNKNOWN":loadedApi.getClassLoader()==ClassLoader.getSystemClassLoader()?"SYSTEM":"APPLICATION");
            String api = copies>1?"UNKNOWN":applicationApi(loadedApi);
            status.put("applicationApi", api);
            // 실제 로딩된 API 사본의 버전과 Agent 버전 호환 상태(CO-06). 별도 JAR는 클래스를 초기화하지 않고 버전 리소스만 읽는다.
            String apiVersion = "SAME_JAR".equals(api) ? io.javaprivacykit.metadata.Version.current().product()
                    : "SEPARATE_JAR".equals(api) ? applicationApiVersion(loadedApi) : null;
            if (apiVersion != null) {
                status.put("applicationApiVersion", apiVersion);
            }
            status.put("versionCompatibility", "NOT_PRESENT".equals(api) ? "NOT_APPLICABLE"
                    : apiVersion == null || "UNKNOWN".equals(apiVersion) ? "UNKNOWN"
                    : apiVersion.equals(io.javaprivacykit.metadata.Version.current().product()) ? "COMPATIBLE" : "MISMATCH");
        } catch(RuntimeException | LinkageError unavailable){
            status.clear();
            status.put("applicationApi","UNKNOWN");
            status.put("versionCompatibility","UNKNOWN");
        }
        return status;
    }

    private synchronized void acknowledge(int handlers, String coverage) {
        if (home == null) {
            return;
        }
        try {
            Map<String, Object> status = new LinkedHashMap<String, Object>();
            status.put("instance", instance);
            status.put("started", started);
            status.put("product", Version.current().product());
            status.put("savedRevision", savedRevision);
            status.put("activeRevision", current.full.policy().revision());
            status.put("startupRevision", startupRevision);
            status.put("restartRequired", restartRequired);
            status.put("configState", configState);
            status.put("reloadRequest", appliedRequest);
            status.put("coverage", coverage);
            status.put("generalAutomaticRequested", generalAutomatic);
            status.put("automaticMode", generalAutomatic ? "GENERAL" : "MANDATORY_ONLY");
            status.put("julFormatters", handlers);
            status.put("logbackEncoders", logbackEncoders);
            status.put("log4jAppenders", log4jAppenders);
            status.put("logbackOutputHook", logbackHookState);
            status.put("log4jOutputHook", log4jHookState);
            status.put("logbackUnverifiedAppenders", logbackUnverified.sum());
            status.put("logbackRejectedAppenders", logbackRejected.sum());
            status.put("accessLogState", accessLogState);
            status.put("protectionPoint", "JUL_FORMATTED_OUTPUT");
            // 실행 환경 진단(CO-06): Java 버전, 시스템 속성으로 알 수 있는 WAS 종류, Agent 실행 로더 격리 여부. 값은 정해진 형식만 쓴다.
            status.put("javaVersion", System.getProperty("java.version", "UNKNOWN"));
            // 호스트 식별 해시(호스트 이름 원문 없음): 같은 호스트의 관리 CLI만 PID 생존을 확인한다(FQA-45).
            status.put("hostId", io.javaprivacykit.internal.store.AgentStatus.hostId());
            status.put("server", serverKind());
            status.put("agentLoader", AgentRuntime.class.getClassLoader() == ClassLoader.getSystemClassLoader()
                    ? "SYSTEM" : "ISOLATED");
            // 빠른 설정 폴링마다 전체 클래스를 열거하지 않는다. 결과는 문자열·건수만 캐시한다.
            long observedAt=System.nanoTime();
            if(apiStatus==null||observedAt-apiObservedAt>=TimeUnit.SECONDS.toNanos(10)){
                apiStatus=loadedApis();
                apiObservedAt=observedAt;
            }
            status.putAll(apiStatus);
            // Agent 로더 종류(클래스 이름)와 클래스/리소스 위임 일치 여부(M32, CO-06). 경로·사용자 정보는 기록하지 않는다.
            ClassLoader own = AgentRuntime.class.getClassLoader();
            status.put("agentLoaderClass", own == null ? "BOOTSTRAP" : own.getClass().getName());
            status.put("resourceDelegation", io.javaprivacykit.internal.resource.OwnResources.boundary(AgentRuntime.class,
                    "/io/javaprivacykit/version.properties").name());
            status.put("julOutputHook", jul.streamState());
            status.put("julRegistrationHook", jul.loggerState());
            status.put("julFormatterHook", jul.formatterInstalled() ? "INSTALLED" : "NOT_REQUIRED_OR_UNAVAILABLE");
            synchronized (unsupported) {
                status.put("unsupportedHandlers", (long) unsupported.size());
            }
            status.put("suppressedHandlers", suppressed.sum());
            status.put("juliOutputHook", jul.juliState());
            status.put("stdio", stdioState);
            status.put("required", settings.required);
            status.put("hotReload", settings.hotReload);
            status.put("enabled", settings.enabled);
            status.put("pollMillis", settings.pollMillis);
            status.put("maxConcurrentProtections", (long) settings.maxConcurrentProtections);
            status.put("overloadAction", settings.overloadAction);
            status.put("maxConcurrentFallbacks", (long) settings.maxConcurrentFallbacks);
            status.put("accessLogEnabled", settings.accessLog);
            status.put("stdioEnabled", settings.stdio);
            String stable = Json.write(status);
            long now = System.currentTimeMillis();
            if (stable.equals(lastStatus) && now - lastHeartbeat < 10_000L) {
                return;
            }
            status.put("checked", now);
            status.put("lastSuccess", lastSuccess);
            status.put("lastReload", lastReload);
            status.put("async", asyncObserved ? "CLASS_OBSERVED" : "UNKNOWN");
            status.put("processed", processed.sum());
            status.put("accessLogEvents", accessLogEvents.sum());
            status.put("failed", failed.sum());
            status.put("overloadSkipped", overloadSkipped.sum());
            status.put("overloadDegraded", overloadDegraded.sum());
            status.put("julDynamicWraps", julDynamic.sum());
            status.put("processingNanos", nanos.sum());
            if (settings.statistics) {
                Map<String, Object> stats = new LinkedHashMap<String, Object>();
                stats.put("sampling", (long) settings.statisticsSampling);
                stats.put("types", snapshot(statTypes));
                stats.put("rules", snapshot(statRules));
                stats.put("policies", snapshot(statPolicies));
                stats.put("errors", snapshot(statErrors));
                status.put("statistics", stats);
            }
            Home.writeAtomic(home.path(Home.STATE, "agent-" + instance + ".json"),
                    (Json.write(status) + "\n").getBytes(StandardCharsets.UTF_8));
            lastStatus = stable;
            lastHeartbeat = now;
        } catch (RuntimeException e) {
            // ACK 쓰기 실패는 이미 설치한 보호 경로를 해제하지 않는다.
        }
    }
}
