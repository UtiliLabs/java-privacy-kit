package io.javaprivacykit.agent;

import java.io.CharArrayWriter;
import java.lang.instrument.Instrumentation;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

/** 단일 배포 JAR의 Java Agent 진입점. Agent의 운영 인스턴스는 웹앱 API와 다른 로더에서 실행한다. */
public final class JpkAgent {

    private static final String ACTIVE = "io.javaprivacykit.agent.active";
    private static final String FAILED_LOG = "[JPK:LOG_PROTECTION_FAILED]";
    /** AgentRuntime.REQUIRED_FAILURE와 같은 값(격리 로더 클래스는 직접 참조하지 않는다) */
    private static final String REQUIRED_FAILURE = "JPK_REQUIRED_COVERAGE_UNAVAILABLE";
    private static volatile UnaryOperator<CharArrayWriter> accessLogProtection;
    /** Logback OutputStreamAppender.writeBytes 시작부 보호(Appender, 출력 바이트 → 보호 바이트) */
    private static volatile BiFunction<Object, byte[], byte[]> logbackBytes;
    /** Logback AppenderAttachableImpl.addAppender 시작부 확인(필수 모드에서 미검증 Appender 거부) */
    private static volatile Consumer<Object> logbackAppender;
    /** Log4j2 AppenderControl.tryCallAppender 시작부 보호(LogEvent → 보호 사본) */
    private static volatile UnaryOperator<Object> log4jEvent;

    private JpkAgent() {
    }

    /**
     *  JVM 기동 시에만 Agent를 초기화한다. 
     *
     * @param options 옵션
     * @param instrumentation instrumentation 값
     */
    public static void premain(String options, Instrumentation instrumentation) {
        synchronized (System.getProperties()) {
            if (System.getProperty(ACTIVE) != null) {
                System.err.println("[JPK:AGENT_ALREADY_ACTIVE]");
                if (required(options) || duplicateRequired(options)) {
                    // 먼저 시작한 선택 모드를 뒤따르는 필수 설정의 성공으로 해석하지 않는다.
                    throw new IllegalStateException("required JPK coverage unavailable");
                }
                return;
            }
            System.setProperty(ACTIVE, "starting");
        }
        URLClassLoader isolated = null;
        try {
            URL source = JpkAgent.class.getProtectionDomain().getCodeSource().getLocation();
            // Java 8 확장 로더와 Java 9+ 플랫폼 로더만 부모로 사용한다.
            ClassLoader parent = ClassLoader.getSystemClassLoader().getParent();
            isolated = new URLClassLoader(new URL[] {source}, parent);
            Class<?> runtime = Class.forName("io.javaprivacykit.internal.agent.AgentRuntime", true, isolated);
            Consumer<UnaryOperator<CharArrayWriter>> register = protection -> accessLogProtection = protection;
            // 로깅 backend 출력 시작부 브리지 등록: 격리 로더와는 JDK 함수형 타입만 교환한다(C01).
            BiConsumer<String, Object> bridges = JpkAgent::bridge;
            runtime.getMethod("start", String.class, Instrumentation.class, Consumer.class, BiConsumer.class)
                    .invoke(null, options, instrumentation, register, bridges);
            System.setProperty(ACTIVE, "active");
        } catch (ReflectiveOperationException | LinkageError | RuntimeException e) {
            accessLogProtection = null;
            logbackBytes = null;
            logbackAppender = null;
            log4jEvent = null;
            System.clearProperty(ACTIVE);
            if (isolated != null) {
                try {
                    isolated.close();
                } catch (java.io.IOException ignored) {
                    // 로더의 열린 JAR 핸들 정리를 시도하고 안전 상태만 출력한다.
                }
            }
            System.err.println("[JPK:AGENT_START_FAILED]");
            // JVM 옵션 required=true 또는 설정 agent.required=true로 필수 보호 연동을 확보하지 못한 경우 기동을 거부한다.
            if (required(options) || requiredFailure(e)) {
                throw new IllegalStateException("required JPK coverage unavailable");
            }
        }
    }

    /**
     * Tomcat 접근 로그 출력 직전 호출되는 내부 어댑터 진입점. 격리 로더와는 JDK 타입만 교환한다.
     *
     * @param line Tomcat이 소유한 로그 버퍼
     * @return 별도의 보호 버퍼 또는 안전 오류 이벤트
     */
    public static CharArrayWriter protectAccessLog(CharArrayWriter line) {
        UnaryOperator<CharArrayWriter> protection = accessLogProtection;
        if (protection != null) {
            try {
                return protection.apply(line);
            } catch (RuntimeException | LinkageError e) {
                // 이미 설치된 보호점에서 오류가 발생하면 원문을 넘기지 않는다.
            }
        }
        CharArrayWriter safe = new CharArrayWriter(FAILED_LOG.length());
        safe.write(FAILED_LOG, 0, FAILED_LOG.length());
        return safe;
    }

    @SuppressWarnings("unchecked")
    private static void bridge(String name, Object function) {
        if ("logbackBytes".equals(name)) {
            logbackBytes = (BiFunction<Object, byte[], byte[]>) function;
        } else if ("logbackAppender".equals(name)) {
            logbackAppender = (Consumer<Object>) function;
        } else if ("log4jEvent".equals(name)) {
            log4jEvent = (UnaryOperator<Object>) function;
        }
    }

    /**
     * Logback 출력 직전 호출되는 브리지(변환한 {@code OutputStreamAppender.writeBytes(byte[])} 시작부). 보호 함수가 실패하면
     * 원문 대신 안전 이벤트를 쓴다. Agent가 연결되지 않은 상태(종료 후 등)에서는 원래 바이트를 그대로 돌려준다.
     *
     * @param appender 출력 Appender(문자셋 확인용)
     * @param bytes Encoder가 만든 출력 바이트
     * @return 보호된 출력 바이트
     */
    public static byte[] protectLogbackBytes(Object appender, byte[] bytes) {
        BiFunction<Object, byte[], byte[]> protection = logbackBytes;
        if (protection == null || bytes == null || bytes.length == 0) {
            return bytes;
        }
        try {
            return protection.apply(appender, bytes);
        } catch (RuntimeException | LinkageError e) {
            return (FAILED_LOG + System.lineSeparator()).getBytes(StandardCharsets.US_ASCII);
        }
    }

    /**
     * Logback Appender 등록 직전 호출되는 브리지(변환한 {@code AppenderAttachableImpl.addAppender} 시작부). 필수 보호 모드에서
     * 출력 방식을 확인할 수 없는 Appender는 {@link SecurityException}으로 등록을 거부한다.
     *
     * @param appender 등록하려는 Appender
     */
    public static void checkLogbackAppender(Object appender) {
        Consumer<Object> check = logbackAppender;
        if (check != null) {
            check.accept(appender); // SecurityException은 그대로 전파(등록 거부)
        }
    }

    /**
     * Log4j2 Appender 호출 직전 호출되는 브리지(변환한 {@code AppenderControl.tryCallAppender} 시작부). 원본 이벤트는 바꾸지 않고
     * 보호한 사본을 돌려준다. 보호 실패 시 안전 이벤트로 바꾸는 처리는 보호 함수가 담당한다.
     *
     * @param event Log4j2 LogEvent
     * @return 보호한 LogEvent(같은 로더의 타입)
     */
    public static Object protectLog4jEvent(Object event) {
        UnaryOperator<Object> protection = log4jEvent;
        if (protection == null || event == null) {
            return event;
        }
        return protection.apply(event);
    }

    /** 격리 로더의 AgentRuntime이 알린 필수 보호 실패인지(로더 간에는 JDK 예외 메시지만 비교한다) */
    private static boolean requiredFailure(Throwable e) {
        Throwable t = e;
        for (int depth = 0; t != null && depth < 4; depth++) {
            if (t instanceof IllegalStateException && REQUIRED_FAILURE.equals(t.getMessage())) {
                return true;
            }
            t = t.getCause();
        }
        return false;
    }

    /** 중복 등록의 외부 설정도 동일한 설정 로더로 확인한다. 기존 연동을 재설치하거나 해제하지 않는다. */
    private static boolean duplicateRequired(String options) {
        if (options == null || options.trim().isEmpty()) {
            return false;
        }
        URL source = JpkAgent.class.getProtectionDomain().getCodeSource().getLocation();
        ClassLoader parent = ClassLoader.getSystemClassLoader().getParent();
        try (URLClassLoader loader = new URLClassLoader(new URL[] {source}, parent)) {
            Class<?> runtime = Class.forName("io.javaprivacykit.internal.agent.AgentRuntime", true, loader);
            return Boolean.TRUE.equals(runtime.getMethod("duplicateRequiresProtection", String.class)
                    .invoke(null, options));
        } catch (ReflectiveOperationException | java.io.IOException | LinkageError | RuntimeException e) {
            // 추가 등록의 필수 여부를 확인하지 못하면 기존 선택 연동을 성공으로 간주하지 않는다.
            System.err.println("[JPK:AGENT_DUPLICATE_POLICY_UNVERIFIED]");
            return true;
        }
    }

    private static boolean required(String options) {
        if (options != null) {
            for (String option : options.split(",")) {
                String[] fields = option.split("=", 2);
                if (fields.length == 2 && "required".equals(fields[0].trim())
                        && "true".equalsIgnoreCase(fields[1].trim())) {
                    return true;
                }
            }
        }
        return false;
    }
}
