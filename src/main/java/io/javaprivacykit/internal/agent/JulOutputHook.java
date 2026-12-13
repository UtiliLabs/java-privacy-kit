package io.javaprivacykit.internal.agent;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.function.Consumer;

/**
 * JUL 출력 시작부 연동(AGENT-10 P, AGENT-11). 동적으로 추가·교체된 JUL Handler도 첫 레코드부터 보호하려고, 최초 로딩되는
 * {@code java.util.logging.StreamHandler}(Console·File·Socket Handler의 공통 출력부)와 Tomcat JULI
 * {@code org.apache.juli.FileHandler}(AsyncFileHandler 포함)의 {@code publish} 맨 앞에서 Formatter 보호 여부를 확인한다.
 *
 * <p>변환은 클래스가 처음 정의될 때만 한다(재변환·권한 확대 없음). Agent 기동 전에 이미 로딩된 클래스는 변환할 수 없으므로
 * 상태를 UNAVAILABLE로 남기고 주기 검사만 보조로 쓴다. 필수 보호 모드는 이 상태를 시작 거부 근거로 쓴다.
 * 스캔 주기 단축은 보조 수단일 뿐 이 연동을 대신하지 않는다.</p>
 */
final class JulOutputHook implements ClassFileTransformer {

    static final String STREAM = "java/util/logging/StreamHandler";
    static final String LOGGER = "java/util/logging/Logger";
    static final String JULI = "org/apache/juli/FileHandler";
    static final String HANDLER = "java/util/logging/Handler";

    /** 상태 값(진단·status 표시) */
    static final String INSTALLED = "INSTALLED";
    static final String UNAVAILABLE = "UNAVAILABLE";
    static final String NOT_PRESENT = "NOT_PRESENT";
    static final String FAILED = "FAILED";

    private final boolean streamLoadedEarly;
    private final boolean juliLoadedEarly;
    /** JULI FileHandler를 변환해 정의한 로더(약한 참조, 필드 연결 대기) */
    private final Set<ClassLoader> juliLoaders = Collections.newSetFromMap(new WeakHashMap<ClassLoader, Boolean>());
    private final Set<ClassLoader> juliConnected = Collections.newSetFromMap(new WeakHashMap<ClassLoader, Boolean>());
    private volatile boolean streamTransformed;
    private volatile boolean juliFailed;
    private volatile String streamState = UNAVAILABLE;
    private volatile boolean loggerTransformed;
    private volatile String loggerState = UNAVAILABLE;
    private final boolean loggerLoadedEarly;
    private final boolean handlerLoadedEarly;
    private volatile boolean handlerTransformed;
    private volatile boolean formatterInstalled;
    private volatile Consumer<Object> hook;

    private JulOutputHook(boolean streamLoadedEarly, boolean juliLoadedEarly, boolean loggerLoadedEarly,
                          boolean handlerLoadedEarly) {
        this.streamLoadedEarly = streamLoadedEarly;
        this.juliLoadedEarly = juliLoadedEarly;
        this.loggerLoadedEarly = loggerLoadedEarly;
        this.handlerLoadedEarly = handlerLoadedEarly;
    }

    /**
     * 변환기를 등록한다. Agent의 설정 로딩·엔진 초기화보다 먼저 호출해 JUL 클래스가 변환 전에 적재되지 않게 한다.
     *
     * @param instrumentation JVM 계측 객체
     * @return 등록된 연동 객체
     */
    static JulOutputHook register(Instrumentation instrumentation) {
        boolean stream = false;
        boolean juli = false;
        boolean logger = false;
        boolean handler = false;
        for (Class<?> c : instrumentation.getAllLoadedClasses()) {
            String n = c.getName();
            if ("java.util.logging.StreamHandler".equals(n)) {
                stream = true; // 이미 로딩됨 → 시작부 변환 불가(재변환 권한을 요구하지 않는다)
            } else if ("org.apache.juli.FileHandler".equals(n)) {
                juli = true;
            } else if ("java.util.logging.Logger".equals(n)) {
                logger = true;
            } else if ("java.util.logging.Handler".equals(n)) {
                handler = true;
            }
        }
        JulOutputHook h = new JulOutputHook(stream, juli, logger, handler);
        instrumentation.addTransformer(h);
        return h;
    }

    @Override
    public byte[] transform(ClassLoader loader, String name, Class<?> defined, ProtectionDomain domain, byte[] bytes) {
        if (defined != null || name == null) {
            return null; // 재정의·재변환은 다루지 않는다
        }
        try {
            if (loader == null && STREAM.equals(name)) {
                byte[] out = PrologueInjector.julPublish(bytes, STREAM);
                streamTransformed = out != null;
                return out;
            }
            if (loader == null && HANDLER.equals(name)) {
                byte[] out = PrologueInjector.julSetFormatter(bytes);
                handlerTransformed = out != null;
                return out;
            }
            if (loader == null && LOGGER.equals(name)) {
                byte[] out = PrologueInjector.julAddHandler(bytes);
                loggerTransformed = out != null;
                return out;
            }
            if (loader != null && JULI.equals(name)) {
                byte[] out = PrologueInjector.julPublish(bytes, JULI);
                if (out == null) {
                    juliFailed = true;
                } else {
                    synchronized (juliLoaders) {
                        juliLoaders.add(loader);
                    }
                }
                return out;
            }
        } catch (java.io.IOException | RuntimeException | LinkageError e) {
            // 변환 실패는 원본 클래스를 그대로 쓰게 하고 상태에 FAILED로 남긴다(원본 유지 ≠ 보호 성공).
            if (STREAM.equals(name)) {
                streamState = FAILED;
            } else {
                juliFailed = true;
            }
        }
        return null;
    }

    /**
     * 보호 확인 콜백을 연결한다. StreamHandler는 부트스트랩 로더에서 지금 적재(이미 변환기가 등록된 상태)해 필드를 설정하고,
     * JULI는 시스템 로더에 있을 때만 적재해 연결한다.
     *
     * @param callback Handler를 받아 Formatter 보호를 보장하는 콜백(예외를 던지지 않아야 함)
     */
    void connect(Consumer<Object> callback, Consumer<Object> registration,
                 java.util.function.UnaryOperator<Object> formatter) {
        this.hook = callback;
        if (formatter != null && !handlerLoadedEarly) {
            try {
                Class<?> c = Class.forName(HANDLER.replace('/', '.'), true, null);
                formatterInstalled = handlerTransformed && set(c, java.util.function.UnaryOperator.class, formatter);
            } catch (ClassNotFoundException | RuntimeException | LinkageError e) {
                formatterInstalled = false;
            }
        }
        if (!streamLoadedEarly && !FAILED.equals(streamState)) {
            try {
                Class<?> c = Class.forName(STREAM.replace('/', '.'), true, null);
                streamState = set(c, callback) && streamTransformed ? INSTALLED : UNAVAILABLE;
            } catch (ClassNotFoundException | RuntimeException | LinkageError e) {
                streamState = FAILED;
            }
        }
        if (!loggerLoadedEarly && !FAILED.equals(loggerState)) {
            try {
                Class<?> c = Class.forName(LOGGER.replace('/', '.'), true, null);
                // Handler 등록 시점 콜백은 출력 콜백과 별개다(필수 모드에서 검증 불가 Handler 등록 거부 가능).
                loggerState = set(c, registration) && loggerTransformed ? INSTALLED : UNAVAILABLE;
            } catch (ClassNotFoundException | RuntimeException | LinkageError e) {
                loggerState = FAILED;
            }
        }
        if (!juliLoadedEarly) {
            try {
                // Tomcat은 tomcat-juli.jar를 시스템 클래스패스에 둔다. 없으면 일반 Java 실행(NOT_PRESENT).
                Class.forName(JULI.replace('/', '.'), false, ClassLoader.getSystemClassLoader());
            } catch (ClassNotFoundException | RuntimeException | LinkageError e) {
                // JULI 미사용 환경
            }
        }
        connectPending();
    }

    /** 나중에 다른 로더가 정의한 JULI FileHandler에도 콜백을 연결한다(주기 검사에서 호출). */
    void connectPending() {
        Consumer<Object> callback = hook;
        if (callback == null) {
            return;
        }
        List<ClassLoader> pending;
        synchronized (juliLoaders) {
            pending = new ArrayList<ClassLoader>(juliLoaders);
        }
        for (ClassLoader loader : pending) {
            synchronized (juliLoaders) {
                if (juliConnected.contains(loader)) {
                    continue;
                }
            }
            try {
                Class<?> c = Class.forName(JULI.replace('/', '.'), false, loader);
                if (c.getClassLoader() == loader && set(c, callback)) {
                    synchronized (juliLoaders) {
                        juliConnected.add(loader);
                    }
                }
            } catch (ClassNotFoundException | RuntimeException | LinkageError e) {
                juliFailed = true;
            }
        }
    }

    /** 연결 해제(종료·비활성화): 필드를 비워 이후 출력에서 콜백을 부르지 않게 한다. */
    void disconnect(Instrumentation instrumentation) {
        instrumentation.removeTransformer(this);
        hook = null;
        try {
            set(Class.forName(STREAM.replace('/', '.'), false, null), null);
            set(Class.forName(LOGGER.replace('/', '.'), false, null), null);
            set(Class.forName(HANDLER.replace('/', '.'), false, null), java.util.function.UnaryOperator.class, null);
        } catch (ClassNotFoundException | RuntimeException | LinkageError e) {
            // 변환되지 않은 클래스는 필드가 없다
        }
        List<ClassLoader> connected;
        synchronized (juliLoaders) {
            connected = new ArrayList<ClassLoader>(juliConnected);
        }
        for (ClassLoader loader : connected) {
            try {
                set(Class.forName(JULI.replace('/', '.'), false, loader), null);
            } catch (ClassNotFoundException | RuntimeException | LinkageError e) {
                // 언로드된 로더는 무시
            }
        }
    }

    private static boolean set(Class<?> c, Consumer<Object> callback) {
        return set(c, Consumer.class, callback);
    }

    private static boolean set(Class<?> c, Class<?> type, Object callback) {
        try {
            Field f = c.getField(PrologueInjector.HOOK_FIELD);
            if (!Modifier.isStatic(f.getModifiers()) || f.getType() != type) {
                return false;
            }
            f.set(null, callback); // 공개 클래스의 공개 정적 필드: 모듈 개방·setAccessible 불필요
            return true;
        } catch (NoSuchFieldException | IllegalAccessException | RuntimeException e) {
            return false; // 변환되지 않은 클래스(이미 로딩된 경우 등)
        }
    }

    /** @return StreamHandler(콘솔·파일·소켓 JUL Handler) 시작부 연동 상태 */
    String streamState() {
        return streamState;
    }

    /** @return Tomcat JULI FileHandler 시작부 연동 상태 */
    String juliState() {
        synchronized (juliLoaders) {
            if (juliLoadedEarly || juliFailed) {
                return juliConnected.isEmpty() ? UNAVAILABLE : "PARTIAL";
            }
            if (juliLoaders.isEmpty()) {
                return NOT_PRESENT;
            }
            return juliConnected.size() == juliLoaders.size() ? INSTALLED : "PARTIAL";
        }
    }

    /**
     * JULI FileHandler의 publish 시작부를 이 로더에서 실제로 변환했는지(필수 모드에서 JULI 파일 Handler를 검증 경로로 인정할 조건).
     *
     * @param loader FileHandler 클래스를 정의한 로더
     * @return 변환했으면 true
     */
    boolean juliTransformed(ClassLoader loader) {
        synchronized (juliLoaders) {
            return loader != null && juliLoaders.contains(loader);
        }
    }

    /** @return Logger.addHandler 등록 시점 연동 상태 */
    String loggerState() {
        return loggerState;
    }

    /** @return 등록 시점 연동이 실제로 연결되었는지(필수 보호 모드 기동 조건) */
    boolean loggerInstalled() {
        return INSTALLED.equals(loggerState);
    }

    /** @return Formatter를 게시하기 전에 보호 래핑하는지 */
    boolean formatterInstalled() {
        return formatterInstalled;
    }

    /** @return StreamHandler 시작부 보호가 실제로 연결되었는지 */
    boolean streamInstalled() {
        return INSTALLED.equals(streamState);
    }
}
