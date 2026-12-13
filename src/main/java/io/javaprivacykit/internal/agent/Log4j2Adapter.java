package io.javaprivacykit.internal.agent;

import java.beans.PropertyChangeListener;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.function.Function;

/** Log4j2 운영 설정의 Appender 앞에 공개 RewriteAppender를 연결한다. */
final class Log4j2Adapter {

    private static final String REWRITE = "JPK_REWRITE_";
    private static final String SAFETY = "[JPK:LOG_PROTECTION_FAILED]";
    private final Set<Object> listening = Collections.synchronizedSet(
            Collections.newSetFromMap(new WeakHashMap<Object, Boolean>()));
    private final Set<Object> wrapping = Collections.synchronizedSet(
            Collections.newSetFromMap(new WeakHashMap<Object, Boolean>()));
    private final Function<String, String> protect;

    private final java.util.function.Consumer<String> failure;

    Log4j2Adapter(Function<String, String> protect, java.util.function.Consumer<String> failure) {
        this.failure = failure;
        this.protect = protect;
    }

    int scan(ClassLoader loader) {
        int count = 0;
        try {
            Class<?> manager = type(loader, "LogManager");
            Object factory = manager.getMethod("getFactory").invoke(null);
            Object selector = factory.getClass().getMethod("getSelector").invoke(factory);
            List<?> contexts = (List<?>) selector.getClass().getMethod("getLoggerContexts").invoke(selector);
            for (Object context : contexts) {
                if (!listening.contains(context)) {
                    PropertyChangeListener listener = event -> {
                        if ("config".equals(event.getPropertyName()) && event.getNewValue() != null) {
                            rewrite(event.getNewValue());
                        }
                    };
                    context.getClass().getMethod("addPropertyChangeListener", PropertyChangeListener.class)
                            .invoke(context, listener);
                    listening.add(context);
                }
                count += rewrite(context.getClass().getMethod("getConfiguration").invoke(context));
            }
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            // 다른 바인딩이나 공개 메서드가 호환되지 않는 병렬 경로는 변경하지 않는다.
        }
        return count;
    }

    private int rewrite(Object config) {
        if (config == null || !wrapping.add(config)) {
            return 0;
        }
        try {
            return install(config);
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            return 0;
        } finally {
            wrapping.remove(config);
        }
    }

    private int install(Object config) throws ReflectiveOperationException {
        ClassLoader loader = config.getClass().getClassLoader();
        Class<?> configuration = type(loader, "core.config.Configuration");
        Class<?> loggerConfig = type(loader, "core.config.LoggerConfig");
        Class<?> reference = type(loader, "core.config.AppenderRef");
        Class<?> appender = type(loader, "core.Appender");
        Class<?> level = type(loader, "Level");
        Class<?> filter = type(loader, "core.Filter");
        Class<?> rewriteType = type(loader, "core.appender.rewrite.RewriteAppender");
        Class<?> policyType = type(loader, "core.appender.rewrite.RewritePolicy");
        Method getAppender = configuration.getMethod("getAppender", String.class);
        Method addAppender = configuration.getMethod("addAppender", appender);
        Method getRef = reference.getMethod("getRef");
        Method mkRef = reference.getMethod("createAppenderRef", String.class, level, filter);
        Method create = rewriteType.getMethod("createAppender", String.class, String.class,
                Array.newInstance(reference, 0).getClass(), configuration, policyType, filter);
        Method add = loggerConfig.getMethod("addAppender", appender, level, filter);
        Method remove = loggerConfig.getMethod("removeAppender", String.class);
        Map<?, ?> configured = (Map<?, ?>) configuration.getMethod("getLoggers").invoke(config);
        List<Object> loggers = new ArrayList<Object>(configured.values());
        loggers.add(configuration.getMethod("getRootLogger").invoke(config));
        Object policy = null;
        int count = 0;
        for (int i = 0; i < loggers.size() && i < 1024; i++) {
            Object logger = loggers.get(i);
            Map<?, ?> appenders = (Map<?, ?>) loggerConfig.getMethod("getAppenders").invoke(logger);
            List<?> references = (List<?>) loggerConfig.getMethod("getAppenderRefs").invoke(logger);
            for (Object ref : references) {
                String name = (String) getRef.invoke(ref);
                String rewriteName = REWRITE + name;
                if (rewriteType.isInstance(appenders.get(rewriteName))) {
                    count++;
                    continue;
                }
                if (name.startsWith(REWRITE) || !appenders.containsKey(name)
                        || appenders.get(name) != getAppender.invoke(config, name)) {
                    continue;
                }
                Object replacement = getAppender.invoke(config, rewriteName);
                if (replacement == null) {
                    if (policy == null) {
                        policy = policy(loader, policyType);
                    }
                    Object refs = Array.newInstance(reference, 1);
                    Array.set(refs, 0, mkRef.invoke(null, name, null, null));
                    replacement = create.invoke(null, rewriteName, "true", refs, config, policy, null);
                    appender.getMethod("start").invoke(replacement);
                    if (!Boolean.TRUE.equals(appender.getMethod("isStarted").invoke(replacement))) {
                        continue;
                    }
                    addAppender.invoke(config, replacement);
                } else if (!rewriteType.isInstance(replacement)) {
                    continue;
                }
                Object refLevel = reference.getMethod("getLevel").invoke(ref);
                Object refFilter = reference.getMethod("getFilter").invoke(ref);
                // 같은 참조 조건을 사용하며 원래 이벤트를 공유하거나 수정하지 않는다.
                remove.invoke(logger, name);
                add.invoke(logger, replacement, refLevel, refFilter);
                count++;
            }
        }
        return count;
    }

    private Object policy(ClassLoader loader, Class<?> policyType) throws ReflectiveOperationException {
        final Function<Object, Object> protection = protector(loader);
        return Proxy.newProxyInstance(loader, new Class<?>[] {policyType}, (proxy, method, args) -> {
            if (!"rewrite".equals(method.getName())) {
                if ("equals".equals(method.getName())) return proxy == args[0];
                if ("hashCode".equals(method.getName())) return System.identityHashCode(proxy);
                return "JPK Log4j2 rewrite policy";
            }
            return protection.apply(args[0]);
        });
    }

    /**
     * 이벤트 클래스별 보호 함수(반사 조회는 클래스당 한 번). 값은 해당 클래스 객체에 연결되어 클래스와 함께 해제되므로
     * 웹앱 재배포 후 Log4j2 로더를 붙잡지 않는다(WeakHashMap 값이 키 로더를 강하게 참조하는 누수 방지).
     */
    private final ClassValue<Function<Object, Object>> protectors = new ClassValue<Function<Object, Object>>() {
        @Override
        protected Function<Object, Object> computeValue(Class<?> type) {
            try {
                return protector(type.getClassLoader());
            } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
                return event -> {
                    throw new IllegalStateException("JPK Log4j2 protection unavailable");
                };
            }
        }
    };

    /**
     * AppenderControl.tryCallAppender 시작부에서 호출(C01): 모든 Appender(비동기·소켓·사용자 정의 포함)에 원본 대신 보호 사본을
     * 전달한다. 원본 이벤트·메시지 인자·업무 객체는 바꾸지 않는다. 보호 함수를 만들 수 없으면 원문 대신 예외로 해당 Appender
     * 호출을 중단한다(Log4j2가 Appender 오류로 처리).
     */
    Object protectEvent(Object event) {
        return protectors.get(event.getClass()).apply(event);
    }

    private Function<Object, Object> protector(ClassLoader loader) throws ReflectiveOperationException {
        Class<?> event = type(loader, "core.LogEvent");
        Class<?> builder = type(loader, "core.impl.Log4jLogEvent$Builder");
        Class<?> message = type(loader, "message.Message");
        Class<?> data = type(loader, "util.ReadOnlyStringMap");
        Constructor<?> copy = builder.getConstructor(event);
        Constructor<?> fresh = builder.getConstructor();
        Constructor<?> simple = type(loader, "message.SimpleMessage").getConstructor(String.class);
        Method getMessage = event.getMethod("getMessage");
        Method formatted = message.getMethod("getFormattedMessage");
        Class<?> stringMap = type(loader, "message.StringMapMessage");
        Method mapData = stringMap.getMethod("getData");
        Method newMapMessage = stringMap.getMethod("newInstance", Map.class);
        Method setMessage = builder.getMethod("setMessage", message);
        Method getThrown = event.getMethod("getThrown");
        Method setThrown = builder.getMethod("setThrown", Throwable.class);
        Method setThrownProxy = builder.getMethod("setThrownProxy", type(loader, "core.impl.ThrowableProxy"));
        Method getContext = event.getMethod("getContextData");
        Method setContext = builder.getMethod("setContextMap", Map.class);
        Method toMap = data.getMethod("toMap");
        Method contextSize = data.getMethod("size");
        Class<?> stackType = type(loader, "ThreadContext$ContextStack");
        Method setStack = builder.getMethod("setContextStack", stackType);
        Method getStack = event.getMethod("getContextStack");
        Method stackList = stackType.getMethod("asList");
        Constructor<?> newStack = type(loader, "spi.MutableThreadContextStack").getConstructor(List.class);
        Object emptyStack = type(loader, "ThreadContext").getField("EMPTY_STACK").get(null);
        Class<?> marker = type(loader, "Marker");
        Method setMarker = builder.getMethod("setMarker", marker);
        Method getMarker = event.getMethod("getMarker");
        Constructor<?> newMarker = type(loader, "MarkerManager$Log4jMarker").getConstructor(String.class);
        Method setLogger = builder.getMethod("setLoggerName", String.class);
        Method getLogger = event.getMethod("getLoggerName");
        Method setThread = builder.getMethod("setThreadName", String.class);
        Method getThread = event.getMethod("getThreadName");
        Method includesSource = event.getMethod("isIncludeLocation");
        Method getSource = event.getMethod("getSource");
        Method setSource = builder.getMethod("setSource", StackTraceElement.class);
        Method build = builder.getMethod("build");
        Object safe = fresh.newInstance();
        setMessage.invoke(safe, simple.newInstance(SAFETY));
        final Object failed = build.invoke(safe);
        return original -> {
            try {
                Object replacement = copy.newInstance(original);
                Object logMessage = getMessage.invoke(original);
                if (logMessage != null && stringMap == logMessage.getClass()) {
                    // 지원하는 구조화 메시지는 키와 값의 구조를 유지한 사본을 만든다.
                    setMessage.invoke(replacement, newMapMessage.invoke(logMessage,
                            fields((Map<?, ?>) mapData.invoke(logMessage))));
                } else {
                    String text = logMessage == null ? "" : (String) formatted.invoke(logMessage);
                    setMessage.invoke(replacement, simple.newInstance(escapeLines(protect.apply(text))));
                }
                Object context = getContext.invoke(original);
                Map<String, String> safeContext = Collections.emptyMap();
                if (context != null && ((Integer) contextSize.invoke(context)) > 256) {
                    failure.accept("LOG4J2_CONTEXT_LIMIT");
                    safeContext = Collections.singletonMap("JPK", SAFETY);
                } else if (context != null) {
                    safeContext = fields((Map<?, ?>) toMap.invoke(context));
                }
                setContext.invoke(replacement, safeContext);
                setThrownProxy.invoke(replacement, (Object) null);
                setThrown.invoke(replacement, exception((Throwable) getThrown.invoke(original),
                        new IdentityHashMap<Throwable, Boolean>(), 0));
                Object stack = getStack.invoke(original);
                List<String> safeStack = new ArrayList<String>();
                if (stack != null) {
                    for (Object value : (List<?>) stackList.invoke(stack)) {
                        if (safeStack.size() >= 128) {
                            failure.accept("LOG4J2_STACK_LIMIT");
                            safeStack.add(SAFETY);
                            break;
                        }
                        safeStack.add(escapeLines(protect.apply((String) value)));
                    }
                }
                setStack.invoke(replacement, safeStack.isEmpty() ? emptyStack : newStack.newInstance(safeStack));
                setMarker.invoke(replacement, marker(getMarker.invoke(original), marker, newMarker,
                        new IdentityHashMap<Object, Boolean>(), 0));
                String logger = (String) getLogger.invoke(original);
                String thread = (String) getThread.invoke(original);
                setLogger.invoke(replacement, logger == null ? null : protect.apply(logger));
                setThread.invoke(replacement, thread == null ? null : protect.apply(thread));
                if (Boolean.TRUE.equals(includesSource.invoke(original))) {
                    StackTraceElement location = (StackTraceElement) getSource.invoke(original);
                    setSource.invoke(replacement, location == null ? null : frame(location));
                }
                return build.invoke(replacement);
            } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
                failure.accept("LOG4J2_EVENT_FAILED");
                return failed;
            }
        };
    }

    private static void markField(Map<String,String> safe) {
        String key="JPK";
        while(safe.containsKey(key)) key+="_";
        safe.put(key,SAFETY);
    }

    Map<String, String> fields(Map<?, ?> values) {
        Map<String, String> safe = new java.util.LinkedHashMap<String, String>();
        int count = 0;
        for (Map.Entry<?, ?> entry : values.entrySet()) {
            if (++count > 256) {
                // 필드 누락을 성공으로 기록하지 않고 초과 구간만 표식으로 대체한다.
                failure.accept("LOG4J2_FIELD_COUNT_LIMIT");
                markField(safe);
                break;
            }
            String key = (String) entry.getKey();
            String value = (String) entry.getValue();
            if (key == null || key.length() > 1024 || value != null && value.length() > 65_536) {
                failure.accept("LOG4J2_FIELD_SIZE_LIMIT");
                markField(safe);
                continue;
            }
            String prefix = key + "=";
            String masked = protect.apply(prefix + value);
            String result = masked.startsWith(prefix) ? masked.substring(prefix.length()) : masked;
            String protectedKey=escapeLines(protect.apply(key));
            if (safe.containsKey(protectedKey)) {
                failure.accept("LOG4J2_FIELD_KEY_COLLISION");
                markField(safe);
            } else safe.put(protectedKey, escapeLines(result));
        }
        return safe;
    }

    private Object marker(Object original, Class<?> type, Constructor<?> constructor, IdentityHashMap<Object, Boolean> seen,
                          int depth) throws ReflectiveOperationException {
        if (original == null || depth > 5 || seen.size() >= 32 || seen.put(original, Boolean.TRUE) != null) {
            return null;
        }
        String name = (String) type.getMethod("getName").invoke(original);
        Object safe = constructor.newInstance(escapeLines(protect.apply(name)));
        Object[] parents = (Object[]) type.getMethod("getParents").invoke(original);
        if (parents != null) {
            List<Object> cleaned = new ArrayList<Object>();
            for (int i = 0; i < parents.length && i < 8; i++) {
                Object parent = marker(parents[i], type, constructor, seen, depth + 1);
                if (parent != null) {
                    cleaned.add(parent);
                }
            }
            Object array = Array.newInstance(type, cleaned.size());
            for (int i = 0; i < cleaned.size(); i++) {
                Array.set(array, i, cleaned.get(i));
            }
            type.getMethod("setParents", array.getClass()).invoke(safe, array);
        }
        return safe;
    }

    private Throwable exception(Throwable original, IdentityHashMap<Throwable, Boolean> seen, int depth) {
        if (original == null || depth > 5 || seen.size() >= 128 || seen.put(original, Boolean.TRUE) != null) {
            return null;
        }
        Throwable copy = new RuntimeException(escapeLines(protect.apply(original.toString())));
        StackTraceElement[] stack = original.getStackTrace();
        StackTraceElement[] safe = new StackTraceElement[Math.min(128, stack.length)];
        for (int i = 0; i < safe.length; i++) {
            safe[i] = frame(stack[i]);
        }
        copy.setStackTrace(safe);
        copy.initCause(exception(original.getCause(), seen, depth + 1));
        Throwable[] suppressed = original.getSuppressed();
        for (int i = 0; i < suppressed.length && i < 8; i++) {
            Throwable sibling = exception(suppressed[i], seen, depth + 1);
            if (sibling != null) {
                copy.addSuppressed(sibling);
            }
        }
        return copy;
    }

    private StackTraceElement frame(StackTraceElement source) {
        return new StackTraceElement(escapeLines(protect.apply(source.getClassName())),
                escapeLines(protect.apply(source.getMethodName())),
                source.getFileName() == null ? null : escapeLines(protect.apply(source.getFileName())),
                source.getLineNumber());
    }

    /** JUL 경로와 같은 줄바꿈 집합(CR·LF·NEL·LS·PS 등)을 이스케이프한다(M20 공통 중화). */
    private static String escapeLines(String text) {
        return LineBreaks.escape(text);
    }

    private static Class<?> type(ClassLoader loader, String relative) throws ClassNotFoundException {
        return Class.forName("org.apache.logging.log4j." + relative, false, loader);
    }
}
