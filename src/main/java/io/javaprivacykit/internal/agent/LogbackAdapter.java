package io.javaprivacykit.internal.agent;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.function.Function;

/** Logback이 이미 초기화된 컨텍스트의 Encoder 출력을 공통 보호 엔진으로 처리한다. */
final class LogbackAdapter {

    private static final String FAILURE = "[JPK:LOG_PROTECTION_FAILED]\n";
    private final Set<Object> listening = Collections.synchronizedSet(
            Collections.newSetFromMap(new WeakHashMap<Object, Boolean>()));
    private final Set<Object> wrapping = Collections.synchronizedSet(
            Collections.newSetFromMap(new WeakHashMap<Object, Boolean>()));
    private final Function<String, String> protect;

    LogbackAdapter(Function<String, String> protect) {
        this.protect = protect;
    }

    int scan(ClassLoader loader) {
        try {
            Class<?> factory = Class.forName("org.slf4j.LoggerFactory", false, loader);
            Field state = factory.getDeclaredField("INITIALIZATION_STATE");
            Field ready = factory.getDeclaredField("SUCCESSFUL_INITIALIZATION");
            state.setAccessible(true);
            ready.setAccessible(true);
            // 어댑터를 등록하려고 로깅 컨텍스트를 새로 만들지 않는다.
            if (state.getInt(null) != ready.getInt(null)) {
                return 0;
            }
            Object context = factory.getMethod("getILoggerFactory").invoke(null);
            if (context != null && context.getClass().getName().equals("ch.qos.logback.classic.LoggerContext")) {
                return wrap(context);
            }
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            // 모듈 접근을 강제하지 않으며 다른 SLF4J 바인딩은 변경하지 않는다.
        }
        return 0;
    }

    private int wrap(Object context) throws ReflectiveOperationException {
        // 프레임워크 잠금 안의 재구성 리스너가 검사 스레드와 서로 기다리지 않게 한다.
        if (!wrapping.add(context)) {
            return 0;
        }
        try {
            return wrapContext(context);
        } finally {
            wrapping.remove(context);
        }
    }

    private int wrapContext(Object context) throws ReflectiveOperationException {
        ClassLoader loader = context.getClass().getClassLoader();
        Class<?> encoderType = Class.forName("ch.qos.logback.core.encoder.Encoder", false, loader);
        Class<?> outputType = Class.forName("ch.qos.logback.core.OutputStreamAppender", false, loader);
        Class<?> asyncType = Class.forName("ch.qos.logback.core.AsyncAppenderBase", false, loader);
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<Object, Boolean>());
        List<?> loggers = (List<?>) context.getClass().getMethod("getLoggerList").invoke(context);
        int count = 0;
        for (Object logger : loggers) {
            if (visited.size() >= 1024) {
                break;
            }
            count += wrapAttached(logger, encoderType, outputType, asyncType, visited, 0);
        }
        if (!listening.contains(context)) {
            Class<?> listenerType = Class.forName("ch.qos.logback.classic.spi.LoggerContextListener", false, loader);
            Object listener = Proxy.newProxyInstance(loader, new Class<?>[] {listenerType}, (proxy, method, args) -> {
                switch (method.getName()) {
                    case "isResetResistant": return true;
                    case "onStart": case "onReset":
                        try {
                            wrap(args[0]);
                        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
                            // 주기 검사에서 다시 시도하되 미설치 경로의 보호는 보장하지 않는다.
                        }
                        return null;
                    default: return objectMethod(proxy, method, args);
                }
            });
            context.getClass().getMethod("addListener", listenerType).invoke(context, listener);
            listening.add(context);
        }
        return count;
    }

    private int wrapAttached(Object attachable, Class<?> encoderType, Class<?> outputType, Class<?> asyncType,
                             Set<Object> visited, int depth) throws ReflectiveOperationException {
        if (depth > 8 || visited.size() >= 1024 || !visited.add(attachable)) {
            return 0;
        }
        Iterator<?> appenders = (Iterator<?>) attachable.getClass().getMethod("iteratorForAppenders").invoke(attachable);
        int count = 0;
        while (appenders.hasNext() && visited.size() < 1024) {
            Object appender = appenders.next();
            if (asyncType.isInstance(appender)) {
                // AsyncAppender의 하위 Encoder 후킹은 큐 뒤의 실제 출력에만 적용된다.
                count += wrapAttached(appender, encoderType, outputType, asyncType, visited, depth + 1);
            } else if (outputType.isInstance(appender) && visited.add(appender)) {
                Method get = outputType.getMethod("getEncoder");
                Object encoder = get.invoke(appender);
                if (encoder == null) {
                    continue;
                }
                if (!Proxy.isProxyClass(encoder.getClass())
                        || !(Proxy.getInvocationHandler(encoder) instanceof ProtectedEncoder)) {
                    Object replacement = Proxy.newProxyInstance(encoderType.getClassLoader(),
                            new Class<?>[] {encoderType}, new ProtectedEncoder(encoder));
                    outputType.getMethod("setEncoder", encoderType).invoke(appender, replacement);
                }
                count++;
            }
        }
        return count;
    }

    private static Object objectMethod(Object proxy, Method method, Object[] args) {
        switch (method.getName()) {
            case "equals": return proxy == args[0];
            case "hashCode": return System.identityHashCode(proxy);
            case "toString": return "JPK Logback adapter";
            default: return null;
        }
    }

    private final class ProtectedEncoder implements InvocationHandler {
        private final Object delegate;
        private final Charset charset;

        ProtectedEncoder(Object delegate) {
            this.delegate = delegate;
            this.charset = explicitCharset(delegate);
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            if (method.getDeclaringClass() == Object.class) {
                return objectMethod(proxy, method, args);
            }
            boolean output = method.getReturnType() == byte[].class;
            try {
                Object encoded = method.invoke(delegate, args);
                return output && encoded instanceof byte[] ? protectBytes((byte[]) encoded) : encoded;
            } catch (InvocationTargetException e) {
                if (!output) {
                    throw e.getCause();
                }
                return failed();
            } catch (RuntimeException | LinkageError e) {
                if (!output) {
                    throw e;
                }
                return failed();
            }
        }

        private byte[] protectBytes(byte[] bytes) {
            try {
                if (charset == null) {
                    // 인코딩을 알 수 없는 바이트는 ASCII 공통 범위에서만 해석한다.
                    for (byte value : bytes) {
                        if (value < 0) {
                            return failed();
                        }
                    }
                }
                Charset declared = charset == null ? StandardCharsets.US_ASCII : charset;
                String text = declared.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
                ByteBuffer masked = declared.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(protect.apply(text)));
                byte[] out = new byte[masked.remaining()];
                masked.get(out);
                return out;
            } catch (java.nio.charset.CharacterCodingException | RuntimeException e) {
                return failed();
            }
        }

        private byte[] failed() {
            return FAILURE.getBytes(charset == null ? StandardCharsets.US_ASCII : charset);
        }
    }

    /** Appender 클래스별 getEncoder 메서드(없으면 null) — 출력마다 반사 조회하지 않도록 캐시한다. */
    private static final ClassValue<Method> ENCODER = new ClassValue<Method>() {
        @Override
        protected Method computeValue(Class<?> type) {
            try {
                return type.getMethod("getEncoder");
            } catch (NoSuchMethodException | RuntimeException e) {
                return null;
            }
        }
    };

    /**
     * OutputStreamAppender가 쓰는 출력 문자셋. Encoder가 문자셋을 지정하지 않았으면 Logback과 같이 JVM 기본 문자셋을 쓴다
     * (Logback LayoutWrappingEncoder의 실제 변환 규칙과 같게 해석해야 바이트를 손상하지 않는다).
     */
    static Charset charset(Object appender) {
        Method getter = appender == null ? null : ENCODER.get(appender.getClass());
        Charset charset = null;
        if (getter != null) {
            try {
                Object encoder = getter.invoke(appender);
                charset = encoder == null ? null : explicitCharset(encoder);
            } catch (ReflectiveOperationException | RuntimeException e) {
                charset = null;
            }
        }
        return charset != null ? charset : Charset.defaultCharset();
    }

    private static Charset explicitCharset(Object encoder) {
        try {
            Object charset = encoder.getClass().getMethod("getCharset").invoke(encoder);
            return charset instanceof Charset ? (Charset) charset : null;
        } catch (ReflectiveOperationException | RuntimeException e) {
            return null;
        }
    }
}
