package io.javaprivacykit.internal.agent;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Stage 0에서 검증한 제한 시작부 주입(AGENT-10). 지정한 로깅 메서드의 진입부에 보호 브리지만 연결한다.
 * - Tomcat AccessLogValve: 지정 메서드의 맨 앞에 "지역변수 load → invokestatic → 같은 지역변수 store" 호출만 삽입한다.
 * - JUL 출력 시작부(AGENT-11): 최초 로딩되는 {@code StreamHandler}·Tomcat JULI {@code FileHandler}에 공개 정적 필드
 *   {@code jpk$hook}(java.util.function.Consumer)과 비공개 정적 메서드 {@code jpk$publish(Object)}를 추가하고
 *   {@code publish(LogRecord)} 맨 앞에 {@code jpk$publish(this)} 호출 하나만 넣는다. 부트스트랩 클래스도 JDK 타입만
 *   참조하므로 클래스 경로 확장·재변환 권한이 필요 없다. 필드가 비어 있으면 아무 일도 하지 않는다.
 * - 분기·예외 처리·새 스택맵 프레임을 만들지 않으므로 검증기 위험이 작다.
 * - 기존 코드는 상대 분기만 쓰므로 그대로 두고, 절대 오프셋(예외표·줄번호·지역변수표·스택맵 첫 프레임·
 *   Uninitialized 오프셋)만 삽입 길이만큼 보정한다.
 * - tableswitch/lookupswitch 정렬을 유지하려고 삽입 길이를 4의 배수로 맞춘다(NOP 채움).
 * - 처리할 수 없는 구조(타입 애노테이션, 알 수 없는 Code 하위 속성 등)는 null을 돌려 원본을 유지한다.
 */
final class PrologueInjector {

    private static final String AGENT = "io/javaprivacykit/agent/JpkAgent";

    /** 시작부 호출. 필요하면 수신 객체를 전달하고, 반환값을 원래 인자 타입으로 바꿔 같은 위치에 저장한다. */
    private static final class Call {
        final int local;
        final String owner;
        final String name;
        final String desc;
        final boolean receiver;
        final String cast;

        Call(int local, String owner, String name, String desc) {
            this(local, owner, name, desc, false, null);
        }

        Call(int local, String owner, String name, String desc, boolean receiver, String cast) {
            this.local = local;
            this.owner = owner;
            this.name = name;
            this.desc = desc;
            this.receiver = receiver;
            this.cast = cast;
        }
    }

    private final byte[] b;
    private int p;
    private String[] utf8;

    private PrologueInjector(byte[] b) {
        this.b = b;
    }

    /** 변환 결과를 돌려준다. 대상 메서드가 없거나 지원하지 않는 구조면 null(원본 유지). */
    static byte[] accessLog(byte[] classBytes) throws IOException {
        if (classBytes.length < 10 || classBytes.length > 1024 * 1024 || classBytes[0] != (byte) 0xca
                || classBytes[1] != (byte) 0xfe || classBytes[2] != (byte) 0xba || classBytes[3] != (byte) 0xbe) {
            return null;
        }
        return new PrologueInjector(classBytes).run("log", "(Ljava/io/CharArrayWriter;)V",
                Collections.singletonList(new Call(1, "io/javaprivacykit/agent/JpkAgent", "protectAccessLog",
                        "(Ljava/io/CharArrayWriter;)Ljava/io/CharArrayWriter;")));
    }

    /** Logback의 공유 출력 메서드. Encoder와 레이아웃을 유지하고, 저장할 바이트만 보호한다. */
    static byte[] logbackOutput(byte[] bytes) throws IOException {
        return new PrologueInjector(bytes).run("writeBytes", "([B)V", Collections.singletonList(
                new Call(1, AGENT, "protectLogbackBytes", "(Ljava/lang/Object;[B)[B", true, null)));
    }

    /** Logback의 Logger와 AsyncAppender가 공통으로 쓰는 등록 지점. 필수 모드에서 미확인 경로를 거부한다. */
    static byte[] logbackRegistration(byte[] bytes) throws IOException {
        return new PrologueInjector(bytes).run("addAppender", "(Lch/qos/logback/core/Appender;)V",
                Collections.singletonList(new Call(1, AGENT, "checkLogbackAppender", "(Ljava/lang/Object;)V")));
    }

    /** Log4j2의 공유 Appender 호출 지점. 필터를 통과한 이벤트를 실제 append 전에 사본으로 보호한다. */
    static byte[] log4jOutput(byte[] bytes) throws IOException {
        return new PrologueInjector(bytes).run("tryCallAppender", "(Lorg/apache/logging/log4j/core/LogEvent;)V",
                Collections.singletonList(new Call(1, AGENT, "protectLog4jEvent",
                        "(Ljava/lang/Object;)Ljava/lang/Object;", false, "org/apache/logging/log4j/core/LogEvent")));
    }

    /** JUL 출력 시작부 연동용 필드 이름 */
    static final String HOOK_FIELD = "jpk$hook";
    /** JUL 출력 시작부 연동용 메서드 이름 */
    static final String HOOK_METHOD = "jpk$publish";

    /**
     * JUL Handler 출력 시작부 연동 변환(AGENT-11). owner 클래스에 정적 필드·도우미 메서드를 추가하고 publish(LogRecord)
     * 맨 앞에서 도우미를 호출한다. 클래스 이름이 다르거나, 이미 변환되었거나, 처리할 수 없는 구조면 null(원본 유지).
     *
     * @param classBytes 최초 로딩되는 클래스 바이트
     * @param owner      내부 이름(예: java/util/logging/StreamHandler)
     * @return 변환된 바이트 또는 null
     */
    static byte[] julPublish(byte[] classBytes, String owner) throws IOException {
        if (classBytes.length < 10 || classBytes.length > 1024 * 1024 || classBytes[0] != (byte) 0xca
                || classBytes[1] != (byte) 0xfe || classBytes[2] != (byte) 0xba || classBytes[3] != (byte) 0xbe) {
            return null;
        }
        return new PrologueInjector(classBytes).hook(owner, "publish", "(Ljava/util/logging/LogRecord;)V", 0);
    }

    /**
     * JUL Handler 등록 시점 연동(R05): java/util/logging/Logger.addHandler(Handler) 맨 앞에서 등록되는 Handler(지역변수 1)를
     * 도우미에 전달한다. 첫 출력 전에 보호 래핑 또는 필수 보호 모드의 안전 차단을 적용하기 위해서다.
     *
     * @param classBytes 최초 로딩되는 Logger 클래스 바이트
     * @return 변환된 바이트 또는 null(원본 유지)
     */
    static byte[] julAddHandler(byte[] classBytes) throws IOException {
        if (classBytes.length < 10 || classBytes.length > 1024 * 1024 || classBytes[0] != (byte) 0xca
                || classBytes[1] != (byte) 0xfe || classBytes[2] != (byte) 0xba || classBytes[3] != (byte) 0xbe) {
            return null;
        }
        return new PrologueInjector(classBytes).hook("java/util/logging/Logger", "addHandler",
                "(Ljava/util/logging/Handler;)V", 1);
    }

    /** Handler가 Formatter를 게시하기 전에 인자를 보호 래퍼로 치환한다. 동시 교체에 원문 출력 창을 남기지 않는다. */
    static byte[] julSetFormatter(byte[] classBytes) throws IOException {
        if (classBytes.length < 10 || classBytes.length > 1024 * 1024) {
            return null;
        }
        return new PrologueInjector(classBytes).hook("java/util/logging/Handler", "setFormatter",
                "(Ljava/util/logging/Formatter;)V", 1, true);
    }

    private byte[] hook(String owner, String method, String desc, int local) throws IOException {
        return hook(owner, method, desc, local, false);
    }

    private byte[] hook(String owner, String method, String desc, int local, boolean formatter) throws IOException {
        p = 8;
        int cpCount = u2();
        utf8 = new String[cpCount];
        int[] classNames = new int[cpCount];
        for (int i = 1; i < cpCount; i++) {
            int tag = u1();
            switch (tag) {
                case 1: {
                    int len = u2();
                    utf8[i] = new DataInputStream(new ByteArrayInputStream(b, p - 2, len + 2)).readUTF();
                    p += len;
                    break;
                }
                case 7: classNames[i] = u2(); break; // Class: 이름 Utf8 인덱스 기억(this_class 확인용)
                case 3: case 4: p += 4; break;
                case 5: case 6: p += 8; i++; break;
                case 8: case 16: case 19: case 20: p += 2; break;
                case 9: case 10: case 11: case 12: case 17: case 18: p += 4; break;
                case 15: p += 3; break;
                default:
                    return null;
            }
        }
        int cpEnd = p;
        p += 2; // access_flags
        int thisClass = u2();
        if (thisClass <= 0 || thisClass >= cpCount || !owner.equals(utf8[classNames[thisClass]])) {
            return null; // 다른 클래스는 변환하지 않는다
        }
        p += 2; // super_class
        int interfaces = u2();
        p += 2 * interfaces;
        int fieldsCountPos = p;
        int fieldCount = u2();
        for (int i = 0; i < fieldCount; i++) {
            p += 2;
            String n = utf8[u2()];
            p += 2;
            skipAttributes();
            if (HOOK_FIELD.equals(n)) {
                return null; // 이미 변환됨 → 중복 주입 금지
            }
        }
        int fieldsEnd = p;
        int mCount = u2();
        int mStart = -1;
        int mEnd = -1;
        for (int i = 0; i < mCount; i++) {
            int start = p;
            p += 2;
            String n = utf8[u2()];
            String d = utf8[u2()];
            skipAttributes();
            if (method.equals(n) && desc.equals(d)) {
                mStart = start;
                mEnd = p;
            }
        }
        int methodsEnd = p;
        if (mStart < 0) {
            return null;
        }
        // 새 상수 풀 항목: 중복 항목은 클래스 파일 규격상 허용되므로 기존 항목을 찾지 않고 뒤에 추가한다.
        ByteArrayOutputStream cpExtra = new ByteArrayOutputStream();
        DataOutputStream cx = new DataOutputStream(cpExtra);
        int next = cpCount;
        int hookName = utf8(cx, HOOK_FIELD, next++);
        String callbackType = formatter ? "java/util/function/UnaryOperator" : "java/util/function/Consumer";
        int consumerDesc = utf8(cx, "L" + callbackType + ";", next++);
        int consumerName = utf8(cx, callbackType, next++);
        int consumerClass = next++;
        cx.writeByte(7);
        cx.writeShort(consumerName);
        int fieldNat = next++;
        cx.writeByte(12);
        cx.writeShort(hookName);
        cx.writeShort(consumerDesc);
        int fieldRef = next++;
        cx.writeByte(9);
        cx.writeShort(thisClass);
        cx.writeShort(fieldNat);
        int acceptName = utf8(cx, formatter ? "apply" : "accept", next++);
        int objectVoid = utf8(cx, formatter ? "(Ljava/lang/Object;)Ljava/lang/Object;" : "(Ljava/lang/Object;)V", next++);
        int acceptNat = next++;
        cx.writeByte(12);
        cx.writeShort(acceptName);
        cx.writeShort(objectVoid);
        int acceptRef = next++;
        cx.writeByte(11); // InterfaceMethodref
        cx.writeShort(consumerClass);
        cx.writeShort(acceptNat);
        int helperName = utf8(cx, HOOK_METHOD, next++);
        int helperNat = next++;
        cx.writeByte(12);
        cx.writeShort(helperName);
        cx.writeShort(objectVoid);
        int helperRef = next++;
        cx.writeByte(10); // Methodref(자기 클래스)
        cx.writeShort(thisClass);
        cx.writeShort(helperNat);
        int codeName = utf8(cx, "Code", next++);
        int frameName = utf8(cx, "StackMapTable", next++);
        int formatterClass = 0;
        if (formatter) {
            int formatterName = utf8(cx, "java/util/logging/Formatter", next++);
            formatterClass = next++;
            cx.writeByte(7);
            cx.writeShort(formatterName);
        }
        if (next > 0xFFFF) {
            return null;
        }
        // 대상 메서드 시작부: aload_0(publish의 this) 또는 aload_1(addHandler의 인자) + invokestatic jpk$publish(Object)
        // — 4바이트(정렬 유지), 분기 없음. 콜백 예외는 그대로 전파된다(등록 거부는 의도된 SecurityException).
        byte[] prologue = formatter
                ? new byte[] {0x2b, (byte) 0xb8, (byte) (helperRef >> 8), (byte) helperRef, (byte) 0xc0,
                    (byte) (formatterClass >> 8), (byte) formatterClass, 0x4c}
                : new byte[] {(byte) (0x2a + local), (byte) 0xb8, (byte) (helperRef >> 8), (byte) helperRef};
        byte[] newPublish = rewriteMethod(mStart, prologue);
        if (newPublish == null) {
            return null;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(b.length + 256);
        DataOutputStream o = new DataOutputStream(out);
        o.write(b, 0, 8);
        o.writeShort(next);
        o.write(b, 10, cpEnd - 10);
        o.write(cpExtra.toByteArray());
        o.write(b, cpEnd, fieldsCountPos - cpEnd);
        o.writeShort(fieldCount + 1);
        o.write(b, fieldsCountPos + 2, fieldsEnd - fieldsCountPos - 2);
        // public static volatile synthetic Consumer jpk$hook (Agent가 기동 중 한 번 설정, 비어 있으면 동작 없음)
        o.writeShort(0x0001 | 0x0008 | 0x0040 | 0x1000);
        o.writeShort(hookName);
        o.writeShort(consumerDesc);
        o.writeShort(0);
        o.writeShort(mCount + 1);
        o.write(b, fieldsEnd + 2, mStart - fieldsEnd - 2);
        o.write(newPublish);
        o.write(b, mEnd, methodsEnd - mEnd);
        // private static synthetic void jpk$publish(Object h) { Consumer c = jpk$hook; if (c != null) c.accept(h); }
        o.writeShort(0x0002 | 0x0008 | 0x1000);
        o.writeShort(helperName);
        o.writeShort(objectVoid);
        o.writeShort(1); // Code 속성 1개
        byte[] code = formatter ? new byte[] {
            (byte) 0xb2, (byte) (fieldRef >> 8), (byte) fieldRef, // getstatic jpk$hook
            0x4c, 0x2b, (byte) 0xc6, 0x00, 0x0b, // 콜백이 아직 없으면 기존 Formatter를 반환
            0x2b, 0x2a, (byte) 0xb9, (byte) (acceptRef >> 8), (byte) acceptRef, 0x02, 0x00,
            (byte) 0xb0, 0x2a, (byte) 0xb0
        } : new byte[] {
            (byte) 0xb2, (byte) (fieldRef >> 8), (byte) fieldRef, // 0: getstatic jpk$hook
            0x4c,                                                  // 3: astore_1
            0x2b,                                                  // 4: aload_1
            (byte) 0xc6, 0x00, 0x0a,                               // 5: ifnull +10 → 15
            0x2b,                                                  // 8: aload_1
            0x2a,                                                  // 9: aload_0
            (byte) 0xb9, (byte) (acceptRef >> 8), (byte) acceptRef, 0x02, 0x00, // 10: invokeinterface accept
            (byte) 0xb1                                            // 15: return
        };
        // StackMapTable: 오프셋 15에 지역변수 1개(Consumer) 추가 프레임(append_frame, 252)
        byte[] frames = {0x00, 0x01, (byte) 252, 0x00, formatter ? (byte) 0x10 : (byte) 0x0f,
            0x07, (byte) (consumerClass >> 8), (byte) consumerClass};
        o.writeShort(codeName);
        o.writeInt(2 + 2 + 4 + code.length + 2 + 2 + 6 + frames.length);
        o.writeShort(2); // max_stack
        o.writeShort(2); // max_locals
        o.writeInt(code.length);
        o.write(code);
        o.writeShort(0); // 예외표 없음
        o.writeShort(1); // 속성 1개(StackMapTable)
        o.writeShort(frameName);
        o.writeInt(frames.length);
        o.write(frames);
        o.write(b, methodsEnd, b.length - methodsEnd);
        return out.toByteArray();
    }

    private static int utf8(DataOutputStream o, String value, int index) throws IOException {
        o.writeByte(1);
        o.writeUTF(value);
        return index;
    }

    private int u1() {
        return b[p++] & 0xff;
    }

    private int u2() {
        return (u1() << 8) | u1();
    }

    private int u4() {
        return (u2() << 16) | u2();
    }

    private byte[] run(String method, String desc, List<Call> calls) throws IOException {
        p = 8; // magic(4) + minor(2) + major(2)
        int cpCount = u2();
        utf8 = new String[cpCount];
        // 1) 상수 풀을 건너뛰면서 Utf8 항목만 문자열로 기억한다(메서드 이름 비교용).
        for (int i = 1; i < cpCount; i++) {
            int tag = u1();
            switch (tag) {
                case 1: { // Utf8
                    int len = u2();
                    utf8[i] = new DataInputStream(new ByteArrayInputStream(b, p - 2, len + 2)).readUTF();
                    p += len;
                    break;
                }
                case 3: case 4: p += 4; break;              // Integer, Float
                case 5: case 6: p += 8; i++; break;         // Long, Double(2칸 차지)
                case 7: case 8: case 16: case 19: case 20: p += 2; break; // Class, String, MethodType, Module, Package
                case 9: case 10: case 11: case 12: case 17: case 18: p += 4; break; // ref, NameAndType, Dynamic, InvokeDynamic
                case 15: p += 3; break;                     // MethodHandle
                default:
                    return null; // 알 수 없는 상수 태그 → 안전하게 변환 포기
            }
        }
        int cpEnd = p;
        p += 6; // access, this, super
        // 주의: "p += 2 * u2()"는 좌변 p를 먼저 읽어 u2()의 2바이트 전진이 사라진다 → 개수를 먼저 읽는다.
        int interfaces = u2();
        p += 2 * interfaces;
        skipMembers(); // fields
        int mCount = u2();
        int mStart = -1;
        int mEnd = -1;
        for (int i = 0; i < mCount; i++) {
            int start = p;
            p += 2;
            String n = utf8[u2()];
            String d = utf8[u2()];
            skipAttributes();
            if (method.equals(n) && desc.equals(d)) {
                mStart = start;
                mEnd = p;
            }
        }
        if (mStart < 0) {
            return null; // 대상 메서드 없음 → 원본 유지
        }
        // 2) 새 상수 풀 항목(소유 클래스, NameAndType, Methodref)을 만든다.
        ByteArrayOutputStream cpExtra = new ByteArrayOutputStream();
        DataOutputStream cx = new DataOutputStream(cpExtra);
        int next = cpCount;
        Map<String, Integer> classIdx = new LinkedHashMap<String, Integer>();
        int[] methodRef = new int[calls.size()];
        int[] castRef = new int[calls.size()];
        for (int i = 0; i < calls.size(); i++) {
            Call c = calls.get(i);
            Integer ci = classIdx.get(c.owner);
            if (ci == null) {
                cx.writeByte(1);
                cx.writeUTF(c.owner);
                int u = next++;
                cx.writeByte(7);
                cx.writeShort(u);
                ci = next++;
                classIdx.put(c.owner, ci);
            }
            cx.writeByte(1);
            cx.writeUTF(c.name);
            int nIdx = next++;
            cx.writeByte(1);
            cx.writeUTF(c.desc);
            int dIdx = next++;
            cx.writeByte(12);
            cx.writeShort(nIdx);
            cx.writeShort(dIdx);
            int nat = next++;
            cx.writeByte(10);
            cx.writeShort(ci);
            cx.writeShort(nat);
            methodRef[i] = next++;
            if (c.cast != null) {
                int castName = utf8(cx, c.cast, next++);
                castRef[i] = next++;
                cx.writeByte(7);
                cx.writeShort(castName);
            }
        }
        if (next > 0xFFFF) {
            return null; // 상수 풀 한도 초과
        }
        // 3) 삽입할 바이트코드 조각을 만든다(분기 없음).
        ByteArrayOutputStream pro = new ByteArrayOutputStream();
        for (int i = 0; i < calls.size(); i++) {
            Call call = calls.get(i);
            int local = call.local;
            if (call.receiver) {
                pro.write(0x2a); // aload_0: 바이트 인코딩 확인에 현재 Appender가 필요하다.
            }
            emitLocal(pro, 0x2a, 0x19, local); // aload
            pro.write(0xb8); // invokestatic
            pro.write(methodRef[i] >> 8);
            pro.write(methodRef[i]);
            if (castRef[i] != 0) {
                pro.write(0xc0); // checkcast: 프레임워크 인자 타입을 원래 타입으로 유지한다.
                pro.write(castRef[i] >> 8);
                pro.write(castRef[i]);
            }
            if (!call.desc.endsWith(")V")) {
                emitLocal(pro, 0x4b, 0x3a, local); // astore
            }
        }
        while (pro.size() % 4 != 0) {
            pro.write(0x00); // NOP 채움: switch 명령의 4바이트 정렬 유지
        }
        byte[] prologue = pro.toByteArray();
        // 4) 대상 메서드를 다시 쓴다.
        byte[] newMethod = rewriteMethod(mStart, prologue);
        if (newMethod == null) {
            return null;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(b.length + 256);
        DataOutputStream o = new DataOutputStream(out);
        o.write(b, 0, 8);
        o.writeShort(next);
        o.write(b, 10, cpEnd - 10);
        o.write(cpExtra.toByteArray());
        o.write(b, cpEnd, mStart - cpEnd);
        o.write(newMethod);
        o.write(b, mEnd, b.length - mEnd);
        return out.toByteArray();
    }

    /** aload/astore 지역변수 명령을 짧은 형식·일반 형식·wide 형식 중 맞는 것으로 쓴다. */
    private static void emitLocal(ByteArrayOutputStream o, int shortBase, int op, int local) {
        if (local <= 3) {
            o.write(shortBase + local);
        } else if (local <= 255) {
            o.write(op);
            o.write(local);
        } else {
            o.write(0xc4); // wide
            o.write(op);
            o.write(local >> 8);
            o.write(local);
        }
    }

    private void skipMembers() {
        int n = u2();
        for (int i = 0; i < n; i++) {
            p += 6;
            skipAttributes();
        }
    }

    private void skipAttributes() {
        int n = u2();
        for (int i = 0; i < n; i++) {
            p += 2;
            int len = u4();
            p += len;
        }
    }

    /** 메서드 하나를 다시 쓴다. Code 속성만 변환하고 나머지 속성은 그대로 복사한다. */
    private byte[] rewriteMethod(int start, byte[] prologue) throws IOException {
        p = start;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        DataOutputStream o = new DataOutputStream(out);
        o.write(b, p, 6);
        p += 6;
        int ac = u2();
        o.writeShort(ac);
        boolean done = false;
        for (int i = 0; i < ac; i++) {
            int nameIdx = u2();
            int len = u4();
            int aStart = p;
            if ("Code".equals(utf8[nameIdx]) && !done) {
                byte[] code = rewriteCode(aStart, len, prologue);
                if (code == null) {
                    return null;
                }
                o.writeShort(nameIdx);
                o.writeInt(code.length);
                o.write(code);
                done = true;
            } else {
                o.writeShort(nameIdx);
                o.writeInt(len);
                o.write(b, aStart, len);
            }
            p = aStart + len;
        }
        return done ? out.toByteArray() : null; // 추상·네이티브 메서드(Code 없음)는 변환 불가
    }

    /** Code 속성 본문을 다시 쓴다: 조각 삽입 + 절대 오프셋 보정. */
    private byte[] rewriteCode(int start, int len, byte[] prologue) throws IOException {
        int shift = prologue.length;
        p = start;
        int maxStack = u2();
        int maxLocals = u2();
        int codeLen = u4();
        if (codeLen < 1 || maxLocals < 2 || len < 12 || len > b.length - start
                || (long) codeLen + shift > 65535 || codeLen > len - 12) {
            return null; // 메서드 코드 길이 한도
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(len + shift + 64);
        DataOutputStream o = new DataOutputStream(out);
        o.writeShort(Math.max(maxStack, 2)); // 시작부 브리지는 수신 객체와 인자까지 최대 2칸을 쓴다.
        o.writeShort(maxLocals);
        o.writeInt(codeLen + shift);
        o.write(prologue);
        o.write(b, p, codeLen);
        p += codeLen;
        int ex = u2();
        o.writeShort(ex);
        for (int i = 0; i < ex; i++) {
            // 예외표의 시작·끝·핸들러는 절대 오프셋 → 삽입 길이만큼 이동
            o.writeShort(u2() + shift);
            o.writeShort(u2() + shift);
            o.writeShort(u2() + shift);
            o.writeShort(u2());
        }
        int ac = u2();
        o.writeShort(ac);
        for (int i = 0; i < ac; i++) {
            int nameIdx = u2();
            int alen = u4();
            int aStart = p;
            String an = utf8[nameIdx];
            byte[] body;
            if ("LineNumberTable".equals(an)) {
                body = shiftTable(aStart, 4, shift, false);
            } else if ("LocalVariableTable".equals(an) || "LocalVariableTypeTable".equals(an)) {
                body = shiftTable(aStart, 10, shift, true);
            } else if ("StackMapTable".equals(an)) {
                body = rewriteStackMap(aStart, shift);
            } else {
                // 타입 애노테이션 등 오프셋을 품은 미지원 속성 → 안전하게 변환 포기
                return null;
            }
            if (body == null) {
                return null;
            }
            o.writeShort(nameIdx);
            o.writeInt(body.length);
            o.write(body);
            p = aStart + alen;
        }
        return out.toByteArray();
    }

    /**
     * 시작 오프셋(start_pc)을 가진 표를 보정한다. 지역변수표에서 0부터 시작하는 항목(메서드 인자)은
     * 시작을 0으로 두고 길이를 늘려 삽입 구간에서도 유효 범위가 유지되게 한다.
     */
    private byte[] shiftTable(int start, int entrySize, int shift, boolean localVar) throws IOException {
        p = start;
        int n = u2();
        ByteArrayOutputStream out = new ByteArrayOutputStream(2 + n * entrySize);
        DataOutputStream o = new DataOutputStream(out);
        o.writeShort(n);
        for (int i = 0; i < n; i++) {
            int pc = u2();
            if (localVar) {
                int length = u2();
                if (pc == 0) {
                    o.writeShort(0);
                    o.writeShort(length + shift);
                } else {
                    o.writeShort(pc + shift);
                    o.writeShort(length);
                }
                o.write(b, p, 6); // name, descriptor, index
                p += 6;
            } else {
                o.writeShort(pc + shift);
                o.write(b, p, 2); // line_number
                p += 2;
            }
        }
        return out.toByteArray();
    }

    /** StackMapTable: 첫 프레임 offset_delta와 Uninitialized(new 명령 오프셋)만 보정한다. */
    private byte[] rewriteStackMap(int start, int shift) throws IOException {
        p = start;
        int n = u2();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        DataOutputStream o = new DataOutputStream(out);
        o.writeShort(n);
        for (int i = 0; i < n; i++) {
            int ft = u1();
            int add = i == 0 ? shift : 0; // 첫 프레임만 절대 위치 = offset_delta
            if (ft <= 63) {
                int d = ft + add;
                if (d <= 63) {
                    o.writeByte(d);
                } else {
                    o.writeByte(251); // same_frame_extended로 확장
                    o.writeShort(d);
                }
            } else if (ft <= 127) {
                int d = ft - 64 + add;
                if (d <= 63) {
                    o.writeByte(64 + d);
                } else {
                    o.writeByte(247); // same_locals_1_stack_item_extended로 확장
                    o.writeShort(d);
                }
                if (!copyVType(o, shift)) {
                    return null;
                }
            } else if (ft <= 246) {
                return null; // 예약된 프레임 형식
            } else if (ft == 247) {
                o.writeByte(ft);
                o.writeShort(u2() + add);
                if (!copyVType(o, shift)) {
                    return null;
                }
            } else if (ft <= 251) {
                o.writeByte(ft); // chop(248~250), same_frame_extended(251)
                o.writeShort(u2() + add);
            } else if (ft <= 254) {
                o.writeByte(ft); // append
                o.writeShort(u2() + add);
                for (int k = 0; k < ft - 251; k++) {
                    if (!copyVType(o, shift)) {
                        return null;
                    }
                }
            } else {
                o.writeByte(ft); // full_frame
                o.writeShort(u2() + add);
                int nl = u2();
                o.writeShort(nl);
                for (int k = 0; k < nl; k++) {
                    if (!copyVType(o, shift)) {
                        return null;
                    }
                }
                int ns = u2();
                o.writeShort(ns);
                for (int k = 0; k < ns; k++) {
                    if (!copyVType(o, shift)) {
                        return null;
                    }
                }
            }
        }
        return out.toByteArray();
    }

    /** verification_type_info 하나를 복사한다. Uninitialized(태그 8)의 오프셋은 보정한다. */
    private boolean copyVType(DataOutputStream o, int shift) throws IOException {
        int tag = u1();
        o.writeByte(tag);
        if (tag == 7) {
            o.writeShort(u2()); // Object: 상수 풀 인덱스(변경 없음)
        } else if (tag == 8) {
            o.writeShort(u2() + shift); // Uninitialized: new 명령의 절대 오프셋
        } else if (tag > 8) {
            return false; // 알 수 없는 태그
        }
        return true;
    }

}
