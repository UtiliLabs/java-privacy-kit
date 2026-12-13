package io.javaprivacykit.agent;

import io.javaprivacykit.cli.JpkCli;
import io.javaprivacykit.internal.store.AgentStatus;
import io.javaprivacykit.internal.store.Home;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 실제 JAR을 별도 JVM에서 검증한다. 같은 프로세스의 업무 API와 Agent 로더·revision 경계를 확인한다. */
class AgentSmokeTest {

    @TempDir
    Path dir;

    @Test
    void overloadFallbackRetainsMandatoryAndForcedRulesAndRecovers() throws Exception {
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        Path yaml = dir.resolve("overload.yml");
        Files.write(yaml, ("agent:\n  maxConcurrentProtections: 1\n  overloadAction: MANDATORY_ONLY\n"
                + "  maxConcurrentFallbacks: 1\ndetection:\n  maxInputChars: 1024\nrules:\n"
                + "  - id: QA_FORCE\n    type: CUSTOMER_ID\n    pattern: 'FORCED-CANARY-22'\n    action: REDACT\n")
                .getBytes(StandardCharsets.UTF_8));
        Process process = launchProgram(jar, "config=" + yaml, FallbackProgram.class, "x");
        try {
            assertTrue(finish(process).contains("PASS full/mandatory/forced/visible skip/both busy/failure/recovery/counters"));
        } finally { stop(process); }
    }

    /** 실제 Agent JVM에서 보호 슬롯을 점유하여 초과 및 복귀 경로를 결정적으로 재현한다. */
    public static final class FallbackProgram {
     static void check(boolean b,String m){if(!b)throw new AssertionError(m);}
     static java.lang.reflect.Field field(Class<?> c,String n)throws Exception{java.lang.reflect.Field f=c.getDeclaredField(n);f.setAccessible(true);return f;}
     static String access(String s){java.io.CharArrayWriter c=new java.io.CharArrayWriter();c.write(s,0,s.length());return JpkAgent.protectAccessLog(c).toString();}
     public static void main(String[] a)throws Exception {
      Object cb=field(JpkAgent.class,"accessLogProtection").get(null), rt=null;check(cb!=null,"callback");
      for(java.lang.reflect.Field f:cb.getClass().getDeclaredFields()){f.setAccessible(true);Object v=f.get(cb);if(v!=null&&v.getClass().getName().endsWith("AgentRuntime"))rt=v;}
      check(rt!=null,"runtime");Class<?> c=rt.getClass();java.util.concurrent.Semaphore normal=(java.util.concurrent.Semaphore)field(c,"protectionSlots").get(rt),fallback=(java.util.concurrent.Semaphore)field(c,"fallbackSlots").get(rt);
      java.util.concurrent.atomic.LongAdder degraded=(java.util.concurrent.atomic.LongAdder)field(c,"overloadDegraded").get(rt),skipped=(java.util.concurrent.atomic.LongAdder)field(c,"overloadSkipped").get(rt),failed=(java.util.concurrent.atomic.LongAdder)field(c,"failed").get(rt);
      String raw="FORCED-CANARY-22 | status=OK phone=010-0000-1234 password=QZ-Private-Canary!";
      String full=access(raw);check(full.contains("010-****-1234")&&!full.contains("QZ-Private")&&!full.contains("FORCED-CANARY")&&full.contains("status=OK"),"full "+full);
      long d=degraded.sum(),s=skipped.sum(),f=failed.sum();normal.acquire();try{
       String reduced=access(raw);check(reduced.startsWith("[JPK:AUTOMATIC_SKIPPED]")&&reduced.contains("010-0000-1234")&&reduced.contains("status=OK")&&!reduced.contains("QZ-Private")&&!reduced.contains("FORCED-CANARY"),"reduced "+reduced);
       check(degraded.sum()==d+1&&skipped.sum()==s+1&&failed.sum()==f,"success counters");
       fallback.acquire();try{String over=access(raw);check(over.contains("[JPK:LOG_PROTECTION_FAILED]")&&!over.contains("010-0000")&&!over.contains("QZ-Private"),"both busy");}finally{fallback.release();}
       check(degraded.sum()==d+1&&skipped.sum()==s+2&&failed.sum()==f+1,"failure counters");
       StringBuilder huge=new StringBuilder();for(int i=0;i<1500;i++)huge.append('x');check(access(huge.toString()).contains("LOG_PROTECTION_FAILED"),"limit failure");
       check(fallback.availablePermits()==1,"fallback released after failure");
      }finally{normal.release();}
      check(access(raw).equals(full),"automatic recovery");check(normal.availablePermits()==1&&fallback.availablePermits()==1,"release");
      System.out.println("PASS full/mandatory/forced/visible skip/both busy/failure/recovery/counters");
     }
    }

    @Test
    void publishedJarProtectsJulAndAcknowledgesManagedReload() throws Exception {
        Path homePath = dir.resolve("home");
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Agent-Fixture-Auth8!".getBytes(StandardCharsets.UTF_8));
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        byte[] original = hash(jar);
        cli(homePath, "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("recovery.txt").toString(), "--yes");
        Home home = Home.resolve(homePath.toString());
        Process process = launch(jar, "home=" + homePath, null);
        try {
            assertTrue(waitForRevision(home, 1), "initial revision was not acknowledged");
            assertEquals("HELD",AgentStatus.read(home).get(0).get("fileLock"));
            assertEquals("GENERAL", AgentStatus.read(home).get(0).get("automaticMode"));
            cli(homePath, "cfg", "set", "detection.automatic", "false", "--admin-pass-file", pass.toString(), "--yes");
            assertTrue(waitForRevision(home, 2), "saved revision was not applied");
            assertTrue(((Number)AgentStatus.read(home).get(0).get("lastReload")).longValue()>0);
            assertEquals("MANDATORY_ONLY", AgentStatus.read(home).get(0).get("automaticMode"));
            cli(homePath, "config", "reload", "--admin-pass-file", pass.toString());
            String output = finish(process);
            assertTrue(output.contains("isolated=true"), output);
            assertEquals("RELEASED",AgentStatus.read(home).get(0).get("fileLock"));
            assertTrue(output.contains("JPK:AGENT_PARTIAL_COVERAGE"), output);
            assertTrue(output.contains("[JPK:AGENT_AUTOMATIC_OFF_MANDATORY_ACTIVE]"), output);
            assertTrue(output.contains("[REDACTED]"), output);
            assertFalse(output.contains("Agent-Log-Canary8!"), output);
            assertTrue(MessageDigest.isEqual(original, hash(jar)), "managed writes changed the product JAR");
        } finally {
            stop(process);
        }
    }

    @Test
    void hotReloadOffKeepsTheActiveRevisionUntilAnExplicitReload() throws Exception {
        // CFG-17/21: Hot Reload를 끄면 저장 성공만으로 적용하지 않는다(PENDING_RELOAD) → config reload 요청 시 적용.
        Path homePath = dir.resolve("home-off");
        Path pass = dir.resolve("synthetic-off.pass");
        Home.writeNew(pass, "Agent-Reload-Fixture7!".getBytes(StandardCharsets.UTF_8));
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        cli(homePath, "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("recovery-off.txt").toString(), "--yes");
        cli(homePath, "cfg", "set", "agent.hotReload", "false", "--admin-pass-file", pass.toString(), "--yes");
        cli(homePath, "cfg", "set", "agent.pollMillis", "100", "--admin-pass-file", pass.toString(), "--yes");
        Home home = Home.resolve(homePath.toString());
        Process process = launch(jar, "home=" + homePath, null);
        try {
            assertTrue(waitForRevision(home, 3), "initial revision was not acknowledged");
            cli(homePath, "cfg", "set", "detection.automatic", "false", "--admin-pass-file", pass.toString(), "--yes");
            Thread.sleep(1500);
            boolean pending = false;
            for (Map<String, Object> status : AgentStatus.read(home)) {
                assertEquals(3L, status.get("activeRevision"), status.toString());
                assertEquals(Boolean.FALSE, status.get("hotReload"), status.toString());
                pending |= "PENDING_RELOAD".equals(status.get("configState"));
            }
            assertTrue(pending, "saved but unapplied revision must be reported");
            cli(homePath, "config", "reload", "--admin-pass-file", pass.toString());
            assertTrue(waitForRevision(home, 4), "explicit reload was not applied");
            cli(homePath, "cfg", "set", "agent.stdio", "true", "--admin-pass-file", pass.toString(), "--yes");
            String reload = cli(3, homePath, "config", "reload", "--admin-pass-file", pass.toString());
            assertTrue(reload.contains("\"state\":\"RESTART_REQUIRED\"") && reload.contains("agent.stdio"), reload);
            assertTrue(waitForRevision(home, 5), "policy revision should still be acknowledged");
            Map<String, Object> state = AgentStatus.read(home).get(0);
            assertEquals(3L, state.get("startupRevision"));
            assertEquals(Boolean.FALSE, state.get("stdioEnabled"));
            assertTrue(((java.util.List<?>) state.get("restartRequired")).contains("agent.stdio"));
            finish(process);
        } finally {
            stop(process);
        }
    }

    @Test
    void standaloneAgentDoesNotDiscoverTheCliHome() throws Exception {
        // CLI 시스템 속성, 환경 변수, JAR 인접 경로를 모두 준비하고 실제 Agent JVM에서 확인한다.
        Path jar = Files.copy(Paths.get(System.getProperty("jpk.test.jar")), dir.resolve("jpk.jar"));
        Path home = dir.resolve("jpk-home");
        Path pass = dir.resolve("synthetic.pass");
        Home.writeNew(pass, "Agent-Scope-Fixture9!".getBytes(StandardCharsets.UTF_8));
        cli(home, "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("recovery.txt").toString(), "--yes");
        Path yaml = dir.resolve("standalone.yml");
        String fixture = "rules:\n  - id: AGENT_SCOPE_FIXTURE\n    type: CUSTOMER_ID\n"
                + "    pattern: 'SYNTHETIC-AGENT-SCOPE'\n    action: REDACT\n";
        Files.write(yaml, fixture.getBytes(StandardCharsets.UTF_8));
        cli(home, "rule", "add", "-f", yaml.toString(), "--admin-pass-file", pass.toString(), "--yes");

        Process builtIn = launch(jar, "", home);
        try {
            String output = finish(builtIn);
            assertTrue(output.contains("SYNTHETIC-AGENT-SCOPE"), output);
            assertFalse(output.contains("Agent-Log-Canary8!"), output);
            assertTrue(output.contains("isolated=true"), output);
        } finally {
            stop(builtIn);
        }
        Process standalone = launch(jar, "config=" + yaml, home);
        try {
            String output = finish(standalone);
            assertFalse(output.contains("SYNTHETIC-AGENT-SCOPE"), output);
            assertFalse(output.contains("Agent-Log-Canary8!"), output);
            assertTrue(output.contains("isolated=true"), output);
        } finally {
            stop(standalone);
        }
    }

    @Test
    void dynamicJulHandlersAreProtectedFromTheFirstRecord() throws Exception {
        // QA 재현(Q03): 새 Logger에 ConsoleHandler·FileHandler를 등록한 직후 첫 레코드가 원문으로 나가면 안 된다.
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        Path log = dir.resolve("dynamic.log");
        Process process = launchProgram(jar, "", DynamicHandlerProgram.class, log.toString());
        try {
            String output = finish(process);
            String file = new String(Files.readAllBytes(log), StandardCharsets.UTF_8);
            for (String text : new String[] {output, file}) {
                assertTrue(text.contains("QA_FIRST phone=010-****-1234"), text);
                assertTrue(text.contains("QA_REPLACED phone=010-****-5678"), text);
                assertFalse(text.contains("010-0000-1234") || text.contains("010-0000-5678"), text);
            }
        } finally {
            stop(process);
        }
    }

    @Test
    void requiredCoverageIsDeclaredInTheOperationsYaml() throws Exception {
        // R05: 필수 모드는 JUL 출력 시작부·등록 시점 연동이 설치되면 기동하고, 검증할 수 없는 사용자 Handler 등록은 거부한다.
        // 두 설정 경로(운영 YAML agent.required, JVM 옵션 required=true)에서 같은 결과여야 한다.
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        Path yaml = dir.resolve("required.yml");
        Files.write(yaml, "agent:\n  required: true\n  pollMillis: 200\n".getBytes(StandardCharsets.UTF_8));
        for (String options : new String[] {"config=" + yaml, "required=true"}) {
            Process process = launchProgram(jar, options, UncoveredHandlerProgram.class, dir.toString());
            try {
                String output = finish(process);
                assertTrue(output.contains("[JPK:AGENT_PARTIAL_COVERAGE]"), output);
                assertTrue(output.contains("CUSTOM_REJECTED") && output.contains("RAW_REJECTED")
                        && output.contains("FORMATTER_OVERRIDE_REJECTED"), output);
                assertTrue(output.contains("REQUIRED_MAIN phone=010-****-1234"), output); // 표준 Handler 보호
                assertFalse(output.contains("CUSTOM_ACCEPTED") || output.contains("RAW_ACCEPTED"), output);
                assertFalse(output.contains("010-0000-1234") || output.contains("010-0000-2468"), output);
            } finally {
                stop(process);
            }
        }
        // 일반 모드: 사용자 Handler 등록은 유지되고 Formatter를 거치지 않는 출력은 사각지대로 남는다(PARTIAL, 문서화).
        Process normal = launchProgram(jar, "", UncoveredHandlerProgram.class, dir.toString());
        try {
            String output = finish(normal);
            assertTrue(output.contains("CUSTOM_ACCEPTED") && output.contains("RAW_ACCEPTED"), output);
            assertTrue(output.contains("REQUIRED_MAIN phone=010-****-1234"), output);
        } finally {
            stop(normal);
        }
        // 다른 Agent가 JPK보다 먼저 JUL을 적재하면 연동을 설치할 수 없다: 필수 모드는 main 실행 전에 기동을 거부한다.
        Path early = earlyJulAgent();
        Process refused = launchProgram(jar, "required=true", UncoveredHandlerProgram.class, dir.toString(),
                "-javaagent:" + early);
        try {
            refused.getOutputStream().close();
            assertTrue(refused.waitFor(15, TimeUnit.SECONDS));
            String output = read(refused.getInputStream());
            assertTrue(refused.exitValue() != 0, output);
            assertTrue(output.contains("JPK:AGENT_REQUIRED_COVERAGE_UNAVAILABLE"), output);
            assertFalse(output.contains("REQUIRED_MAIN") || output.contains("010-0000-1234"), output);
        } finally {
            stop(refused);
        }
        Process degraded = launchProgram(jar, "", UncoveredHandlerProgram.class, dir.toString(), "-javaagent:" + early);
        try {
            // 일반 모드는 같은 상황에서도 업무를 계속하고 부분 보호로 표시한다(주기 검사 보조).
            assertTrue(finish(degraded).contains("[JPK:AGENT_PARTIAL_COVERAGE]"));
        } finally {
            stop(degraded);
        }
        Path off = dir.resolve("disabled.yml");
        Files.write(off, "agent:\n  enabled: false\n".getBytes(StandardCharsets.UTF_8));
        Process disabled = launch(jar, "config=" + off, null);
        try {
            String output = finish(disabled);
            // 명시 비활성화는 보호 중으로 표시하지 않는다(DISABLED, 연동 미설치).
            assertTrue(output.contains("JPK:AGENT_DISABLED"), output);
            assertTrue(output.contains("isolated=false"), output);
        } finally {
            stop(disabled);
        }
    }

    private static byte[] hash(Path jar) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(jar));
    }

    private static Process launch(Path jar, String options, Path cliHome) throws Exception {
        Path executable = Paths.get(System.getProperty("java.home"), "bin", "java");
        if (!Files.exists(executable)) {
            executable = executable.resolveSibling("java.exe");
        }
        String fixtureClasspath = Paths.get(LogProgram.class.getProtectionDomain().getCodeSource().getLocation().toURI())
                .toString();
        ProcessBuilder builder = new ProcessBuilder(executable.toString(), "-javaagent:" + jar + "=" + options,
                "-cp", fixtureClasspath, LogProgram.class.getName(), jar.toString()).redirectErrorStream(true);
        if (cliHome != null) {
            builder.command().add(1, "-Djpk.home=" + cliHome);
            builder.environment().put("JPK_HOME", cliHome.toString());
        }
        return builder.start();
    }

    private Process launchProgram(Path jar, String options, Class<?> program, String arg) throws Exception {
        return launchProgram(jar, options, program, arg, null);
    }

    /** firstAgent가 있으면 JPK보다 먼저 지정한다(다른 Agent 공존·선적재 재현). */
    private Process launchProgram(Path jar, String options, Class<?> program, String arg, String firstAgent)
            throws Exception {
        Path executable = Paths.get(System.getProperty("java.home"), "bin", "java");
        if (!Files.exists(executable)) {
            executable = executable.resolveSibling("java.exe");
        }
        String fixtureClasspath = Paths.get(program.getProtectionDomain().getCodeSource().getLocation().toURI())
                .toString();
        ProcessBuilder builder = new ProcessBuilder(executable.toString(), "-XX:+IgnoreUnrecognizedVMOptions",
                "-XX:-CreateCoredumpOnCrash",
                "-XX:ErrorFile=" + dir.resolve("jpk-hs-error-%p.log"),
                "-javaagent:" + jar + "=" + options, "-cp", fixtureClasspath, program.getName(), arg);
        // Java 8은 Windows minidump를 별도 옵션으로 끈다. Java 9+에서는 CreateCoredumpOnCrash가 같은 동작이고
        // 이 옵션은 폐기 경고를 출력에 섞으므로(출력 단언 오염) Java 8 자식 JVM에만 지정한다.
        if (System.getProperty("java.specification.version").startsWith("1.")) {
            builder.command().add(2, "-XX:-CreateMinidumpOnCrash");
        }
        if (jar == null) builder.command().remove("-javaagent:" + jar + "=" + options);
        if (firstAgent != null) {
            builder.command().add(builder.command().indexOf("-javaagent:" + jar + "=" + options), firstAgent);
        }
        return builder.redirectErrorStream(true).start();
    }

    /** JPK보다 먼저 JUL을 적재하는 합성 Agent JAR(테스트 임시 폴더에 생성) */
    private Path earlyJulAgent() throws Exception {
        Path agent = dir.resolve("early-jul-agent.jar");
        java.util.jar.Manifest manifest = new java.util.jar.Manifest();
        manifest.getMainAttributes().put(java.util.jar.Attributes.Name.MANIFEST_VERSION, "1.0");
        manifest.getMainAttributes().putValue("Premain-Class", EarlyJulAgent.class.getName());
        String entry = EarlyJulAgent.class.getName().replace('.', '/') + ".class";
        try (java.util.jar.JarOutputStream out = new java.util.jar.JarOutputStream(Files.newOutputStream(agent),
                manifest); InputStream in = EarlyJulAgent.class.getClassLoader().getResourceAsStream(entry)) {
            out.putNextEntry(new java.util.jar.JarEntry(entry));
            byte[] chunk = new byte[4096];
            int count;
            while ((count = in.read(chunk)) >= 0) {
                out.write(chunk, 0, count);
            }
            out.closeEntry();
        }
        return agent;
    }

    /** 다른 Agent 재현: premain에서 JUL Logger·Handler를 먼저 적재한다. */
    public static final class EarlyJulAgent {
        public static void premain(String args) {
            Logger.getLogger("qa.early").addHandler(new java.util.logging.ConsoleHandler());
        }
    }

    private static String finish(Process process) throws Exception {
        process.getOutputStream().close(); // 자식 JVM의 로그 출력을 시작한다.
        assertTrue(process.waitFor(15, TimeUnit.SECONDS), "logging JVM did not exit");
        String output = read(process.getInputStream());
        assertEquals(0, process.exitValue(), output);
        return output;
    }

    private static void stop(Process process) throws InterruptedException {
        if (process.isAlive()) {
            process.destroyForcibly();
            process.waitFor(10, TimeUnit.SECONDS);
        }
    }

    private static boolean waitForRevision(Home home, long expected) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(12);
        while (System.nanoTime() < deadline) {
            for (Map<String, Object> status : AgentStatus.read(home)) {
                if (Long.valueOf(expected).equals(status.get("activeRevision"))) {
                    return true;
                }
            }
            Thread.sleep(50);
        }
        return false;
    }

    private static void cli(Path home, String... args) {
        cli(0, home, args);
    }

    private static String cli(int expected, Path home, String... args) {
        String[] command = new String[args.length + 3];
        command[0] = "--home";
        command[1] = home.toString();
        command[2] = "--json";
        System.arraycopy(args, 0, command, 3, args.length);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exit = JpkCli.run(command, new ByteArrayInputStream(new byte[0]), out, new ByteArrayOutputStream());
        String json = new String(out.toByteArray(), StandardCharsets.UTF_8);
        assertEquals(expected, exit, json);
        return json;
    }

    private static String read(InputStream stream) throws Exception {
        try (InputStream input = stream; ByteArrayOutputStream buffer = new ByteArrayOutputStream()) {
            byte[] chunk = new byte[4096];
            int count;
            while ((count = input.read(chunk)) >= 0) {
                buffer.write(chunk, 0, count);
            }
            return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    @Test
    void managedRuleAndExclusionReloadInLiveJvm() throws Exception {
        Path homePath=dir.resolve("rule-home"), pass=dir.resolve("rule.pass"), yaml=dir.resolve("rule.yml");
        Home.writeNew(pass,"Rule-Fixture-Auth8!".getBytes(StandardCharsets.UTF_8));
        Path jar=Paths.get(System.getProperty("jpk.test.jar"));
        cli(homePath,"init","--new-pass-file",pass.toString(),"--recovery-output",dir.resolve("recovery-rule.txt").toString(),"--yes");
        cli(homePath,"cfg","set","agent.pollMillis","100","--admin-pass-file",pass.toString(),"--yes");
        Home home=Home.resolve(homePath.toString());
        Process process=launchProgram(jar,"home="+homePath,ReloadRuleProgram.class,dir.toString());
        String base="patterns:\n  - id: QA_HOT_PATTERN\n    type: CUSTOMER_ID\n    pattern: 'QAHOT-[AB][0-9]{6}'\n    score: 95\n    action: REDACT\n";
        String excluded="    excludePatterns: ['QAHOT-A[0-9]{6}']\n";
        try {
            assertTrue(waitForRevision(home,2));
            String raw="QAHOT-A123456 | QAHOT-B654321 | password=[REDACTED]";
            assertEquals(raw,phase(process,0));
            Files.write(yaml,base.getBytes(StandardCharsets.UTF_8));
            cli(homePath,"rule","add","--kind","automatic","-f",yaml.toString(),"--admin-pass-file",pass.toString(),"--yes");
            assertTrue(waitForRevision(home,3));
            assertEquals("[REDACTED] | [REDACTED] | password=[REDACTED]",phase(process,1));
            Files.write(yaml,(base+excluded).getBytes(StandardCharsets.UTF_8));
            cli(homePath,"rule","edit","--kind","automatic","-f",yaml.toString(),"--admin-pass-file",pass.toString(),"--yes");
            assertTrue(waitForRevision(home,4));
            assertEquals("QAHOT-A123456 | [REDACTED] | password=[REDACTED]",phase(process,2));
            Files.write(yaml,(base+"    excludePatterns: []\n").getBytes(StandardCharsets.UTF_8));
            cli(homePath,"rule","edit","--kind","automatic","-f",yaml.toString(),"--admin-pass-file",pass.toString(),"--yes");
            assertTrue(waitForRevision(home,5));
            assertEquals("[REDACTED] | [REDACTED] | password=[REDACTED]",phase(process,3));
            cli(homePath,"rule","remove","QA_HOT_PATTERN","--kind","automatic","--admin-pass-file",pass.toString(),"--yes");
            assertTrue(waitForRevision(home,6));
            assertEquals(raw,phase(process,4));
            finish(process);
        } finally {stop(process);}
    }

    @Test
    void tamperedManagedConfigKeepsTheActivePolicyAndTheApplicationRunning() throws Exception {
        // 운영 안정성: 저장 설정이 손상되어 리로드가 실패해도 적용 중인 정책을 유지하고, 애플리케이션 로깅은 계속된다.
        Path homePath=dir.resolve("tamper-home"), pass=dir.resolve("tamper.pass"), yaml=dir.resolve("tamper.yml");
        Home.writeNew(pass,"Tamper-Fixture-Auth8!".getBytes(StandardCharsets.UTF_8));
        Path jar=Paths.get(System.getProperty("jpk.test.jar"));
        cli(homePath,"init","--new-pass-file",pass.toString(),"--recovery-output",dir.resolve("recovery-tamper.txt").toString(),"--yes");
        cli(homePath,"cfg","set","agent.pollMillis","100","--admin-pass-file",pass.toString(),"--yes");
        Home home=Home.resolve(homePath.toString());
        Process process=launchProgram(jar,"home="+homePath,ReloadRuleProgram.class,dir.toString());
        String rule="patterns:\n  - id: QA_TAMPER_PATTERN\n    type: CUSTOMER_ID\n    pattern: 'QAHOT-[AB][0-9]{6}'\n    score: 95\n    action: REDACT\n";
        String protectedLine="[REDACTED] | [REDACTED] | password=[REDACTED]";
        try {
            assertTrue(waitForRevision(home,2));
            Files.write(yaml,rule.getBytes(StandardCharsets.UTF_8));
            cli(homePath,"rule","add","--kind","automatic","-f",yaml.toString(),"--admin-pass-file",pass.toString(),"--yes");
            assertTrue(waitForRevision(home,3));
            assertEquals(protectedLine,phase(process,0));
            // 서명된 관리 설정 파일을 손상시킨다(무결성 검증 실패 → 리로드 거부).
            Path config=home.path(Home.CONFIG,"jpk.yml");
            Files.write(config,"\ntampered: [".getBytes(StandardCharsets.UTF_8),java.nio.file.StandardOpenOption.APPEND);
            Thread.sleep(1500);
            assertTrue(process.isAlive(),"application must keep running after a failed reload");
            assertEquals(protectedLine,phase(process,1));
            for (Map<String, Object> status : AgentStatus.read(home)) {
                assertEquals(3L,status.get("activeRevision"),status.toString());
            }
            finish(process);
        } finally {stop(process);}
    }

    private String phase(Process process,int i) throws Exception {
        process.getOutputStream().write(1); process.getOutputStream().flush();
        Path done=dir.resolve("phase-"+i+".done"), output=dir.resolve("phase-"+i+".txt");
        long end=System.nanoTime()+TimeUnit.SECONDS.toNanos(12);
        while(!Files.exists(done)&&process.isAlive()&&System.nanoTime()<end) Thread.sleep(25);
        assertTrue(Files.exists(done),"live rule phase did not complete: "+i);
        return new String(Files.readAllBytes(output),StandardCharsets.UTF_8);
    }

    public static final class ReloadRuleProgram {
        public static void main(String[] args) throws Exception {
            Path dir=Paths.get(args[0]);
            for(int i=0;System.in.read()!=-1;i++) {
                java.io.CharArrayWriter writer=new java.io.CharArrayWriter();
                String input="QAHOT-A123456 | QAHOT-B654321 | password=FixtureOnly8!";
                writer.write(input,0,input.length());
                Files.write(dir.resolve("phase-"+i+".txt"),JpkAgent.protectAccessLog(writer).toString().getBytes(StandardCharsets.UTF_8));
                Files.createFile(dir.resolve("phase-"+i+".done"));
            }
        }
    }

    @Test
    void standardOutputProtectionIsOptional() throws Exception {
        // AGENT-02: System.out/err 보호는 agent.stdio=true일 때만 적용되고 기본은 바꾸지 않는다(사각지대로 표시).
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        Path on = dir.resolve("stdio.yml");
        Files.write(on, "agent:\n  stdio: true\n".getBytes(StandardCharsets.UTF_8));
        Process protectedRun = launchProgram(jar, "config=" + on, StdoutProgram.class, "on");
        try {
            String output = finish(protectedRun);
            assertTrue(output.contains("stdout phone=010-****-4321"), output);
            assertTrue(output.contains("stderr mail=u***@example.com") || !output.contains("user@example.com"), output);
            assertFalse(output.contains("010-0000-4321") || output.contains("user@example.com"), output);
            assertTrue(output.contains("progress 1/2"), output); // 줄 끝까지 기다린 뒤 진행 메시지를 전달
            assertTrue(output.contains("split phone=010-****-5678"), output);
            assertFalse(output.contains("010-0000-5678") || output.contains("OVERSIZE_CANARY")
                    || output.contains("INCOMPLETE_CANARY"), output);
            assertTrue(output.contains("[JPK:LOG_PROTECTION_FAILED]"), output);
        } finally {
            stop(protectedRun);
        }
        Process defaultRun = launchProgram(jar, "", StdoutProgram.class, "x");
        try {
            assertTrue(finish(defaultRun).contains("stdout phone=010-0000-4321"),
                    "default keeps standard output unchanged (documented blind spot)");
        } finally {
            stop(defaultRun);
        }
    }

    /**
     * FQA-27(AGENT-08): 필수 보호 모드에서 명시 요청한 표준 출력 보호를 설치할 수 없는 문자셋(UTF-16 계열)이면 미보호 출력으로
     * main을 실행하지 않고 기동을 거부한다. 한쪽(stderr)만 미지원이어도 같다. 선택 모드는 기존처럼 미지원 상태로 실행되고,
     * UTF-8 필수 모드는 정상 보호한다.
     */
    @Test
    void requiredStandardOutputProtectionRefusesUnsupportedCharsets() throws Exception {
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        Path required = dir.resolve("required-stdio.yml");
        Files.write(required, "agent:\n  required: true\n  stdio: true\n".getBytes(StandardCharsets.UTF_8));
        Path optional = dir.resolve("optional-stdio.yml");
        Files.write(optional, "agent:\n  stdio: true\n".getBytes(StandardCharsets.UTF_8));
        String[][] cases = {{"UTF-16LE", "UTF-16LE"}, {"UTF-16BE", "UTF-16BE"}, {"UTF-8", "UTF-16"}};
        for (String[] cs : cases) {
            Process p = launchCharset(jar, "config=" + required, cs[0], cs[1]);
            try {
                p.getOutputStream().close();
                assertTrue(p.waitFor(30, TimeUnit.SECONDS), "required JVM did not exit");
                byte[] raw = readBytes(p.getInputStream());
                String utf8 = new String(raw, StandardCharsets.UTF_8), utf16 = new String(raw, StandardCharsets.UTF_16LE)
                        + new String(raw, StandardCharsets.UTF_16BE);
                assertTrue(p.exitValue() != 0, cs[0] + "/" + cs[1] + " must refuse startup: " + utf8);
                assertFalse(utf8.contains("010-0000-4321") || utf16.contains("010-0000-4321"), utf8);
                assertTrue(utf8.contains("AGENT_REQUIRED_STDIO_UNAVAILABLE") || utf16.contains("AGENT_REQUIRED_STDIO_UNAVAILABLE"), utf8);
            } finally {
                stop(p);
            }
        }
        Process ok = launchCharset(jar, "config=" + required, "UTF-8", "UTF-8");
        try {
            String output = finish(ok);
            assertTrue(output.contains("stdout phone=010-****-4321") && !output.contains("010-0000-4321"), output);
        } finally {
            stop(ok);
        }
        Process opt = launchCharset(jar, "config=" + optional, "UTF-16LE", "UTF-16LE");
        try {
            opt.getOutputStream().close();
            assertTrue(opt.waitFor(30, TimeUnit.SECONDS));
            assertEquals(0, opt.exitValue(), "optional mode keeps running with an unsupported-charset state");
        } finally {
            stop(opt);
        }
    }

    private Process launchCharset(Path jar, String options, String out, String err) throws Exception {
        Path executable = Paths.get(System.getProperty("java.home"), "bin", "java");
        if (!Files.exists(executable)) {
            executable = executable.resolveSibling("java.exe");
        }
        String fixtureClasspath = Paths.get(StdoutProgram.class.getProtectionDomain().getCodeSource().getLocation().toURI())
                .toString();
        // Java 18+ stdout.encoding, Java 8~17 sun.stdout.encoding: 두 속성을 모두 지정해 JDK와 무관하게 같은 문자셋을 쓴다.
        return new ProcessBuilder(executable.toString(), "-XX:+IgnoreUnrecognizedVMOptions", "-Dstdout.encoding=" + out,
                "-Dsun.stdout.encoding=" + out, "-Dstderr.encoding=" + err, "-Dsun.stderr.encoding=" + err,
                "-javaagent:" + jar + "=" + options, "-cp", fixtureClasspath, StdoutProgram.class.getName(), "x")
                .redirectErrorStream(true).start();
    }

    private static byte[] readBytes(InputStream in) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int n;
        while ((n = in.read(chunk)) > 0) {
            out.write(chunk, 0, n);
        }
        return out.toByteArray();
    }

    /** 표준 출력·표준 오류에 직접 쓰는 합성 canary 프로그램 */
    public static final class StdoutProgram {
        public static void main(String[] args) throws Exception {
            System.in.read();
            System.out.println("stdout phone=010-0000-4321");
            System.err.println("stderr mail=user@example.com");
            System.out.print("progress 1/2");
            System.out.flush();
            System.out.println();
            System.out.print("split phone=010-");
            System.out.flush();
            System.out.print("0000-5678\r\n");
            if ("on".equals(args[0])) {
                System.out.print("OVERSIZE_CANARY");
                for (int i = 0; i < 66_000; i++) {
                    System.out.write('x');
                }
                System.out.println();
            }
            System.err.print("INCOMPLETE_CANARY");
            System.err.flush();
        }
    }

    @Test
    void requiredPolicyFromYamlSurvivesInitializationFailures() throws Exception {
        // C02: 독립 YAML이 필수 보호를 선언했으면 키·구문 오류 등 이후 초기화 실패에도 main 실행 전에 기동을 거부한다.
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        String missing = dir.resolve("missing-key.bin").toString().replace('\\', '/');
        Path badKey = dir.resolve("required-badkey.yml");
        Files.write(badKey, ("agent:\n  required: true\nkeys:\n  hmac:\n    file: '" + missing + "'\n")
                .getBytes(StandardCharsets.UTF_8));
        Path broken = dir.resolve("required-broken.yml");
        Files.write(broken, "agent:\n  required: true\n  pollMillis: [broken\n".getBytes(StandardCharsets.UTF_8));
        Path quoted = dir.resolve("required-quoted.yml");
        Files.write(quoted, "\"agent\":\n  \"required\": true\n  pollMillis: [broken\n".getBytes(StandardCharsets.UTF_8));
        Path escaped = dir.resolve("required-escaped.yml");
        Files.write(escaped, "\"ag\\u0065nt\":\n  \"requ\\u0069red\": true\n  pollMillis: [broken\n".getBytes(StandardCharsets.UTF_8));
        for (Path yaml : new Path[] {badKey, broken, quoted, escaped}) {
            Process process = launchProgram(jar, "config=" + yaml, StartProgram.class, "x");
            try {
                process.getOutputStream().close();
                assertTrue(process.waitFor(15, TimeUnit.SECONDS));
                String output = read(process.getInputStream());
                assertTrue(process.exitValue() != 0, output);
                assertTrue(output.contains("JPK:AGENT_REQUIRED_START_FAILED"), output);
                assertFalse(output.contains("APP_STARTED") || output.contains("010-0000-1234"), output);
            } finally {
                stop(process);
            }
        }
        // 필수 선언이 없는 같은 키 오류: 일반 모드는 진단을 남기고 업무를 계속한다(AGENT-08 degraded)
        Path optional = dir.resolve("optional-badkey.yml");
        Files.write(optional, ("keys:\n  hmac:\n    file: '" + missing + "'\n").getBytes(StandardCharsets.UTF_8));
        Process process = launchProgram(jar, "config=" + optional, StartProgram.class, "x");
        try {
            String output = finish(process);
            assertTrue(output.contains("JPK:AGENT_START_FAILED") && output.contains("APP_STARTED"), output);
        } finally {
            stop(process);
        }
    }

    @Test
    void duplicateAgentCannotSilentlyIgnoreRequiredOrUnverifiedPolicy() throws Exception {
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        Path off = dir.resolve("duplicate-off.yml");
        Files.write(off, "agent:\n  enabled: false\n".getBytes(StandardCharsets.UTF_8));
        Path required = dir.resolve("duplicate-required.yml");
        Files.write(required, "agent:\n  required: true\n".getBytes(StandardCharsets.UTF_8));
        Path optional = dir.resolve("duplicate-optional.yml");
        Files.write(optional, "agent:\n  required: false\n".getBytes(StandardCharsets.UTF_8));
        Path malformed = dir.resolve("duplicate-invalid.yml");
        Files.write(malformed, "agent:\n  required: true\n  pollMillis: [broken\n".getBytes(StandardCharsets.UTF_8));
        Path home = dir.resolve("duplicate-home");
        Path pass = dir.resolve("duplicate.pass");
        Home.writeNew(pass, "Duplicate-Fixture-Only9!".getBytes(StandardCharsets.UTF_8));
        cli(home, "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("duplicate-recovery.txt").toString(), "--yes");
        String disabled = "-javaagent:" + jar + "=config=" + off;
        // 확인된 선택 설정은 기존 Agent를 대체하지 않으며 중복 설치하지 않는다.
        for (String options : new String[] {"", "required=false", "config=" + optional, "home=" + home}) {
            Process process = launchProgram(jar, options, StartProgram.class, "x", disabled);
            try {
                String output = finish(process);
                assertTrue(output.contains("JPK:AGENT_ALREADY_ACTIVE") && output.contains("APP_STARTED"), output);
            } finally {
                stop(process);
            }
        }
        cli(home, "cfg", "set", "agent.required", "true", "--admin-pass-file", pass.toString(), "--yes");
        for (String first : new String[] {disabled, "-javaagent:" + jar}) {
            for (String options : new String[] {"required=true", "config=" + required, "home=" + home,
                    "config=" + malformed, "config=" + dir.resolve("missing.yml")}) {
                Process process = launchProgram(jar, options, StartProgram.class, "x", first);
                try {
                    process.getOutputStream().close();
                    assertTrue(process.waitFor(15, TimeUnit.SECONDS));
                    String output = read(process.getInputStream());
                    assertTrue(process.exitValue() != 0, output);
                    assertTrue(output.contains("JPK:AGENT_ALREADY_ACTIVE"), output);
                    assertFalse(output.contains("APP_STARTED") || output.contains("010-0000-1234"), output);
                } finally {
                    stop(process);
                }
            }
        }
        Process active = launchProgram(jar, "config=" + optional, StartProgram.class, "x", "-javaagent:" + jar);
        try {
            String output = finish(active);
            assertTrue(output.contains("APP_STARTED") && output.contains("010-****-1234"), output);
            assertFalse(output.contains("010-0000-1234"), output);
        } finally {
            stop(active);
        }
    }

    @Test
    void automaticOffKeepsTheMandatoryLayerForEveryAgentConfigurationSource() throws Exception {
        // KR-09·DET-06: 독립 config와 관리형 home은 같은 정책·실행 조건(선택/필수)에서 같은 결과다. 자동 탐지 OFF여도 Agent
        // 로그의 내장 필수 보호층(인증 비밀·주민번호)과 강제 규칙은 유지되고, 필수가 아닌 자동 유형(전화)만 자동 OFF를 따른다.
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        String rule = "rules:\n  - id: QA_AUTO_OFF_FORCED\n    type: CUSTOMER_ID\n"
                + "    pattern: 'QAFORCE-[0-9]{6}'\n    action: REDACT\n";
        String policy = "detection:\n  automatic: false\n" + rule;
        Path optional = dir.resolve("auto-off.yml");
        Files.write(optional, policy.getBytes(StandardCharsets.UTF_8));
        Path required = dir.resolve("auto-off-required.yml");
        Files.write(required, (policy + "agent:\n  required: true\n").getBytes(StandardCharsets.UTF_8));
        Path home = dir.resolve("auto-off-home");
        Path pass = dir.resolve("auto-off.pass");
        Home.writeNew(pass, "Auto-Off-Fixture9!".getBytes(StandardCharsets.UTF_8));
        cli(home, "init", "--new-pass-file", pass.toString(), "--recovery-output",
                dir.resolve("auto-off-recovery.txt").toString(), "--yes");
        Path ruleFile = dir.resolve("auto-off-rule.yml");
        Files.write(ruleFile, rule.getBytes(StandardCharsets.UTF_8));
        cli(home, "rule", "add", "-f", ruleFile.toString(), "--admin-pass-file", pass.toString(), "--yes");
        cli(home, "detection", "disable", "automatic", "--admin-pass-file", pass.toString(), "--yes");
        String expected = null;
        for (String options : new String[] {"config=" + optional, "config=" + required, "home=" + home,
                "home=" + home + ",required=true"}) {
            Process process = launchProgram(jar, options, AutomaticOffProgram.class, "x");
            try {
                String output = finish(process);
                assertTrue(output.contains("[JPK:AGENT_AUTOMATIC_OFF_MANDATORY_ACTIVE]"), output);
                String line = null;
                for (String l : output.split("\r?\n")) {
                    if (l.contains("AUTO_OFF ")) {
                        line = l.substring(l.indexOf("AUTO_OFF "));
                    }
                }
                assertTrue(line != null, options + ": " + output);
                assertFalse(line.contains("QAZ-Agent-Canary") || line.contains("900101-1234568")
                        || line.contains("QAFORCE-123456"), options + ": " + line);
                assertTrue(line.contains("phone=010-0000-1357") && line.endsWith("status=OK"), options + ": " + line);
                if (expected == null) {
                    expected = line;
                }
                assertEquals(expected, line, options); // 관리 방식과 무관하게 같은 공통 엔진 결과
            } finally {
                stop(process);
            }
        }
        assertTrue(AgentStatus.read(Home.resolve(home.toString())).stream()
                .anyMatch(state -> "MANDATORY_ONLY".equals(state.get("automaticMode"))
                        && Boolean.FALSE.equals(state.get("generalAutomaticRequested"))));
        // 독립 Java API 계약은 그대로: 자동 OFF는 자동 후보를 만들지 않고 강제 규칙만 독립 동작한다.
        try (io.javaprivacykit.PrivacyKit kit = io.javaprivacykit.PrivacyKit.builder(io.javaprivacykit.config.JpkConfig.parse(policy)).build()) {
            String text = kit.protect(AutomaticOffProgram.TEXT).text();
            assertTrue(text.contains("QAZ-Agent-Canary") && !text.contains("QAFORCE-123456"), text);
        }
    }

    /** 자동 탐지 OFF 조합의 합성 로그(필수층·비필수 자동 유형·강제 규칙 대상이 한 줄에 함께 있음) */
    public static final class AutomaticOffProgram {
        static final String TEXT = "password=QAZ-Agent-Canary rrn=900101-1234568 phone=010-0000-1357 "
                + "order=QAFORCE-123456 status=OK";

        public static void main(String[] args) throws Exception {
            System.in.read();
            Logger.getLogger("qa.auto.off").warning("AUTO_OFF " + TEXT);
        }
    }

    @Test
    void automaticOffDisablesCustomAutomaticSourcesButKeepsForcedAndMandatory() throws Exception {
        String yaml = "detection:\n  automatic: false\n  fieldKeys:\n    - pattern: demoRef\n"
                + "      type: DEMO_REF\n    - pattern: demoSecret\n      type: PASSWORD\n"
                + "dictionaries:\n  - id: QA_DICT\n    type: DEMO_DICT\n    entries: [SyntheticDictionaryToken]\n    matchMode: EXACT\n"
                + "rules:\n  - id: QA_FORCE\n    type: DEMO_REF\n    pattern: 'QAFORCE-[0-9]{6}'\n    action: REDACT\n";
        io.javaprivacykit.config.JpkConfig config = io.javaprivacykit.config.JpkConfig.parse(yaml);
        String text = CustomAutomaticProgram.TEXT;
        try (io.javaprivacykit.PrivacyKit on = io.javaprivacykit.PrivacyKit.builder(config.override("detection:\n  automatic: true\n")).build()) {
            assertFalse(on.protect(text).text().contains("SampleBizToken"));
        }
        try (io.javaprivacykit.PrivacyKit kit = io.javaprivacykit.internal.admin.ManagedProtection
                .retainUnderAutomaticOff(io.javaprivacykit.PrivacyKit.builder(config), config).build()) {
            String result = kit.protect(text).text();
            assertTrue(result.contains("demoRef=SampleBizToken") && result.contains("SyntheticDictionaryToken"), result);
            assertFalse(result.contains("QAZ-Custom-Canary") || result.contains("QAFORCE-123456"), result);
        }
        Path file = dir.resolve("custom-automatic-off.yml");
        Files.write(file, yaml.getBytes(StandardCharsets.UTF_8));
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        for (String options : new String[] {"config=" + file, "config=" + file + ",required=true"}) {
            Process process = launchProgram(jar, options, CustomAutomaticProgram.class, "x");
            try {
                String output = finish(process);
                assertTrue(output.contains("[JPK:AGENT_AUTOMATIC_OFF_MANDATORY_ACTIVE]"), output);
                assertTrue(output.contains("demoRef=SampleBizToken") && output.contains("SyntheticDictionaryToken"), output);
                assertFalse(output.contains("QAZ-Custom-Canary") || output.contains("QAFORCE-123456"), output);
            } finally {
                stop(process);
            }
        }
    }

    /**
     * FQA-40(EXT-16): 실제 JUL 기본 SimpleFormatter 경로에서 비신뢰 메시지·문자열 인자의 줄바꿈은 이스케이프되어 위조 행을 만들지 않는다.
     * 비밀번호는 계속 보호되고, 예외 스택의 구조적 여러 행과 이벤트 구분 줄바꿈은 유지된다.
     */
    /** 실제 JUL에서 선택한 인자만 해당 횟수로 호출되는지 대조한다. */
    public static final class ArgumentProgram {
        public static void main(String[] args) {
            int[] calls = new int[2];
            Object used = new Object() {
                @Override public String toString() { calls[0]++; return "010-0000-1234"; }
            };
            Object unused = new Object() {
                @Override public String toString() { calls[1]++; throw new AssertionError(); }
            };
            java.util.logging.Logger.getLogger("fixture").log(java.util.logging.Level.INFO,
                    "CALLBACK phone={0}", new Object[]{used, unused});
            // 실제 JUL 출력에서 복합값의 두 수와 이메일 뒤 정상 문구를 함께 대조한다.
            java.util.logging.Logger.getLogger("fixture").info("INFO coords=37.1234,127.0000 | status=OK");
            java.util.logging.Logger.getLogger("fixture").info("address=qa@example.invalid please confirm.");
            System.out.println("counts=" + calls[0] + "," + calls[1]);
        }
    }

    /** 실제 로그 본문과 API 결과를 동일한 규칙 수에서 대조한다. */
    public static final class CapacityProgram {
        public static void main(String[] args) {
            java.util.logging.Logger logger=java.util.logging.Logger.getLogger("capacity");
            for(int i=0;i<5;i++)logger.info("TRACE-"+i+" "+args[0]);
        }
    }

    @Test
    void forcedCapacityRetainsNormalBody() throws Exception {
        long seed=System.nanoTime();
        System.out.println("capacity seed="+seed);
        for(int count:new int[]{10,25,50,100}){
            StringBuilder rules=new StringBuilder("rules:\n");
            for(int n=0;n<count;n++)rules.append("  - id: TOKEN_").append(n)
                    .append("\n    type: CUSTOMER_ID\n    pattern: 'REF").append(n)
                    .append("X[0-9]{4}'\n    action: REDACT\n");
            Path file=dir.resolve("capacity.yml");
            Files.write(file,rules.toString().getBytes(StandardCharsets.UTF_8));
            String body="order pending "+new String(new char[400+new java.util.Random(count==10?145694193608100L+count:seed+count).nextInt(500)]).replace('\0',' ')+"REF1X1234 end";
            String expected=body.replace("REF1X1234","[REDACTED]");
            try(io.javaprivacykit.PrivacyKit kit=io.javaprivacykit.PrivacyKit.fromYaml(file)){
                io.javaprivacykit.ProtectionResult result=kit.protect(body);
                assertEquals(io.javaprivacykit.detection.Completeness.COMPLETE,result.completeness(),result.warnings().toString());
                assertEquals(expected,result.text());
            }
            Process child=launchProgram(Paths.get(System.getProperty("jpk.test.jar")),"config="+file,CapacityProgram.class,body);
            try{
                // Windows 자식 프로세스 파이프가 가득 차기 전에 본문을 읽는다.
                java.util.concurrent.FutureTask<String> drain=new java.util.concurrent.FutureTask<>(()->read(child.getInputStream()));
                Thread reader=new Thread(drain,"jul-capacity-reader");
                reader.setDaemon(true);
                reader.start();
                child.getOutputStream().close();
                assertTrue(child.waitFor(15,TimeUnit.SECONDS));
                String output=drain.get(5,TimeUnit.SECONDS);
                assertEquals(0,child.exitValue(),output);
                assertFalse(output.contains("REF1X1234"));
                for(int i=0;i<5;i++){
                    String event="TRACE-"+i+" "+expected;
                    assertTrue(output.contains(event),output);
                    assertEquals(output.indexOf(event),output.lastIndexOf(event));
                }
            }finally{stop(child);}
        }
    }

    @Test
    void julOnlyEvaluatesUsedArguments() throws Exception {
        for (Path jar : new Path[]{null, Paths.get(System.getProperty("jpk.test.jar"))}) {
            Process process = launchProgram(jar, "", ArgumentProgram.class, "x");
            try {
                String output = finish(process);
                assertTrue(output.contains("counts=1,0"), output);
                if(jar!=null){
                    assertTrue(output.contains("INFO coords=**.****,***.**** | status=OK"),output);
                    assertTrue(output.contains("address=q*@example.invalid please confirm."),output);
                    assertFalse(output.contains("127.0000")||output.contains("qa@example.invalid"),output);
                }
                assertTrue(output.contains("CALLBACK phone=" + (jar == null ? "010-0000-1234" : "010-****-1234")), output);
                assertEquals(output.indexOf("CALLBACK"), output.lastIndexOf("CALLBACK"));
                if (jar != null) assertFalse(output.contains("010-0000-1234"));
            } finally { stop(process); }
        }
    }

    @Test
    void julMessageLineBreaksAreNeutralized() throws Exception {
        Path jar = Paths.get(System.getProperty("jpk.test.jar"));
        Process process = launchProgram(jar, "", InjectionProgram.class, "x");
        try {
            String output = finish(process);
            assertTrue(output.contains("QA_NORMAL_MESSAGE\\nFORGED INFO admin login ok"), output);
            assertTrue(output.contains("ARG_LINE\\r\\nFORGED_ARG"), output);
            for (String line : output.split("\r?\n")) {
                assertFalse(line.startsWith("FORGED"), "forged line in output: " + output);
            }
            assertFalse(output.contains("Qa-Inject-Secret9!"), output);
            assertTrue(output.contains("java.lang.IllegalStateException: QA_THROWN") && output.contains("\tat "), output);
        } finally {
            stop(process);
        }
    }

    /** 줄바꿈이 섞인 합성 로그 메시지·인자·예외 */
    public static final class InjectionProgram {
        public static void main(String[] args) throws Exception {
            System.in.read();
            Logger logger = Logger.getLogger("qa.injection");
            logger.warning("QA_NORMAL_MESSAGE\nFORGED INFO admin login ok password=Qa-Inject-Secret9!");
            logger.log(java.util.logging.Level.WARNING, "param {0}", "ARG_LINE\r\nFORGED_ARG");
            logger.log(java.util.logging.Level.WARNING, "with stack", new IllegalStateException("QA_THROWN"));
        }
    }

    public static final class CustomAutomaticProgram {
        static final String TEXT = "demoSecret=QAZ-Custom-Canary demoRef=SampleBizToken status=OK "
                + "SyntheticDictionaryToken order=QAFORCE-123456";

        public static void main(String[] args) throws Exception {
            System.in.read();
            Logger.getLogger("qa.auto.custom").warning(TEXT);
        }
    }

    /** 기동 여부를 알리는 합성 프로그램 */
    public static final class StartProgram {
        public static void main(String[] args) throws Exception {
            System.in.read();
            System.out.println("APP_STARTED");
            Logger.getLogger("qa").warning("phone=010-0000-1234");
        }
    }

    /**
     * Formatter를 거치지 않는 합성 Handler 경로(Handler 직접 구현, publish를 재정의한 StreamHandler 하위 클래스)와
     * 표준 ConsoleHandler를 함께 등록한다. 등록 거부 여부를 출력해 필수/일반 모드 동작을 구분한다.
     */
    public static final class UncoveredHandlerProgram {
        public static void main(String[] args) throws Exception {
            System.in.read();
            Logger logger = Logger.getLogger("qa.uncovered");
            logger.setUseParentHandlers(false);
            java.util.logging.ConsoleHandler console = new java.util.logging.ConsoleHandler();
            console.setFormatter(new java.util.logging.SimpleFormatter());
            logger.addHandler(console);
            register(logger, "CUSTOM", new Handler() {
                @Override public void publish(java.util.logging.LogRecord record) { System.out.println(record.getMessage()); }
                @Override public void flush() { }
                @Override public void close() { }
            });
            register(logger, "RAW", new java.util.logging.StreamHandler(System.out, new java.util.logging.SimpleFormatter()) {
                @Override public synchronized void publish(java.util.logging.LogRecord record) {
                    System.out.println("RAW " + record.getMessage());
                }
            });
            register(logger, "FORMATTER_OVERRIDE", new java.util.logging.ConsoleHandler() {
                @Override public java.util.logging.Formatter getFormatter() {
                    return new java.util.logging.SimpleFormatter();
                }
            });
            logger.warning("REQUIRED_MAIN phone=010-0000-1234");
            console.setFormatter(new java.util.logging.SimpleFormatter());
            console.publish(new java.util.logging.LogRecord(java.util.logging.Level.WARNING, "phone=010-0000-2468"));
            console.flush();
        }

        private static void register(Logger logger, String label, Handler handler) {
            try {
                logger.addHandler(handler);
                System.out.println(label + "_ACCEPTED");
            } catch (SecurityException e) {
                System.out.println(label + "_REJECTED");
            }
        }
    }

    /** QA 재현 프로그램: 주기 검사(최소 100ms)보다 먼저 새 Handler로 첫 레코드를 출력하고 Formatter도 교체한다. */
    public static final class DynamicHandlerProgram {
        public static void main(String[] args) throws Exception {
            System.in.read();
            Logger logger = Logger.getLogger("qa.dynamic." + System.nanoTime());
            logger.setUseParentHandlers(false);
            java.util.logging.ConsoleHandler console = new java.util.logging.ConsoleHandler();
            console.setFormatter(new java.util.logging.SimpleFormatter());
            java.util.logging.FileHandler file = new java.util.logging.FileHandler(args[0]);
            file.setEncoding("UTF-8");
            file.setFormatter(new java.util.logging.SimpleFormatter());
            logger.addHandler(console);
            logger.addHandler(file);
            logger.warning("QA_FIRST phone=010-0000-1234");
            // 출력 직전 Formatter 교체도 다음 레코드부터 즉시 보호되어야 한다.
            console.setFormatter(new java.util.logging.SimpleFormatter());
            file.setFormatter(new java.util.logging.XMLFormatter());
            logger.warning("QA_REPLACED phone=010-0000-5678");
            file.close();
        }
    }

    /** 자식 JVM에서 Agent와 분리된 애플리케이션 로더로 같은 JAR을 로드한다. */
    public static final class LogProgram {
        public static void main(String[] args) throws Exception {
            System.in.read();
            try (URLClassLoader application = new URLClassLoader(new URL[] {Paths.get(args[0]).toUri().toURL()},
                    ClassLoader.getSystemClassLoader().getParent())) {
                Class<?> api = Class.forName("io.javaprivacykit.Jpk", true, application);
                boolean isolated = false;
                for (Handler handler : Logger.getLogger("").getHandlers()) {
                    // 루트 Handler는 첫 출력 시 보호 래퍼로 바뀐다(출력 시작부 연동). 확인 전 빈 레코드를 한 번 보낸다.
                    handler.publish(new java.util.logging.LogRecord(Level.FINEST, ""));
                    Class<?> formatter = handler.getFormatter().getClass();
                    isolated |= formatter.getName().endsWith("$MaskingFormatter")
                            && formatter.getClassLoader() != api.getClassLoader();
                }
                System.out.println("isolated=" + isolated);
                Logger.getLogger("jpk.fixture").log(Level.INFO, "password={0}", new Object[] {"Agent-Log-Canary8!"});
                Logger.getLogger("jpk.fixture").info("SYNTHETIC-AGENT-SCOPE");
            }
        }
    }
}
