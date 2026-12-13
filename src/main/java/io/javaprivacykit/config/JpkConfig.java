package io.javaprivacykit.config;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.DetectionPattern;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.config.ConfigSchema;
import io.javaprivacykit.internal.config.ConfigTree;
import io.javaprivacykit.internal.config.KitSettings;
import io.javaprivacykit.internal.config.Profiles;
import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.internal.store.Home;
import io.javaprivacykit.metadata.Version;
import io.javaprivacykit.policy.DetectionMode;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.protection.ProtectOptions;

import java.io.IOException;
import java.io.InputStream;
import java.io.ByteArrayOutputStream;
import java.io.Reader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 불변 설정 스냅샷(jpk.yml, CFG-01~07, UX-01/05/06, RX-06). YAML을 한 번 읽어 검증·병합한 결과이며, 같은 스냅샷으로 여러
 * 보호 엔진을 만들 수 있다(호출마다 다시 읽지 않음): {@code PrivacyKit.builder().config(cfg).build()} 또는
 * {@code PrivacyKit.builder(cfg)}. 설정은 보호 엔진(공개 퍼사드)을 참조하지 않는 하위 계층이며, 엔진 빌더가 설정을 가져가 적용한다(M90). 독립형 Java API 설정이므로 관리자 인증이 필요 없고 영구 설정을
 * 바꾸지 않는다(CFG-104). 필수 보호층은 어떤 설정으로도 약화되지 않는다(KR-09).
 *
 * <p>여러 YAML은 앞에서 뒤 순서로 병합한다(뒤가 우선). mapping은 키별 병합, {@code patterns}·{@code rules}·
 * {@code keys.decryption}은 {@code id}별 병합({@code remove: true}로 삭제), 그 밖의 목록은 교체, 값 {@code null}은 기본값 복원.
 * 키 파일의 상대 경로는 그 키를 지정한 설정 파일의 디렉터리 기준이다.</p>
 */
public final class JpkConfig {

    /** ID로 관리하는 업무 설정 영역. 각 항목은 YAML과 동일한 필드 및 스키마를 사용한다. */
    public enum Section {
        /** 업무 사전 */
        DICTIONARIES("dictionaries"),
        /** 고정폭 레이아웃 */
        LAYOUTS("layouts"),
        /** 사용자 프로파일 */
        PROFILES("profiles");

        private final String key;

        Section(String key) {
            this.key = key;
        }
    }

    /**
     * 설정값의 수명주기가 독립적인 실행 영역(CFG-13/16). 선택은 저장소 접근이나 변경을 발생시키지 않는다.
     * 내장 기본 YAML은 정확히 두 개다: 독립 API는 {@code api-default.yml}, CLI와 Agent는 같은 {@code cli-default.yml}
     * 원본을 쓰되 실행 스냅샷·수명주기는 서로 독립이다(CFG-01/19).
     */
    public enum Scope {
        /** 개발자 YAML 및 독립형 Java API({@code api-default.yml}). */
        JAVA_API,
        /** 관리형 CLI 초기값({@code cli-default.yml}). 영구 운영값은 서명 저장소에서만 가져온다. */
        CLI,
        /** Java Agent({@code cli-default.yml}, CLI와 같은 원본·독립 스냅샷). 관리형 홈은 home=으로 명시할 때만 사용한다. */
        AGENT
    }

    /** 독립 Java API 내장 기본 YAML 리소스 이름 */
    static final String API_RESOURCE = "api-default.yml";
    /** CLI·Agent 공통 운영 내장 기본 YAML 리소스 이름 */
    static final String OPERATIONS_RESOURCE = "cli-default.yml";

    // 한 영역의 불변 기본 트리를 로딩할 때 다른 영역의 기본 리소스는 읽지 않는다(영역별 지연 로딩).
    // 리소스 누락·손상은 클래스 초기화 오류가 아니라 매 호출 같은 INVALID_CONFIG 제품 예외로 알린다(임의 기본값 대체 없음, CFG-18).
    private static final io.javaprivacykit.internal.resource.LoadOnce<String> API_YAML = new io.javaprivacykit.internal.resource.LoadOnce<String>(
            () -> defaultResource(API_RESOURCE), ErrorCode.INVALID_CONFIG);
    private static final io.javaprivacykit.internal.resource.LoadOnce<JpkConfig> API_DEFAULT = new io.javaprivacykit.internal.resource.LoadOnce<JpkConfig>(
            () -> new JpkConfig(defaultTree(API_YAML.get(), API_RESOURCE, false), Scope.JAVA_API, Collections.<String, String>emptyMap(), null), ErrorCode.INVALID_CONFIG);
    // CLI와 Agent는 같은 원본을 읽지만 서로 다른 불변 사본을 가진다(가변 상태 공유 없음).
    private static final io.javaprivacykit.internal.resource.LoadOnce<String> OPERATIONS_YAML = new io.javaprivacykit.internal.resource.LoadOnce<String>(
            () -> defaultResource(OPERATIONS_RESOURCE), ErrorCode.INVALID_CONFIG);
    private static final io.javaprivacykit.internal.resource.LoadOnce<Map<String, Object>> OPERATIONS_TREE = new io.javaprivacykit.internal.resource.LoadOnce<Map<String, Object>>(
            () -> defaultTree(OPERATIONS_YAML.get(), OPERATIONS_RESOURCE, true), ErrorCode.INVALID_CONFIG);
    private static final io.javaprivacykit.internal.resource.LoadOnce<JpkConfig> CLI_DEFAULT = new io.javaprivacykit.internal.resource.LoadOnce<JpkConfig>(
            () -> new JpkConfig(ConfigTree.deepCopyMap(OPERATIONS_TREE.get()), Scope.CLI, Collections.<String, String>emptyMap(), null), ErrorCode.INVALID_CONFIG);
    private static final io.javaprivacykit.internal.resource.LoadOnce<JpkConfig> AGENT_DEFAULT = new io.javaprivacykit.internal.resource.LoadOnce<JpkConfig>(
            () -> new JpkConfig(ConfigTree.deepCopyMap(OPERATIONS_TREE.get()), Scope.AGENT, Collections.<String, String>emptyMap(), null), ErrorCode.INVALID_CONFIG);

    private final Map<String, Object> tree;
    /** 사용자가 지정한 층. 명시한 기본값과 ID 삭제 지시를 프로파일 변경·저장 후에도 보존한다. */
    private final Map<String, Object> declarations;
    private final Scope scope;
    private final Map<String, String> origins;
    /** 키를 지정하지 않은 층(문자열 override 등)이 사용할 기본 상대 경로 기준(마지막으로 keys를 지정한 파일의 디렉터리, 없으면 null) */
    private final Path baseDir;
    /**
     * 키 항목별 상대 경로 기준(CFG-08, M98). 키 항목(hmac, encryption, decryption:ID)을 실제로 선언한 YAML 파일의 디렉터리를
     * 기록한다. 공통 YAML과 앱 override가 서로 다른 디렉터리에 같은 파일 이름을 쓰더라도 각 항목은 자신을 선언한 파일 기준으로 해석한다.
     */
    private final Map<String, Path> keyBases;

    private JpkConfig(Map<String, Object> tree, Scope scope, Map<String, String> origins, Path baseDir) {
        this(tree, scope, origins, baseDir, Collections.<String, Object>emptyMap(), Collections.<String, Path>emptyMap());
    }

    private JpkConfig(Map<String, Object> tree, Scope scope, Map<String, String> origins, Path baseDir,
                      Map<String, Object> declarations, Map<String, Path> keyBases) {
        this.tree = tree;
        this.scope = scope;
        this.origins = Collections.unmodifiableMap(new LinkedHashMap<String, String>(origins));
        this.baseDir = baseDir;
        this.declarations = declarations;
        this.keyBases = Collections.unmodifiableMap(new LinkedHashMap<String, Path>(keyBases));
    }

    /**
     * 독립 Java API의 내장 기본 YAML 스냅샷을 돌려준다.
     *
     * @return 독립 Java API의 내장 기본 YAML 스냅샷
     */
    public static JpkConfig defaults() {
        return defaults(Scope.JAVA_API);
    }

    /**
     * 지정 영역의 내장 기본 설정을 읽는다. 운영 저장소나 환경 변수는 조회하지 않는다.
     *
     * @param scope 설정 영역(JAVA_API는 api-default.yml, CLI·AGENT는 cli-default.yml)
     * @return 불변 내장 기본 설정
     * @throws PrivacyKitException 내장 기본 YAML 누락·손상·불완전(배포 결함, {@link ErrorCode#INVALID_CONFIG})
     */
    public static JpkConfig defaults(Scope scope) {
        if (scope == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "configuration scope is required");
        }
        switch (scope) {
            case JAVA_API: return API_DEFAULT.get();
            case CLI: return CLI_DEFAULT.get();
            case AGENT: return AGENT_DEFAULT.get();
            default: throw new IllegalArgumentException("unknown configuration scope");
        }
    }

    /**
     * 현재 배포 버전의 주석 포함 독립 API 기본 YAML을 반환한다.
     *
     * @param language 주석 언어
     * @return UTF-8로 내보낼 기본 설정 문자열
     */
    public static String defaultYaml(Locale language) {
        return defaultYaml(Scope.JAVA_API, language);
    }

    /**
     * 설정 영역의 내장 기본 YAML을 반환한다. 한국어는 JAR에 들어 있는 원본 리소스와 바이트가 같은 문자열이고,
     * 그 밖의 언어는 같은 값을 영어 주석으로 다시 쓴 사본이다(값은 원본과 동일).
     *
     * @param scope 설정 영역
     * @param language 주석 언어(null이면 영어)
     * @return YAML 문자열
     */
    public static String defaultYaml(Scope scope, Locale language) {
        boolean ko = language != null && "ko".equals(language.getLanguage());
        if (ko) {
            return scope == Scope.JAVA_API ? API_YAML.get() : OPERATIONS_YAML.get();
        }
        return generatedYaml(scope, language);
    }

    /** 스키마 설명과 현재 기본값으로 주석 YAML을 다시 생성한다(원본 리소스 동기화 검사·영어 추출용). */
    static String generatedYaml(Scope scope, Locale language) {
        boolean ko = language != null && "ko".equals(language.getLanguage());
        String header = "# Java Privacy Kit " + Version.current().product() + "\n";
        String owner;
        if (scope == Scope.JAVA_API) {
            owner = ko ? "# 독립 Java API 기본 YAML(api-default.yml). CLI 운영 저장소와 Java Agent 설정을 참조하지 않습니다.\n"
                    : "# Standalone Java API defaults (api-default.yml). Independent of the CLI store and the Java Agent.\n";
        } else {
            owner = ko ? "# CLI·Java Agent 공통 운영 기본 YAML(cli-default.yml). CLI 운영 변경은 초기화 후 서명된 관리 저장소에 저장하며,\n"
                    + "# Agent는 home=으로 명시 연결한 경우에만 그 운영 설정을 읽습니다. Agent 전용 옵션은 agent 영역에 둡니다.\n"
                    : "# Common CLI and Java Agent operations defaults (cli-default.yml). CLI changes are stored in the signed\n"
                    + "# managed store after init; the Agent reads it only when linked with home=. Agent options live under agent.\n";
        }
        return header + owner + ConfigSchema.defaultYaml(language, defaults(scope).tree);
    }

    /**
     * 내장 기본 YAML을 검증·정규화한다. 기본값이 있는 모든 항목이 YAML에 직접 있어야 하며(CFG-19), 누락·손상은
     * 코드 기본값으로 보완하지 않고 배포 결함으로 실패한다(CFG-18). 정규화는 빈 맵·목록 모양만 맞춘다.
     */
    private static Map<String, Object> defaultTree(String yaml, String name, boolean operations) {
        Map<String, Object> parsed = read(yaml, name);
        if (!operations) {
            for (String key : parsed.keySet()) {
                if (ConfigSchema.operationsOnly(key)) {
                    throw invalid(name, "operations-only section in API defaults: " + key);
                }
            }
        }
        List<String> missing = ConfigSchema.missing(parsed, operations);
        if (!missing.isEmpty()) {
            throw invalid(name, "INCOMPLETE_BUILT_IN_DEFAULT " + missing);
        }
        io.javaprivacykit.internal.rule.BuiltinPresets.verify(parsed.get("presetDefinitions"));
        Map<String, Object> formats = map(map(parsed.get("policy")).get("formats"));
        if (formats.size() != io.javaprivacykit.classification.PrivacyType.builtIns().size())
            throw invalid(name, "INCOMPLETE_BUILT_IN_FORMATS");
        for (io.javaprivacykit.classification.TypeInfo i : io.javaprivacykit.classification.TypeCatalog.builtIn().all()) {
            Object spec = formats.get(i.type().id());
            if (!i.defaultFormat().equals(spec)) throw invalid(name, "BUILT_IN_FORMAT_MISMATCH " + i.type().id());
            io.javaprivacykit.internal.rule.MaskPlan.parse((String) spec, i.type());
        }
        Map<String, Object> skeleton = ConfigSchema.defaults(operations);
        return ConfigTree.merge(skeleton, parsed, "default", null, skeleton);
    }

    /** 표준 소스 리소스에서 패키지된 각 기본 YAML만 읽으며 리소스 누락은 설정 오류로 처리한다. */
    private static String defaultResource(String name) {
        // 내장 기본 YAML은 JpkConfig 클래스와 같은 JAR에서만 읽는다(M32 로딩 경계).
        try (InputStream in = io.javaprivacykit.internal.resource.OwnResources.open(JpkConfig.class, name)) {
            if (in == null) {
                throw invalid(name, "missing built-in resource");
            }
            return StandardCharsets.UTF_8.newDecoder()
                    .decode(java.nio.ByteBuffer.wrap(readBytes(in, name))).toString();
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read built-in configuration " + name);
        }
    }

    /**
     * 기본 YAML과 같은 필드 정의에서 생성한 JSON Schema를 돌려준다.
     *
     * @return 기본 YAML과 같은 필드 정의에서 생성한 JSON Schema
     */
    public static String jsonSchema() {
        return ConfigSchema.jsonSchema(Version.current().product());
    }

    /**
     * YAML 문자열을 검증해 기본값 위에 병합한다.
     *
     * @param yaml YAML(UTF-8 문자열)
     * @return 설정
     * @throws PrivacyKitException 문법·스키마·엔진 검증 오류({@link ErrorCode#INVALID_CONFIG}, 줄·열·경로·코드 포함, 값 원문 없음)
     */
    public static JpkConfig parse(String yaml) {
        return parse(yaml, Scope.JAVA_API);
    }

    /**
     * 지정 실행 영역의 기본값 위에 YAML을 적용한다. 서명 검사나 운영 저장은 호출하는 관리 계층이 담당한다.
     *
     * @param yaml 검증할 YAML
     * @param scope 사용할 기본값의 실행 영역
     * @return 새 설정 스냅샷
     */
    public static JpkConfig parse(String yaml, Scope scope) {
        return defaults(scope).overlay(read(yaml, "yaml"), "yaml", null);
    }

    /**
     * YAML 파일들을 순서대로 병합한다(뒤 파일이 우선). 파일마다 크기 1MiB·깊이 32·엄격 UTF-8을 검사한다.
     *
     * @param files 설정 파일(1개 이상)
     * @return 설정
     * @throws PrivacyKitException 읽기 실패({@link ErrorCode#IO_FAILED}) 또는 설정 오류({@link ErrorCode#INVALID_CONFIG})
     */
    public static JpkConfig load(Path... files) {
        return defaults().withFiles(files);
    }

    /**
     * 지정 파일을 이 불변 스냅샷 위에 순서대로 적용한다.
     *
     * @param files YAML 파일(1개 이상)
     * @return 병합된 새 스냅샷
     */
    public JpkConfig withFiles(Path... files) {
        if (files == null || files.length == 0) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "at least one configuration file is required");
        }
        JpkConfig c = this;
        for (Path f : files) {
            c = c.overlay(read(f), name(f), f.toAbsolutePath().getParent());
            io.javaprivacykit.internal.store.ReadPaths.add(c, Collections.singletonList(f)); // 출력 보호 대상(C03)
        }
        return c;
    }

    /**
     * 기준 클래스의 패키지 또는 클래스패스 절대 경로에 있는 YAML을 이 설정 위에 병합한다.
     * 직접 연 리소스는 닫는다. 현재 디렉터리나 관리형 홈을 자동 탐색하지 않는다.
     *
     * @param anchor 리소스 위치를 해석할 기준 클래스
     * @param resource {@link Class#getResourceAsStream(String)} 경로
     * @return 병합한 새 설정
     * @throws PrivacyKitException 리소스 누락·읽기 실패 또는 설정 오류
     */
    public JpkConfig withResource(Class<?> anchor, String resource) {
        if (anchor == null || resource == null || resource.isEmpty()) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "class and resource path are required");
        }
        try (InputStream in = anchor.getResourceAsStream(resource)) {
            if (in == null) {
                throw new PrivacyKitException(ErrorCode.IO_FAILED, "configuration resource not found");
            }
            return overlay(read(in, "classpath"), "classpath", null);
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot close configuration resource");
        }
    }

    /**
     * UTF-8 스트림의 YAML을 이 설정 위에 병합한다. 바이트 한도와 UTF-8 오류를 확인하고 스트림을 닫지 않는다.
     *
     * @param input 호출자가 닫는 입력 스트림
     * @return 병합한 새 설정
     */
    public JpkConfig withStream(InputStream input) {
        if (input == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "configuration stream is required");
        }
        return overlay(read(input, "stream"), "stream", null);
    }

    /**
     * 문자 스트림의 YAML을 이 설정 위에 병합한다. UTF-8 기준 1 MiB 한도를 검사하고 Reader는 호출자에게 남긴다.
     *
     * @param input 호출자가 닫는 Reader
     * @return 병합한 새 설정
     */
    public JpkConfig withReader(Reader input) {
        if (input == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "configuration reader is required");
        }
        StringBuilder yaml = new StringBuilder();
        char[] buffer = new char[4096];
        try {
            int count;
            while ((count = io.javaprivacykit.internal.core.CallerText.io(null, () -> input.read(buffer))) != -1) {
                checkRead(yaml.length(), count, "reader");
                yaml.append(buffer, 0, count);
            }
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read configuration reader");
        } catch (PrivacyKitException e) {
            throw e;
        } catch (RuntimeException e) {
            // 호출자 Reader·InputStream 구현의 실행 오류는 원문 메시지 없이 입출력 오류로 바꾼다(API-13, CFG-18).
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read configuration reader (" + e.getClass().getSimpleName() + ")");
        }
        return overlay(read(yaml.toString(), "reader"), "reader", null);
    }

    /**
     * 이 설정 위에 다른 설정 YAML을 덮어쓴 새 설정(실행별 Override, 원본 불변).
     *
     * @param yaml 덮어쓸 YAML
     * @return 새 설정
     */
    public JpkConfig override(String yaml) {
        return overlay(read(yaml, "override"), "override", baseDir);
    }

    private JpkConfig overlay(Map<String, Object> layer, String source, Path dir) {
        Map<String, String> o = new LinkedHashMap<String, String>(origins);
        Map<String, Object> defaults = defaults(scope).tree;
        Map<String, Object> merged;
        Map<String, Object> declared;
        try {
            Map<String, Object> definitions = new LinkedHashMap<String, Object>();
            for (String key : Arrays.asList("profiles", "activeProfile")) {
                if (layer.containsKey(key)) {
                    definitions.put(key, layer.get(key));
                }
            }
            Map<String, Object> metadata = ConfigTree.merge(tree, definitions, source, o, defaults);
            Profiles profiles = new Profiles(metadata.get("profiles"), defaults);
            String selected = (String) metadata.get("activeProfile");
            Map<String, String> profileOrigins = new LinkedHashMap<String, String>();
            Map<String, Object> lower = profiles.resolve(selected, profileOrigins);
            declared = ConfigTree.declarations(declarations, layer, lower);
            // 일반 YAML의 ID 병합·출처 메타데이터는 기존 처리 규칙을 유지한다.
            boolean useProfiles = !profiles.isEmpty() || selected != null || tree.get("activeProfile") != null;
            merged = !useProfiles
                    ? ConfigTree.merge(tree, layer, source, o, defaults)
                    : ConfigTree.merge(lower, declared, null, null, defaults);
            if (useProfiles) {
                // 선택 해제 때 이전 프로파일의 출처가 남지 않도록 사용자 층의 출처부터 추린다.
                o.entrySet().removeIf(e -> e.getValue().startsWith("profile:"));
                for (Map.Entry<String, String> entry : profileOrigins.entrySet()) {
                    if (!o.containsKey(entry.getKey())) {
                        o.put(entry.getKey(), entry.getValue());
                    }
                }
                ConfigTree.recordOrigins(layer, source, o);
            }
            Path base = layer.containsKey("keys") && dir != null ? dir : baseDir;
            // 이 층이 선언한 키 항목만 이 층의 디렉터리 기준으로 바꾸고 나머지 항목은 원래 선언 파일 기준을 유지한다(M98).
            Map<String, Path> bases = new LinkedHashMap<String, Path>(keyBases);
            for (String entry : keyEntries(layer)) {
                bases.put(entry, dir != null ? dir : baseDir);
            }
            JpkConfig c = new JpkConfig(merged, scope, o, base, declared, bases);
            io.javaprivacykit.internal.store.ReadPaths.add(c, io.javaprivacykit.internal.store.ReadPaths.of(this));
            io.javaprivacykit.internal.store.ReadPaths.add(c, keyPaths(merged, bases, base));
            // 실행되지 않는 프로파일에도 잘못된 포맷과 필수 유형 해제 설정을 저장할 수 없다.
            for (Map<String, Object> profile : profiles.configurations()) {
                for (Map.Entry<String, Object> f : map(map(profile.get("policy")).get("formats")).entrySet())
                    io.javaprivacykit.internal.rule.MaskPlan.parse((String) f.getValue(), type(f.getKey()));
                new JpkConfig(profile, scope, o, base, Collections.<String, Object>emptyMap(), bases).check();
            }
            c.check();
            c.checkTypeReferences();
            return c;
        } catch (IllegalArgumentException e) {
            // id 기반 병합 연산 오류(없는 id 삭제 등)는 적용 전에 설정 오류로 거부한다(CFG-20, 값 원문 없음).
            throw invalid(source, e.getMessage());
        }
    }

    private static String name(Path f) {
        Path n = f.getFileName();
        return n == null ? "yaml" : n.toString();
    }

    private static Map<String, Object> read(Path f) {
        if (f == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "configuration file is required");
        }
        try (InputStream in = Files.newInputStream(f)) {
            return read(in, name(f));
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read configuration " + name(f) + " ("
                    + e.getClass().getSimpleName() + ")");
        }
    }

    private static Map<String, Object> read(InputStream in, String source) {
        try {
            return checked(Yaml.parse(readBytes(in, source)), source);
        } catch (IOException e) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read configuration " + source);
        } catch (Yaml.YamlError e) {
            throw invalid(source, "YAML " + e.code() + " at " + e.line() + ":" + e.column() + hint(e.code()));
        } catch (PrivacyKitException e) {
            throw e;
        } catch (RuntimeException e) {
            // 호출자 InputStream 구현의 실행 오류는 원문 메시지 없이 입출력 오류로 바꾼다(API-13, CFG-18).
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "cannot read configuration " + source + " (" + e.getClass().getSimpleName() + ")");
        }
    }

    private static byte[] readBytes(InputStream input, String source) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int count;
        while ((count = io.javaprivacykit.internal.core.CallerText.io(null, () -> input.read(buffer))) != -1) {
            // 읽는 과정에서 확인하므로 크기가 변하는 파일이나 길이를 모르는 입력에도 같은 한도가 적용된다.
            checkRead(bytes.size(), count, source);
            bytes.write(buffer, 0, count);
        }
        return bytes.toByteArray();
    }

    private static void checkRead(int size, int count, String source) {
        if (size + count > Yaml.MAX_BYTES) {
            throw invalid(source, "YAML TOO_LARGE (max 1 MiB)");
        }
        if (count == 0 || Thread.currentThread().isInterrupted()) {
            throw new PrivacyKitException(ErrorCode.IO_FAILED, "configuration read stopped");
        }
    }

    private static Map<String, Object> read(String yaml, String source) {
        if (yaml == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "yaml required");
        }
        try {
            return checked(Yaml.parse(yaml), source);
        } catch (Yaml.YamlError e) {
            throw invalid(source, "YAML " + e.code() + " at " + e.line() + ":" + e.column() + hint(e.code()));
        }
    }

    private static String hint(String code) {
        if ("BAD_ESCAPE".equals(code)) {
            return " - write regular expressions in single quotes, e.g. pattern: '\\d{4}'";
        }
        if ("TAB_INDENT".equals(code)) {
            return " - indent with spaces";
        }
        if ("DUPLICATE_KEY".equals(code)) {
            return " - each key may appear once";
        }
        if ("INVALID_UTF8".equals(code)) {
            // 셸 리디렉션·편집기가 OS 문자셋이나 UTF-16으로 저장한 경우
            return " - the file is not UTF-8; save it as UTF-8, or write JPK output files with -o";
        }
        return "";
    }

    private static Map<String, Object> checked(Yaml.Document doc, String source) {
        List<ConfigTree.Problem> problems = new ArrayList<ConfigTree.Problem>();
        Map<String, Object> t = ConfigTree.validate(doc.root(), doc, problems);
        if (!problems.isEmpty()) {
            StringBuilder b = new StringBuilder();
            int n = 0;
            for (ConfigTree.Problem p : problems) {
                if (n++ == 5) {
                    b.append("; ... ").append(problems.size() - 5).append(" more");
                    break;
                }
                b.append(n > 1 ? "; " : "").append(p);
            }
            throw invalid(source, b.toString());
        }
        return t;
    }

    private static PrivacyKitException invalid(String source, String why) {
        return new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid configuration " + source + ": " + why);
    }

    // ---------------- 조회 ----------------

    /**
     * 최종 적용 설정 트리 사본(변경해도 이 스냅샷에 영향 없음)을 돌려준다.
     *
     * @return 최종 적용 설정 트리 사본(변경해도 이 스냅샷에 영향 없음)
     */
    public Map<String, Object> tree() {
        return ConfigTree.deepCopyMap(tree);
    }

    /**
     * 경로 값(예: {@code policy.preset}, {@code patterns[0].id}).
     *
     * @param path 점 경로
     * @return 값(없으면 null)
     */
    public Object value(String path) {
        if ("policy.formats".equals(path)) {
            return ConfigTree.deepCopy(map(map(withExplicitFormats(tree).get("policy")).get("formats")));
        }
        if (path.startsWith("policy.formats.") && "default".equals(origin(path))) return null;
        return ConfigTree.deepCopy(ConfigTree.get(tree, path));
    }

    /**
     * 값의 출처(CFG-101): 파일 이름, "override", "yaml" 또는 "default".
     *
     * @param path 점 경로
     * @return 출처
     */
    public String origin(String path) {
        // 목록 순번(patterns[1].score)은 병합으로 바뀌므로 항목 ID 기준 키(patterns#ID.score)로 바꿔 찾는다(M99).
        String p = path == null ? "" : canonicalOrigin(path);
        while (true) {
            String o = origins.get(p);
            if (o != null) {
                return o;
            }
            int dot = p.lastIndexOf('.');
            int hash = p.lastIndexOf('#');
            if (hash > dot) {
                // 출처가 기록되지 않은 ID 항목: 항목 단위 출처를 추적하는 목록이면 내장 기본 항목이다.
                String list = p.substring(0, hash);
                for (String key : origins.keySet()) {
                    if (key.startsWith(list + "#")) {
                        return "default";
                    }
                }
                p = list;
                continue;
            }
            if (dot < 0) {
                return "default";
            }
            p = p.substring(0, dot);
        }
    }

    /** 점 경로의 {@code 이름[순번]} 구간을 현재 트리의 항목 ID 기준 {@code 이름#ID}로 바꾼다. ID가 없으면 그대로 둔다. */
    private String canonicalOrigin(String path) {
        StringBuilder out = new StringBuilder();
        Object node = tree;
        for (String segment : path.split("\\.", -1)) {
            String name = segment;
            int index = -1;
            int open = segment.indexOf('[');
            if (open > 0 && segment.endsWith("]")) {
                name = segment.substring(0, open);
                try {
                    index = Integer.parseInt(segment.substring(open + 1, segment.length() - 1));
                } catch (NumberFormatException e) {
                    index = -1;
                }
            }
            if (out.length() > 0) {
                out.append('.');
            }
            node = node instanceof Map ? ((Map<?, ?>) node).get(name) : null;
            if (index < 0) {
                out.append(segment);
                continue;
            }
            Object element = node instanceof List && index < ((List<?>) node).size() ? ((List<?>) node).get(index) : null;
            Object id = element instanceof Map ? ((Map<?, ?>) element).get("id") : null;
            out.append(id == null ? segment : name + "#" + id);
            node = element;
        }
        return out.toString();
    }

    /**
     * 설정 리비전을 돌려준다.
     *
     * @return 설정 리비전
     */
    public long revision() {
        Object r = tree.get("revision");
        return r instanceof Long ? (Long) r : 0L;
    }

    /**
     * 이 스냅샷을 다시 읽으면 같은 최종 설정이 되는 재현 YAML(정규형, 주석 없음, {@code config show}).
     *
     * <p>프로파일을 선택하지 않았으면 최종 적용 설정 전체를 쓴다. 프로파일을 선택했으면 프로파일 적용 결과를 값으로
     * 굳히지 않고 사용자 선언 층(프로파일 정의와 {@code activeProfile} 포함)을 쓴다. 그래야 다시 읽을 때 프로파일이 한 번만
     * 적용되고, 선택을 해제하면 원래 값으로 돌아간다. 출처와 함께 최종 값만 보려면 {@link #tree()}·{@link #origin(String)}
     * ({@code config effective})을 사용한다.</p>
     *
     * @return 재현 YAML
     */
    public String toYaml() {
        return tree.get("activeProfile") == null ? Yaml.write(withExplicitFormats(tree)) : Yaml.write(declarations);
    }

    /**
     * 기본값과 다른 설정만 담은 최소 YAML(다시 읽으면 같은 최종 설정, UX-05)을 돌려준다.
     *
     * @return 기본값과 다른 설정만 담은 최소 YAML(다시 읽으면 같은 최종 설정, UX-05)
     */
    public String toMinimalYaml() {
        return Yaml.write(tree.get("activeProfile") == null && list(tree.get("profiles")).isEmpty()
                ? withExplicitFormats(ConfigTree.diff(tree, defaults(scope).tree)) : declarations);
    }

    /** 재사용 YAML에는 기본층 포맷을 사용자 지정으로 직렬화하지 않는다. 명시적으로 같은 값을 지정한 경우도 유지한다. */
    private Map<String, Object> withExplicitFormats(Map<String, Object> source) {
        Map<String, Object> out = ConfigTree.deepCopyMap(source);
        Map<String, Object> pol = new LinkedHashMap<String, Object>(map(out.get("policy")));
        Map<String, Object> explicit = new LinkedHashMap<String, Object>();
        for (Map.Entry<String, Object> e : map(map(tree.get("policy")).get("formats")).entrySet())
            if (!"default".equals(origin("policy.formats." + e.getKey()))) explicit.put(e.getKey(), e.getValue());
        if (explicit.isEmpty()) pol.remove("formats"); else pol.put("formats", explicit);
        if (pol.isEmpty()) out.remove("policy"); else out.put("policy", pol);
        return out;
    }

    /**
     * 서명 저장·이관에 쓰는 사용자 설정 층의 독립 사본을 돌려준다.
     *
     * @return 서명 저장·이관에 쓰는 사용자 설정 층의 독립 사본
     */
    public Map<String, Object> declaredTree() {
        return ConfigTree.deepCopyMap(declarations);
    }

    /**
     *  프로파일을 이 스냅샷에만 선택한다. null은 선택 해제, 내장 프리셋 ID도 선택할 수 있다. 
     *
     * @param id ID
     * @return JpkConfig 결과
     */
    public JpkConfig withProfile(String id) {
        return overlay(Collections.<String, Object>singletonMap("activeProfile", id), "profile selection", baseDir);
    }

    /**
     * ID 항목 목록의 사본. 사본을 편집해도 이 스냅샷에 반영되지 않는다.
     *
     * @return ID 항목 목록의 사본. 사본을 편집해도 이 스냅샷에 반영되지 않는다.
     * @param section 설정 섹션
     */
    @SuppressWarnings("unchecked")
    public List<Map<String, Object>> entries(Section section) {
        requireSection(section);
        return (List<Map<String, Object>>) (List<?>) ConfigTree.deepCopy(list(tree.get(section.key)));
    }

    /**
     * 해당 ID 설정의 사본, 없으면 null을 돌려준다.
     *
     * @return 해당 ID 설정의 사본, 없으면 null
     * @param section 설정 섹션
     * @param id ID
     */
    public Map<String, Object> entry(Section section, String id) {
        for (Map<String, Object> entry : entries(section)) {
            if (entry.get("id").equals(id)) {
                return entry;
            }
        }
        return null;
    }

    /**
     *  지정 ID를 추가하거나 필드별 병합한다. replace=true로 전체 항목을 교체할 수 있다. 
     *
     * @param section 설정 섹션
     * @param values 값 목록
     * @return JpkConfig 결과
     */
    public JpkConfig withEntry(Section section, Map<String, Object> values) {
        requireSection(section);
        // 호출자 객체의 재귀·예외는 YAML 파서에 도달하기 전에 차단한다.
        String yaml;
        try {
            yaml = Yaml.write(Collections.singletonMap(section.key, Collections.singletonList(Yaml.snapshot(values))));
        } catch (RuntimeException error) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid configuration object");
        }
        return override(yaml);
    }

    /**
     *  해당 ID를 삭제한 새 설정을 반환한다. 없거나 현재 선택된 프로파일이면 검증에서 거부한다. 
     *
     * @param section 설정 섹션
     * @param id ID
     * @return JpkConfig 결과
     */
    public JpkConfig withoutEntry(Section section, String id) {
        if (section == Section.PROFILES) {
            // 사용 중인 프로파일 삭제는 거부한다. 결과 검증의 PROFILE_NOT_FOUND 대신 원인과 해결 방법을 알려 준다.
            if (id != null && id.equals(tree.get("activeProfile"))) {
                throw invalid("profiles", "PROFILE_IN_USE: " + id
                        + " is the active profile; activate another profile or clear activeProfile first");
            }
            for (Map<String, Object> profile : entries(Section.PROFILES)) {
                if (id != null && id.equals(profile.get("extends"))) {
                    throw invalid("profiles", "PROFILE_IN_USE: " + id + " is the parent of " + profile.get("id"));
                }
            }
        }
        Map<String, Object> item = new LinkedHashMap<String, Object>();
        item.put("id", id);
        item.put("remove", Boolean.TRUE);
        return withEntry(section, item);
    }

    /**
     *  업무 설정 영역의 로컬 지정을 초기화한다. 현재 레이어의 유효성을 다시 검사한다. 
     *
     * @param section 설정 섹션
     * @return JpkConfig 결과
     */
    public JpkConfig reset(Section section) {
        requireSection(section);
        return override(Yaml.write(Collections.<String, Object>singletonMap(section.key, null)));
    }

    /**
     *  관리 설정이나 다른 영역을 포함하지 않은 한 영역의 YAML만 검증하여 가져온다. 
     *
     * @param section 설정 섹션
     * @param file 파일
     * @return JpkConfig 결과
     */
    public JpkConfig withSection(Section section, Path file) {
        return withSection(section, file, null);
    }

    /**
     *  existing=true는 수정 전용, false는 신규 전용, null은 ID로 병합한다. 
     *
     * @param section 설정 섹션
     * @param file 파일
     * @param existing existing 값
     * @return JpkConfig 결과
     */
    public JpkConfig withSection(Section section, Path file, Boolean existing) {
        requireSection(section);
        Map<String, Object> layer = read(file);
        if (layer.size() != 1 || !(layer.get(section.key) instanceof List)) {
            throw invalid("section", "expected " + section.key + " list only");
        }
        if (existing != null) {
            List<?> rows = (List<?>) layer.get(section.key);
            if (rows.isEmpty()) {
                throw invalid("section", "ENTRIES_REQUIRED");
            }
            for (Object row : rows) {
                Map<String, Object> item = map(row);
                if (Boolean.TRUE.equals(item.get("remove"))
                        || (entry(section, (String) item.get("id")) != null) != existing) {
                    throw invalid("section", "ENTRY_ID_CONFLICT");
                }
            }
        }
        JpkConfig imported = overlay(layer, name(file), baseDir);
        io.javaprivacykit.internal.store.ReadPaths.add(imported, Collections.singletonList(file)); // 출력 보호 대상(C03)
        return imported;
    }

    /**
     * 한 업무 영역의 이관용 YAML. 설정 항목을 포함하므로 접근이 제한된 곳에 보관한다.
     *
     * @return 한 업무 영역의 이관용 YAML. 설정 항목을 포함하므로 접근이 제한된 곳에 보관한다.
     * @param section 설정 섹션
     */
    public String sectionYaml(Section section) {
        requireSection(section);
        return Yaml.write(Collections.singletonMap(section.key, tree.get(section.key)));
    }

    /**
     *  상위 설정은 그대로 참조하며 사용자 프로파일을 새 ID로 복제한다. 내장 프리셋은 상위로 연결한다. 
     *
     * @param source 원본
     * @param target 대상
     * @return JpkConfig 결과
     */
    public JpkConfig cloneProfile(String source, String target) {
        if (entry(Section.PROFILES, target) != null) {
            throw invalid("profiles", "PROFILE_ID_CONFLICT");
        }
        Map<String, Object> profile = entry(Section.PROFILES, source);
        if (profile == null) {
            try {
                Policy.Preset.valueOf(source);
            } catch (IllegalArgumentException | NullPointerException e) {
                throw invalid("profiles", "PROFILE_NOT_FOUND");
            }
            profile = new LinkedHashMap<String, Object>();
            profile.put("extends", source);
        }
        profile.put("id", target);
        return withEntry(Section.PROFILES, profile);
    }

    /**
     *  두 프로파일의 실행 설정 차이를 값 원문 없이 경로로 반환한다. 
     *
     * @param first 문자열
     * @param second 두 번째 값
     * @return 목록(변경 불가)
     */
    public List<String> compareProfiles(String first, String second) {
        return withProfile(second).changedPaths(withProfile(first));
    }

    private static void requireSection(Section section) {
        if (section == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "configuration section required");
        }
    }

    /**
     * 프리셋 기준 최소 YAML: 지정 프리셋을 적용한 기본 설정과 다른 부분만(프리셋 이름 포함).
     *
     * @param preset 기준 프리셋
     * @return 최소 YAML
     */
    public String toMinimalYaml(Policy.Preset preset) {
        // 비교 기준은 활성 프리셋이 아니다. 프로파일 선언의 상속 순서도 그대로 보존한다.
        if (tree.get("activeProfile") != null || !list(tree.get("profiles")).isEmpty()) return toMinimalYaml();
        Map<String, Object> base = ConfigTree.merge(defaults(scope).tree, ConfigTree.single("policy.preset",
                preset.name()), "base", null, defaults(scope).tree);
        return Yaml.write(withPreset(withExplicitFormats(ConfigTree.diff(tree, base)), Policy.Preset.valueOf(str(map(tree.get("policy")), "preset")))); // 프리셋 이름은 항상 포함(재현성)
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> withPreset(Map<String, Object> d, Policy.Preset p) {
        Map<String, Object> out = ConfigTree.deepCopyMap(d);
        Map<String, Object> pol = out.get("policy") instanceof Map ? (Map<String, Object>) out.get("policy")
                : new LinkedHashMap<String, Object>();
        Map<String, Object> np = new LinkedHashMap<String, Object>();
        np.put("preset", p.name());
        for (Map.Entry<String, Object> e : pol.entrySet()) {
            if (!"preset".equals(e.getKey())) {
                np.put(e.getKey(), e.getValue());
            }
        }
        out.put("policy", np);
        return out;
    }

    /**
     * 기준 설정과의 차이(변경 영향 분석·config diff, UX-06): 바뀐 경로 목록(값 원문은 담지 않음).
     *
     * @param base 기준 설정(null이면 기본값)
     * @return 바뀐 잎 경로
     */
    public List<String> changedPaths(JpkConfig base) {
        Map<String, Object> reference = base == null ? defaults(scope).tree : base.tree;
        Map<String, Object> d = ConfigTree.diff(tree, reference);
        Map<String, Object> r = ConfigTree.diff(reference, tree);
        List<String> out = new ArrayList<String>();
        leaves(d, "", out);
        for (String p : leavesOf(r)) {
            if (!out.contains(p)) {
                out.add(p);
            }
        }
        JpkConfig other = base == null ? defaults(scope) : base;
        for (PrivacyType type : PrivacyType.builtIns().values()) {
            String path = "policy.formats." + type.id();
            if (!java.util.Objects.equals(value(path), other.value(path)) && !out.contains(path)) out.add(path);
        }
        return out;
    }

    private static List<String> leavesOf(Map<String, Object> m) {
        List<String> l = new ArrayList<String>();
        leaves(m, "", l);
        return l;
    }

    @SuppressWarnings("unchecked")
    private static void leaves(Map<String, Object> m, String path, List<String> out) {
        for (Map.Entry<String, Object> e : m.entrySet()) {
            String p = path.isEmpty() ? e.getKey() : path + "." + e.getKey();
            if (e.getValue() instanceof Map && !((Map<?, ?>) e.getValue()).isEmpty()) {
                leaves((Map<String, Object>) e.getValue(), p, out);
            } else {
                out.add(p);
            }
        }
    }

    // ---------------- 엔진 빌더 적용(M90) ----------------

    // 엔진 빌더(PrivacyKit.Builder.config)가 공개 API에 내부 타입을 드러내지 않고 이 설정을 적용할 수 있도록 적용 방법을 한 번 등록한다.
    static {
        KitSettings.install(JpkConfig.class, (config, target) -> config.applyTo(target));
    }

    /**
     * 유형 참조 검증(M53). 정책 포맷·액션과 탐지 활성/비활성 목록이 가리키는 유형은 내장 유형이거나 최종 설정에서 등록된 사용자
     * 유형(patterns, rules, dictionaries, layouts 필드, detection.fieldKeys·contextKeywords의 type)이어야 한다. 정의 없는 사용자
     * 유형 참조는 적용·가져오기 전에 거부해 저장 revision이 바뀌지 않게 한다. 등록된 사용자 유형은 ON/OFF·포맷 지정이 가능하다.
     */
    private void checkTypeReferences() {
        java.util.Set<String> registered = new java.util.HashSet<String>();
        for (String section : Arrays.asList("patterns", "rules", "dictionaries")) {
            for (Object o : list(tree.get(section))) {
                registerType(registered, map(o).get("type"));
            }
        }
        for (Object layout : list(tree.get("layouts"))) {
            for (Object field : list(map(layout).get("fields"))) {
                registerType(registered, map(field).get("type"));
            }
        }
        Map<String, Object> detection = map(tree.get("detection"));
        for (String section : Arrays.asList("fieldKeys", "contextKeywords")) {
            for (Object o : list(detection.get(section))) {
                registerType(registered, map(o).get("type"));
            }
        }
        typeReferences(tree, "", registered);
    }

    private static void registerType(java.util.Set<String> registered, Object type) {
        if (type instanceof String) {
            registered.add(((String) type).trim().toUpperCase(Locale.ROOT));
        }
    }

    /** 설정 트리 전체(프로파일 override·업무 범위 정책 포함)에서 유형 참조 위치를 찾아 등록 여부를 확인한다. */
    private static void typeReferences(Map<String, Object> node, String path, java.util.Set<String> registered) {
        for (Map.Entry<String, Object> e : node.entrySet()) {
            String p = path.isEmpty() ? e.getKey() : path + "." + e.getKey();
            if (p.startsWith("presetDefinitions")) {
                continue; // 배포 정본은 파싱 단계에서 내장 유형만 허용한다
            }
            String key = e.getKey();
            Object v = e.getValue();
            if (("enable".equals(key) || "disable".equals(key)) && path.endsWith("detection")) {
                for (Object t : list(v)) {
                    requireType(p, String.valueOf(t), registered);
                }
            } else if (("formats".equals(key) || "actions".equals(key)) && path.endsWith("policy")) {
                for (String t : map(v).keySet()) {
                    requireType(p, t, registered);
                }
            } else if (v instanceof Map) {
                typeReferences(map(v), p, registered);
            } else if (v instanceof List) {
                int i = 0;
                for (Object o : list(v)) {
                    if (o instanceof Map) {
                        typeReferences(map(o), p + "[" + i + "]", registered);
                    }
                    i++;
                }
            }
        }
    }

    private static void requireType(String path, String type, java.util.Set<String> registered) {
        String t = type.trim().toUpperCase(Locale.ROOT);
        if (!ConfigTree.builtInType(t) && !registered.contains(t)) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid configuration: " + path + " UNKNOWN_TYPE " + t
                    + " (not a built-in type and not registered by patterns, rules, dictionaries, layouts or fieldKeys; "
                    + ConfigTree.typeHint(t) + ")");
        }
    }

    /** 엔진 검증만 수행(키 파일은 읽지 않음) */
    private void check() {
        // 유효성 검사는 개발자의 키 파일을 열지 않고, 엔진 빌더와 같은 검증 규칙을 쓰는 검증 전용 대상에 적용해 확인한다.
        Map<String, Object> withoutKeys = new LinkedHashMap<String, Object>(tree);
        withoutKeys.remove("keys");
        new JpkConfig(withoutKeys, scope, origins, baseDir, Collections.<String, Object>emptyMap(), keyBases)
                .applyTo(new KitSettings.Check());
    }

    /**
     * 설정 값을 적용 대상(엔진 빌더 또는 검증 전용 대상)에 순서대로 넘긴다. 대상의 검증 오류는 설정 위치를 붙인 INVALID_CONFIG로,
     * 키 파일 읽기 오류는 IO_FAILED 그대로 전달한다.
     *
     * @param b 적용 대상
     * @throws PrivacyKitException 유효하지 않은 설정 또는 키 읽기 실패
     */
    @SuppressWarnings("unchecked")
    private void applyTo(KitSettings.Target b) {
        String at = "";
        try {
            if(tree.get("presetDefinitions")!=null)io.javaprivacykit.internal.rule.BuiltinPresets.verify(tree.get("presetDefinitions"));
            Map<String, Object> d = map(tree.get("detection"));
            at = "detection";
            if (d.get("mode") != null) {
                b.mode(DetectionMode.valueOf((String) d.get("mode")));
            }
            boolean enabled = !Boolean.FALSE.equals(d.get("enabled"));
            b.automaticDetection(enabled && !Boolean.FALSE.equals(d.get("automatic")));
            b.contextDistance(intOf(d.get("contextBefore"), 24), intOf(d.get("contextAfter"), 8));
            b.maxInputChars(intOf(d.get("maxInputChars"), 16 * 1024 * 1024));
            for (Object t : list(d.get("enable"))) {
                b.enable(PrivacyType.of((String) t));
            }
            at = "detection.disable";
            for (Object t : list(d.get("disable"))) {
                b.disable(PrivacyType.of((String) t)); // 필수 보호층은 INVALID_CONFIG
            }
            int k = 0;
            for (Object o : list(d.get("contextKeywords"))) {
                at = "detection.contextKeywords[" + k++ + "]";
                Map<String, Object> m = (Map<String, Object>) o;
                b.contextKeyword(str(m, "keyword"), type(str(m, "type")));
            }
            k = 0;
            for (Object o : list(d.get("fieldKeys"))) {
                at = "detection.fieldKeys[" + k++ + "]";
                Map<String, Object> m = (Map<String, Object>) o;
                b.fieldKey(str(m, "pattern"), type(str(m, "type")));
            }
            at = "policy";
            b.policy(policy());
            // 업무 범위별 정책(POL-01/03, FQA-31): 인스턴스 정책 위에 범위의 policy 오버레이를 같은 병합 규칙으로 얹어 만든다.
            k = 0;
            for (Object o : list(tree.get("scopes"))) {
                at = "scopes[" + k++ + "]";
                Map<String, Object> m = (Map<String, Object>) o;
                if (Boolean.FALSE.equals(m.get("enabled"))) {
                    continue;
                }
                Map<String, String> match = new LinkedHashMap<String, String>();
                for (String dimension : io.javaprivacykit.policy.ScopeContext.DIMENSIONS) {
                    if (m.get(dimension) != null) {
                        match.put(dimension, String.valueOf(m.get(dimension)));
                    }
                }
                // 순수 합성: 범위 목록을 뺀 현재 트리에 policy 오버레이만 같은 병합 규칙으로 얹고 정책 객체만 만든다.
                // 전체 설정 검증(check)·빌더를 다시 만들지 않으므로 범위 재귀가 없다(M04).
                Map<String, Object> base = ConfigTree.deepCopyMap(tree);
                base.remove("scopes");
                // 병합이 기록한 출처(범위 오버레이 키 = "scope")를 합성 정책에도 넘긴다. 원래 출처 맵을 넘기면 범위가 바꾼
                // 내장 포맷 키(policy.formats.EMAIL 등)가 계속 "default"로 보여 명시 포맷층에서 빠진다.
                Map<String, String> scopedOrigins = new LinkedHashMap<String, String>(origins);
                Map<String, Object> merged = ConfigTree.merge(base,
                        Collections.<String, Object>singletonMap("policy", ConfigTree.deepCopyMap(map(m.get("policy")))),
                        "scope", scopedOrigins, defaults(scope).tree);
                Policy scoped = new JpkConfig(merged, scope, scopedOrigins, baseDir, Collections.<String, Object>emptyMap(), keyBases).policy();
                b.scope(new io.javaprivacykit.policy.PolicyScope((String) m.get("id"), match, scoped));
            }
            Map<String, Object> pr = map(tree.get("protect"));
            b.protectOptions(ProtectOptions.defaults().failClosed(!Boolean.FALSE.equals(pr.get("failClosed")))
                    .recheck(!Boolean.FALSE.equals(pr.get("recheck"))));
            k = 0;
            for (Object o : list(tree.get("patterns"))) {
                at = "patterns[" + k++ + "]";
                b.pattern(pattern((Map<String, Object>) o));
            }
            k = 0;
            for (Object o : list(tree.get("rules"))) {
                at = "rules[" + k++ + "]";
                ForcedRule compiled = rule((Map<String, Object>) o);
                if (enabled && !Boolean.FALSE.equals(d.get("forced"))) {
                    b.rule(compiled);
                }
            }
            at = "dictionaries";
            b.dictionaries(entries(Section.DICTIONARIES));
            at = "layouts";
            b.layouts(entries(Section.LAYOUTS));
            at = "keys";
            keys(b);
        } catch (PrivacyKitException e) {
            if (e.code() == ErrorCode.IO_FAILED) {
                throw e;
            }
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid configuration at " + at + ": "
                    + e.getMessage());
        } catch (RuntimeException e) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid configuration at " + at + " ("
                    + e.getClass().getSimpleName() + ")");
        }
    }

    /**
     * 설정의 정책 객체를 돌려준다.
     *
     * @return 설정의 정책 객체
     */
    public Policy policy() {
        Map<String, Object> p = map(tree.get("policy"));
        Policy.Builder pb = Policy.builder();
        if (p.get("preset") != null) {
            pb.preset(Policy.Preset.valueOf((String) p.get("preset")));
        }
        for (Map.Entry<String, Object> e : map(p.get("actions")).entrySet()) {
            pb.action(type(e.getKey()), ProtectionAction.valueOf((String) e.getValue()));
        }
        for (Map.Entry<String, Object> e : map(p.get("formats")).entrySet()) {
            // 내장 포맷 맵은 카탈로그의 YAML 스냅샷으로 이미 적용된다. 프리셋을 덮는 것은 명시층뿐이다.
            if (!"default".equals(origin("policy.formats." + e.getKey())))
                pb.format(type(e.getKey()), (String) e.getValue());
        }
        for (Object v : list(p.get("excludeRules"))) {
            pb.excludeRule((String) v);
        }
        for (Object v : list(p.get("disableRuleGroups"))) {
            // 내장 그룹은 Policy에서, 등록된 사용자 그룹은 규칙 컴파일 시에만 비활성화한다.
            if (!userGroup(v) || java.util.Arrays.asList("NUMBER","TOKEN","SYSTEM","FIELD","KOREAN").contains(v))
                pb.disableRuleGroup((String) v);
        }
        for (Object value : list(p.get("ruleOverrides"))) {
            Map<String, Object> rule = map(value);
            String id = str(rule, "id");
            pb.ruleExcludePatterns(id, strings(rule.get("excludePatterns")));
            pb.rulePriority(id, intOf(rule.get("priority"), 0)); // ID 존재도 여기서 검증한다.
            if (rule.get("enabled") != null) {
                pb.ruleEnabled(id, (Boolean) rule.get("enabled"));
            }
            if (rule.get("action") != null) {
                pb.ruleAction(id, ProtectionAction.valueOf((String) rule.get("action")));
            }
            if (rule.get("format") != null) {
                pb.ruleFormat(id, str(rule, "format"));
            }
        }
        pb.revision(revision());
        return pb.build();
    }

    private boolean userGroup(Object name) {
        // patterns.group은 정규식 캡처 번호/이름이다. 운영 그룹과 섞지 않는다.
        for (Object row : list(tree.get("rules"))) if (name != null && name.equals(map(row).get("group"))) return true;
        return false;
    }

    private boolean ruleEnabled(Map<String,Object> rule) {
        return !Boolean.FALSE.equals(rule.get("enabled")) && (rule.get("group") == null
                || !list(map(tree.get("policy")).get("disableRuleGroups")).contains(rule.get("group")));
    }

    private DetectionPattern pattern(Map<String, Object> m) {
        DetectionPattern.Builder b = DetectionPattern.builder(str(m, "id")).type(type(str(m, "type")))
                .pattern(str(m, "pattern"));
        if (m.get("group") != null) {
            b.group(str(m, "group"));
        }
        if (m.get("validator") != null) {
            b.validator(DetectionPattern.Validator.valueOf(str(m, "validator")));
        }
        b.contextKeywords(strings(m.get("context"))).negativeKeywords(strings(m.get("negative")));
        b.excludePatterns(strings(m.get("excludePatterns")));
        b.contextRequired(Boolean.TRUE.equals(m.get("contextRequired")));
        b.score(intOf(m.get("score"), 70)).priority(intOf(m.get("priority"), 0));
        b.enabled(!Boolean.FALSE.equals(m.get("enabled")));
        if (m.get("action") != null) {
            b.action(ProtectionAction.valueOf(str(m, "action")));
        }
        if (m.get("format") != null) {
            b.format(str(m, "format"));
        }
        return b.build();
    }

    @SuppressWarnings("unchecked")
    private ForcedRule rule(Map<String, Object> m) {
        ForcedRule.Builder b = ForcedRule.builder(str(m, "id")).type(type(str(m, "type")));
        // 관리 메타데이터(FORCE-03, M96): 지정한 경우에만 반영한다.
        if (m.get("name") != null) {
            b.name(str(m, "name"));
        }
        if (m.get("description") != null) {
            b.description(str(m, "description"));
        }
        if (m.get("group") != null) {
            b.group(str(m, "group"));
        }
        if (m.get("anchor") != null) {
            b.anchor(str(m, "anchor"));
        }
        if (m.get("pattern") != null) {
            b.pattern(str(m, "pattern"));
        }
        if (m.get("targetGroup") != null) {
            b.targetGroup(str(m, "targetGroup"));
        }
        for (Object o : list(m.get("steps"))) {
            step(b, (Map<String, Object>) o);
        }
        Charset cs = StandardCharsets.UTF_8;
        if (m.get("charset") != null) {
            cs = Charset.forName(str(m, "charset"));
        }
        if (m.get("unit") != null) {
            b.unit(ForcedRule.Unit.valueOf(str(m, "unit")), cs);
        }
        if (m.get("scope") != null) {
            b.scope(ForcedRule.Scope.valueOf(str(m, "scope")));
        }
        b.caseInsensitive(Boolean.TRUE.equals(m.get("caseInsensitive")));
        String match = m.get("match") == null ? "all" : str(m, "match").trim().toLowerCase(Locale.ROOT);
        if ("first".equals(match)) {
            b.firstOnly();
        } else if (match.startsWith("nth:")) {
            b.nth(Integer.parseInt(match.substring(4).trim()));
        } else if (!"all".equals(match)) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "match must be all, first or nth:N");
        }
        if (m.get("maxMatches") != null) {
            b.maxMatches(intOf(m.get("maxMatches"), 10000));
        }
        b.priority(intOf(m.get("priority"), 0)).enabled(ruleEnabled(m));
        if (m.get("expires") != null) {
            b.expires(LocalDate.parse(str(m, "expires")));
        }
        if (m.get("action") != null) {
            b.action(ProtectionAction.valueOf(str(m, "action")));
        }
        if (m.get("format") != null) {
            b.format(str(m, "format"));
        }
        for (Object o : list(m.get("tests"))) {
            Map<String, Object> t = (Map<String, Object>) o;
            b.testCase(str(t, "input"), str(t, "expected"));
        }
        return b.build();
    }

    /** 단계 1개: 종류 키 하나(skip·expect·expectClass·notExpect·notClass·target·targetMin/Max·until·or) */
    private static void step(ForcedRule.Builder b, Map<String, Object> s) {
        ForcedRule.CharClass cls = s.get("class") == null ? ForcedRule.CharClass.ANY
                : ForcedRule.CharClass.valueOf(str(s, "class"));
        List<String> kinds = new ArrayList<String>();
        for (String k : Arrays.asList("skip", "expect", "expectClass", "notExpect", "notClass", "target", "targetMin",
                "until", "or")) {
            if (s.get(k) != null && !(k.equals("or") && Boolean.FALSE.equals(s.get(k)))) {
                kinds.add(k);
            }
        }
        if (kinds.size() != 1) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "each step needs exactly one of skip, expect,"
                    + " expectClass, notExpect, notClass, target, targetMin, until, or");
        }
        switch (kinds.get(0)) {
            case "skip": b.skip(intOf(s.get("skip"), 0), cls); break;
            case "expect": b.expect(str(s, "expect")); break;
            case "expectClass":
                b.expectClass(ForcedRule.CharClass.valueOf(str(s, "expectClass")), intOf(s.get("count"), 1));
                break;
            case "notExpect": b.notExpect(str(s, "notExpect")); break;
            case "notClass": b.notClass(ForcedRule.CharClass.valueOf(str(s, "notClass"))); break;
            case "target": b.target(intOf(s.get("target"), 1), cls); break;
            case "targetMin":
                b.targetRange(intOf(s.get("targetMin"), 1), intOf(s.get("targetMax"), intOf(s.get("targetMin"), 1)), cls);
                break;
            case "until": b.targetUntil(str(s, "until"), intOf(s.get("max"), 256)); break;
            default: b.or();
        }
    }

    @SuppressWarnings("unchecked")
    private void keys(KitSettings.Target b) {
        Map<String, Object> k = map(tree.get("keys"));
        Map<String, Object> h = map(k.get("hmac"));
        if (h.get("file") != null) {
            byte[] key = keyFile("hmac", str(h, "file"));
            try {
                b.hmacKey(h.get("id") == null ? "h1" : str(h, "id"), key);
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        }
        Map<String, Object> e = map(k.get("encryption"));
        if (e.get("file") != null) {
            byte[] key = keyFile("encryption", str(e, "file"));
            try {
                b.encryptionKey(e.get("id") == null ? "e1" : str(e, "id"), key);
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        }
        for (Object o : list(k.get("decryption"))) {
            Map<String, Object> dk = (Map<String, Object>) o;
            byte[] key = keyFile("decryption:" + dk.get("id"), str(dk, "file"));
            try {
                b.decryptionKey(str(dk, "id"), key);
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        }
    }

    /** 층이 직접 선언한 키 항목 이름(hmac, encryption, decryption:ID). file을 지정한 항목만 기준 디렉터리를 바꾼다. */
    private static List<String> keyEntries(Map<String, Object> layer) {
        List<String> out = new ArrayList<String>();
        Map<String, Object> keys = map(layer.get("keys"));
        if (map(keys.get("hmac")).get("file") != null) {
            out.add("hmac");
        }
        if (map(keys.get("encryption")).get("file") != null) {
            out.add("encryption");
        }
        for (Object entry : list(keys.get("decryption"))) {
            Map<String, Object> m = map(entry);
            if (m.get("file") != null && m.get("id") != null) {
                out.add("decryption:" + m.get("id"));
            }
        }
        return out;
    }

    /** 키 항목의 상대 경로를 그 항목을 선언한 파일 디렉터리 기준으로 해석한다. 절대 경로는 그대로 사용한다. */
    private static Path resolveKey(Map<String, Path> bases, Path fallback, String entry, String file) {
        Path base = bases.containsKey(entry) ? bases.get(entry) : fallback;
        return base == null ? java.nio.file.Paths.get(file) : base.resolve(file);
    }

    /** 설정이 참조하는 키 파일의 실제 해석 경로(HMAC·암호화·복호화, keyFile과 같은 항목별 기준 디렉터리 규칙) */
    private static List<Path> keyPaths(Map<String, Object> tree, Map<String, Path> bases, Path fallback) {
        List<Path> out = new ArrayList<Path>();
        Map<String, Object> keys = map(tree.get("keys"));
        Map<String, Object> entries = new LinkedHashMap<String, Object>();
        entries.put("hmac", map(keys.get("hmac")).get("file"));
        entries.put("encryption", map(keys.get("encryption")).get("file"));
        for (Object d : list(keys.get("decryption"))) {
            entries.put("decryption:" + map(d).get("id"), map(d).get("file"));
        }
        for (Map.Entry<String, Object> entry : entries.entrySet()) {
            if (entry.getValue() instanceof String) {
                try {
                    out.add(resolveKey(bases, fallback, entry.getKey(), (String) entry.getValue()));
                } catch (RuntimeException e) {
                    // 잘못된 경로는 키 로딩 단계가 오류로 보고한다
                }
            }
        }
        return out;
    }

    /** 키 파일: 32바이트 원본 또는 32바이트의 Base64. 원문을 메시지에 넣지 않는다. */
    private byte[] keyFile(String entry, String file) {
        return Home.readKey(resolveKey(keyBases, baseDir, entry, file));
    }

    // ---------------- 보조 ----------------

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : Collections.<String, Object>emptyMap();
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Object o) {
        return o instanceof List ? (List<Object>) o : Collections.emptyList();
    }

    private static String[] strings(Object o) {
        List<Object> l = list(o);
        String[] a = new String[l.size()];
        for (int k = 0; k < a.length; k++) {
            a[k] = String.valueOf(l.get(k));
        }
        return a;
    }

    private static String str(Map<String, Object> m, String k) {
        Object v = m.get(k);
        if (v == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, k + " is required");
        }
        return String.valueOf(v);
    }

    private static int intOf(Object o, int def) {
        return o instanceof Long ? (int) Math.max(Integer.MIN_VALUE, Math.min(Integer.MAX_VALUE, (Long) o)) : def;
    }

    private static PrivacyType type(String id) {
        String t = id.trim().toUpperCase(Locale.ROOT);
        if (!t.matches("[A-Z][A-Z0-9_]{1,63}")) {
            throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "invalid type id");
        }
        return PrivacyType.of(t);
    }

    @Override
    public String toString() {
        return "JpkConfig[revision=" + revision() + ", preset=" + map(tree.get("policy")).get("preset") + "]";
    }
}
