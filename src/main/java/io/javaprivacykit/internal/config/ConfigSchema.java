package io.javaprivacykit.internal.config;

import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.detection.DetectionPattern;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.policy.DetectionMode;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * jpk.yml 설정 스키마의 단일 정의 원본(CFG-03/04, UX-05, RX-06). 같은 정의에서 검증, 설정 검색·설명(CLI·API), 주석 달린
 * 기본 YAML, IDE용 JSON Schema(doc/config/jpk-schema.json)를 만든다. 스키마로 표현하기 어려운 제약(정규식 안전성·노출 상한·
 * 필수 보호층)은 엔진 검증(JpkConfig)이 맡는다.
 *
 * <p>병합 계약(CFG-07, RX-06): mapping은 키별 재귀 병합, {@code patterns}·{@code rules}·{@code keys.decryption}은 {@code id}별
 * 병합(같은 id는 필드 병합, {@code remove: true}는 삭제, 새 id는 추가), 그 밖의 목록은 뒤 설정이 통째로 교체, 값 {@code null}은
 * 앞 설정·기본값으로 되돌림.</p>
 */
public final class ConfigSchema {

    /** 현재 스키마 버전 */
    public static final int VERSION = 1;

    /** 필드 종류 */
    public enum Kind {
        OBJECT, STRING, INT, BOOL, ENUM, STRING_LIST, TYPE_LIST, ACTION_MAP, FORMAT_MAP, OBJECT_LIST, ID_LIST,
        PROFILE_OVERRIDES,
        /** 업무 범위 정책 오버레이: 최상위 policy와 같은 하위 스키마(scopes[].policy) */
        SCOPE_POLICY
    }

    /** 필드 정의(불변) */
    public static final class Field {
        final String name;
        final Kind kind;
        final Object def;
        final List<String> allowed;
        final long min;
        final long max;
        final String ko;
        final String en;
        final String example;
        final List<Field> children;
        String path = "";

        Field(String name, Kind kind, Object def, List<String> allowed, long min, long max, String ko, String en,
              String example, List<Field> children) {
            this.name = name;
            this.kind = kind;
            this.def = def;
            this.allowed = allowed == null ? Collections.<String>emptyList() : Collections.unmodifiableList(allowed);
            this.min = min;
            this.max = max;
            this.ko = ko;
            this.en = en;
            this.example = example;
            this.children = children == null ? Collections.<Field>emptyList() : Collections.unmodifiableList(children);
        }

        /** @return 경로(목록 원소는 []로 표기, 예: patterns[].id) */
        public String path() {
            return path;
        }

        /** @return 이름 */
        public String name() {
            return name;
        }

        /** @return 종류 */
        public Kind kind() {
            return kind;
        }

        /** @return 기본값(없으면 null) */
        public Object defaultValue() {
            return def;
        }

        /** @return 허용값(열거형) */
        public List<String> allowed() {
            return allowed;
        }

        /** @return 최소값(INT) */
        public long min() {
            return min;
        }

        /** @return 최대값(INT) */
        public long max() {
            return max;
        }

        /** @return 설명(언어별) */
        public String description(Locale l) {
            return l != null && "ko".equals(l.getLanguage()) ? ko : en;
        }

        /** @return 예제(없으면 null) */
        public String example() {
            return example;
        }

        /** @return 하위 필드(OBJECT, 목록 원소) */
        public List<Field> children() {
            return children;
        }

        /** @return 하위 필드(없으면 null) */
        public Field child(String n) {
            for (Field f : children) {
                if (f.name.equals(n)) {
                    return f;
                }
            }
            return null;
        }
    }

    // ---------------- 정의 ----------------

    private static Field f(String n, Kind k, Object def, String ko, String en) {
        return new Field(n, k, def, null, 0, 0, ko, en, null, null);
    }

    private static Field i(String n, long def, long min, long max, String ko, String en) {
        return new Field(n, Kind.INT, def, null, min, max, ko, en, null, null);
    }

    /** 기본값 없는 정수(값이 있을 때만 의미가 있는 단계 길이 등) */
    private static Field in(String n, long min, long max, String ko, String en) {
        return new Field(n, Kind.INT, null, null, min, max, ko, en, null, null);
    }

    private static Field e(String n, Object def, List<String> allowed, String ko, String en) {
        return new Field(n, Kind.ENUM, def, allowed, 0, 0, ko, en, null, null);
    }

    private static Field o(String n, Kind k, String ko, String en, String example, Field... children) {
        return new Field(n, k, null, null, 0, 0, ko, en, example, Arrays.asList(children));
    }

    private static List<String> names(Enum<?>[] values) {
        List<String> l = new ArrayList<String>();
        for (Enum<?> v : values) {
            l.add(v.name());
        }
        return l;
    }

    private static final List<String> ACTIONS = names(ProtectionAction.values());
    private static final List<String> CLASSES = names(ForcedRule.CharClass.values());

    // 프로파일은 탐지·보호 설정만 재사용한다. 운영 경로와 다른 프로파일의 선택·정의는 소유자가 설정한다.
    static final List<String> PROFILE_SECTIONS = Collections.unmodifiableList(Arrays.asList(
            "detection", "policy", "protect", "patterns", "rules", "dictionaries", "layouts"));

    private static Field id() {
        return f("id", Kind.STRING, null, "고유 ID([A-Z][A-Z0-9_]{1,63})", "Unique ID ([A-Z][A-Z0-9_]{1,63})");
    }

    private static Field named(String key, String ko, String en) {
        return f(key, Kind.STRING, null, ko, en);
    }

    private static Field enabled() {
        return f("enabled", Kind.BOOL, Boolean.TRUE, "활성 여부", "Enabled");
    }

    private static Field remove() {
        return f("remove", Kind.BOOL, Boolean.FALSE, "ID 삭제 병합 지시", "Delete this ID when merging");
    }

    private static Field replace() {
        return f("replace", Kind.BOOL, Boolean.FALSE, "ID 항목 전체 교체 병합 지시", "Replace this ID when merging");
    }

    private static final Field ROOT = o("", Kind.OBJECT, "JPK 설정(jpk.yml)", "JPK configuration (jpk.yml)", null,
        i("schemaVersion", VERSION, 1, VERSION, "설정 스키마 버전(현재 1)", "Configuration schema version (currently 1)"),
        i("revision", 0, 0, Long.MAX_VALUE, "설정 리비전(CLI 관리 저장 시 자동 증가, 직접 수정하지 않음)",
            "Configuration revision (incremented by managed CLI saves; do not edit)"),
        o("detection", Kind.OBJECT, "탐지 설정", "Detection settings", null,
            f("enabled", Kind.BOOL, Boolean.TRUE, "일반 탐지 전체 활성 상태(관리형 필수 보호층은 유지)",
                "Enable general detection (managed mandatory protection stays active)"),
            e("mode", null, names(DetectionMode.values()),
                "탐지 모드(PRECISION=오탐 최소, BALANCED=기본, PROTECTION=미탐 최소). 비우면 프리셋 권장 모드, 없으면 BALANCED",
                "Detection mode (PRECISION, BALANCED, PROTECTION). Empty uses the preset's preferred mode or BALANCED"),
            f("automatic", Kind.BOOL, Boolean.TRUE, "자동 탐지 실행 여부(끄더라도 강제 규칙은 동작)",
                "Run automatic detection (forced rules still run when off)"),
            f("forced", Kind.BOOL, Boolean.TRUE, "사용자 강제 규칙 실행 여부",
                "Run user-defined forced rules"),
            i("contextBefore", 24, 0, 256, "문맥 키워드를 찾는 후보 앞쪽 거리(문자)", "Context keyword distance before a candidate (chars)"),
            i("contextAfter", 8, 0, 256, "문맥 키워드를 찾는 후보 뒤쪽 거리(문자)", "Context keyword distance after a candidate (chars)"),
            i("maxInputChars", 16 * 1024 * 1024, 1, Integer.MAX_VALUE,
                "한 번에 검사할 최대 문자 수(초과분은 검사 불완전으로 안전 대체)",
                "Maximum characters scanned per call (the rest is replaced safely as incomplete)"),
            new Field("enable", Kind.TYPE_LIST, Collections.emptyList(), null, 0, 0,
                "추가로 켤 유형(기본 비활성 옵트인 유형, 예: TRANSACTION_ID, FILE_PATH)",
                "Additional types to enable (opt-in types such as TRANSACTION_ID, FILE_PATH)", "[TRANSACTION_ID]", null),
            new Field("disable", Kind.TYPE_LIST, Collections.emptyList(), null, 0, 0,
                "끌 유형(필수 보호층 유형은 끌 수 없음)", "Types to disable (mandatory types cannot be disabled)",
                "[POSTAL_CODE]", null),
            o("contextKeywords", Kind.OBJECT_LIST, "사용자 문맥 키워드(후보 근처에 있으면 해당 유형 근거)",
                "User context keywords (evidence for the type when near a candidate)", "- keyword: 회원번호\n  type: MEMBER_ID",
                f("keyword", Kind.STRING, null, "키워드(2~64자)", "Keyword (2-64 chars)"),
                f("type", Kind.STRING, null, "유형 ID", "Type ID")),
            o("fieldKeys", Kind.OBJECT_LIST, "사용자 필드 키 정규식(JSON 키·XML 요소·컬럼명 전체 일치 → 유형)",
                "User field key patterns (JSON key, XML element or column name full match -> type)",
                "- pattern: '(?i)cust_?no'\n  type: CUSTOMER_ID",
                f("pattern", Kind.STRING, null, "키 정규식(공통 안전 엔진)", "Key regular expression (common safe engine)"),
                f("type", Kind.STRING, null, "유형 ID", "Type ID"))),
        o("presetDefinitions", Kind.ID_LIST, "내장 프리셋 정책 데이터(배포 정본; 사용자 변경은 policy 사용)",
            "Built-in preset policy definitions (distribution-owned; use policy for overrides)", null,
            id(), f("enable", Kind.TYPE_LIST, null, "활성 유형", "Enabled types"),
            f("strengthenTypes", Kind.TYPE_LIST, null, "강화 유형", "Strengthened types"),
            f("strengthenCategories", Kind.STRING_LIST, null, "강화 분류", "Strengthened legal categories"),
            f("strengthenGroups", Kind.STRING_LIST, null, "강화 그룹", "Strengthened groups"),
            f("formats", Kind.FORMAT_MAP, null, "프리셋 포맷", "Preset formats"),
            e("mode", null, names(io.javaprivacykit.policy.DetectionMode.values()), "권장 모드", "Preferred mode"),
            f("detectNonMandatory", Kind.BOOL, null, "비필수 탐지 전용", "Detect nonmandatory types"),
            f("strengthenAll", Kind.BOOL, null, "전체 강화", "Strengthen all"),
            f("enableOptIn", Kind.BOOL, null, "옵트인 활성", "Enable opt-in types"),
            f("fullMaskNonSecrets", Kind.BOOL, null, "비인증 유형 전체 가림", "Full mask non-secret types")),
        o("policy", Kind.OBJECT, "보호 정책", "Protection policy", null,
            e("preset", Policy.Preset.DEFAULT.name(), names(Policy.Preset.values()),
                "업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT)",
                "Business preset (DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT)"),
            new Field("actions", Kind.ACTION_MAP, null, ACTIONS, 0, 0,
                "유형별 보호 액션(필수 보호층의 비보호 액션은 보호로 올라감)",
                "Protection action per type (non-protecting actions on mandatory types are raised)", "EMAIL: HMAC", null),
            new Field("formats", Kind.FORMAT_MAP, null, null, 0, 0,
                "유형별 마스킹 표현식(PROT-04 문법, 유형별 노출 상한 검증)",
                "Mask expression per type (PROT-04 syntax, exposure caps validated)", "CARD_PAN: 'KEEP_LAST:4'", null),
            f("excludeRules", Kind.STRING_LIST, Collections.emptyList(),
                "보호 단계에서 제외할 내장 규칙 ID(비필수 유형만, 탐지 결과는 유지)",
                "Built-in rule IDs excluded from protection (non-mandatory only, findings still reported)"),
            f("disableRuleGroups", Kind.STRING_LIST, Collections.emptyList(),
                "끌 내장 그룹(NUMBER, TOKEN, SYSTEM, FIELD, KOREAN) 또는 등록한 강제 규칙 그룹(rules[].group). 정규식 캡처 그룹 제외, 필수 규칙 유지",
                "Disable built-in groups (NUMBER, TOKEN, SYSTEM, FIELD, KOREAN) or registered forced rule groups (rules[].group), not capture groups; mandatory rules stay active"),
            o("ruleOverrides", Kind.ID_LIST, "ID별 내장 규칙 설정(필수 규칙은 비활성화할 수 없음)",
                "Built-in rule settings by ID (mandatory rules cannot be disabled)",
                "- id: PHONE_MOBILE.pattern\n  enabled: false",
                f("id", Kind.STRING, null, "rule list에 표시되는 정확한 내장 ID", "Exact built-in ID from rule list"),
                f("enabled", Kind.BOOL, null, "탐지 여부(그룹보다 우선, 생략 시 상속)", "Detection toggle (overrides group)"),
                i("priority", 0, Integer.MIN_VALUE, Integer.MAX_VALUE, "동일 구간의 우선순위", "Priority for identical spans"),
                e("action", null, ACTIONS, "보호 액션(생략 시 유형 정책)", "Protection action (defaults to the type policy)"),
                f("format", Kind.STRING, null, "규칙별 마스킹 포맷", "Rule-specific mask format"),
                f("excludePatterns", Kind.STRING_LIST, Collections.emptyList(), "내장 규칙별 후보 전체 일치 제외 정규식(비필수만)", "Built-in rule full-match candidate exclusions (non-mandatory only)"),
                f("remove", Kind.BOOL, Boolean.FALSE, "ID 설정을 제거하고 내장값 복원", "Remove the override for this ID"))),
        o("protect", Kind.OBJECT, "보호 실행 옵션", "Protection options", null,
            f("failClosed", Kind.BOOL, Boolean.TRUE, "검사하지 못한 구간을 안전 표식으로 대체(끄면 원문이 남을 수 있음)",
                "Replace unscanned parts with a safe marker (off may leave raw text)"),
            f("recheck", Kind.BOOL, Boolean.TRUE, "보호 후 남은 개인정보 재검사", "Recheck the output for residual personal data")),
        o("patterns", Kind.ID_LIST, "사용자 자동 탐지 패턴(id별 병합, remove: true로 삭제)",
            "User detection patterns (merged by id, remove: true deletes)",
            "- id: MEMBER_NO\n  type: MEMBER_NO\n  pattern: 'M-\\d{8}'\n  context: [회원]",
            f("id", Kind.STRING, null, "패턴 ID([A-Z][A-Z0-9_]{1,63})", "Pattern ID ([A-Z][A-Z0-9_]{1,63})"),
            named("name", "패턴 이름", "Pattern name"), named("description", "패턴 설명", "Pattern description"),
            in("createdRevision", 1, Long.MAX_VALUE, "관리 저장소 최초 작성 revision", "Managed creation revision"),
            in("updatedRevision", 1, Long.MAX_VALUE, "규칙 최종 변경 revision", "Last managed change revision"),
            named("source", "관리 저장소의 마지막 변경 출처", "Source of last managed change"),
            f("type", Kind.STRING, null, "유형 ID(내장 또는 사용자 정의)", "Type ID (built-in or user-defined)"),
            f("pattern", Kind.STRING, null, "정규식(작은따옴표 권장: '\\d{4}')", "Regular expression (single quotes recommended)"),
            f("group", Kind.STRING, null, "탐지 구간 그룹(번호·이름, 기본 전체 일치)", "Group used as the finding (number or name)"),
            e("validator", DetectionPattern.Validator.NONE.name(), names(DetectionPattern.Validator.values()),
                "내장 검증기(rule validators로 목록 확인)", "Built-in validator (see rule validators)"),
            f("context", Kind.STRING_LIST, Collections.emptyList(), "문맥 키워드(+20점)", "Context keywords (+20)"),
            f("negative", Kind.STRING_LIST, Collections.emptyList(), "부정 키워드(-40점)", "Negative keywords (-40)"),
            f("excludePatterns", Kind.STRING_LIST, Collections.emptyList(), "패턴별 후보 전체 일치 제외 정규식(비필수만)", "Per-pattern full-match candidate exclusions (non-mandatory only)"),
            f("contextRequired", Kind.BOOL, Boolean.FALSE, "문맥 키워드가 없으면 보고하지 않음", "Report only with a context keyword"),
            i("score", 70, 1, 100, "기본 점수(모드 임계: PRECISION 85, BALANCED 65, PROTECTION 40; 강화 유형은 40)",
                "Base score (thresholds: PRECISION 85, BALANCED 65, PROTECTION 40; strengthened types 40)"),
            i("priority", 0, Integer.MIN_VALUE, Integer.MAX_VALUE, "우선순위(높을수록 먼저)", "Priority (higher first)"),
            f("enabled", Kind.BOOL, Boolean.TRUE, "활성 여부", "Enabled"),
            e("action", null, ACTIONS, "패턴별 보호 액션(없으면 유형 정책)", "Per-pattern action (default: type policy)"),
            f("format", Kind.STRING, null, "패턴별 마스킹 표현식", "Per-pattern mask expression"),
            f("remove", Kind.BOOL, Boolean.FALSE, "병합 시 이 id를 삭제", "Delete this id when merging")),
        o("rules", Kind.ID_LIST, "강제 탐지 규칙(자동 탐지와 독립, id별 병합)", "Forced detection rules (independent of automatic detection)",
            "- id: HDR_NO\n  type: CUSTOMER_ID\n  anchor: HDR\n  steps:\n    - expectClass: DIGIT\n      count: 2\n    - expect: X\n    - target: 6\n      class: DIGIT",
            f("id", Kind.STRING, null, "규칙 ID", "Rule ID"),
            // 규칙 이름·설명·그룹은 관리·검색·그룹 일괄 변경용 메타데이터다(FORCE-03, M96). 탐지 동작에는 영향이 없다.
            named("name", "규칙 이름", "Rule name"), named("description", "규칙 설명", "Rule description"),
            in("createdRevision", 1, Long.MAX_VALUE, "관리 저장소 최초 작성 revision", "Managed creation revision"),
            in("updatedRevision", 1, Long.MAX_VALUE, "규칙 최종 변경 revision", "Last managed change revision"),
            named("source", "관리 저장소의 마지막 변경 출처", "Source of last managed change"),
            named("group", "규칙 그룹(그룹 일괄 활성화·검색)", "Rule group (bulk enable/search)"),
            f("type", Kind.STRING, null, "유형 ID", "Type ID"),
            f("anchor", Kind.STRING, null, "시작 문자열", "Start anchor"),
            f("pattern", Kind.STRING, null, "정규식(시작 문자열과 함께 쓰면 바로 뒤에서 일치)", "Regular expression"),
            f("targetGroup", Kind.STRING, null, "정규식 규칙의 보호 그룹(번호·이름)", "Protected group of a pattern rule"),
            o("steps", Kind.OBJECT_LIST, "단계(skip·expect·expectClass·notExpect·notClass·target·targetMin/targetMax·until·or)",
                "Steps", null,
                in("skip", 0, 4096, "건너뛸 단위 수", "Units to skip"),
                f("expect", Kind.STRING, null, "이 위치에 와야 하는 문자열", "Literal that must follow"),
                e("expectClass", null, CLASSES, "이 위치에 와야 하는 문자 클래스(count개)", "Character class that must follow (count)"),
                in("count", 1, 4096, "expectClass 개수", "Count for expectClass"),
                f("notExpect", Kind.STRING, null, "이 위치에 오면 안 되는 문자열", "Literal that must not follow"),
                e("notClass", null, CLASSES, "이 위치에 오면 안 되는 문자 클래스", "Character class that must not follow"),
                in("target", 1, 4096, "보호할 고정 길이", "Fixed target length"),
                in("targetMin", 1, 4096, "가변 대상 최소 길이", "Variable target minimum"),
                in("targetMax", 1, 4096, "가변 대상 최대 길이", "Variable target maximum"),
                e("class", CLASSES.get(0), CLASSES, "skip·target의 문자 클래스", "Character class for skip/target"),
                f("until", Kind.STRING, null, "이 문자열 직전까지 보호(max 단위까지)", "Protect until this literal"),
                in("max", 1, 4096, "until 최대 길이", "Maximum length for until"),
                f("or", Kind.BOOL, Boolean.FALSE, "다음 대안 경로 시작(OR)", "Start the next alternative (OR)")),
            e("unit", "CODE_POINT", names(ForcedRule.Unit.values()), "위치 단위(CODE_POINT 또는 BYTE)", "Position unit"),
            f("charset", Kind.STRING, "UTF-8", "BYTE 단위 문자셋", "Charset for BYTE units"),
            e("scope", "LINE", names(ForcedRule.Scope.values()), "검색 범위(LINE: 줄 안, RECORD: 레코드 안, FIELD: 필드 값 안, WHOLE: 전체)", "Search scope (LINE, RECORD, FIELD, WHOLE)"),
            f("caseInsensitive", Kind.BOOL, Boolean.FALSE, "대소문자 무시", "Case-insensitive"),
            f("match", Kind.STRING, "all", "적용 일치(all, first, nth:N)", "Matches to apply (all, first, nth:N)"),
            i("maxMatches", 10000, 1, 100000, "입력당 최대 일치 수", "Maximum matches per input"),
            i("priority", 0, Integer.MIN_VALUE, Integer.MAX_VALUE, "우선순위", "Priority"),
            f("enabled", Kind.BOOL, Boolean.TRUE, "활성 여부", "Enabled"),
            f("expires", Kind.STRING, null, "만료일(yyyy-MM-dd, 이후 비활성)", "Expiry date (yyyy-MM-dd)"),
            e("action", ProtectionAction.MASK.name(), ACTIONS, "보호 액션", "Protection action"),
            f("format", Kind.STRING, null, "마스킹 표현식", "Mask expression"),
            o("tests", Kind.OBJECT_LIST, "합성 테스트 케이스(input → expected)", "Synthetic test cases", null,
                f("input", Kind.STRING, null, "입력(합성 값만)", "Input (synthetic only)"),
                f("expected", Kind.STRING, null, "기대 보호 결과", "Expected protected output")),
            f("remove", Kind.BOOL, Boolean.FALSE, "병합 시 이 id를 삭제", "Delete this id when merging")),
        o("dictionaries", Kind.ID_LIST, "사용자 사전(탐지 후보 또는 문맥 보조)", "User dictionaries for candidates or context",
            "- id: MEMBER_CODES\n  type: MEMBER_ID\n  entries: [DEMO-CODE]\n  purpose: CANDIDATE",
            id(), named("name", "사전 이름", "Dictionary name"), named("description", "설명", "Description"),
            enabled(), named("type", "개인정보 유형 ID", "Privacy type ID"),
            f("entries", Kind.STRING_LIST, Collections.emptyList(), "합성 또는 업무 키워드 목록", "Synthetic or business keywords"),
            e("purpose", "CANDIDATE", Arrays.asList("CANDIDATE", "CONTEXT"), "사전 사용 목적. CANDIDATE 일치는 같은 유형 CONTEXT 값이 문맥 범위에 있으면 확정, 없으면 PROTECTION 모드에서만 보고", "Dictionary purpose. CANDIDATE matches are confirmed with a same-type CONTEXT entry nearby; otherwise reported only in PROTECTION mode"),
            f("caseSensitive", Kind.BOOL, Boolean.FALSE, "대소문자 구분", "Case-sensitive"),
            e("matchMode", "BOUNDARY", Arrays.asList("EXACT", "BOUNDARY"), "전체 입력 또는 토큰 경계 일치",
                "Whole input or token boundary match"), remove(), replace()),
        o("layouts", Kind.ID_LIST, "고정폭 전문 레이아웃", "Fixed-width record layouts",
            // 지원 YAML 부분집합(흐름 매핑 미지원)으로 그대로 실행되는 예제여야 한다(M31).
            "- id: DEMO_RECORD\n  recordLength: 12\n  selector:\n    prefix: 'DEMO'\n  fields:\n"
                + "    - id: MEMBER\n      start: 5\n      length: 8\n      type: MEMBER_ID",
            id(), named("name", "레이아웃 이름", "Layout name"), named("description", "설명", "Description"), enabled(),
            f("charset", Kind.STRING, "UTF-8", "전문 문자셋. BYTE 단위는 ASCII 호환 문자셋만(UTF-16·UTF-32 거부)", "Record charset. BYTE offsets require an ASCII-compatible charset (UTF-16/UTF-32 rejected)"),
            e("offsetUnit", "CODE_POINT", Arrays.asList("CODE_POINT", "BYTE"), "길이·시작 위치 단위", "Length and offset unit"),
            in("recordLength", 1, 1048576, "레코드 길이", "Record length"),
            o("selector", Kind.OBJECT, "선택 조건. 길이는 항상 확인", "Selection criteria; length always applies", null,
                named("prefix", "전문 헤더 접두어", "Record header prefix"),
                named("code", "업무 코드", "Business code"), in("codeStart", 1, 1048576,
                    "업무 코드의 1 기반 위치", "One-based business code position")),
            o("fields", Kind.ID_LIST, "1 기반 보호 필드", "One-based protection fields", null,
                id(), enabled(), in("start", 1, 1048576, "필드 시작", "Field start"),
                in("length", 1, 1048576, "필드 길이", "Field length"),
                named("type", "개인정보 유형 ID", "Privacy type ID"),
                e("action", "MASK", Arrays.asList("MASK", "REDACT"), "보호 방식", "Protection action"),
                // 기본값은 런타임(LayoutMatcher)이 생략 시 쓰는 값과 같아야 한다: 구분자까지 가려 필드 폭을 보존(R08).
                f("format", Kind.STRING, "ALL;SEPARATORS:MASK", "길이 보존 마스킹 형식", "Width-preserving mask format"),
                f("padding", Kind.STRING, "*", "길이 부족분을 채우는 문자 1개: *, # 또는 ASCII 공백(' ')", "One padding character: *, # or an ASCII space (' ')"),
                remove(), replace()), remove(), replace()),
        named("activeProfile", "현재 적용할 사용자 프로파일 ID", "Active user profile ID"),
        o("profiles", Kind.ID_LIST, "사용자 업무 프로파일", "User business profiles",
            "- id: DEMO_FINANCE\n  extends: FINANCE\n  overrides:\n    detection:\n      contextBefore: 32",
            id(), named("name", "프로파일 이름", "Profile name"), named("description", "설명", "Description"), enabled(),
            f("extends", Kind.STRING, "DEFAULT", "상위 내장 프리셋 또는 사용자 프로파일", "Parent preset or profile"),
            f("overrides", Kind.PROFILE_OVERRIDES, null, "기존 탐지·보호 설정 Override", "Existing detection and protection overrides"),
            remove(), replace()),
        o("scopes", Kind.ID_LIST, "업무 범위별 정책(신뢰된 호출자 범위 정보가 모든 조건과 일치하면 policy 오버레이 적용, 필수 보호층 유지)",
            "Business scope policies (applied when the trusted caller context matches all conditions)",
            "- id: PRIVATE_LOGS\n  logger: com.example.billing\n  policy:\n    formats:\n      EMAIL: ALL",
            id(), enabled(),
            named("instance", "WAS·JVM 인스턴스 이름(정확히 일치)", "WAS/JVM instance (exact)"),
            named("application", "애플리케이션 이름(정확히 일치)", "Application name (exact)"),
            named("logger", "logger 이름(같거나 점 경계 하위)", "Logger name (equal or dot-separated child)"),
            named("package", "Java 패키지(같거나 점 경계 하위)", "Java package (equal or child)"),
            named("channel", "업무 채널(정확히 일치)", "Business channel (exact)"),
            named("httpPath", "HTTP 경로(같거나 슬래시 경계 하위)", "HTTP path (equal or child)"),
            named("field", "업무 필드 이름(정확히 일치)", "Field name (exact)"),
            named("filePath", "파일 경로(같거나 슬래시 경계 하위)", "File path (equal or child)"),
            named("businessCode", "업무 코드(정확히 일치)", "Business code (exact)"),
            named("country", "국가 코드(대소문자 무시)", "Country code (case-insensitive)"),
            f("policy", Kind.SCOPE_POLICY, null, "이 범위에서 인스턴스 정책 위에 덮어쓸 정책(policy와 같은 키)",
                "Policy overlay for this scope (same keys as policy)"),
            remove(), replace()),
        o("keys", Kind.OBJECT, "키 파일 위치(키 원문은 설정에 넣지 않음, 상대 경로는 설정 파일 기준)",
            "Key file locations (never put key material in the config; relative to the config file)", null,
            o("hmac", Kind.OBJECT, "HMAC 가명 키", "HMAC pseudonym key", null,
                f("id", Kind.STRING, null, "키 ID", "Key ID"), f("file", Kind.STRING, null, "키 파일", "Key file")),
            o("encryption", Kind.OBJECT, "암호화 키(같은 키로 복호화 가능)", "Encryption key", null,
                f("id", Kind.STRING, null, "키 ID", "Key ID"), f("file", Kind.STRING, null, "키 파일", "Key file")),
            o("decryption", Kind.ID_LIST, "복호화 전용 키(키 교체 후 이전 봉투용)", "Decryption-only keys", null,
                f("id", Kind.STRING, null, "키 ID", "Key ID"), f("file", Kind.STRING, null, "키 파일", "Key file"),
                f("remove", Kind.BOOL, Boolean.FALSE, "병합 시 이 id를 삭제", "Delete this id when merging"))),
        // Agent 전용 옵션(CFG-01/21): 운영 YAML(cli-default.yml·관리 jpk.yml·Agent B 독립 YAML)에서만 의미가 있다.
        // 공통 탐지·규칙·포맷·정책은 위 영역을 그대로 쓰며 여기서 다시 정의하지 않는다.
        o("backup", Kind.OBJECT, "관리 설정 백업 보존 정책(CLI 운영 설정 전용, MIG-06/104)",
            "Managed configuration backup retention (operations configuration only)", null,
            i("keep", 20, 1, 1000, "보존할 최대 백업 개수(가장 최근 백업부터 유지)", "Maximum number of backups to keep (newest first)"),
            i("retentionDays", 0, 0, 3650, "백업 보존 기간(일, 0=기간 제한 없음). 기간이 지난 백업은 다음 저장·백업 때 삭제하되 가장 최근 백업 1개는 유지",
                "Backup retention in days (0 = no age limit); expired backups are removed on the next save or backup, keeping the newest one")),
        o("agent", Kind.OBJECT, "Java Agent(WAS 로그 자동 보호) 전용 설정(CLI·Agent 운영 설정 전용, 독립 Java API는 사용하지 않음)",
            "Java Agent (automatic WAS log protection) settings (operations configuration only; not used by the standalone Java API)",
            null,
            f("enabled", Kind.BOOL, Boolean.TRUE, "WAS 로그 자동 보호 사용(false면 연동을 설치하지 않고 상태를 DISABLED로 기록)",
                "Enable automatic WAS log protection (false installs no hooks and reports DISABLED)"),
            f("required", Kind.BOOL, Boolean.FALSE,
                "필수 보호 연동(JUL 출력 시작부 등)을 확보하지 못하면 JVM 시작을 거부(JVM 옵션 required=true로도 켤 수 있음)",
                "Refuse JVM start when mandatory protection hooks (such as the JUL output prologue) cannot be installed"),
            f("hotReload", Kind.BOOL, Boolean.TRUE,
                "명시 연결한 관리 홈(home=)의 검증된 변경을 재시작 없이 적용(끄면 재시작 또는 config reload 요청 시 적용)",
                "Apply verified changes of the linked managed home (home=) without restart (off: on restart or config reload)"),
            i("pollMillis", 500, 100, 60000, "설정 변경 확인 및 로깅 재구성 보조 점검 주기(밀리초)",
                "Interval for configuration checks and logging reconfiguration backstop scans (milliseconds)"),
            i("maxConcurrentProtections", 0, 0, 1024,
                "동시 일반 로그 보호 작업 한도(0=제한 없음). 초과 시 overloadAction 적용, 재시작 적용",
                "Concurrent full log protection limit (0=unlimited). On excess apply overloadAction; restart to apply"),
            e("overloadAction", "MARKER", Arrays.asList("MARKER", "MANDATORY_ONLY"),
                "동시 한도 초과 시 안전 표식 또는 일반 자동 탐지만 일시 생략(필수·강제 보호 유지), 재시작 적용",
                "On excess use safe marker or temporarily skip general automatic detection (retain mandatory and forced protection); restart to apply"),
            i("maxConcurrentFallbacks", 1, 1, 1024,
                "MANDATORY_ONLY 동시 처리 한도. 초과 시 안전 표식, 재시작 적용",
                "Concurrent MANDATORY_ONLY limit. On excess use safe marker; restart to apply"),
            f("accessLog", Kind.BOOL, Boolean.TRUE,
                "Tomcat AccessLogValve 자동 보호 시도(검증된 Tomcat 빌드만 변환, 그 밖에는 UNSUPPORTED 표시)",
                "Try automatic Tomcat AccessLogValve protection (verified Tomcat builds only, otherwise UNSUPPORTED)"),
            f("stdio", Kind.BOOL, Boolean.FALSE,
                "System.out/err 직접 출력 보호(선택 사항, 켜면 모든 표준 출력을 줄 단위로 보호하므로 처리 비용이 늘어남)",
                "Protect direct System.out/err output (optional; protects every standard output line)"),
            f("statistics", Kind.BOOL, Boolean.TRUE,
                "운영 통계(유형·규칙·정책 revision·오류별 건수, 원문·고객 식별값 없음) 집계, 재시작 적용",
                "Collect operational statistics (counts by type, rule, policy revision and error; no raw values); restart to apply"),
            i("statisticsSampling", 1, 1, 1000, "통계 표본 간격(N이면 보호 이벤트 N개 중 1개를 집계, 1=전체), 재시작 적용",
                "Statistics sampling interval (count 1 of every N protected events, 1 = all); restart to apply")));

    /** 운영(CLI·Agent) 설정에서만 의미가 있는 최상위 영역. 독립 API 기본 YAML에는 넣지 않는다(CFG-01/13). */
    private static final List<String> OPERATIONS_ONLY = Collections.unmodifiableList(Arrays.asList("backup", "agent"));

    private static final List<Field> ALL = new ArrayList<Field>();
    private static final Map<String, Field> BY_PATH = new LinkedHashMap<String, Field>();

    static {
        index(ROOT, "");
    }

    private static void index(Field f, String path) {
        f.path = path;
        if (!path.isEmpty()) {
            ALL.add(f);
            BY_PATH.put(path, f);
        }
        String base = f.kind == Kind.OBJECT_LIST || f.kind == Kind.ID_LIST ? path + "[]" : path;
        for (Field c : f.children) {
            index(c, base.isEmpty() ? c.name : base + "." + c.name);
        }
    }

    private ConfigSchema() {
    }

    /** @return 루트 필드 */
    public static Field root() {
        return ROOT;
    }

    // 순환 스키마 없이 실제 설정 필드 정의를 그대로 참조한다.
    static Field profileOverrides() {
        Field[] fields = new Field[PROFILE_SECTIONS.size()];
        for (int i = 0; i < fields.length; i++) {
            fields[i] = ROOT.child(PROFILE_SECTIONS.get(i));
        }
        return o("overrides", Kind.OBJECT, "", "", null, fields);
    }

    /** @return 모든 필드(경로 순) */
    public static List<Field> all() {
        return Collections.unmodifiableList(ALL);
    }

    /** 경로로 필드를 찾는다(patterns[3].id → patterns[].id, policy.actions.EMAIL → policy.actions). 없으면 null. */
    public static Field find(String path) {
        String p = path.replaceAll("\\[\\d+\\]", "[]");
        Field f = BY_PATH.get(p);
        if (f != null) {
            return f;
        }
        int dot = p.lastIndexOf('.');
        if (dot > 0) {
            Field parent = BY_PATH.get(p.substring(0, dot));
            if (parent != null && (parent.kind == Kind.ACTION_MAP || parent.kind == Kind.FORMAT_MAP)) {
                return parent;
            }
        }
        return null;
    }

    /** 설정 검색(UX-05): 경로·이름·설명(ko/en)·허용값에 키워드가 포함된 필드 */
    public static List<Field> search(String keyword) {
        String k = keyword.toLowerCase(Locale.ROOT);
        List<Field> out = new ArrayList<Field>();
        for (Field f : ALL) {
            String hay = (f.path + " " + f.ko + " " + f.en + " " + f.allowed).toLowerCase(Locale.ROOT);
            if (hay.contains(k)) {
                out.add(f);
            }
        }
        return out;
    }

    /** 편집 거리 2 이하의 유사 경로 추천(없으면 null) */
    public static String suggest(String path) {
        String p = path.replaceAll("\\[\\d+\\]", "[]");
        String best = null;
        int bestD = 3;
        for (String c : BY_PATH.keySet()) {
            int d = distance(p, c);
            if (d < bestD) {
                bestD = d;
                best = c;
            }
        }
        return best;
    }

    static int distance(String a, String b) {
        if (Math.abs(a.length() - b.length()) > 2) {
            return 99;
        }
        int[] prev = new int[b.length() + 1];
        int[] cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            prev[j] = j;
        }
        for (int x = 1; x <= a.length(); x++) {
            cur[0] = x;
            for (int y = 1; y <= b.length(); y++) {
                int cost = a.charAt(x - 1) == b.charAt(y - 1) ? 0 : 1;
                cur[y] = Math.min(Math.min(cur[y - 1] + 1, prev[y] + 1), prev[y - 1] + cost);
            }
            int[] t = prev;
            prev = cur;
            cur = t;
        }
        return prev[b.length()];
    }

    /**
     * 스키마 정의의 기본값 트리(값이 있는 필드만, OBJECT는 하위 기본값). JSON Schema·문서용 기준이며 실제 실행 기본값은
     * 내장 기본 YAML 두 개(cli-default.yml, api-default.yml)가 원본이다(CFG-18/19).
     *
     * @return 모든 영역(운영 전용 포함)의 스키마 기본값
     */
    public static Map<String, Object> defaults() {
        return objectDefaults(ROOT, true);
    }

    /**
     * 실행 영역별 스키마 골격(내장 YAML을 정규화할 때 빈 목록·맵 모양을 맞추는 데만 사용).
     *
     * @param operations 운영(CLI·Agent) 영역이면 true(agent 영역 포함)
     * @return 기본값 트리
     */
    public static Map<String, Object> defaults(boolean operations) {
        return objectDefaults(ROOT, operations);
    }

    /**
     * 최상위 영역이 운영(CLI·Agent) 전용인지(독립 API 기본 YAML에 넣지 않음).
     *
     * @param topLevel 최상위 키
     * @return 운영 전용이면 true
     */
    public static boolean operationsOnly(String topLevel) {
        return OPERATIONS_ONLY.contains(topLevel);
    }

    /**
     * 내장 기본 YAML 완전성 검사(CFG-19): 기본값이 정의된 모든 잎과 모든 객체·목록·맵 키가 YAML에 직접 있어야 한다.
     * 코드 기본값으로 누락을 조용히 채우지 않기 위한 배포 결함 검출이다. 기본값이 없는 선택 항목(예: detection.mode)은
     * 주석으로만 안내하므로 요구하지 않는다.
     *
     * @param tree       검증·정규화된 기본 YAML 트리
     * @param operations 운영 영역이면 true(agent 영역도 필수)
     * @return 누락된 경로(없으면 빈 목록)
     */
    public static List<String> missing(Map<String, Object> tree, boolean operations) {
        List<String> out = new ArrayList<String>();
        missing(ROOT, tree, "", operations, out);
        return out;
    }

    @SuppressWarnings("unchecked")
    private static void missing(Field obj, Map<String, Object> tree, String path, boolean operations,
                                List<String> out) {
        for (Field c : obj.children) {
            if (path.isEmpty() && !operations && operationsOnly(c.name)) {
                continue; // 독립 API 기본 YAML은 운영 전용 영역을 갖지 않는다
            }
            String p = path.isEmpty() ? c.name : path + "." + c.name;
            boolean present = tree != null && tree.containsKey(c.name);
            if (c.kind == Kind.OBJECT) {
                Object v = present ? tree.get(c.name) : null;
                if (v instanceof Map) {
                    missing(c, (Map<String, Object>) v, p, operations, out);
                } else if (!present) {
                    out.add(p);
                } else {
                    // 하위 항목이 모두 선택 항목(기본값 없음)인 객체는 "키:" 빈 값으로 둘 수 있다(예: keys.hmac).
                    missing(c, Collections.<String, Object>emptyMap(), p, operations, out);
                }
            } else if (c.kind == Kind.ID_LIST || c.kind == Kind.OBJECT_LIST || c.kind == Kind.STRING_LIST
                    || c.kind == Kind.TYPE_LIST || c.kind == Kind.ACTION_MAP || c.kind == Kind.FORMAT_MAP
                    || c.def != null) {
                // 목록·맵 키와 기본값 있는 잎은 YAML에 직접 적혀 있어야 한다. 기본값 있는 잎의 빈 값(null)은 코드
                // 기본값으로 되돌아가므로 누락과 같게 본다(맵 종류의 빈 값은 "지정 없음"이라 허용).
                boolean emptyLeaf = present && tree.get(c.name) == null && c.kind != Kind.ACTION_MAP
                        && c.kind != Kind.FORMAT_MAP;
                if (!present || emptyLeaf) {
                    out.add(p);
                }
            }
        }
    }

    private static Map<String, Object> objectDefaults(Field obj, boolean operations) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        for (Field c : obj.children) {
            if (obj == ROOT && !operations && operationsOnly(c.name)) {
                continue; // 독립 API 영역에는 운영 전용 영역을 만들지 않는다
            }
            if (c.kind == Kind.OBJECT) {
                m.put(c.name, objectDefaults(c, operations));
            } else if (c.kind == Kind.ID_LIST || c.kind == Kind.OBJECT_LIST || c.kind == Kind.STRING_LIST
                    || c.kind == Kind.TYPE_LIST) {
                m.put(c.name, new ArrayList<Object>());
            } else if (c.kind == Kind.ACTION_MAP || c.kind == Kind.FORMAT_MAP) {
                m.put(c.name, new LinkedHashMap<String, Object>());
            } else if (c.def != null) {
                m.put(c.name, c.def);
            }
        }
        return m;
    }

    // ---------------- 주석 달린 기본 YAML ----------------

    /**
     * 주석 달린 기본 YAML(제품 버전과 같은 스키마). 그대로 읽으면 내장 기본값과 같은 결과다.
     *
     * @param l 주석 언어
     * @return YAML
     */
    public static String defaultYaml(Locale l) {
        return defaultYaml(l, defaults());
    }

    /**
     * 실제 실행 영역의 기본값을 공통 스키마 설명과 함께 추출한다. 운영 전용 최상위 영역(agent)은 values에 있을 때만 쓴다.
     *
     * @param l      주석 언어
     * @param values 기본값 트리
     * @return 주석 달린 YAML
     */
    public static String defaultYaml(Locale l, Map<String, Object> values) {
        StringBuilder b = new StringBuilder();
        b.append(l != null && "ko".equals(l.getLanguage())
                ? "# JPK 설정 파일(jpk.yml). 모든 항목은 선택 사항이며 생략하면 내장 기본값을 씁니다.\n"
                + "# 정규식은 작은따옴표로 쓰면 역슬래시를 그대로 씁니다(예: '\\d{4}'). 큰따옴표에서는 \"\\\\d{4}\"처럼 두 번 씁니다.\n"
                : "# JPK configuration (jpk.yml). Every item is optional; omitted items use built-in defaults.\n"
                + "# Write regular expressions in single quotes to keep backslashes (e.g. '\\d{4}').\n");
        yaml(b, ROOT, 0, l, values);
        return b.toString();
    }

    @SuppressWarnings("unchecked")
    private static void yaml(StringBuilder b, Field obj, int ind, Locale l, Map<String, Object> values) {
        for (Field c : obj.children) {
            if (obj == ROOT && operationsOnly(c.name) && !values.containsKey(c.name)) {
                continue; // 독립 API 기본 YAML에는 운영 전용 영역을 쓰지 않는다
            }
            b.append('\n');
            pad(b, ind).append("# ").append(c.description(l));
            if (!c.allowed.isEmpty() && c.kind == Kind.ENUM) {
                b.append(" [").append(join(c.allowed)).append(']');
            }
            if (c.kind == Kind.INT && c.max > 0 && c.max < Integer.MAX_VALUE) {
                b.append(" (").append(c.min).append("..").append(c.max).append(')');
            }
            b.append('\n');
            Object value = values.get(c.name);
            switch (c.kind) {
                case OBJECT:
                    pad(b, ind).append(c.name).append(":\n");
                    yaml(b, c, ind + 2, l, value instanceof Map
                            ? (Map<String, Object>) value : Collections.<String, Object>emptyMap());
                    break;
                case ID_LIST:
                case OBJECT_LIST:
                case ACTION_MAP:
                case FORMAT_MAP:
                    if (c.example != null) {
                        for (String line : c.example.split("\n")) {
                            pad(b, ind).append("#   ").append(line).append('\n');
                        }
                    }
                    if ((c.kind == Kind.ACTION_MAP || c.kind == Kind.FORMAT_MAP)
                            && (value == null || value instanceof Map && ((Map<?, ?>) value).isEmpty())) {
                        // 지정 없는 유형별 맵은 "키:" 빈 값으로 쓴다(읽으면 빈 맵, null 문자열 표기 방지)
                        pad(b, ind).append(c.name).append(":\n");
                        break;
                    }
                    // fall through: 목록·값 있는 맵은 YAML 직렬화로 쓴다
                case STRING_LIST:
                case TYPE_LIST:
                    for (String line : Yaml.write(Collections.singletonMap(c.name, value)).split("\n")) {
                        pad(b, ind).append(line).append('\n');
                    }
                    break;
                default:
                    if (value == null) {
                        pad(b, ind).append("# ").append(c.name).append(":\n");
                    } else {
                        pad(b, ind).append(c.name).append(": ").append(Yaml.scalarText(value)).append('\n');
                    }
            }
        }
    }

    private static StringBuilder pad(StringBuilder b, int n) {
        for (int x = 0; x < n; x++) {
            b.append(' ');
        }
        return b;
    }

    private static String join(List<String> l) {
        StringBuilder b = new StringBuilder();
        for (String s : l) {
            if (b.length() > 0) {
                b.append(", ");
            }
            b.append(s);
        }
        return b.toString();
    }

    // ---------------- JSON Schema(IDE 자동완성·오류 검출) ----------------

    /**
     * JSON Schema(draft-07) 문서. 설명은 한국어(x-description-en에 영어), 버전 호환 정보는 x-jpk-schema-version.
     *
     * @param productVersion 제품 버전
     * @return 들여쓴 JSON
     */
    public static String jsonSchema(String productVersion) {
        Map<String, Object> s = new LinkedHashMap<String, Object>();
        s.put("$schema", "http://json-schema.org/draft-07/schema#");
        s.put("$id", "https://github.com/UtiliLabs/java-privacy-kit/doc/config/jpk-schema.json");
        s.put("title", "Java Privacy Kit jpk.yml");
        s.put("description", "JPK 설정 파일 스키마. 정책 충돌·정규식 안전성·노출 상한은 JPK 엔진(config validate)이 추가로 검증합니다.");
        s.put("x-jpk-schema-version", VERSION);
        s.put("x-jpk-product-version", productVersion);
        s.putAll(objectSchema(ROOT));
        StringBuilder b = new StringBuilder();
        pretty(b, s, 0);
        return b.append('\n').toString();
    }

    private static Map<String, Object> objectSchema(Field obj) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("type", "object");
        Map<String, Object> props = new LinkedHashMap<String, Object>();
        for (Field c : obj.children) {
            props.put(c.name, schemaOf(c));
        }
        m.put("properties", props);
        m.put("additionalProperties", Boolean.FALSE);
        return m;
    }

    /** 유형 키·유형 ID 목록 항목: 앞뒤 공백 허용, 대소문자 무시(런타임이 대문자로 정규화) */
    private static final String TYPE_KEY_PATTERN = "^\\s*[A-Za-z][A-Za-z0-9_]{1,63}\\s*$";

    /**
     * 열거형 값 스키마: 편집기 자동 완성을 위한 정식 값 목록과, 런타임 정규화(앞뒤 공백 제거·대문자화)와 같은 대소문자 무시 패턴.
     * null은 앞 층·기본값으로 되돌림이다.
     */
    private static Map<String, Object> enumSchema(List<String> allowed) {
        List<Object> exact = new ArrayList<Object>(allowed);
        exact.add(null);
        StringBuilder pattern = new StringBuilder("^\\s*(?:");
        for (int k = 0; k < allowed.size(); k++) {
            if (k > 0) {
                pattern.append('|');
            }
            for (char ch : allowed.get(k).toCharArray()) {
                if (Character.isLetter(ch)) {
                    pattern.append('[').append(Character.toUpperCase(ch)).append(Character.toLowerCase(ch)).append(']');
                } else if (Character.isLetterOrDigit(ch) || ch == '_') {
                    pattern.append(ch);
                } else {
                    pattern.append('\\').append(ch);
                }
            }
        }
        pattern.append(")\\s*$");
        Map<String, Object> lower = new LinkedHashMap<String, Object>();
        lower.put("type", "string");
        lower.put("pattern", pattern.toString());
        Map<String, Object> exactSchema = new LinkedHashMap<String, Object>();
        exactSchema.put("enum", exact);
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("anyOf", Arrays.<Object>asList(exactSchema, lower));
        return m;
    }

    private static Map<String, Object> schemaOf(Field c) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put("description", c.ko);
        m.put("x-description-en", c.en);
        switch (c.kind) {
            case PROFILE_OVERRIDES:
                m.putAll(objectSchema(profileOverrides()));
                m.put("type", Arrays.asList("object", "null"));
                break;
            case SCOPE_POLICY:
                m.putAll(objectSchema(ROOT.child("policy")));
                m.put("type", Arrays.asList("object", "null"));
                break;
            case OBJECT:
                m.putAll(objectSchema(c));
                m.put("type", Arrays.asList("object", "null"));
                break;
            case STRING:
                // 런타임은 문자열 필드의 숫자·불리언 스칼라를 문자열로 변환한다(ConfigTree, FQA-24 스키마 정합).
                m.put("type", Arrays.asList("string", "number", "boolean", "null"));
                break;
            case INT:
                m.put("type", Arrays.asList("integer", "null"));
                m.put("minimum", c.min);
                if (c.max < Long.MAX_VALUE) {
                    m.put("maximum", c.max);
                }
                break;
            case BOOL:
                m.put("type", Arrays.asList("boolean", "null"));
                break;
            case ENUM:
                m.putAll(enumSchema(c.allowed));
                break;
            case STRING_LIST:
            case TYPE_LIST: {
                Map<String, Object> it = new LinkedHashMap<String, Object>();
                it.put("type", "string");
                if (c.kind == Kind.TYPE_LIST) {
                    // 유형 ID는 앞뒤 공백을 지우고 대문자로 정규화한 뒤 검사한다.
                    it.put("pattern", TYPE_KEY_PATTERN);
                }
                m.put("type", Arrays.asList("array", "null"));
                m.put("items", it);
                break;
            }
            case ACTION_MAP:
            case FORMAT_MAP: {
                m.put("type", Arrays.asList("object", "null"));
                // 유형 키는 대소문자 무시(대문자 정규화). 정규화 후 같은 유형이 두 번 나오는 충돌은 런타임이 DUPLICATE_KEY로 거부한다.
                Map<String, Object> names = new LinkedHashMap<String, Object>();
                names.put("pattern", TYPE_KEY_PATTERN);
                m.put("propertyNames", names);
                Map<String, Object> v = new LinkedHashMap<String, Object>();
                if (c.kind == Kind.ACTION_MAP) {
                    v.putAll(enumSchema(c.allowed));
                } else {
                    // null은 그 유형의 명시 설정 해제(앞 층·기본값으로 되돌림)다.
                    v.put("type", Arrays.asList("string", "null"));
                }
                m.put("additionalProperties", v);
                break;
            }
            default: {
                Map<String, Object> item = objectSchema(c);
                if (c.kind == Kind.ID_LIST) {
                    item.put("required", Collections.singletonList("id"));
                }
                m.put("type", Arrays.asList("array", "null"));
                m.put("items", item);
            }
        }
        if (c.def != null && c.kind != Kind.OBJECT) {
            m.put("default", c.def);
        }
        if (c.example != null) {
            m.put("x-example-yaml", c.example);
        }
        return m;
    }

    @SuppressWarnings("unchecked")
    private static void pretty(StringBuilder b, Object v, int ind) {
        if (v instanceof Map) {
            Map<String, Object> m = (Map<String, Object>) v;
            if (m.isEmpty()) {
                b.append("{}");
                return;
            }
            b.append("{\n");
            int k = 0;
            for (Map.Entry<String, Object> e : m.entrySet()) {
                pad(b, ind + 2).append(Json.write(e.getKey())).append(": ");
                pretty(b, e.getValue(), ind + 2);
                b.append(++k < m.size() ? ",\n" : "\n");
            }
            pad(b, ind).append('}');
        } else if (v instanceof List) {
            List<Object> l = (List<Object>) v;
            b.append('[');
            for (int k = 0; k < l.size(); k++) {
                if (k > 0) {
                    b.append(", ");
                }
                pretty(b, l.get(k), ind);
            }
            b.append(']');
        } else {
            b.append(Json.write(v));
        }
    }
}
