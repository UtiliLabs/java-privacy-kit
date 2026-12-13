# Java API 참조

독립 API의 `automaticDetection(false)` 또는 `detection.automatic: false`는 자동 후보를 생략하며, 발견된 필수 후보의 정책 우회 금지와는 별개입니다. 관리형 CLI/Agent의 필수 자동 탐지 유지와 혼동하지 마세요. [실행 범위](../guide/10-agent.md#자동-탐지-off와-필수-보호층).

[홈](../../README.md) · [전체 목차](../user-guide.md) · [Java API 가이드](../guide/03-java-api.md) · [실행 예제](../examples/README.md)

<br>

## 1. 업무에 맞는 진입점

| 업무 | 클래스 |
|---|---|
| 간편 기본 처리 | `Jpk` |
| 상세 및 정책 처리 | `PrivacyKit` / `PrivacyKit.Builder` |
| 설정 | `JpkConfig` → `PrivacyKit.builder(config)` |
| 탐지·보호 결과 | `DetectionResult`, `Finding`, `ProtectionResult` |
| 규칙 | `ForcedRule`, `DetectionPattern` |
| 규칙 추천 | `RuleAdvisor`, `RuleSuggestionRequest`, `RuleSuggestionResult` |
| 확장 | `CustomProtector`, `ProtectionListener`·`ProtectionEvent`, `DtoAdapter` (`io.javaprivacykit.spi`) |
| 입력·파일 | `StructuredInput`, `ObjectProtection`, `FileScanner`, `FileProtection`, `StreamProtection` |

API는 독립 설정을 사용합니다. 설정 스냅샷은 `PrivacyKit.builder(config).build()` 또는 같은 의미의 `PrivacyKit.builder().config(config).build()`로 인스턴스에 적용합니다. 입력 형식 `InputFormat`은 `io.javaprivacykit.protection` 패키지에 있습니다. CLI 관리자 기능은 일반 Java API에서 수행하지 않습니다. `internal`과 CLI 내부 클래스는 사용자 API가 아닙니다. Java 8 호환 문법으로 작성한 전체 실행 예제를 가이드에서 제공합니다.

<br>

## 샘플 기반 규칙 추천 API

추천은 현재 `PrivacyKit` 인스턴스의 유효 설정을 기준으로 수행하며 일반 탐지·보호 실행 중 자동 호출되지 않습니다.

| 구성 | API | 의미 |
|---|---|---|
| 간편 요청 | `RuleAdvisor.suggest(kit, sample, target)` | 한 샘플에서 target 값의 모든 발생 위치 |
| 상세 요청 | `RuleSuggestionRequest.builder()` | `marked(...)`, `value(text, value[, occurrence])`, `target(text, start, end)`, `negative(...)`, `type(...)`, `format(...)`, `maxSuggestions(1~3)` |
| 선택 좌표 | `Target.start()`·`end()` | 0-based UTF-16 반개구간 |
| 실행 | `RuleAdvisor.suggest(kit, request)` | 이 인스턴스의 설정 스냅샷 기준(인스턴스는 닫지 않음). 다른 기준은 `RuleAdvisor.suggestWithConfig(config, request)` |
| 결과 | `RuleSuggestionResult` | `status()`, `targets()`(대상별 현재 상태·탐지 유형·그룹), `suggestions()`, `best()`, `baseRevision()`, `reasons()` |
| 후보 | `RuleSuggestion` | `kind()`, `status()`, `yaml()`, `ruleIds()`, 검증 수치, `preview()`(실데이터 대신 안전하게 가린 내용 또는 합성 예시) |
| 적용 | `suggestion.applyTo(config)` | 검증된 후보를 동일 기준 설정에 병합하여 새 스냅샷 생성. 충돌·기준 변경 시 재추천 |

| 상태 | 의미 |
|---|---|
| `ALREADY_PROTECTED` | 현재 설정이 모든 대상을 요청 수준으로 보호, 후보 없음 |
| `VERIFIED` | 첫 후보가 모든 샘플에서 대상 보호, 추가 보호·정상 샘플 변경·기존 보호 감소 없음 |
| `NEEDS_REVIEW` | 후보는 있으나 미보호·추가 보호·정상 샘플 변경 등 확인 필요 |
| `UNAVAILABLE` | 근거 있는 후보 없음(추가 샘플 필요) |

후보 방식(`kind`)은 `TYPE_FORMAT`, `TYPE_ENABLE`, `FIELD_RULE`, `PATTERN_RULE`, `RECORD_RULE`, `RECORD_LAYOUT`, `CONTEXT_DICTIONARY` 중에서 검토합니다. 대상은 `field(text, key)`, `record(text, line)` 또는 값·범위로 지정할 수 있습니다. `group(number, type, format)`은 이후 추가하는 대상의 그룹과 설정을 지정합니다. `fixedWidth(charset, unit)`은 바이트 또는 코드 포인트 레이아웃을 요청합니다. 한도는 샘플 50개, 대상 100개, 전체 100,000 UTF-16 코드 단위, 그룹 10개입니다.

추천 요청과 결과는 불변입니다. **요청의 `Sample.text()`는 호출자가 제공한 원문을 반환**하므로 요청을 일반 직렬화·로그·공유 캐시에 넣지 않습니다. 결과와 안전한 진단에는 실데이터 원문을 포함하지 않습니다. 원본 인스턴스, 다른 인스턴스 및 CLI 운영 설정은 변경하지 않습니다. 불완전하거나 검증에 실패한 후보를 성공으로 해석하지 않습니다.

[독립 API 적용 예제](../guide/03-java-api.md#추천-설정을-java-api에서-사용하기) · [추천의 사용자 흐름](../guide/07-rules.md#샘플로-마스킹-규칙-추천받기)

<br>

### 추천 요청과 결과의 상세 계약

패키지: `io.javaprivacykit.advisor`.

| `RuleSuggestionRequest` / `Builder` | 인자 및 반환 의미 |
|---|---|
| `of(String sample, String target)` | 단일 샘플에서 값의 모든 비중첩 발생을 선택한 요청 |
| `builder()` | 새 요청 Builder |
| `target(String text, int start, int end)` | UTF-16 원문 범위(시작 포함, 끝 제외); 유효 문자 경계 |
| `value(String text, String value)` | 정확히 같은 값의 모든 발생 선택 |
| `value(String text, String value, int occurrence)` | 발생 순번 1부터, 0은 전체 발생 |
| `marked(String marked)` | `[[값]]` 해석, `\[[`·`\]]`는 실제 표시 문자 |
| `negative(String text)` | 정상 예시 추가; 기존 오탐 제외 설정/정책은 변경하지 않음 |
| `type(PrivacyType t)` | 보호 유형 지정, null은 자동 선택 |
| `targetIntent(int sampleIndex, int targetIndex, PrivacyType type, String format)` | 기존 대상의 유형·형식 변경. 0-based 번호, 유형 null은 요청 기본값, 형식 null은 기존 개별 형식 유지. 개별 지정 대상은 자동 그룹화 |
| `format(String f)` | 기존 마스킹 DSL; 기본 `ALL;SEPARATORS:MASK` |
| `maxSuggestions(int n)` | 최대 후보 1~3, 기본 3 |
| `build()` | 불변 요청; 빈 대상·잘못된 좌표·충돌·한도 위반은 예외 |
| `samples()` / `type()` / `format()` / `maxSuggestions()` | 요청에 설정된 샘플 목록·유형·형식·후보 한도 |

`Sample.text()`는 원문, `targets()`는 변경 불가 선택 구간 목록, `negative()`는 음성 여부를 반환합니다. `Target.start()`·`end()`는 원문 기준 UTF-16 좌표입니다. 요청의 총량은 양성·음성 합계 100,000 UTF-16 코드 단위, 샘플 50개, 대상 100개입니다. `toString()`은 원문을 노출하지 않습니다.

<br>

| `RuleSuggestionResult` / `TargetResult` | 반환 의미 |
|---|---|
| `status()` | 전체 추천 상태 |
| `baseRevision()` | 기준 revision(독립 기본은 0); revision만으로 다른 독립 설정의 동일성을 보장하지 않음 |
| `targets()` / `protectedNow()` | 대상별 현재 상태 및 이미 충족된 대상 수 |
| `suggestions()` / `best()` | 순위순 후보 목록, 첫 후보(없으면 null) |
| `reasons()` | 전체 언어 독립 근거·경고 코드 |
| `TargetResult.sample()` | 요청의 샘플 번호(0부터) |
| `start()` / `end()` | 원문 좌표 |
| `current()` | `PROTECTED`, `PARTIAL`, `UNPROTECTED` |
| `detectedType()` | 탐지한 유형 ID(없으면 null) |
| `group()` | 그룹 번호(1부터; 이미 보호된 대상은 0) |
| `requestedType()` / `requestedFormat()` | 명시 요청 유형(null이면 자동) 및 요청 형식 |
| `typeValidation()` | 내장 유형 값 검사 결과(업무 정의 유형 등은 null) |
| `typeConflict()` | 명시 형식형 유형과 실제 인식한 다른 형식형 유형이 충돌했는지 여부 |

<br>

| `RuleSuggestion` | 반환 의미 |
|---|---|
| `kind()` / `status()` | 추천 방식 및 `VERIFIED` 또는 `NEEDS_REVIEW` |
| `type()` / `ruleIds()` | 대표 유형 및 새 규칙 ID 목록; 복수 그룹은 YAML과 대상별 결과도 확인 |
| `yaml()` / `reasons()` | 최소 변경 YAML 및 후보 근거 코드 |
| `targets()` / `protectedTargets()` | 전체 대상 수 및 요청 수준 충족 수 |
| `extraProtected()` | 양성 샘플 대상 밖 추가 보호 문자 수 |
| `negativeChanged()` | 정상 예시 추가 보호 문자 수 |
| `reducedProtection()` | 기존 보호 감소 문자 수 |
| `preview()` | 안전한 미리보기 목록; 제공되지 않을 수 있음 |
| `applyTo(JpkConfig base)` | 검증된 후보를 기존 기준에 병합한 새 설정; 원본 불변 |

`RuleAdvisor.suggestWithConfig(JpkConfig base, RuleSuggestionRequest request)`는 독립 설정 기준입니다. `suggest(PrivacyKit baseline, JpkConfig base, Function<JpkConfig, PrivacyKit> factory, RuleSuggestionRequest request)`는 고급 연동용입니다. 기준 인스턴스는 호출자가 소유하고 후보 인스턴스는 추천 호출이 닫습니다. 같은 유효 설정을 유지하는 factory를 사용해야 합니다. 일반 개발자는 `RuleAdvisor.suggest(kit, ...)`를 우선 사용합니다.

<br>

**대표 클래스 바로가기:** [Jpk](#jpk) · [PrivacyKit](#privacykit) · [PrivacyKit.Builder](#privacykitbuilder) · [RuleAdvisor](#ruleadvisor) · [DetectionResult](#detectionresult) · [ProtectionResult](#protectionresult) · [JpkConfig](#jpkconfig) · [StructuredInput](#structuredinput) · [FileProtection](#fileprotection) · [StreamProtection](#streamprotection)

<br>

## 2. 클래스별 공개 멤버

패키지와 타입을 명확히 보이도록 공개 시그니처를 클래스별로 정리합니다. 상속된 Object 메서드 전체를 나열하지 않습니다. 생성된 enum 메서드 및 내부 연동 보조 클래스는 업무 진입점과 구별합니다.

<br>

### `DetectionResult`

패키지: `io.javaprivacykit` · 탐지 결과

```java
public java.util.List<detection.Finding> findings();
public int count();
public detection.Completeness completeness();
public java.util.List<String> diagnostics();
public int inputLength();
public long elapsedNanos();
public long policyRevision();
public java.util.Map<classification.PrivacyType, Integer> countsByType();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `findings()` | 탐지 결과 목록(시작 위치 순, 변경 불가)을 돌려준다. |
| `count()` | 탐지 건수를 돌려준다. |
| `completeness()` | 검사 완료 상태를 돌려준다. |
| `diagnostics()` | 안전한 진단 코드(원문 없음, 예: INPUT_LIMIT_EXCEEDED)를 돌려준다. |
| `inputLength()` | 입력 길이(문자)를 돌려준다. |
| `elapsedNanos()` | 처리 시간(나노초)을 돌려준다. |
| `policyRevision()` | 적용 정책 revision을 돌려준다. |
| `countsByType()` | 유형별 건수(입력 순서 유지)를 돌려준다. |
| `toString()` | 원문 없이 건수·상태만 표시한다. |

<br>

### `Jpk`

패키지: `io.javaprivacykit` · 간편 정적 API

```java
public static String mask(CharSequence);
public static String maskText(CharSequence, protection.ProtectOptions);
public static String mask(classification.PrivacyType, CharSequence);
public static String mask(classification.PrivacyType, CharSequence, String);
public static ProtectionResult protect(CharSequence);
public static ProtectionResult protect(CharSequence, protection.ProtectOptions);
public static DetectionResult detect(CharSequence);
public static DetectionResult detect(CharSequence, detection.DetectOptions);
public static ValidationResult validate(classification.PrivacyType, CharSequence);
public static classification.ProtectionState classify(CharSequence);
public static VerifyResult verify(CharSequence);
public static VerifyResult verify(CharSequence, protection.ProtectOptions);
public static PrivacyKit load(java.nio.file.Path...);
public static metadata.Version version();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `mask(CharSequence)` | 텍스트의 개인정보·비밀정보를 유형별 기본 방식으로 마스킹한다(PrivacyKit.mask(CharSequence)). · 인자: text - 입력(null이면 빈 문자열) · 반환: 마스킹된 텍스트 |
| `maskText(CharSequence,protection.ProtectOptions)` | 호출별 옵션으로 마스킹한다(예: 프리셋 ProtectOptions.defaults().policy(Policy.of(Preset.STRICT))). 유형 지정 가림 mask(PrivacyType, CharSequence)와 null 인자 overload가 모호하지 않도록 별도 이름을 쓴다. · 인자: text - 입력 · 인자: options - 옵션(이 호출에만 적용) · 반환: 마스킹된 텍스트 |
| `mask(classification.PrivacyType,CharSequence)` | 지정 유형 값을 정책 포맷으로 마스킹한다(PrivacyKit.mask(PrivacyType, CharSequence)). · 인자: type - 유형 · 반환: 마스킹된 값 |
| `mask(classification.PrivacyType,CharSequence,String)` | 지정 유형 값을 포맷 표현식으로 마스킹한다(예: "KEEP_LAST:4", PrivacyKit.mask(PrivacyType, CharSequence, String)). 원문이 남는 결과는 완전 제거 표기가 되고, 탐지 전용 포맷(DETECT_ONLY)은 값을 그대로 돌려준다. · 인자: type - 유형 · 인자: format - 포맷 표현식 · 반환: 마스킹된 값 · 예외: PrivacyKitException - 인자가 null일 때(INVALID_ARGUMENT), 포맷이 잘못되었거나 유형에 허용되지 않을 때(INVALID_CONFIG) |
| `protect(CharSequence)` | 정책 액션 전체를 적용해 보호한다(PrivacyKit.protect(CharSequence)). 키가 필요한 HMAC·ENCRYPT는 기본 인스턴스에 키가 없으므로 안전하게 REDACT된다. · 인자: text - 입력 · 반환: 보호 결과 |
| `protect(CharSequence,protection.ProtectOptions)` | 호출별 옵션으로 보호한다. · 인자: text - 입력 · 인자: options - 옵션(이 호출에만 적용) · 반환: 보호 결과 |
| `detect(CharSequence)` | 탐지만 수행한다(값 변경 없음, 결과에 원문 없음). · 인자: text - 입력 · 반환: 탐지 결과 |
| `detect(CharSequence,detection.DetectOptions)` | 호출별 옵션으로 탐지한다. · 인자: text - 입력 · 인자: options - 옵션(이 호출에만 적용) · 반환: 탐지 결과 |
| `validate(classification.PrivacyType,CharSequence)` | 값이 유형 형식에 맞는지 검사한다(체크섬 통과는 실재 증명이 아님). · 인자: type - 유형 · 반환: 결과 |
| `classify(CharSequence)` | 값의 보호 상태를 외형으로 분류한다(실제 암호화 판정 아님). · 반환: 보호 상태 |
| `verify(CharSequence)` | 기본 정책으로 입력에 보호되지 않은 개인정보·비밀정보가 남았는지 독립 검사한다. protect(CharSequence)와 같은 정책을 쓴다. · 인자: text - 검사할 입력(보호 결과 등) · 반환: 검사 결과(ok=false면 잔존 항목 포함) |
| `verify(CharSequence,protection.ProtectOptions)` | 호출별 옵션(업무 범위·호출 정책·모드·마스킹 전용)으로 잔존 여부를 검사한다. 같은 옵션의 protect(CharSequence, ProtectOptions)와 같은 정책 해석을 쓴다. · 인자: text - 검사할 입력(보호 결과 등) · 인자: options - 옵션(이 호출에만 적용, null이면 기본) · 반환: 검사 결과(ok=false면 잔존 항목 포함) |
| `load(java.nio.file.Path...)` | 독립형 YAML 설정으로 새 인스턴스를 만든다(생성 시 한 번 읽음, 공유 기본 인스턴스와 무관). 호출자가 재사용·close한다. · 인자: files - 설정 파일(여러 개면 뒤가 우선) · 반환: 인스턴스 |
| `version()` | 실제 로딩된 JPK 버전(진단용)을 돌려준다. |

<br>

### `PrivacyKit.Builder`

패키지: `io.javaprivacykit` · 독립 인스턴스 구성

```java
public PrivacyKit.Builder config(config.JpkConfig);
public PrivacyKit.Builder mode(policy.DetectionMode);
public PrivacyKit.Builder enable(classification.PrivacyType...);
public PrivacyKit.Builder disable(classification.PrivacyType...);
public PrivacyKit.Builder enableGroup(classification.TypeGroup);
public PrivacyKit.Builder disableGroup(classification.TypeGroup);
public PrivacyKit.Builder automaticDetection(boolean);
public PrivacyKit.Builder dictionaries(config.JpkConfig);
public PrivacyKit.Builder layouts(config.JpkConfig);
public PrivacyKit.Builder contextDistance(int, int);
public PrivacyKit.Builder contextKeyword(String, classification.PrivacyType);
public PrivacyKit.Builder fieldKey(String, classification.PrivacyType);
public PrivacyKit.Builder maxInputChars(int);
public PrivacyKit.Builder scope(policy.PolicyScope);
public PrivacyKit.Builder policy(policy.Policy);
public PrivacyKit.Builder rule(detection.ForcedRule);
public PrivacyKit.Builder pattern(detection.DetectionPattern);
public PrivacyKit.Builder hmacKey(String, byte[]);
public PrivacyKit.Builder encryptionKey(String, byte[]);
public PrivacyKit.Builder decryptionKey(String, byte[]);
public PrivacyKit.Builder customProtector(classification.PrivacyType, spi.CustomProtector);
public PrivacyKit.Builder protectOptions(protection.ProtectOptions);
public PrivacyKit.Builder listener(spi.ProtectionListener);
public PrivacyKit build();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `config(config.JpkConfig)` | 설정 스냅샷을 이 빌더에 적용하고 규칙 추천의 기준 설정으로 지정한다(PrivacyKit.builder().config(cfg).build()는 PrivacyKit.builder(cfg).build()와 같다). 설정이 정하는 항목(탐지 모드·자동 탐지·문맥 거리·최대 입력·유형 활성/비활성·문맥 키워드·필드 키·정책·업무 범위·보호 옵션· 패턴·강제 규칙·사전·레이아웃)은 앞서 지정한 값을 버리고 이 설정 값으로 바뀐다. 리스너·사용자 정의 보호기와 설정에 키 파일이 없을 때 코드로 지정한 키는 유지한다. 코드로 덧붙일 설정은 이 메서드 뒤에 지정한다(나중 지정이 우선). 설정의 키 파일은 이때 읽는다. 예외가 나면 이 빌더를 버리고 새로 만든다. · 인자: config - 적용할 설정(null 불가) · 예외: PrivacyKitException - config가 null일 때(INVALID_ARGUMENT), 설정을 적용할 수 없을 때(INVALID_CONFIG), 키 파일을 읽을 수 없을 때(IO_FAILED) |
| `mode(policy.DetectionMode)` | 탐지 모드(기본 BALANCED) · 인자: m - 탐지 모드 |
| `enable(classification.PrivacyType...)` | 유형을 탐지 대상에 추가한다(옵트인 유형 활성화 등). · 인자: types - 유형 목록 |
| `disable(classification.PrivacyType...)` | 유형을 탐지 대상에서 뺀다. 필수 보호층 유형은 뺄 수 없다. · 예외: PrivacyKitException - 필수 보호층 유형(ErrorCode.INVALID_CONFIG) · 인자: types - 유형 목록 |
| `enableGroup(classification.TypeGroup)` | 그룹 전체를 탐지 대상에 추가한다. · 인자: group - 그룹 |
| `disableGroup(classification.TypeGroup)` | 그룹의 비필수 유형을 뺀다(필수 보호층 유형은 유지). · 인자: group - 그룹 |
| `automaticDetection(boolean)` | 자동 탐지 실행 여부(false여도 강제 규칙은 독립 동작) · 인자: on - 사용 여부 |
| `dictionaries(config.JpkConfig)` | 사전 설정을 불변 설정에서 가져와 빌드 전에 한 번 컴파일한다. · 인자: source - 원본 |
| `layouts(config.JpkConfig)` | 전문 레이아웃 설정을 불변 설정에서 가져와 빌드 전에 한 번 검증한다. · 인자: source - 원본 |
| `contextDistance(int,int)` | 문맥 키워드 근접 거리(후보 앞·뒤 문자 수 0~256) · 인자: before - 수 · 인자: after - 수 |
| `contextKeyword(String,classification.PrivacyType)` | 사용자 정의 문맥 키워드. 후보 근처에 있으면 해당 유형 근거로 쓴다. · 인자: type - 개인정보 유형 |
| `fieldKey(String,classification.PrivacyType)` | 사용자 필드 키 정규식: JSON 키·key=value 키·XML 요소명·컬럼명이 정규식과 전체 일치하면 그 값을 해당 유형으로 탐지한다(내장 키 사전에 없는 키만). 예: fieldKey("(?i)cust_?no\|member_?id", PrivacyType.CUSTOMER_ID) · 예외: PrivacyKitException - 안전하지 않은 정규식(ErrorCode.INVALID_CONFIG) · 인자: type - 개인정보 유형 |
| `maxInputChars(int)` | 입력 최대 문자 수(초과분은 검사하지 않고 PARTIAL, 보호 시 기본 안전 대체) · 인자: chars - 수 |
| `scope(policy.PolicyScope)` | 업무 범위별 정책을 등록한다. 호출 시 ProtectOptions.context의 신뢰된 범위 정보가 일치하면 이 정책을 쓴다. · 인자: s - 범위 정책 · 예외: PrivacyKitException - null 또는 같은 ID 중복(ErrorCode.INVALID_ARGUMENT) |
| `policy(policy.Policy)` | 보호 정책(기본: 내장 기본 정책) · 인자: p - 정책 |
| `rule(detection.ForcedRule)` | 강제 규칙 추가(같은 ID는 거부) |
| `pattern(detection.DetectionPattern)` | 사용자 자동 탐지 패턴 추가(같은 ID 거부, 최대 256개). 자동 탐지 OFF이면 실행하지 않는다. |
| `hmacKey(String,byte[])` | HMAC 가명 키(32바이트, 키 ID 1~32자). 키 바이트는 복사 보관한다. · 인자: keyId - 키 ID · 인자: key - 키 |
| `encryptionKey(String,byte[])` | 암호화 키(AES-256, 32바이트). 같은 키로 복호화도 할 수 있다. · 인자: keyId - 키 ID · 인자: key - 키 |
| `decryptionKey(String,byte[])` | 복호화 전용 키(키 교체 후 이전 키로 만든 봉투 복호화용) · 인자: keyId - 키 ID · 인자: key - 키 |
| `customProtector(classification.PrivacyType,spi.CustomProtector)` | CUSTOM 액션 처리기(신뢰된 개발자 코드만, 설정에서 클래스 로딩 없음) · 인자: type - 개인정보 유형 |
| `protectOptions(protection.ProtectOptions)` | 인스턴스 기본 보호 옵션(호출별 옵션을 주지 않은 protect·mask에 적용, 기본: 안전 대체·재검사) |
| `listener(spi.ProtectionListener)` | NOTIFY 이벤트 리스너(원문 없는 로컬 이벤트) |
| `build()` | 새 인스턴스를 돌려준다. |

<br>

### `PrivacyKit`

패키지: `io.javaprivacykit` · 독립 인스턴스 및 업무 처리

```java
public static PrivacyKit create();
public static PrivacyKit.Builder builder();
public static PrivacyKit.Builder builder(config.JpkConfig);
public static PrivacyKit fromYaml(java.nio.file.Path...);
public DetectionResult detect(CharSequence);
public java.util.List<policy.PolicyScope> scopes();
public protection.ProtectOptions defaultOptions();
public DetectionResult detect(CharSequence, detection.DetectOptions);
public String selectLayout(CharSequence);
public boolean hasRecordSettings();
public ProtectionResult protectRecord(CharSequence, String, protection.ProtectOptions);
public ProtectionResult protectRecordBytes(byte[], String, protection.ProtectOptions);
public ProtectionResult protect(CharSequence);
public ProtectionResult protect(CharSequence, protection.ProtectOptions);
public String mask(CharSequence);
public String maskText(CharSequence, protection.ProtectOptions);
public String mask(classification.PrivacyType, CharSequence);
public String mask(classification.PrivacyType, CharSequence, String);
public ValidationResult validate(classification.PrivacyType, CharSequence);
public classification.ProtectionState classify(classification.PrivacyType, CharSequence);
public classification.ProtectionState classify(CharSequence);
public VerifyResult verify(CharSequence);
public VerifyResult verify(CharSequence, protection.ProtectOptions);
public String encrypt(CharSequence);
public String hmac(classification.PrivacyType, CharSequence);
public String decrypt(String);
public SimulationResult simulate(CharSequence);
public SimulationResult simulate(CharSequence, policy.Policy);
public SimulationResult simulateWith(CharSequence, PrivacyKit);
public java.util.List<String> testRules();
public java.util.List<DetectionResult> detectBatch(java.util.List<? extends CharSequence>);
public java.util.List<DetectionResult> detectBatch(java.util.List<? extends CharSequence>, detection.DetectOptions);
public java.util.List<ProtectionResult> protectBatch(java.util.List<? extends CharSequence>);
public java.util.List<ProtectionResult> protectBatch(java.util.List<? extends CharSequence>, protection.ProtectOptions);
public RuntimeStatus status();
public java.util.Set<classification.PrivacyType> enabledTypes();
public policy.DetectionMode mode();
public policy.Policy policy();
public java.util.Map<String, detection.DetectionPattern> patterns();
public java.util.Map<String, detection.ForcedRule> rules();
public void close();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `create()` | 내장 기본 설정(api-default.yml)으로 보호 엔진을 만든다. 사용 후 close()로 키 자료를 지운다. · 반환: 새 보호 엔진 · 예외: PrivacyKitException - 내장 기본 설정을 읽을 수 없을 때(INVALID_CONFIG) |
| `builder()` | 내장 기본 설정에서 시작하는 엔진 빌더를 만든다. · 반환: 새 빌더 |
| `builder(config.JpkConfig)` | 설정 스냅샷에서 시작하는 엔진 빌더를 만든다. 설정은 바뀌지 않는다. PrivacyKit.builder().config(config)와 같다. · 인자: config - 시작 설정(null 불가) · 반환: 새 빌더 · 예외: PrivacyKitException - config가 null일 때(INVALID_ARGUMENT), 설정을 적용할 수 없을 때(INVALID_CONFIG), 설정의 키 파일을 읽을 수 없을 때(IO_FAILED) |
| `fromYaml(java.nio.file.Path...)` | YAML 설정 파일들을 순서대로 병합해 보호 엔진을 만든다. · 인자: files - 설정 파일(앞에서 뒤 순서로 덮어씀) · 반환: 새 보호 엔진 · 예외: PrivacyKitException - 파일을 읽을 수 없을 때(IO_FAILED), 설정이 잘못되었을 때(INVALID_CONFIG) |
| `detect(CharSequence)` | 기본 탐지 옵션으로 입력의 개인정보·비밀정보를 탐지한다. 원문은 결과에 담지 않고 위치·유형만 돌려준다. · 인자: input - 검사할 입력 · 반환: 탐지 결과(검사 완전성 포함) · 예외: PrivacyKitException - 닫힌 엔진(CLOSED), 입력을 읽을 수 없을 때(INVALID_ARGUMENT) |
| `scopes()` | 등록한 업무 범위 정책(등록 순서, 변경 불가)을 돌려준다. |
| `defaultOptions()` | 이 인스턴스의 기본 호출 옵션(설정의 protect.failClosed·recheck 반영). 신뢰된 업무 범위 정보만 더해 호출할 때 kit.protect(text, kit.defaultOptions().context(ctx))처럼 쓴다. · 반환: 기본 호출 옵션(불변) |
| `detect(CharSequence,detection.DetectOptions)` | 지정한 탐지 옵션(모드·유형 한정·자동 탐지·업무 범위)으로 입력을 탐지한다. 실제 보호와 같은 유효 정책을 쓴다. · 인자: input - 검사할 입력 · 인자: options - 탐지 옵션(null이면 기본) · 반환: 탐지 결과(검사 완전성 포함) · 예외: PrivacyKitException - 닫힌 엔진(CLOSED), 잘못된 입력(INVALID_ARGUMENT) |
| `selectLayout(CharSequence)` | 고정폭 전문에 맞는 레코드 레이아웃을 고른다. · 인자: record - 전문 한 건 · 반환: 선택된 레이아웃 ID, 맞는 레이아웃이 없으면 null · 예외: PrivacyKitException - 레이아웃이 모호하거나 전문이 레이아웃 계약을 어길 때(INVALID_ARGUMENT) |
| `hasRecordSettings()` | 고정폭 레이아웃·업무 사전처럼 입력 전체를 함께 봐야 하는 설정이 있는지 알려 준다(스트림 분할 판단용). · 반환: 레이아웃 또는 사전 설정이 있으면 true |
| `protectRecord(CharSequence,String,protection.ProtectOptions)` | 지정한 고정폭 레이아웃으로 전문 한 건을 보호한다. 필드 폭과 앞뒤 정상 영역을 유지한다. · 인자: record - 전문 한 건(문자 좌표 레이아웃) · 인자: id - 레이아웃 ID · 인자: options - 호출 옵션(null이면 인스턴스 기본) · 반환: 보호 결과 · 예외: PrivacyKitException - 레이아웃이 없거나 전문이 맞지 않을 때(INVALID_ARGUMENT) |
| `protectRecordBytes(byte[],String,protection.ProtectOptions)` | 지정한 고정폭 레이아웃의 문자셋으로 바이트 전문을 엄격 해석해 보호한다. · 인자: record - 전문 바이트 · 인자: id - 레이아웃 ID · 인자: options - 호출 옵션(null이면 인스턴스 기본) · 반환: 보호 결과 · 예외: PrivacyKitException - 레이아웃이 없거나 바이트를 해석할 수 없을 때(INVALID_ARGUMENT) |
| `protect(CharSequence)` | 인스턴스 기본 호출 옵션으로 입력의 개인정보·비밀정보를 보호한다. 보호 후 남은 값을 다시 검사하고, 검사할 수 없는 구간은 안전 표식으로 바꾼다. · 인자: input - 보호할 입력 · 반환: 보호 결과(보호된 문자열·항목·완전성·경고) · 예외: PrivacyKitException - 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT) |
| `protect(CharSequence,protection.ProtectOptions)` | 호출 옵션(모드·정책·업무 범위·실패 처리·재검사)으로 입력을 보호한다. 옵션은 인스턴스 설정을 바꾸지 않는다. · 인자: input - 보호할 입력 · 인자: options - 호출 옵션(null이면 인스턴스 기본) · 반환: 보호 결과 · 예외: PrivacyKitException - 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT) |
| `mask(CharSequence)` | 입력을 마스킹 전용(비가역 가림·REDACT·REPLACE)으로 보호한 문자열만 돌려준다. 정책의 HMAC·ENCRYPT·HASH·CUSTOM·BLOCK 액션은 실행하지 않고 유형 포맷의 가림(대체 포맷이면 REDACT·REPLACE)으로 낮추며, NOTIFY 이벤트도 보내지 않는다. 필수 보호층은 그대로 적용되고, 검사하지 못한 구간은 원문 대신 안전 표식이 된다. 정책 액션 전체가 필요하면 protect(CharSequence)를 쓴다. · 인자: input - 보호할 입력 · 반환: 보호된 문자열 · 예외: PrivacyKitException - 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT) |
| `maskText(CharSequence,protection.ProtectOptions)` | 호출 옵션으로 마스킹 전용 보호를 하고 문자열만 돌려준다. 문자열만 돌려주므로 실패 시 안전 대체를 항상 적용한다. 유형 지정 가림 mask(PrivacyType, CharSequence)와 null 인자 overload가 모호하지 않도록 별도 이름을 쓴다. · 인자: input - 보호할 입력 · 인자: options - 호출 옵션(null이면 인스턴스 기본, failClosed는 항상 적용) · 반환: 보호된 문자열 · 예외: PrivacyKitException - 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT) |
| `mask(classification.PrivacyType,CharSequence)` | 값 하나를 지정 유형의 현재 정책 포맷으로 가린다. 결과에 원문이 남으면 완전 제거 표기를 돌려준다. · 인자: type - 개인정보 유형 · 인자: value - 가릴 값 · 반환: 가린 값 · 예외: PrivacyKitException - type 또는 value가 null일 때(INVALID_ARGUMENT) |
| `mask(classification.PrivacyType,CharSequence,String)` | 값 하나를 지정 포맷으로 가린다. 유형별 노출 상한을 넘거나 원문이 남는 결과는 완전 제거 표기가 된다. 탐지 전용 포맷(DETECT_ONLY, 또는 유형 기본이 탐지 전용인 유형의 DEFAULT)은 가리지 않고 값을 그대로 돌려준다. 필수 보호 유형에는 탐지 전용 포맷을 지정할 수 없다(INVALID_CONFIG). · 인자: type - 개인정보 유형 · 인자: value - 가릴 값 · 인자: format - 마스킹 포맷(예: KEEP_LAST:4) · 반환: 가린 값 · 예외: PrivacyKitException - 인자가 null일 때(INVALID_ARGUMENT), 포맷이 잘못되었거나 유형에 허용되지 않을 때(INVALID_CONFIG) |
| `validate(classification.PrivacyType,CharSequence)` | 값이 유형의 형식·검증 규칙(체크섬·날짜 등)을 만족하는지 검사한다. 자동 탐지 활성 상태와 무관하다. · 인자: type - 개인정보 유형 · 인자: value - 검사할 값 · 반환: 검증 결과 · 예외: PrivacyKitException - 인자가 null일 때(INVALID_ARGUMENT), 작업·크기 한도로 검증을 끝내지 못했을 때(LIMIT_EXCEEDED, 유효성 실패와 구분) |
| `classify(classification.PrivacyType,CharSequence)` | 유형 정책 기준 보호 상태. 외형 분류에 더해 유형의 현재 정책 포맷보다 많이 드러난 부분 가림은 ProtectionState.INSUFFICIENT, 원문이지만 유형 형식 검증을 통과하지 못한 값은 ProtectionState.SUSPECTED다. 외형만으로 실제 암호화·비가역성·보안 강도를 판정하지 않는다. · 인자: type - 기준 유형 · 반환: 보호 상태 · 예외: PrivacyKitException - 인자가 null(ErrorCode.INVALID_ARGUMENT) |
| `classify(CharSequence)` | 값의 외형 보호 상태(원문·부분/전체 가림·해시/암호문/토큰 형태)를 분류한다. 실제 암호화 여부는 판정하지 않는다. · 인자: value - 분류할 값 · 반환: 보호 상태 · 예외: PrivacyKitException - value가 null일 때(INVALID_ARGUMENT) |
| `verify(CharSequence)` | 인스턴스 기본 호출 옵션으로 입력에 보호되지 않은 개인정보·비밀정보가 남았는지 독립 검사한다. protect(input)와 같은 정책·모드·마스킹 전용 여부를 쓴다. · 인자: input - 검사할 입력(보호 결과 등) · 반환: 검사 결과(ok=false면 잔존 항목 포함) · 예외: PrivacyKitException - 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT) |
| `verify(CharSequence,protection.ProtectOptions)` | 호출 옵션(업무 범위·호출 정책·모드·마스킹 전용)으로 입력에 보호되지 않은 개인정보·비밀정보가 남았는지 독립 검사한다. 같은 옵션의 protect(CharSequence, ProtectOptions)와 같은 정책 해석(호출 정책 > 업무 범위 정책 > 인스턴스 정책)과 필수 보호층을 적용하므로, 업무 범위별 정책으로 보호한 결과를 같은 범위 기준으로 검사할 수 있다. 결과의 VerifyResult.policyRevision()로 보호 결과와 같은 정책 스냅샷인지 확인한다. 보호 결과나 그 완전성 상태를 재사용하지 않고 입력을 처음부터 다시 탐지한다. 값 변환, 사용자 보호기, 리스너 알림 등 부작용이 없다. 실패 처리·재검사 옵션은 검사에 영향을 주지 않는다. · 인자: input - 검사할 입력(보호 결과 등) · 인자: options - 호출 옵션(null이면 인스턴스 기본) · 반환: 검사 결과(ok=false면 잔존 항목 포함) · 예외: PrivacyKitException - 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT) |
| `encrypt(CharSequence)` | 설정한 암호화 키로 값을 AES-GCM 봉투(JPK1:)로 암호화한다. · 인자: value - 암호화할 값 · 반환: 암호문 봉투 · 예외: PrivacyKitException - 키가 없을 때(INVALID_CONFIG), value가 null일 때(INVALID_ARGUMENT) |
| `hmac(classification.PrivacyType,CharSequence)` | 설정한 HMAC 키로 유형별 결정적 가명(PSN:)을 만든다. 같은 키·유형·값이면 같은 가명이다. · 인자: type - 개인정보 유형(가명 도메인) · 인자: value - 가명 처리할 값 · 반환: 가명 · 예외: PrivacyKitException - HMAC 키가 없을 때(INVALID_CONFIG), 인자가 null일 때(INVALID_ARGUMENT) |
| `decrypt(String)` | 암호문 봉투를 설정한 키로 복호화한다. · 인자: envelope - 암호문 봉투(JPK1:) · 반환: 원래 값 · 예외: PrivacyKitException - 키가 없거나 봉투가 손상되었을 때(INVALID_CONFIG·INTEGRITY_FAILED) |
| `simulate(CharSequence)` | 현재 정책 기준 예상 탐지·보호 결과. 설정·원본·Agent·외부 시스템에 부작용이 없다. · 인자: text - 입력 · 반환: 결과 |
| `simulate(CharSequence,policy.Policy)` | 현재 정책과 변경 예정 정책의 결과를 비교한다. · 인자: text - 입력 · 인자: candidate - 변경 예정 정책(null이면 비교 없음) · 반환: 결과 |
| `simulateWith(CharSequence,PrivacyKit)` | 별도로 구성한 후보 인스턴스(탐지 규칙 포함)와 이 인스턴스의 예상 보호 결과를 비교한다. 두 인스턴스 모두 바뀌지 않고, 리스너 알림 등 부작용이 없다. · 인자: text - 입력 · 인자: candidate - 비교할 후보 인스턴스(호출자 소유, 닫지 않음) · 반환: 현재·후보 예상 결과와 유형별 차이 · 예외: PrivacyKitException - candidate가 null일 때(INVALID_ARGUMENT), 어느 한쪽이 닫혔을 때(CLOSED) |
| `testRules()` | 등록된 강제 규칙의 합성 테스트 케이스를 실행한다. 실패한 규칙 ID 목록을 돌려준다. 양성 사례(입력과 기대 출력이 다름)는 기대 출력과 일치하고 그 규칙 자신이 일치해야 통과한다. · 반환: 실패한 "규칙ID#케이스번호" 목록(모두 통과하면 빈 목록) |
| `detectBatch(java.util.List<? extends CharSequence>)` | 독립 배치 탐지. 순서와 각 입력의 UTF-16 좌표/검사 상태를 보존한다. · 인자: inputs - 입력 목록 · 반환: 목록(변경 불가) |
| `detectBatch(java.util.List<? extends CharSequence>,detection.DetectOptions)` | 배치의 모든 항목에 동일한 호출별 옵션을 적용한다. 외부 리스트 null은 오류, 항목 null은 빈 입력이다. · 인자: inputs - 입력 목록 · 인자: options - 옵션 · 반환: 목록(변경 불가) |
| `protectBatch(java.util.List<? extends CharSequence>)` | 독립 배치 보호. 항목별 보호 결과를 그대로 반환하며 원본 목록과 값은 수정하지 않는다. · 인자: inputs - 입력 목록 · 반환: 목록(변경 불가) |
| `protectBatch(java.util.List<? extends CharSequence>,protection.ProtectOptions)` | 동일 정책/옵션을 사용하되 항목별 원문 경계 및 작업량 한도를 독립 적용한다. · 인자: inputs - 입력 목록 · 인자: options - 옵션 · 반환: 목록(변경 불가) |
| `status()` | 원문, 키, 운영 저장소를 포함하지 않는 독립 인스턴스 상태 스냅샷. close 후에도 조회 가능하다. · 반환: RuntimeStatus 결과 |
| `enabledTypes()` | 이 인스턴스의 탐지 대상 유형(변경 불가)을 돌려준다. |
| `mode()` | 탐지 모드를 돌려준다. |
| `policy()` | 적용 정책을 돌려준다. |
| `patterns()` | 등록된 사용자 자동 탐지 패턴(변경 불가)을 돌려준다. |
| `rules()` | 등록된 강제 규칙(변경 불가)을 돌려준다. |
| `close()` | 닫는다. 이후 호출은 ErrorCode.CLOSED로 실패한다. 여러 번 호출해도 안전하다. |

배치의 목록 자체가 null이면 INVALID_ARGUMENT, null 항목은 빈 입력, 빈 목록은 빈 결과이다. 닫힌 인스턴스의 배치 요청은 CLOSED이다. 순차 처리이며 별도 병렬 실행이나 전체 배치 트랜잭션을 제공하지 않는다. 항목 내용이 거부되는 경우(레코드 레이아웃 문자 경계 오류 등 단건 API의 INVALID_ARGUMENT)는 그 항목만 원문 없는 실패 결과(보호 `[REDACTED]`·FAILED·경고 `ITEM_REJECTED`와 원인 코드, 탐지 결과 없음)로 남기고 다음 항목을 계속 처리한다. 그 밖의 예외는 단건과 동일하게 전파된다. 호출 중 입력 목록을 변경하지 말아야 한다. 대량 입력은 호출자가 청크로 나누거나 스트림 API를 사용한다.

<br>

### `RuntimeStatus`

패키지: `io.javaprivacykit` · `PrivacyKit.status()` 결과 (원문과 키 제외).

| 메서드 | 반환 |
|---|---|
| `closed()` | 종료 여부 |
| `automaticDetection()` | 자동 탐지 설정 |
| `mode()` | 기본 탐지 모드 |
| `policyRevision()` | 독립 정책 revision |
| `enabledTypeCount()` | 설정상 활성 유형 수 |
| `patternCount()` | 사용자 자동 패턴 수 |
| `forcedRuleCount()` | 강제 규칙 수 |
| `maxInputChars()` | 입력 UTF-16 단위 상한 |
| `budgetPerChar()` | 문자당 작업량 예산 |
| `version()` | 제품·스키마·카탈로그 버전 |
| `toString()` | 안전한 상태 요약 |

<br>

### `ProtectionResult.Item`

패키지: `io.javaprivacykit` · 탐지 1건에 대한 최종 처리와 근거(원문 없음)

```java
public detection.Finding finding();
public policy.ProtectionAction action();
public policy.ProtectionAction requestedAction();
public String format();
public java.util.List<String> reasons();
public boolean changed();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `finding()` | 탐지 결과(입력 기준 위치)를 돌려준다. |
| `action()` | 실제로 적용된 최종 액션. 키 누락·사용자 보호 함수 실패·안전하지 않은 치환·충돌로 요청 액션 대신 안전 제거([REDACTED])한 항목은 ProtectionAction.REDACT이며, 그 사유는 reasons()에 남는다. · 반환: 최종 적용 액션 |
| `requestedAction()` | 유효 정책이 이 항목에 요청한 액션. 안전 대체가 없으면 action()과 같다. · 반환: 요청 액션 |
| `format()` | 적용 포맷 정의(없으면 null)를 돌려준다. |
| `reasons()` | 결정 사유 코드(MANDATORY_FLOOR, FORCED_RULE, POLICY, DEFAULT, ALREADY_PROTECTED, RULE_EXCLUDED, CONFLICT_REDACT, KEY_MISSING_REDACT, CUSTOM_FAILED_REDACT 등)를 돌려준다. |
| `changed()` | 출력에서 값이 바뀌었는지 알려 준다. |

<br>

### `ProtectionResult`

패키지: `io.javaprivacykit` · 정책 보호 결과

```java
public String text();
public java.util.List<ProtectionResult.Item> items();
public int changedCount();
public boolean blocked();
public ProtectionResult requireNotBlocked();
public detection.Completeness completeness();
public java.util.List<String> warnings();
public java.util.List<detection.Finding> residual();
public int notifications();
public boolean nondeterministic();
public long policyRevision();
public long elapsedNanos();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `text()` | 보호된 텍스트(BLOCK이면 안전 이벤트 문자열)를 돌려준다. |
| `items()` | 탐지별 처리 결과를 돌려준다. |
| `changedCount()` | 실제로 값이 바뀐 건수를 돌려준다. |
| `blocked()` | BLOCK 정책 적용 여부(업무 API는 requireNotBlocked()로 명시 실패 처리). |
| `requireNotBlocked()` | BLOCK이면 예외로 실패시킨다(업무 API 명시 실패, D-10). · 반환: this · 예외: PrivacyKitException - BLOCK 적용(ErrorCode.POLICY_BLOCKED) |
| `completeness()` | 검사 완료 상태를 돌려준다. |
| `warnings()` | 경고 코드(KEY_MISSING, UNSCANNED_REPLACED, HASH_LOW_ENTROPY_RISK 등, 원문 없음)를 돌려준다. |
| `residual()` | 보호 후 재검사에서 남은 탐지(보호 텍스트 기준 위치)를 돌려준다. |
| `notifications()` | NOTIFY 이벤트 수를 돌려준다. |
| `nondeterministic()` | 무작위 암호화 등 실행마다 결과가 달라지는 처리가 포함됐는지 알려 준다. |
| `policyRevision()` | 정책 revision을 돌려준다. |
| `elapsedNanos()` | 처리 시간(나노초)을 돌려준다. |
| `toString()` | 원문 없이 요약만 표시한다. |

<br>

### `SimulationResult.Change`

패키지: `io.javaprivacykit` · 정책 간 유형별 차이

```java
public classification.PrivacyType type();
public policy.ProtectionAction current();
public policy.ProtectionAction candidate();
public int count();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `type()` | 유형을 돌려준다. |
| `current()` | 현재 정책 액션을 돌려준다. |
| `candidate()` | 변경 예정 정책 액션을 돌려준다. |
| `count()` | 영향 건수를 돌려준다. |

<br>

### `SimulationResult`

패키지: `io.javaprivacykit` · 후보 정책 비교

```java
public DetectionResult detection();
public ProtectionResult current();
public ProtectionResult candidate();
public java.util.BitSet protectedPositions(boolean);
public java.util.List<SimulationResult.Change> changes();
public java.util.List<String> conflicts();
public boolean nondeterministic();
public long elapsedNanos();
public java.util.Map<classification.PrivacyType, Integer> countsByType();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `detection()` | 탐지 결과(유형·위치·근거·신뢰도)를 돌려준다. |
| `current()` | 현재 정책 기준 예상 보호 결과를 돌려준다. |
| `candidate()` | 변경 예정 정책 기준 예상 보호 결과(비교하지 않았으면 null)를 돌려준다. |
| `protectedPositions(boolean)` | 확실히 보호된 원문 UTF-16 위치의 사본. 차단과 좌표를 확정할 수 없는 대체는 별도 상태로 확인한다. · 인자: candidatePolicy - 사용 여부 |
| `changes()` | 정책 변경에 따른 유형별 처리 차이를 돌려준다. |
| `conflicts()` | 규칙 충돌 설명(겹친 탐지의 서로 다른 액션 등, 원문 없음)을 돌려준다. |
| `nondeterministic()` | 비결정적 처리 포함 여부(미리보기가 실제와 다름). |
| `elapsedNanos()` | 처리 시간(나노초)을 돌려준다. |
| `countsByType()` | 유형별 탐지 건수를 돌려준다. |

<br>

### `ValidationResult`

패키지: `io.javaprivacykit` · 유형 형식 검증

```java
public classification.PrivacyType type();
public boolean valid();
public validation.ValidatorResult validator();
public java.util.List<String> evidence();
public detection.Completeness completeness();
public int count();
public long policyRevision();
public long elapsedNanos();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `type()` | 유형을 돌려준다. |
| `valid()` | 값 전체가 해당 유형 형식으로 인식되면 true. |
| `validator()` | 검증기 결과(체크섬 등, 없으면 NOT_APPLICABLE)를 돌려준다. |
| `evidence()` | 근거 코드를 돌려준다. |
| `completeness()` | 검사 완료 상태. 형식 유효성과 별개로 확인한다. |
| `count()` | 검사 값 수. EMPTY이면 0, 아니면 1. |
| `policyRevision()` | 검사에 사용한 정책 revision. |
| `elapsedNanos()` | 검사 소요 시간(나노초). |

<br>

### `VerifyResult`

패키지: `io.javaprivacykit` · 잔존/보호 검증

```java
public java.util.List<detection.Finding> unprotected();
public int protectedCount();
public detection.Completeness completeness();
public long policyRevision();
public long elapsedNanos();
public boolean ok();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `unprotected()` | 보호되지 않은 탐지(유효 정책상 추가 값 변경 필요)를 돌려준다. |
| `protectedCount()` | 이미 보호된 것으로 보이거나 정책상 보호 대상이 아닌 탐지 수를 돌려준다. |
| `completeness()` | 검사 완료 상태(PARTIAL이면 미검사 구간 또는 독립 감사 불일치/실패 표식이 있음)를 돌려준다. |
| `policyRevision()` | 검사에 쓴 유효 정책의 revision을 돌려준다. 같은 인스턴스·같은 옵션으로 보호한 결과의 ProtectionResult.policyRevision()과 같으면 같은 정책 기준으로 검사한 것이다. · 반환: 검사에 쓴 유효 정책 revision |
| `elapsedNanos()` | 검사 처리 시간을 돌려준다. · 반환: 처리 시간(나노초) |
| `ok()` | 미보호 값이 없고 검사가 완전하면 true. |

<br>

### `RuleAdvisor`

패키지: `io.javaprivacykit.advisor` · 샘플 기반 규칙 추천 엔진(Rule Advisor).

```java
public static final String NEUTRAL_TYPE;
public static advisor.RuleSuggestionResult suggest(PrivacyKit, advisor.RuleSuggestionRequest);
public static advisor.RuleSuggestionResult suggest(PrivacyKit, String, String);
public static advisor.RuleSuggestionResult suggestWithConfig(config.JpkConfig, advisor.RuleSuggestionRequest);
public static advisor.RuleSuggestionResult suggest(PrivacyKit, config.JpkConfig, java.util.function.Function<config.JpkConfig, PrivacyKit>, advisor.RuleSuggestionRequest);
public static advisor.RuleSuggestionResult suggest(PrivacyKit, config.JpkConfig, java.util.function.Function<config.JpkConfig, PrivacyKit>, advisor.RuleSuggestionRequest, boolean);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `NEUTRAL_TYPE` | 유형을 판단할 근거가 없을 때 제안하는 중립 사용자 정의 유형(법적 분류를 추측하지 않음) |
| `suggest(PrivacyKit,advisor.RuleSuggestionRequest)` | 보호 인스턴스의 설정 기준 추천(읽기 전용). 현재 보호 결과를 먼저 확인하고, 부족하면 기존 설정 기능(유형 형식, 필드 이름 뒤 값 규칙, 안전 패턴 규칙) 중 최소 변경을 후보로 만든 뒤 인스턴스의 설정 스냅샷에 병합한 별도 인스턴스로 모든 샘플을 다시 보호해 검증한다. 후보 인스턴스에는 Builder로 직접 지정한 옵션을 같은 순서로 다시 적용하고 인스턴스의 키를 재사용한다(키 파일을 다시 열지 않음). 인스턴스와 설정은 바뀌지 않는다. 직접 지정한 옵션은 후보 설정 YAML에 포함되지 않으므로 그런 인스턴스의 추천은 설정만으로 적용할 수 없다고 표시된다. · 인자: kit - 기준 인스턴스(호출자 소유, 닫지 않음) · 인자: request - 샘플·대상 요청 · 반환: 원문 없는 추천 결과 · 예외: PrivacyKitException - 인스턴스가 null이거나 닫혔을 때, 요청이 null일 때(INVALID_ARGUMENT) |
| `suggest(PrivacyKit,String,String)` | 샘플 한 건에서 target 값의 모든 발생 위치를 보호 대상으로 추천한다(간편 진입점). · 인자: kit - 기준 인스턴스(호출자 소유, 닫지 않음) · 인자: sample - 샘플(여러 줄 가능) · 인자: target - 보호할 값(샘플에 정확히 들어 있어야 함) · 반환: 추천 결과 · 예외: PrivacyKitException - 인스턴스가 null이거나 닫혔을 때, 샘플·대상이 잘못되었을 때(INVALID_ARGUMENT) |
| `suggestWithConfig(config.JpkConfig,advisor.RuleSuggestionRequest)` | 설정 스냅샷 기준 추천. 기준·후보 인스턴스를 PrivacyKit.builder(config).build()로 만든다(독립 API, 키 파일은 읽지 않음). · 인자: base - 기준 설정 · 인자: request - 요청 · 반환: 추천 결과 |
| `suggest(PrivacyKit,config.JpkConfig,java.util.function.Function<config.JpkConfig,PrivacyKit>,advisor.RuleSuggestionRequest)` | 기준 인스턴스와 후보 인스턴스 생성 방법을 지정한 추천(CLI 운영 설정 등 인스턴스 구성 방식이 다른 경우). · 인자: baseline - 현재 보호 결과를 계산할 인스턴스(호출자 소유, 닫지 않음) · 인자: base - 후보 변경을 병합할 설정 스냅샷 · 인자: factory - 후보 설정으로 검증용 인스턴스를 만드는 함수(만든 인스턴스는 이 메서드가 닫는다) · 인자: request - 요청 · 반환: 추천 결과 |
| `suggest(PrivacyKit,config.JpkConfig,java.util.function.Function<config.JpkConfig,PrivacyKit>,advisor.RuleSuggestionRequest,boolean)` | 직접 Builder 옵션이 있는 API 경로는 같은 옵션을 가진 인스턴스에서만 검증 결과를 재현할 수 있다. · 인자: request - 요청 · 인자: standaloneApply - 독립 적용 여부 · 반환: RuleSuggestionResult 결과 |

<br>

### `RuleSuggestion.Kind`

패키지: `io.javaprivacykit.advisor` · 후보 방식

```java
public static final advisor.RuleSuggestion.Kind TYPE_FORMAT;
public static final advisor.RuleSuggestion.Kind FIELD_RULE;
public static final advisor.RuleSuggestion.Kind PATTERN_RULE;
public static final advisor.RuleSuggestion.Kind RECORD_RULE;
public static final advisor.RuleSuggestion.Kind TYPE_ENABLE;
public static final advisor.RuleSuggestion.Kind RECORD_LAYOUT;
public static final advisor.RuleSuggestion.Kind CONTEXT_DICTIONARY;
public static advisor.RuleSuggestion.Kind[] values();
public static advisor.RuleSuggestion.Kind valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `TYPE_FORMAT` | 이미 탐지되는 유형의 보호 형식만 변경(policy.formats.<유형>) |
| `FIELD_RULE` | 필드 이름·구분자 뒤 값을 보호하는 강제 규칙(anchor + pattern) |
| `PATTERN_RULE` | 값 형식(문자 종류·길이·구분자)으로 보호하는 강제 패턴 규칙 |
| `RECORD_RULE` | 레코드 식별 접두어로 시작하는 줄 전체를 보호하는 강제 패턴 규칙(레코드 전체 선택) |
| `TYPE_ENABLE` | 기존 선택형 탐지 유형을 켜거나 현재 보호 형식을 조정한다. |
| `RECORD_LAYOUT` | 요청한 고정폭 레코드의 기존 레이아웃 스키마를 사용한다. |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `RuleSuggestion.Status`

패키지: `io.javaprivacykit.advisor` · 후보 검증 상태

```java
public static final advisor.RuleSuggestion.Status VERIFIED;
public static final advisor.RuleSuggestion.Status NEEDS_REVIEW;
public static advisor.RuleSuggestion.Status[] values();
public static advisor.RuleSuggestion.Status valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `VERIFIED` | 모든 샘플에서 대상 보호, 추가 보호·음성 변경·기존 보호 감소 없음(운영 전체 정확도 보장은 아님) |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `RuleSuggestion`

패키지: `io.javaprivacykit.advisor` · 추천 후보 하나.

```java
public advisor.RuleSuggestion.Kind kind();
public advisor.RuleSuggestion.Status status();
public String type();
public java.util.List<String> ruleIds();
public String yaml();
public java.util.List<String> reasons();
public java.util.List<String> regexExplanations(java.util.Locale);
public int targets();
public int protectedTargets();
public int extraProtected();
public int negativeChanged();
public int reducedProtection();
public java.util.List<String> preview();
public java.util.List<String> details();
public config.JpkConfig applyTo(config.JpkConfig);
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `kind()` | 후보 방식(여러 그룹을 합친 후보는 첫 그룹의 방식)을 돌려준다. |
| `status()` | 검증 상태를 돌려준다. |
| `type()` | 보호 유형 ID를 돌려준다. |
| `ruleIds()` | 새로 만드는 규칙 ID(형식 변경만이면 빈 목록). 값과 무관한 이름이며 기존 ID와 겹치지 않는다. |
| `yaml()` | 현재 설정에 병합할 최소 변경 YAML(기존 스키마, 실제 값 미포함)을 돌려준다. |
| `reasons()` | 근거·경고 코드(언어 독립)를 돌려준다. |
| `regexExplanations(java.util.Locale)` | 추천된 정규식과 보호 그룹의 구성 요소 설명(샘플 원문 미포함). · 인자: locale - 표시 언어 · 반환: 목록(변경 불가) |
| `targets()` | 전체 대상 수를 돌려준다. |
| `protectedTargets()` | 후보 적용 시 요청 수준으로 보호되는 대상 수를 돌려준다. |
| `extraProtected()` | 양성 샘플에서 대상 밖으로 새로 가려지는 문자 수를 돌려준다. |
| `negativeChanged()` | 음성 샘플에서 새로 가려지는 문자 수를 돌려준다. |
| `reducedProtection()` | 현재 설정보다 덜 가려지는 문자 수(0이어야 적용 가능)를 돌려준다. |
| `preview()` | 양성 샘플의 보호 위치만 표현한 합성 미리보기. 원문 값은 담지 않는다. |
| `details()` | 원문 값 없이 샘플별 판정 및 UTF-16 반개구간(start 포함, end 제외)을 반환한다. 상한을 넘는 상세 결과는 TRUNCATED로 표시한다. |
| `applyTo(config.JpkConfig)` | 이 후보를 설정 스냅샷에 병합한다(기존 ID 병합·현재 설정 보존 계약, 원본 불변). · 인자: base - 기준 설정 · 반환: 후보를 병합한 새 설정 |

<br>

### `RuleSuggestionRequest.Builder`

패키지: `io.javaprivacykit.advisor` · 요청 Builder.

```java
public advisor.RuleSuggestionRequest.Builder target(String, int, int);
public advisor.RuleSuggestionRequest.Builder value(String, String);
public advisor.RuleSuggestionRequest.Builder field(String, String);
public advisor.RuleSuggestionRequest.Builder record(String, int);
public advisor.RuleSuggestionRequest.Builder value(String, String, int);
public advisor.RuleSuggestionRequest.Builder marked(String);
public advisor.RuleSuggestionRequest.Builder negative(String);
public advisor.RuleSuggestionRequest.Builder type(classification.PrivacyType);
public advisor.RuleSuggestionRequest.Builder format(String);
public advisor.RuleSuggestionRequest.Builder inputFormat(protection.InputFormat);
public advisor.RuleSuggestionRequest.Builder maxSuggestions(int);
public advisor.RuleSuggestionRequest.Builder group(int, classification.PrivacyType, String);
public advisor.RuleSuggestionRequest.Builder targetIntent(int, int, classification.PrivacyType, String);
public advisor.RuleSuggestionRequest.Builder fixedWidth(java.nio.charset.Charset, detection.OffsetUnit);
public advisor.RuleSuggestionRequest build();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `target(String,int,int)` | 구간으로 대상을 지정한다. 직전에 같은 원문을 지정했으면 그 샘플에 대상을 추가한다. · 인자: text - 샘플 원문 · 인자: start - 시작(0-based, 포함) · 인자: end - 끝(제외) · 반환: 이 Builder |
| `value(String,String)` | 값으로 대상을 지정한다: 샘플에서 정확히 일치하는 모든 발생 위치. · 인자: text - 샘플 원문 · 인자: value - 보호할 값 · 반환: 이 Builder |
| `field(String,String)` | 같은 키를 가진 key=value 또는 JSON 문자열 필드의 모든 값을 보호 대상으로 지정한다. · 인자: text - 입력 문자열 · 인자: key - 키 |
| `record(String,int)` | 1 기반 행 번호를 보호할 레코드로 선택한다. 원래 행 구분자는 선택 범위에서 제외한다. · 인자: text - 입력 문자열 · 인자: line - 수 |
| `value(String,String,int)` | 값의 특정 발생 위치만 대상으로 지정한다. · 인자: text - 샘플 원문 · 인자: value - 보호할 값 · 인자: occurrence - 1부터 시작하는 발생 순번(0이면 모든 발생 위치) · 반환: 이 Builder |
| `marked(String)` | 표시자 [[...]]로 대상을 표시한 샘플을 해석한다. 표시자를 제거한 원문과 좌표를 정확히 복원한다. 실제 [[·]] 문자는 \[[·\]]로 적는다. · 인자: marked - 표시한 샘플 · 반환: 이 Builder · 예외: PrivacyKitException - 닫히지 않은 표시, 빈 대상, 중첩 표시, 짝 없는 닫는 표시 |
| `negative(String)` | 보호하면 안 되는 정상 샘플을 추가한다. 추천 후보의 추가 오탐 평가에만 쓰며 허용 목록으로 등록하지 않는다. · 인자: text - 정상 샘플 · 반환: 이 Builder |
| `type(classification.PrivacyType)` | 보호 유형을 지정한다(기존 유형 또는 사용자 정의 유형, null이면 자동 결정). · 인자: t - 보호 유형(기존 유형 또는 사용자 정의 유형 ID). null이면 자동 결정 |
| `format(String)` | 요청 보호 형식(기존 마스킹 포맷 문법)을 지정한다. · 인자: f - 요청 보호 형식(기존 마스킹 DSL, 기본 DEFAULT_FORMAT). 예: 뒤 4자리만 보이게 KEEP_LAST:4 |
| `inputFormat(protection.InputFormat)` | 기준 정책과 모든 후보의 샘플 해석 형식을 지정한다. 기본 AUTO, null 불가. 보호 포맷(format)과 독립적이다. |
| `maxSuggestions(int)` | 최대 추천 수(1~3)를 지정한다. |
| `group(int,classification.PrivacyType,String)` | 이후 추가하는 대상에 그룹 번호와 선택적 유형·형식을 지정한다. 0은 자동 분류다. 이미 추가한 대상의 보호 의도는 바꾸지 않는다. · 인자: number - 수 · 인자: type - 개인정보 유형 · 인자: format - 보호 포맷 |
| `targetIntent(int,int,classification.PrivacyType,String)` | 이미 선택한 대상의 유형·형식을 수정한다. 샘플/대상 번호는 0부터 시작한다. 유형 null은 요청 기본 유형을 상속하며, format null은 기존 대상 형식을 유지한다. 개별 수정한 대상은 명시 그룹에서 분리되어 자동 그룹화된다. 원문·좌표는 그대로 유지한다. · 인자: sampleIndex - 샘플 순번 · 인자: targetIndex - 대상 순번 · 인자: type - 개인정보 유형 · 인자: format - 보호 포맷 |
| `fixedWidth(java.nio.charset.Charset,detection.OffsetUnit)` | 양성 샘플마다 고정폭 레코드 한 건을 평가한다. 문자 단위는 CODE_POINT를 사용한다. · 인자: charset - 문자셋 · 인자: unit - 좌표 단위 |
| `build()` | 요청을 검증해 만든다. · 반환: 불변 요청 · 예외: PrivacyKitException - 대상 없음, 겹치는 대상, 한도 초과(ErrorCode.LIMIT_EXCEEDED) |

<br>

### `RuleSuggestionRequest.Sample`

패키지: `io.javaprivacykit.advisor` · 샘플 하나: 원문과 보호 대상(음성 샘플은 대상 없음)

```java
public String text();
public java.util.List<advisor.RuleSuggestionRequest.Target> targets();
public boolean negative();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `text()` | 샘플 원문(호출자 소유)을 돌려준다. |
| `targets()` | 보호 대상(시작 위치 순)을 돌려준다. |
| `negative()` | 보호하면 안 되는 정상 샘플이면 true(허용 목록 등록 요청이 아님). |

<br>

### `RuleSuggestionRequest.Target`

패키지: `io.javaprivacykit.advisor` · 보호 대상 구간(샘플 원문 기준 0-based UTF-16 반개구간)

```java
public int start();
public int end();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `start()` | 시작 위치(포함)를 돌려준다. |
| `end()` | 끝 위치(제외)를 돌려준다. |

<br>

### `RuleSuggestionRequest`

패키지: `io.javaprivacykit.advisor` · 샘플 기반 규칙 추천 요청.

```java
public static final int MAX_TOTAL_CHARS;
public static final int MAX_SAMPLES;
public static final int MAX_TARGETS;
public static final String DEFAULT_FORMAT;
public static final int MAX_SUGGESTIONS;
public static advisor.RuleSuggestionRequest.Builder builder();
public static advisor.RuleSuggestionRequest of(String, String);
public java.util.List<advisor.RuleSuggestionRequest.Sample> samples();
public classification.PrivacyType type();
public String format();
public protection.InputFormat inputFormat();
public int maxSuggestions();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `MAX_TOTAL_CHARS` | 전체 샘플 문자 수 상한(양성·음성 합계) |
| `MAX_SAMPLES` | 샘플 수 상한 |
| `MAX_TARGETS` | 보호 대상 수 상한 |
| `DEFAULT_FORMAT` | 기본 요청 보호 형식: 선택한 범위의 문자·숫자·구분자를 모두 가린다 |
| `MAX_SUGGESTIONS` | 추천 후보 수 상한(기본값이자 최댓값) |
| `builder()` | 새 Builder를 돌려준다. |
| `of(String,String)` | 샘플 한 건에서 target 값의 모든 발생 위치를 대상으로 하는 요청. · 인자: sample - 샘플 · 인자: target - 보호할 값 · 반환: 요청 · 예외: PrivacyKitException - 값이 샘플에 없거나 비어 있는 경우(ErrorCode.INVALID_ARGUMENT) |
| `samples()` | 양성·음성 샘플(추가한 순서)을 돌려준다. |
| `type()` | 사용자가 지정한 보호 유형(없으면 null: 탐지 결과 또는 중립 사용자 정의 유형 사용)을 돌려준다. |
| `format()` | 요청 보호 형식(기본 DEFAULT_FORMAT: 선택 범위 전체 가림)을 돌려준다. |
| `inputFormat()` | 샘플 해석 형식(기본 AUTO). 보호 표현식과 독립적이다. |
| `maxSuggestions()` | 최대 추천 수(1~3)를 돌려준다. |

<br>

### `RuleSuggestionResult.Status`

패키지: `io.javaprivacykit.advisor` · 전체 상태

```java
public static final advisor.RuleSuggestionResult.Status ALREADY_PROTECTED;
public static final advisor.RuleSuggestionResult.Status VERIFIED;
public static final advisor.RuleSuggestionResult.Status NEEDS_REVIEW;
public static final advisor.RuleSuggestionResult.Status UNAVAILABLE;
public static advisor.RuleSuggestionResult.Status[] values();
public static advisor.RuleSuggestionResult.Status valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `ALREADY_PROTECTED` | 현재 설정이 모든 대상을 요청 수준으로 이미 보호(새 규칙 불필요) |
| `VERIFIED` | 첫 후보가 모든 샘플 검증 통과 |
| `NEEDS_REVIEW` | 후보는 있으나 추가 확인 필요 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `RuleSuggestionResult.TargetResult`

패키지: `io.javaprivacykit.advisor` · 대상 하나의 결과(좌표·상태·탐지 유형, 원문 없음)

```java
public int sample();
public int start();
public int end();
public advisor.RuleSuggestionResult.TargetState current();
public String detectedType();
public String requestedType();
public String requestedFormat();
public ValidationResult typeValidation();
public boolean typeConflict();
public int group();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `sample()` | 요청의 샘플 순번(0부터)을 돌려준다. |
| `start()` | 시작 위치(0-based UTF-16)를 돌려준다. |
| `end()` | 끝 위치(제외)를 돌려준다. |
| `current()` | 현재 설정의 보호 상태를 돌려준다. |
| `detectedType()` | 현재 설정이 이 구간을 탐지한 유형(없으면 null)을 돌려준다. |
| `requestedType()` | 명시한 유형 ID(자동이면 null)를 돌려준다. |
| `requestedFormat()` | 요청 보호 형식을 돌려준다. |
| `typeValidation()` | 선택 또는 탐지된 내장 유형의 단독 값 인식 결과(사용자 정의/불명확 유형은 null). 문맥형 값의 미인식은 보호 불가나 실제 무효를 뜻하지 않는다. |
| `typeConflict()` | 명시한 형식형 유형과 실제 인식한 다른 형식형 유형이 충돌하면 true. |
| `group()` | 추천 그룹 번호(1부터, 이미 보호된 대상은 0)를 돌려준다. |

<br>

### `RuleSuggestionResult.TargetState`

패키지: `io.javaprivacykit.advisor` · 대상별 보호 상태

```java
public static final advisor.RuleSuggestionResult.TargetState PROTECTED;
public static final advisor.RuleSuggestionResult.TargetState PARTIAL;
public static final advisor.RuleSuggestionResult.TargetState UNPROTECTED;
public static advisor.RuleSuggestionResult.TargetState[] values();
public static advisor.RuleSuggestionResult.TargetState valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `PROTECTED` | 요청 수준 이상으로 가려짐 |
| `PARTIAL` | 일부 문자가 보이거나 요청 유형과 일치하지 않음 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `RuleSuggestionResult`

패키지: `io.javaprivacykit.advisor` · 규칙 추천 결과.

```java
public advisor.RuleSuggestionResult.Status status();
public long baseRevision();
public java.util.List<advisor.RuleSuggestionResult.TargetResult> targets();
public int protectedNow();
public java.util.List<advisor.RuleSuggestion> suggestions();
public advisor.RuleSuggestion best();
public java.util.List<String> reasons();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `status()` | 전체 상태를 돌려준다. |
| `baseRevision()` | 추천 기준 설정의 revision(독립 기본값은 0). 적용 전 기준이 바뀌었으면 다시 추천·검증한다. |
| `targets()` | 대상별 결과(샘플·위치 순)를 돌려준다. |
| `protectedNow()` | 현재 설정으로 이미 보호되는 대상 수를 돌려준다. |
| `suggestions()` | 검증한 후보(권장 순, 최대 3개)를 돌려준다. |
| `best()` | 첫 번째(권장) 후보, 없으면 null을 돌려준다. |
| `reasons()` | 전체 근거·경고 코드를 돌려준다. |

<br>

### `JpkAgent`

패키지: `io.javaprivacykit.agent` · JVM 시작 연동 진입점. 일반 Java API에서 직접 호출하지 않습니다.

```java
public static void premain(String, java.lang.instrument.Instrumentation);
public static java.io.CharArrayWriter protectAccessLog(java.io.CharArrayWriter);
public static byte[] protectLogbackBytes(Object, byte[]);
public static void checkLogbackAppender(Object);
public static Object protectLog4jEvent(Object);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `premain(String,java.lang.instrument.Instrumentation)` | JVM 기동 시에만 Agent를 초기화한다. · 인자: options - 옵션 |
| `protectAccessLog(java.io.CharArrayWriter)` | Tomcat 접근 로그 출력 직전 호출되는 내부 어댑터 진입점. 격리 로더와는 JDK 타입만 교환한다. · 인자: line - Tomcat이 소유한 로그 버퍼 · 반환: 별도의 보호 버퍼 또는 안전 오류 이벤트 |
| `protectLogbackBytes(Object,byte[])` | Logback 출력 직전 호출되는 브리지(변환한 OutputStreamAppender.writeBytes(byte[]) 시작부). 보호 함수가 실패하면 원문 대신 안전 이벤트를 쓴다. Agent가 연결되지 않은 상태(종료 후 등)에서는 원래 바이트를 그대로 돌려준다. · 인자: appender - 출력 Appender(문자셋 확인용) · 인자: bytes - Encoder가 만든 출력 바이트 · 반환: 보호된 출력 바이트 |
| `checkLogbackAppender(Object)` | Logback Appender 등록 직전 호출되는 브리지(변환한 AppenderAttachableImpl.addAppender 시작부). 필수 보호 모드에서 출력 방식을 확인할 수 없는 Appender는 SecurityException으로 등록을 거부한다. · 인자: appender - 등록하려는 Appender |
| `protectLog4jEvent(Object)` | Log4j2 Appender 호출 직전 호출되는 브리지(변환한 AppenderControl.tryCallAppender 시작부). 원본 이벤트는 바꾸지 않고 보호한 사본을 돌려준다. 보호 실패 시 안전 이벤트로 바꾸는 처리는 보호 함수가 담당한다. · 인자: event - Log4j2 LogEvent · 반환: 보호한 LogEvent(같은 로더의 타입) |

<br>

### `DetectionMethod`

패키지: `io.javaprivacykit.classification` · 유형별 주된 탐지 방식.

```java
public static final classification.DetectionMethod VALIDATED_PATTERN;
public static final classification.DetectionMethod PATTERN;
public static final classification.DetectionMethod PATTERN_CONTEXT;
public static final classification.DetectionMethod CONTEXT;
public static final classification.DetectionMethod DICTIONARY_CONTEXT;
public static final classification.DetectionMethod STRUCTURE;
public static final classification.DetectionMethod EXPLICIT;
public static classification.DetectionMethod[] values();
public static classification.DetectionMethod valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `VALIDATED_PATTERN` | 형식 + 검증기(날짜·체크섬·구조 해석 등) |
| `PATTERN` | 형식(접두어·문자 구성) 중심 |
| `PATTERN_CONTEXT` | 형식 + 문맥(키워드·필드명) 결합 |
| `CONTEXT` | 문맥(필드명·키워드·구조) 중심의 의미 기반 탐지 |
| `DICTIONARY_CONTEXT` | 사전(성씨·행정구역 등) + 문맥 |
| `STRUCTURE` | 구조(헤더·쿠키·접속 문자열 등) 해석 |
| `EXPLICIT` | 기업 정의 형식으로만 탐지(강제 규칙·typed API 필요) |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `LegalBasis`

패키지: `io.javaprivacykit.classification` · 법령·근거 항목.

```java
public String id();
public String title();
public String article();
public String sourceUrl();
public String checkedDate();
public String effectiveDate();
public boolean effectiveDateVerified();
public classification.VerificationStatus status();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `id()` | 근거 ID를 돌려준다. |
| `title()` | 근거 이름을 돌려준다. |
| `article()` | 조문·문서 구분을 돌려준다. |
| `sourceUrl()` | 공식 출처 URL(없으면 "-")을 돌려준다. |
| `checkedDate()` | 공식 원문 대조일(대조 전이면 "-")을 돌려준다. |
| `effectiveDate()` | 대조한 현행 법령·고시 판의 시행일. checkedDate()는 공식 출처를 대조한 날짜이고 이 값은 그 판이 실제로 시행된 날짜다. · 반환: 시행일(yyyy-MM-dd). 공식 원문에서 확인하지 못했으면 빈 문자열(조회·Export에서 UNVERIFIED로 표시), 법정 근거가 아니면 "-" |
| `effectiveDateVerified()` | 시행일을 공식 원문에서 확인한 경우 true(빈 값이면 false, 법정 근거 아님 "-"도 false). |
| `status()` | 대조 상태를 돌려준다. |

<br>

### `LegalCategory`

패키지: `io.javaprivacykit.classification` · 국내 법적 분류.

```java
public static final classification.LegalCategory UNIQUE_IDENTIFIER;
public static final classification.LegalCategory SENSITIVE;
public static final classification.LegalCategory PERSONAL_CREDIT;
public static final classification.LegalCategory CONNECTING_INFO;
public static final classification.LegalCategory AUTHENTICATION_INFO;
public static final classification.LegalCategory PERSONAL;
public static final classification.LegalCategory CONTEXT_DEPENDENT;
public static final classification.LegalCategory NOT_PERSONAL;
public static classification.LegalCategory[] values();
public static classification.LegalCategory valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `UNIQUE_IDENTIFIER` | 고유식별정보(주민등록번호, 여권번호, 운전면허번호, 외국인등록번호) |
| `SENSITIVE` | 민감정보(사상·신념, 정치적 견해, 노동조합·정당, 건강, 성생활, 유전, 범죄경력, 생체, 인종·민족 등) |
| `PERSONAL_CREDIT` | 개인신용정보 |
| `CONNECTING_INFO` | 연계정보(CI)·중복가입확인정보(DI) 등 본인확인 정보. 고유식별정보와 별도로 관리한다. |
| `AUTHENTICATION_INFO` | 인증정보(비밀번호·인증 비밀 등 안전성 확보조치 대상) |
| `PERSONAL` | 일반 개인정보 |
| `CONTEXT_DEPENDENT` | 다른 정보와 결합하거나 개인과 연결될 때 개인정보가 되는 정보 |
| `NOT_PERSONAL` | 그 자체로는 개인정보가 아닌 정보(기업·시스템 정보 등, 기업 정책으로 보호 가능) |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `PrivacyType`

패키지: `io.javaprivacykit.classification` · 탐지 유형 식별자.

```java
public static final classification.PrivacyType NAME_KR;
public static final classification.PrivacyType NAME_INTL;
public static final classification.PrivacyType RRN_KR;
public static final classification.PrivacyType FOREIGN_REG_KR;
public static final classification.PrivacyType PASSPORT;
public static final classification.PrivacyType DRIVER_LICENSE;
public static final classification.PrivacyType DOB;
public static final classification.PrivacyType AGE;
public static final classification.PrivacyType GENDER;
public static final classification.PrivacyType NATIONALITY;
public static final classification.PrivacyType VEHICLE_PLATE;
public static final classification.PrivacyType VIN;
public static final classification.PrivacyType PHONE_MOBILE;
public static final classification.PrivacyType PHONE_LANDLINE;
public static final classification.PrivacyType PHONE_INTL;
public static final classification.PrivacyType FAX;
public static final classification.PrivacyType EMAIL;
public static final classification.PrivacyType ADDRESS_ROAD;
public static final classification.PrivacyType ADDRESS_LOT;
public static final classification.PrivacyType POSTAL_CODE;
public static final classification.PrivacyType GPS;
public static final classification.PrivacyType ADDRESS_INTL;
public static final classification.PrivacyType BANK_ACCOUNT;
public static final classification.PrivacyType CARD_PAN;
public static final classification.PrivacyType CARD_EXPIRY;
public static final classification.PrivacyType CVV;
public static final classification.PrivacyType PIN;
public static final classification.PrivacyType IBAN;
public static final classification.PrivacyType SWIFT_BIC;
public static final classification.PrivacyType PAYMENT_ID;
public static final classification.PrivacyType VIRTUAL_ACCOUNT;
public static final classification.PrivacyType SECURITIES_ACCOUNT;
public static final classification.PrivacyType BUSINESS_REG_KR;
public static final classification.PrivacyType CORPORATE_REG_KR;
public static final classification.PrivacyType EMPLOYEE_ID;
public static final classification.PrivacyType CUSTOMER_ID;
public static final classification.PrivacyType MEMBER_ID;
public static final classification.PrivacyType CONTRACT_ID;
public static final classification.PrivacyType INSURANCE_ID;
public static final classification.PrivacyType TRANSACTION_ID;
public static final classification.PrivacyType INTERNAL_CODE;
public static final classification.PrivacyType PASSWORD;
public static final classification.PrivacyType OTP;
public static final classification.PrivacyType SESSION_ID;
public static final classification.PrivacyType COOKIE;
public static final classification.PrivacyType AUTH_HEADER;
public static final classification.PrivacyType BASIC_AUTH;
public static final classification.PrivacyType BEARER_TOKEN;
public static final classification.PrivacyType JWT;
public static final classification.PrivacyType REFRESH_TOKEN;
public static final classification.PrivacyType RESET_TOKEN;
public static final classification.PrivacyType SSH_PRIVATE_KEY;
public static final classification.PrivacyType PEM_PRIVATE_KEY;
public static final classification.PrivacyType API_KEY;
public static final classification.PrivacyType CLIENT_SECRET;
public static final classification.PrivacyType CERTIFICATE;
public static final classification.PrivacyType PUBLIC_CERTIFICATE;
public static final classification.PrivacyType SERVICE_TOKEN;
public static final classification.PrivacyType IPV4;
public static final classification.PrivacyType IPV6;
public static final classification.PrivacyType MAC;
public static final classification.PrivacyType INTERNAL_HOST;
public static final classification.PrivacyType INTERNAL_URL;
public static final classification.PrivacyType JDBC_URL;
public static final classification.PrivacyType DB_CREDENTIAL;
public static final classification.PrivacyType URI_USERINFO;
public static final classification.PrivacyType CONNECTION_STRING;
public static final classification.PrivacyType FILE_PATH;
public static final classification.PrivacyType RELIGION;
public static final classification.PrivacyType BELIEF;
public static final classification.PrivacyType IDEOLOGY;
public static final classification.PrivacyType POLITICAL_OPINION;
public static final classification.PrivacyType PARTY_MEMBERSHIP;
public static final classification.PrivacyType UNION_MEMBERSHIP;
public static final classification.PrivacyType HEALTH_INFO;
public static final classification.PrivacyType DISEASE;
public static final classification.PrivacyType INJURY;
public static final classification.PrivacyType DISABILITY;
public static final classification.PrivacyType MENTAL_HEALTH;
public static final classification.PrivacyType MEDICATION;
public static final classification.PrivacyType PRESCRIPTION;
public static final classification.PrivacyType MEDICAL_HISTORY;
public static final classification.PrivacyType SEX_LIFE;
public static final classification.PrivacyType SEXUAL_ORIENTATION;
public static final classification.PrivacyType GENETIC_INFO;
public static final classification.PrivacyType CRIMINAL_HISTORY;
public static final classification.PrivacyType BIOMETRIC_ID;
public static final classification.PrivacyType RACE;
public static final classification.PrivacyType ETHNICITY;
public static final classification.PrivacyType PATIENT_ID;
public static final classification.PrivacyType MEDICAL_RECORD_ID;
public static final classification.PrivacyType DIAGNOSIS_CODE;
public static final classification.PrivacyType CREDIT_SCORE;
public static final classification.PrivacyType CREDIT_GRADE;
public static final classification.PrivacyType CREDIT_HISTORY;
public static final classification.PrivacyType DELINQUENCY;
public static final classification.PrivacyType DEFAULT;
public static final classification.PrivacyType DEBT;
public static final classification.PrivacyType LOAN_AMOUNT;
public static final classification.PrivacyType LOAN_BALANCE;
public static final classification.PrivacyType INTEREST_RATE;
public static final classification.PrivacyType REPAYMENT;
public static final classification.PrivacyType DEPOSIT;
public static final classification.PrivacyType WITHDRAWAL;
public static final classification.PrivacyType REMITTANCE;
public static final classification.PrivacyType PAYMENT;
public static final classification.PrivacyType BALANCE;
public static final classification.PrivacyType TRANSACTION_HISTORY;
public static final classification.PrivacyType INCOME;
public static final classification.PrivacyType SALARY;
public static final classification.PrivacyType PAYROLL;
public static final classification.PrivacyType ASSET;
public static final classification.PrivacyType TAX_INFO;
public static final classification.PrivacyType INSURANCE_POLICY;
public static final classification.PrivacyType INSURANCE_PREMIUM;
public static final classification.PrivacyType INSURANCE_CLAIM;
public static final classification.PrivacyType INSURANCE_BENEFIT;
public static final classification.PrivacyType GUARANTEE;
public static final classification.PrivacyType COLLATERAL;
public static final classification.PrivacyType CREDIT_LIMIT;
public static final classification.PrivacyType CREDIT_INQUIRY;
public static final classification.PrivacyType CI;
public static final classification.PrivacyType DI;
public static final classification.PrivacyType IDV_ID;
public static final classification.PrivacyType FAMILY_INFO;
public static final classification.PrivacyType LEGAL_GUARDIAN;
public static final classification.PrivacyType MINOR_INFO;
public static final classification.PrivacyType WORKPLACE;
public static final classification.PrivacyType JOB_POSITION;
public static final classification.PrivacyType EDUCATION;
public static final classification.PrivacyType SCHOOL;
public static final classification.PrivacyType STUDENT_ID;
public static final classification.PrivacyType DEVICE_ID;
public static final classification.PrivacyType ADVERTISING_ID;
public static final classification.PrivacyType PSEUDONYM_ID;
public static final classification.PrivacyType ALT_CUSTOMER_ID;
public static final classification.PrivacyType USAGE_HISTORY;
public static classification.PrivacyType of(String);
public static java.util.Map<String, classification.PrivacyType> builtIns();
public String id();
public boolean isBuiltIn();
public boolean equals(Object);
public int hashCode();
public int compareTo(classification.PrivacyType);
public String toString();
public int compareTo(Object);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `NAME_KR` | 한국인 이름 |
| `NAME_INTL` | 외국인·영문 이름 |
| `RRN_KR` | 주민등록번호 |
| `FOREIGN_REG_KR` | 외국인등록번호 |
| `PASSPORT` | 여권번호 |
| `DRIVER_LICENSE` | 운전면허번호 |
| `DOB` | 생년월일 |
| `AGE` | 나이 |
| `GENDER` | 성별 |
| `NATIONALITY` | 국적 |
| `VEHICLE_PLATE` | 자동차 등록번호 |
| `VIN` | 차대번호 |
| `PHONE_MOBILE` | 휴대전화번호 |
| `PHONE_LANDLINE` | 유선전화번호 |
| `PHONE_INTL` | 국제전화번호 |
| `FAX` | 팩스번호 |
| `EMAIL` | 이메일 주소 |
| `ADDRESS_ROAD` | 도로명주소 |
| `ADDRESS_LOT` | 지번주소 |
| `POSTAL_CODE` | 우편번호 |
| `GPS` | 위치 좌표 |
| `ADDRESS_INTL` | 해외 주소 |
| `BANK_ACCOUNT` | 계좌번호 |
| `CARD_PAN` | 카드번호 |
| `CARD_EXPIRY` | 카드 유효기간 |
| `CVV` | 카드 보안코드 |
| `PIN` | 숫자 비밀번호(PIN) |
| `IBAN` | 국제은행계좌번호 |
| `SWIFT_BIC` | 은행 식별코드 |
| `PAYMENT_ID` | 결제 식별자 |
| `VIRTUAL_ACCOUNT` | 가상계좌번호 |
| `SECURITIES_ACCOUNT` | 증권계좌번호 |
| `BUSINESS_REG_KR` | 사업자등록번호 |
| `CORPORATE_REG_KR` | 법인등록번호 |
| `EMPLOYEE_ID` | 사번 |
| `CUSTOMER_ID` | 고객번호 |
| `MEMBER_ID` | 회원번호 |
| `CONTRACT_ID` | 계약번호 |
| `INSURANCE_ID` | 보험 가입·증권번호 |
| `TRANSACTION_ID` | 거래번호(옵트인) |
| `INTERNAL_CODE` | 기업 내부 코드 |
| `PASSWORD` | 비밀번호 |
| `OTP` | 일회용 비밀번호 |
| `SESSION_ID` | 세션 ID |
| `COOKIE` | 쿠키 |
| `AUTH_HEADER` | 인증 헤더 |
| `BASIC_AUTH` | Basic 인증 정보 |
| `BEARER_TOKEN` | Bearer 토큰 |
| `JWT` | JWT |
| `REFRESH_TOKEN` | 리프레시 토큰 |
| `RESET_TOKEN` | 재설정 토큰 |
| `SSH_PRIVATE_KEY` | SSH 개인키 |
| `PEM_PRIVATE_KEY` | PEM 개인키 |
| `API_KEY` | API 키 |
| `CLIENT_SECRET` | 클라이언트 시크릿 |
| `CERTIFICATE` | 인증서(개인키 동반 가능) |
| `PUBLIC_CERTIFICATE` | 공개 인증서 |
| `SERVICE_TOKEN` | 서비스 접근 토큰 |
| `IPV4` | IPv4 주소 |
| `IPV6` | IPv6 주소 |
| `MAC` | MAC 주소 |
| `INTERNAL_HOST` | 내부 호스트명 |
| `INTERNAL_URL` | 내부 URL |
| `JDBC_URL` | JDBC URL |
| `DB_CREDENTIAL` | DB 접속 자격증명 |
| `URI_USERINFO` | URI 사용자 정보 |
| `CONNECTION_STRING` | 연결 문자열 비밀 |
| `FILE_PATH` | 파일 경로(옵트인) |
| `RELIGION` | 종교 |
| `BELIEF` | 사상·신념 |
| `IDEOLOGY` | 이념 |
| `POLITICAL_OPINION` | 정치적 견해 |
| `PARTY_MEMBERSHIP` | 정당 가입·탈퇴 |
| `UNION_MEMBERSHIP` | 노동조합 가입·탈퇴 |
| `HEALTH_INFO` | 건강 정보 |
| `DISEASE` | 질병 |
| `INJURY` | 부상 |
| `DISABILITY` | 장애 |
| `MENTAL_HEALTH` | 정신건강 |
| `MEDICATION` | 복용 약물 |
| `PRESCRIPTION` | 처방 |
| `MEDICAL_HISTORY` | 병력 |
| `SEX_LIFE` | 성생활 |
| `SEXUAL_ORIENTATION` | 성적 지향 |
| `GENETIC_INFO` | 유전정보 |
| `CRIMINAL_HISTORY` | 범죄경력 |
| `BIOMETRIC_ID` | 생체인식 특징정보 |
| `RACE` | 인종 |
| `ETHNICITY` | 민족 |
| `PATIENT_ID` | 환자번호 |
| `MEDICAL_RECORD_ID` | 의무기록번호 |
| `DIAGNOSIS_CODE` | 진단코드 |
| `CREDIT_SCORE` | 신용점수 |
| `CREDIT_GRADE` | 신용등급 |
| `CREDIT_HISTORY` | 신용거래 이력 |
| `DELINQUENCY` | 연체 정보 |
| `DEFAULT` | 채무불이행 |
| `DEBT` | 채무 |
| `LOAN_AMOUNT` | 대출 금액 |
| `LOAN_BALANCE` | 대출 잔액 |
| `INTEREST_RATE` | 적용 금리 |
| `REPAYMENT` | 상환 정보 |
| `DEPOSIT` | 예금·입금 |
| `WITHDRAWAL` | 출금 |
| `REMITTANCE` | 송금 |
| `PAYMENT` | 결제 내역 |
| `BALANCE` | 잔액 |
| `TRANSACTION_HISTORY` | 거래 내역 |
| `INCOME` | 소득 |
| `SALARY` | 급여 |
| `PAYROLL` | 급여 명세 |
| `ASSET` | 자산 |
| `TAX_INFO` | 세금·납세 정보 |
| `INSURANCE_POLICY` | 보험 계약 |
| `INSURANCE_PREMIUM` | 보험료 |
| `INSURANCE_CLAIM` | 보험금 청구 |
| `INSURANCE_BENEFIT` | 보험금 지급 |
| `GUARANTEE` | 보증 |
| `COLLATERAL` | 담보 |
| `CREDIT_LIMIT` | 신용·카드 한도 |
| `CREDIT_INQUIRY` | 신용조회 기록 |
| `CI` | 연계정보(CI) |
| `DI` | 중복가입확인정보(DI) |
| `IDV_ID` | 본인확인 식별값 |
| `FAMILY_INFO` | 가족·배우자·부양가족 정보 |
| `LEGAL_GUARDIAN` | 법정대리인 정보 |
| `MINOR_INFO` | 미성년자 정보 |
| `WORKPLACE` | 직장 |
| `JOB_POSITION` | 직급·직위 |
| `EDUCATION` | 학력 |
| `SCHOOL` | 학교 |
| `STUDENT_ID` | 학번 |
| `DEVICE_ID` | 기기 식별자 |
| `ADVERTISING_ID` | 광고 식별자 |
| `PSEUDONYM_ID` | 가명 ID |
| `ALT_CUSTOMER_ID` | 대체 고객 식별자 |
| `USAGE_HISTORY` | 이용 내역 |
| `of(String)` | id로 유형을 얻는다. 내장 유형이면 해당 상수를, 아니면 사용자 정의 유형을 돌려준다. · 인자: id - 유형 id(영문 대문자로 시작, 대문자·숫자·밑줄, 2~64자) · 반환: 유형 · 예외: PrivacyKitException - id 형식이 잘못된 경우(ErrorCode.INVALID_ARGUMENT) |
| `builtIns()` | 내장 유형 전체를 선언 순서대로 돌려준다. · 반환: 변경 불가 맵(id → 유형) |
| `id()` | 유형 id를 돌려준다. · 반환: id |
| `isBuiltIn()` | 내장 유형인지 돌려준다. · 반환: 내장 유형이면 true |
| `toString()` | id만 돌려준다(원문 정보 없음). |

<br>

### `ProtectionState`

패키지: `io.javaprivacykit.classification` · 값의 보호 상태 분류.

```java
public static final classification.ProtectionState RAW;
public static final classification.ProtectionState PARTIALLY_MASKED;
public static final classification.ProtectionState FULLY_MASKED;
public static final classification.ProtectionState INSUFFICIENT;
public static final classification.ProtectionState SUSPECTED;
public static final classification.ProtectionState UNKNOWN;
public static final classification.ProtectionState HASH_LIKE;
public static final classification.ProtectionState ENCRYPTED_LIKE;
public static final classification.ProtectionState TOKEN_LIKE;
public static classification.ProtectionState[] values();
public static classification.ProtectionState valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `RAW` | 원문 상태 |
| `PARTIALLY_MASKED` | 일부 가림 |
| `FULLY_MASKED` | 전체 가림 |
| `INSUFFICIENT` | 가렸으나 정책 기준 대비 노출이 많음 |
| `SUSPECTED` | 개인정보로 의심됨(근거 부족) |
| `UNKNOWN` | 판단 불가 |
| `HASH_LIKE` | 해시 형태로 보임(비가역성 보장 아님) |
| `ENCRYPTED_LIKE` | 암호문 형태로 보임(실제 암호화 보장 아님) |
| `TOKEN_LIKE` | 토큰 형태로 보임 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `RiskLevel`

패키지: `io.javaprivacykit.classification` · 제품 위험 등급.

```java
public static final classification.RiskLevel CRITICAL;
public static final classification.RiskLevel HIGH;
public static final classification.RiskLevel MEDIUM;
public static final classification.RiskLevel LOW;
public static classification.RiskLevel[] values();
public static classification.RiskLevel valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `CRITICAL` | 노출 시 즉시 중대한 피해(고유식별정보, 인증 비밀 등) |
| `HIGH` | 높은 위험 |
| `MEDIUM` | 중간 위험 |
| `LOW` | 낮은 위험 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `SupportStatus`

패키지: `io.javaprivacykit.classification` · 유형 지원 상태(JPK-TYPE: 탐지 가능/문맥 필요/직접 지정 전용/미지원).

```java
public static final classification.SupportStatus DETECTABLE;
public static final classification.SupportStatus CONTEXT_REQUIRED;
public static final classification.SupportStatus EXPLICIT_ONLY;
public static final classification.SupportStatus PARTIAL;
public static final classification.SupportStatus UNSUPPORTED;
public static final classification.SupportStatus NOT_IMPLEMENTED;
public static classification.SupportStatus[] values();
public static classification.SupportStatus valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `DETECTABLE` | 필드 없이도 자동 탐지 가능 |
| `CONTEXT_REQUIRED` | 문맥(필드명·키워드·구조)이 있어야 신뢰할 수 있게 탐지 |
| `EXPLICIT_ONLY` | 강제 규칙·typed API로 직접 지정해야 처리 |
| `PARTIAL` | 일부 형식·경로만 검증됨 |
| `UNSUPPORTED` | 지원하지 않음 |
| `NOT_IMPLEMENTED` | 내장 탐지기가 제공되지 않는 유형(카탈로그 상태 값) |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `TypeCatalog`

패키지: `io.javaprivacykit.classification` · 유형 카탈로그

```java
public static classification.TypeCatalog builtIn();
public String version();
public java.util.List<classification.TypeInfo> all();
public java.util.List<classification.TypeInfo> byGroup(classification.TypeGroup);
public java.util.List<classification.TypeInfo> search(String, classification.TypeGroup, classification.LegalCategory, classification.SupportStatus, Boolean);
public java.util.List<String> inputFormats(classification.PrivacyType);
public classification.TypeInfo find(classification.PrivacyType);
public classification.TypeInfo get(classification.PrivacyType);
public classification.LegalBasis legalBasis(String);
public java.util.List<classification.LegalBasis> legalBases();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `builtIn()` | 내장 카탈로그를 돌려준다. · 반환: 불변 내장 카탈로그 · 예외: PrivacyKitException - 내장 리소스가 손상된 경우 |
| `version()` | 카탈로그 버전(제품 버전과 별개)을 돌려준다. |
| `all()` | 전체 유형(카탈로그 순서, 변경 불가)을 돌려준다. |
| `byGroup(classification.TypeGroup)` | 그룹에 속한 유형을 돌려준다. · 인자: group - 그룹 · 반환: 해당 그룹 유형(카탈로그 순서) |
| `search(String,classification.TypeGroup,classification.LegalCategory,classification.SupportStatus,Boolean)` | 유형을 검색·필터한다. 모든 조건은 선택이며 null이면 그 조건을 적용하지 않는다. 결과는 카탈로그 순서다. · 인자: text - 이름·코드 부분 검색어(유형 ID, 한국어·영어 이름에 대소문자 무시 포함 여부, 앞뒤 공백 무시). 빈 문자열은 조건 없음 · 인자: group - 그룹 · 인자: legal - 법적 분류 · 인자: status - 현재 지원 상태 · 인자: enabled - 기본 활성 여부 · 반환: 조건을 모두 만족하는 유형(변경 불가) |
| `inputFormats(classification.PrivacyType)` | 유형의 자동 탐지가 적용되는 입력 형식. 자동 탐지 유형은 일반 텍스트와 구조 형식(JSON, XML, CSV, TSV, Properties, YAML)의 값을 같은 엔진으로 검사한다. 기업 정의 형식으로만 탐지하는 유형(DetectionMethod.EXPLICIT)은 자동 탐지 입력 형식이 없고 강제 규칙·고정폭 레이아웃·typed API로 지정한 경우에만 처리한다. 고정폭 전문은 모든 유형에서 레이아웃 지정이 필요하다. · 인자: type - 유형 · 반환: 입력 형식 이름(TEXT, JSON, XML, CSV, TSV, PROPERTIES, YAML) 목록, EXPLICIT 유형은 빈 목록 · 예외: PrivacyKitException - 카탈로그에 없는 유형(ErrorCode.UNSUPPORTED_TYPE) |
| `find(classification.PrivacyType)` | 유형 정보를 찾는다. · 인자: type - 유형 · 반환: 유형 정보, 없으면 null |
| `get(classification.PrivacyType)` | 유형 정보를 얻는다. · 인자: type - 유형 · 반환: 유형 정보 · 예외: PrivacyKitException - 카탈로그에 없는 유형(ErrorCode.UNSUPPORTED_TYPE) |
| `legalBasis(String)` | 근거 항목을 찾는다. · 인자: id - 근거 ID · 반환: 근거 항목, 없으면 null |
| `legalBases()` | 전체 근거 항목(변경 불가)을 돌려준다. |

<br>

### `TypeGroup`

패키지: `io.javaprivacykit.classification` · 탐지 유형의 업무 그룹(REQUIREMENTS JPK-TYPE).

```java
public static final classification.TypeGroup IDENTITY;
public static final classification.TypeGroup CONTACT;
public static final classification.TypeGroup FINANCE;
public static final classification.TypeGroup ORGANIZATION;
public static final classification.TypeGroup AUTHENTICATION;
public static final classification.TypeGroup SERVICE_SECRET;
public static final classification.TypeGroup SYSTEM;
public static final classification.TypeGroup SENSITIVE;
public static final classification.TypeGroup CREDIT;
public static final classification.TypeGroup IDENTITY_VERIFICATION;
public static final classification.TypeGroup RELATION_WORK;
public static classification.TypeGroup[] values();
public static classification.TypeGroup valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `IDENTITY` | 신원(이름, 주민등록번호, 여권, 면허, 차량 등) |
| `CONTACT` | 연락·위치(전화, 이메일, 주소, 좌표) |
| `FINANCE` | 금융(계좌, 카드, IBAN 등) |
| `ORGANIZATION` | 조직·업무 식별자(사업자번호, 사번, 고객번호 등) |
| `AUTHENTICATION` | 인증정보(비밀번호, 토큰, 개인키 등) |
| `SERVICE_SECRET` | 외부 서비스 접근 비밀(서비스별 토큰) |
| `SYSTEM` | 시스템 정보(IP, 호스트, 접속 문자열 등) |
| `SENSITIVE` | 민감정보(개인정보 보호법 제23조) |
| `CREDIT` | 개인신용정보(신용정보법) |
| `IDENTITY_VERIFICATION` | 본인확인 정보(CI, DI 등) |
| `RELATION_WORK` | 관계·직장·학력·기기·이용내역 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `TypeInfo`

패키지: `io.javaprivacykit.classification` · 유형 카탈로그 항목.

```java
public classification.PrivacyType type();
public classification.TypeGroup group();
public classification.LegalCategory legalCategory();
public classification.RiskLevel riskLevel();
public boolean enabledByDefault();
public boolean mandatory();
public classification.DetectionMethod detectionMethod();
public String defaultFormat();
public classification.SupportStatus targetSupport();
public classification.SupportStatus supportStatus();
public java.util.List<String> legalBasis();
public String nameKo();
public String nameEn();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `type()` | 유형을 돌려준다. |
| `group()` | 업무 그룹을 돌려준다. |
| `legalCategory()` | 법적 분류를 돌려준다. |
| `riskLevel()` | 제품 위험 등급을 돌려준다. |
| `enabledByDefault()` | 설치 직후 기본 활성 여부. |
| `mandatory()` | 필수 보호층 여부(일반 OFF·API 옵션으로 우회 불가). |
| `detectionMethod()` | 주된 탐지 방식을 돌려준다. |
| `defaultFormat()` | 기본 보호 포맷 프로파일 ID(FULL, REDACT, LAST4 등)를 돌려준다. |
| `targetSupport()` | 목표 지원 수준을 돌려준다. |
| `supportStatus()` | 현재 구현·검증 상태를 돌려준다. |
| `legalBasis()` | 근거 ID 목록을 돌려준다. 근거별 상세 내용은 TypeCatalog.legalBasis(String)로 조회한다. · 반환: 근거 ID 목록(변경 불가, TypeCatalog.legalBasis(String)로 상세 조회) |
| `nameKo()` | 한국어 이름을 돌려준다. |
| `nameEn()` | 영어 이름을 돌려준다. |

<br>

### `VerificationStatus`

패키지: `io.javaprivacykit.classification` · 법령·근거 항목의 공식 원문 대조 상태.

```java
public static final classification.VerificationStatus UNVERIFIED;
public static final classification.VerificationStatus VERIFIED;
public static final classification.VerificationStatus NOT_APPLICABLE;
public static classification.VerificationStatus[] values();
public static classification.VerificationStatus valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `UNVERIFIED` | 공식 원문과 아직 대조하지 않음 |
| `VERIFIED` | 공식 원문 대조 완료(대조일 기록) |
| `NOT_APPLICABLE` | 법정 근거가 아님(실무 고위험 분류 등) |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `JpkConfig.Scope`

패키지: `io.javaprivacykit.config` · 설정값의 수명주기가 독립적인 실행 영역.

```java
public static final config.JpkConfig.Scope JAVA_API;
public static final config.JpkConfig.Scope CLI;
public static final config.JpkConfig.Scope AGENT;
public static config.JpkConfig.Scope[] values();
public static config.JpkConfig.Scope valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `JAVA_API` | 개발자 YAML 및 독립형 Java API(api-default.yml). |
| `CLI` | 관리형 CLI 초기값(cli-default.yml). 영구 운영값은 서명 저장소에서만 가져온다. |
| `AGENT` | Java Agent( cli-default.yml , CLI와 같은 원본·독립 스냅샷). 관리형 홈은 home=으로 명시할 때만 사용한다. |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `JpkConfig.Section`

패키지: `io.javaprivacykit.config` · 업무 설정 영역(사전·레이아웃·프로파일).

```java
public static final config.JpkConfig.Section DICTIONARIES;
public static final config.JpkConfig.Section LAYOUTS;
public static final config.JpkConfig.Section PROFILES;
public static config.JpkConfig.Section[] values();
public static config.JpkConfig.Section valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `DICTIONARIES` | 업무 사전 |
| `LAYOUTS` | 고정폭 레이아웃 |
| `PROFILES` | 사용자 프로파일 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `JpkConfig`

패키지: `io.javaprivacykit.config` · 불변 설정 스냅샷 및 YAML 로딩

```java
public static config.JpkConfig defaults();
public static config.JpkConfig defaults(config.JpkConfig.Scope);
public static String defaultYaml(java.util.Locale);
public static String defaultYaml(config.JpkConfig.Scope, java.util.Locale);
public static String jsonSchema();
public static config.JpkConfig parse(String);
public static config.JpkConfig parse(String, config.JpkConfig.Scope);
public static config.JpkConfig load(java.nio.file.Path...);
public config.JpkConfig withFiles(java.nio.file.Path...);
public config.JpkConfig withResource(Class<?>, String);
public config.JpkConfig withStream(java.io.InputStream);
public config.JpkConfig withReader(java.io.Reader);
public config.JpkConfig override(String);
public java.util.Map<String, Object> tree();
public Object value(String);
public String origin(String);
public long revision();
public String toYaml();
public String toMinimalYaml();
public java.util.Map<String, Object> declaredTree();
public config.JpkConfig withProfile(String);
public java.util.List<java.util.Map<String, Object>> entries(config.JpkConfig.Section);
public java.util.Map<String, Object> entry(config.JpkConfig.Section, String);
public config.JpkConfig withEntry(config.JpkConfig.Section, java.util.Map<String, Object>);
public config.JpkConfig withoutEntry(config.JpkConfig.Section, String);
public config.JpkConfig reset(config.JpkConfig.Section);
public config.JpkConfig withSection(config.JpkConfig.Section, java.nio.file.Path);
public config.JpkConfig withSection(config.JpkConfig.Section, java.nio.file.Path, Boolean);
public String sectionYaml(config.JpkConfig.Section);
public config.JpkConfig cloneProfile(String, String);
public java.util.List<String> compareProfiles(String, String);
public String toMinimalYaml(policy.Policy.Preset);
public java.util.List<String> changedPaths(config.JpkConfig);
public policy.Policy policy();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `defaults()` | 독립 Java API의 내장 기본 YAML 스냅샷을 돌려준다. |
| `defaults(config.JpkConfig.Scope)` | 지정 영역의 내장 기본 설정을 읽는다. 운영 저장소나 환경 변수는 조회하지 않는다. · 인자: scope - 설정 영역(JAVA_API는 api-default.yml, CLI·AGENT는 cli-default.yml) · 반환: 불변 내장 기본 설정 · 예외: PrivacyKitException - 내장 기본 YAML 누락·손상·불완전(배포 결함, ErrorCode.INVALID_CONFIG) |
| `defaultYaml(java.util.Locale)` | 현재 배포 버전의 주석 포함 독립 API 기본 YAML을 반환한다. · 인자: language - 주석 언어 · 반환: UTF-8로 내보낼 기본 설정 문자열 |
| `defaultYaml(config.JpkConfig.Scope,java.util.Locale)` | 설정 영역의 내장 기본 YAML을 반환한다. 한국어는 JAR에 들어 있는 원본 리소스와 바이트가 같은 문자열이고, 그 밖의 언어는 같은 값을 영어 주석으로 다시 쓴 사본이다(값은 원본과 동일). · 인자: scope - 설정 영역 · 인자: language - 주석 언어(null이면 영어) · 반환: YAML 문자열 |
| `jsonSchema()` | 기본 YAML과 같은 필드 정의에서 생성한 JSON Schema를 돌려준다. |
| `parse(String)` | YAML 문자열을 검증해 기본값 위에 병합한다. · 인자: yaml - YAML(UTF-8 문자열) · 반환: 설정 · 예외: PrivacyKitException - 문법·스키마·엔진 검증 오류(ErrorCode.INVALID_CONFIG, 줄·열·경로·코드 포함, 값 원문 없음) |
| `parse(String,config.JpkConfig.Scope)` | 지정 실행 영역의 기본값 위에 YAML을 적용한다. 서명 검사나 운영 저장은 호출하는 관리 계층이 담당한다. · 인자: yaml - 검증할 YAML · 인자: scope - 사용할 기본값의 실행 영역 · 반환: 새 설정 스냅샷 |
| `load(java.nio.file.Path...)` | YAML 파일들을 순서대로 병합한다(뒤 파일이 우선). 파일마다 크기 1MiB·깊이 32·엄격 UTF-8을 검사한다. · 인자: files - 설정 파일(1개 이상) · 반환: 설정 · 예외: PrivacyKitException - 읽기 실패(ErrorCode.IO_FAILED) 또는 설정 오류(ErrorCode.INVALID_CONFIG) |
| `withFiles(java.nio.file.Path...)` | 지정 파일을 이 불변 스냅샷 위에 순서대로 적용한다. · 인자: files - YAML 파일(1개 이상) · 반환: 병합된 새 스냅샷 |
| `withResource(Class<?>,String)` | 기준 클래스의 패키지 또는 클래스패스 절대 경로에 있는 YAML을 이 설정 위에 병합한다. 직접 연 리소스는 닫는다. 현재 디렉터리나 관리형 홈을 자동 탐색하지 않는다. · 인자: anchor - 리소스 위치를 해석할 기준 클래스 · 인자: resource - Class.getResourceAsStream(String) 경로 · 반환: 병합한 새 설정 · 예외: PrivacyKitException - 리소스 누락·읽기 실패 또는 설정 오류 |
| `withStream(java.io.InputStream)` | UTF-8 스트림의 YAML을 이 설정 위에 병합한다. 바이트 한도와 UTF-8 오류를 확인하고 스트림을 닫지 않는다. · 인자: input - 호출자가 닫는 입력 스트림 · 반환: 병합한 새 설정 |
| `withReader(java.io.Reader)` | 문자 스트림의 YAML을 이 설정 위에 병합한다. 문자 한도를 검사하고 Reader를 닫지 않는다. · 인자: input - 호출자가 닫는 Reader · 반환: 병합한 새 설정 |
| `override(String)` | 이 설정 위에 다른 설정 YAML을 덮어쓴 새 설정(실행별 Override, 원본 불변). · 인자: yaml - 덮어쓸 YAML · 반환: 새 설정 |
| `tree()` | 최종 적용 설정 트리 사본(변경해도 이 스냅샷에 영향 없음)을 돌려준다. |
| `value(String)` | 경로 값(예: policy.preset, patterns[0].id). · 인자: path - 점 경로 · 반환: 값(없으면 null) |
| `origin(String)` | 값의 출처: 파일 이름, "override", "yaml" 또는 "default". · 인자: path - 점 경로 · 반환: 출처 |
| `revision()` | 설정 리비전을 돌려준다. |
| `toYaml()` | 이 스냅샷을 다시 읽으면 같은 최종 설정이 되는 재현 YAML(정규형, 주석 없음, config show). 프로파일을 선택하지 않았으면 최종 적용 설정 전체를 쓴다. 프로파일을 선택했으면 프로파일 적용 결과를 값으로 굳히지 않고 사용자 선언 층(프로파일 정의와 activeProfile 포함)을 쓴다. 그래야 다시 읽을 때 프로파일이 한 번만 적용되고, 선택을 해제하면 원래 값으로 돌아간다. 출처와 함께 최종 값만 보려면 tree()·origin(String) (config effective)을 사용한다. · 반환: 재현 YAML |
| `toMinimalYaml()` | 기본값과 다른 설정만 담은 최소 YAML(다시 읽으면 같은 최종 설정)을 돌려준다. |
| `declaredTree()` | 서명 저장·이관에 쓰는 사용자 설정 층의 독립 사본을 돌려준다. |
| `withProfile(String)` | 프로파일을 이 스냅샷에만 선택한다. null은 선택 해제, 내장 프리셋 ID도 선택할 수 있다. · 인자: id - ID · 반환: JpkConfig 결과 |
| `entries(config.JpkConfig.Section)` | ID 항목 목록의 사본. 사본을 편집해도 이 스냅샷에 반영되지 않는다. · 인자: section - 설정 섹션 |
| `entry(config.JpkConfig.Section,String)` | 해당 ID 설정의 사본, 없으면 null을 돌려준다. · 인자: section - 설정 섹션 · 인자: id - ID |
| `withEntry(config.JpkConfig.Section,java.util.Map<String,Object>)` | 지정 ID를 추가하거나 필드별 병합한다. replace=true로 전체 항목을 교체할 수 있다. · 인자: section - 설정 섹션 · 인자: values - 값 목록 · 반환: JpkConfig 결과 |
| `withoutEntry(config.JpkConfig.Section,String)` | 해당 ID를 삭제한 새 설정을 반환한다. 없거나 현재 선택된 프로파일이면 검증에서 거부한다. · 인자: section - 설정 섹션 · 인자: id - ID · 반환: JpkConfig 결과 |
| `reset(config.JpkConfig.Section)` | 업무 설정 영역의 로컬 지정을 초기화한다. 현재 레이어의 유효성을 다시 검사한다. · 인자: section - 설정 섹션 · 반환: JpkConfig 결과 |
| `withSection(config.JpkConfig.Section,java.nio.file.Path)` | 관리 설정이나 다른 영역을 포함하지 않은 한 영역의 YAML만 검증하여 가져온다. · 인자: section - 설정 섹션 · 인자: file - 파일 · 반환: JpkConfig 결과 |
| `withSection(config.JpkConfig.Section,java.nio.file.Path,Boolean)` | existing=true는 수정 전용, false는 신규 전용, null은 ID로 병합한다. · 인자: section - 설정 섹션 · 인자: file - 파일 · 반환: JpkConfig 결과 |
| `sectionYaml(config.JpkConfig.Section)` | 한 업무 영역의 이관용 YAML. 설정 항목을 포함하므로 접근이 제한된 곳에 보관한다. · 인자: section - 설정 섹션 |
| `cloneProfile(String,String)` | 상위 설정은 그대로 참조하며 사용자 프로파일을 새 ID로 복제한다. 내장 프리셋은 상위로 연결한다. · 인자: source - 원본 · 인자: target - 대상 · 반환: JpkConfig 결과 |
| `compareProfiles(String,String)` | 두 프로파일의 실행 설정 차이를 값 원문 없이 경로로 반환한다. · 인자: second - 두 번째 값 · 반환: 목록(변경 불가) |
| `toMinimalYaml(policy.Policy.Preset)` | 프리셋 기준 최소 YAML: 지정 프리셋을 적용한 기본 설정과 다른 부분만(프리셋 이름 포함). · 인자: preset - 기준 프리셋 · 반환: 최소 YAML |
| `changedPaths(config.JpkConfig)` | 기준 설정과의 차이(변경 영향 분석·config diff): 바뀐 경로 목록(값 원문은 담지 않음). · 인자: base - 기준 설정(null이면 기본값) · 반환: 바뀐 잎 경로 |
| `policy()` | 설정의 정책 객체를 돌려준다. |

<br>

### `Completeness`

패키지: `io.javaprivacykit.detection` · 탐지·보호 처리의 완료 상태.

```java
public static final detection.Completeness EMPTY;
public static final detection.Completeness COMPLETE;
public static final detection.Completeness PARTIAL;
public static final detection.Completeness SKIPPED;
public static final detection.Completeness DISABLED;
public static final detection.Completeness FAILED;
public static final detection.Completeness UNSUPPORTED;
public static detection.Completeness[] values();
public static detection.Completeness valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `EMPTY` | 빈 입력 |
| `COMPLETE` | 전체 구간 검사 완료 |
| `PARTIAL` | 일부 구간만 검사(작업량·크기 한도 등) |
| `SKIPPED` | 정책에 따라 검사 생략 |
| `DISABLED` | 탐지 비활성 상태 |
| `FAILED` | 처리 실패 |
| `UNSUPPORTED` | 지원하지 않는 입력·형식 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `ConfidenceBand`

패키지: `io.javaprivacykit.detection` · 탐지 신뢰도 구간.

```java
public static final detection.ConfidenceBand HIGH;
public static final detection.ConfidenceBand MEDIUM;
public static final detection.ConfidenceBand LOW;
public static detection.ConfidenceBand[] values();
public static detection.ConfidenceBand valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `HIGH` | 형식·검증기·문맥 근거가 강함 |
| `MEDIUM` | 일부 근거만 있음 |
| `LOW` | 근거가 약함(의심) |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `DetectOptions`

패키지: `io.javaprivacykit.detection` · 호출별 탐지 설정

```java
public static detection.DetectOptions defaults();
public detection.DetectOptions mode(policy.DetectionMode);
public detection.DetectOptions only(classification.PrivacyType...);
public detection.DetectOptions automatic(boolean);
public policy.DetectionMode mode();
public java.util.Set<classification.PrivacyType> only();
public boolean automatic();
public detection.DetectOptions context(policy.ScopeContext);
public policy.ScopeContext context();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `defaults()` | 기본 옵션(엔진 설정 그대로)을 돌려준다. |
| `mode(policy.DetectionMode)` | 이번 호출의 탐지 모드를 바꾼다. · 인자: m - 모드(null이면 엔진 설정) · 반환: 새 옵션 |
| `only(classification.PrivacyType...)` | 이번 호출에서 결과를 지정 유형으로 좁힌다(빈 값이면 전체). · 인자: types - 유형 · 반환: 새 옵션 |
| `automatic(boolean)` | 자동 탐지 실행 여부(false여도 활성 강제 규칙은 동작). · 인자: on - 자동 탐지 실행 여부 · 반환: 새 옵션 |
| `mode()` | 모드(null이면 엔진 설정)를 돌려준다. |
| `only()` | 결과를 좁힐 유형(비어 있으면 전체)을 돌려준다. |
| `automatic()` | 자동 탐지 실행 여부를 알려 준다. |
| `context(policy.ScopeContext)` | 이번 탐지의 신뢰된 업무 범위 정보(국가·애플리케이션·logger 등). 일치하는 업무 범위 정책의 유형 활성·액션·규칙 제외로 탐지한다(보호 ProtectOptions.context와 같은 선택 규칙). 필수 보호층은 범위와 관계없이 유지된다. · 인자: c - 범위 정보(null이면 범위 선택 없음) · 반환: 새 옵션 |
| `context()` | 신뢰된 업무 범위 정보(null이면 없음)를 돌려준다. |

<br>

### `DetectionPattern.Builder`

패키지: `io.javaprivacykit.detection` · 패턴 빌더

```java
public detection.DetectionPattern.Builder type(classification.PrivacyType);
public detection.DetectionPattern.Builder pattern(String);
public detection.DetectionPattern.Builder group(String);
public detection.DetectionPattern.Builder validator(detection.DetectionPattern.Validator);
public detection.DetectionPattern.Builder contextKeywords(String...);
public detection.DetectionPattern.Builder negativeKeywords(String...);
public detection.DetectionPattern.Builder excludePatterns(String...);
public detection.DetectionPattern.Builder contextRequired(boolean);
public detection.DetectionPattern.Builder score(int);
public detection.DetectionPattern.Builder priority(int);
public detection.DetectionPattern.Builder enabled(boolean);
public detection.DetectionPattern.Builder action(policy.ProtectionAction);
public detection.DetectionPattern.Builder format(String);
public detection.DetectionPattern build();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `type(classification.PrivacyType)` | 유형(내장 또는 사용자 정의, 필수) · 인자: t - 개인정보 유형 |
| `pattern(String)` | 정규식(공통 안전 엔진, 1~4096자) · 인자: regex - 정규식 |
| `group(String)` | 탐지 구간으로 쓸 캡처 그룹(번호 또는 이름, 기본 전체 일치) |
| `validator(detection.DetectionPattern.Validator)` | 내장 검증기 |
| `contextKeywords(String...)` | 문맥 키워드(2~64자, 대소문자 무시) · 인자: words - 낱말 목록 |
| `negativeKeywords(String...)` | 부정 키워드(예: 주문번호, 상품코드) · 인자: words - 낱말 목록 |
| `excludePatterns(String...)` | 선택적 오탐 제외 정규식(후보 전체 일치, OR, 반복 호출은 추가). · 인자: regexes - 정규식 목록 |
| `contextRequired(boolean)` | 문맥 키워드가 없으면 보고하지 않음 · 인자: on - 사용 여부 |
| `score(int)` | 기본 점수(1~100, 기본 70) · 인자: s - 수 |
| `priority(int)` | 우선순위 · 인자: p - 수 |
| `enabled(boolean)` | 활성 여부 · 인자: on - 사용 여부 |
| `action(policy.ProtectionAction)` | 패턴별 보호 액션(필수 보호층 유형의 비보호 액션은 보호로 올라감) · 인자: a - 보호 액션 |
| `format(String)` | 패턴별 보호 포맷( 표현식, 유형별 노출 상한 검증) |
| `build()` | 패턴(정규식·그룹·포맷 검증)을 돌려준다. · 예외: PrivacyKitException - 검증 실패(ErrorCode.INVALID_CONFIG, 정규식 오류 위치·대체 안내 포함) |

<br>

### `DetectionPattern.Validator`

패키지: `io.javaprivacykit.detection` · 사용자 패턴에 붙일 수 있는 내장 검증기(체크섬 통과는 실재·소유권 증명이 아님)

```java
public static final detection.DetectionPattern.Validator NONE;
public static final detection.DetectionPattern.Validator LUHN;
public static final detection.DetectionPattern.Validator RRN;
public static final detection.DetectionPattern.Validator FOREIGNER_RRN;
public static final detection.DetectionPattern.Validator BRN;
public static final detection.DetectionPattern.Validator CRN;
public static final detection.DetectionPattern.Validator IBAN;
public static final detection.DetectionPattern.Validator VIN;
public static final detection.DetectionPattern.Validator DATE;
public static final detection.DetectionPattern.Validator IPV4;
public static final detection.DetectionPattern.Validator IPV6;
public static final detection.DetectionPattern.Validator EMAIL;
public static detection.DetectionPattern.Validator[] values();
public static detection.DetectionPattern.Validator valueOf(String);
public String description(java.util.Locale);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `NONE` | 검증 없음 |
| `LUHN` | Luhn 체크섬(카드번호 등) |
| `RRN` | 주민등록번호 날짜·성별 자리(13자리) |
| `FOREIGNER_RRN` | 외국인등록번호 날짜·성별 자리(13자리) |
| `BRN` | 사업자등록번호 체크섬(10자리) |
| `CRN` | 법인등록번호 체크섬(13자리) |
| `IBAN` | IBAN mod-97 |
| `VIN` | 차대번호(VIN) 검사 자리 |
| `DATE` | 날짜(yyyyMMdd, 구분자 허용, 윤년 포함) |
| `IPV4` | IPv4 주소 |
| `IPV6` | IPv6 주소 |
| `EMAIL` | 이메일 주소 형식 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |
| `description(java.util.Locale)` | 설명(언어: 한국어이면 한국어, 그 밖에는 영어)을 돌려준다. · 인자: locale - 표시 언어 |

<br>

### `DetectionPattern`

패키지: `io.javaprivacykit.detection` · 사용자 탐지 패턴

```java
public static detection.DetectionPattern.Builder builder(String);
public String id();
public String ruleId();
public classification.PrivacyType type();
public String pattern();
public int group();
public detection.DetectionPattern.Validator validator();
public java.util.List<String> contextKeywords();
public java.util.List<String> negativeKeywords();
public java.util.List<String> excludePatterns();
public boolean contextRequired();
public int score();
public int priority();
public boolean enabled();
public policy.ProtectionAction action();
public String format();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `builder(String)` | 지정한 ID로 사용자 자동 탐지 패턴 빌더를 만든다. · 인자: id - 패턴 ID([A-Z][A-Z0-9_]{1,63}, 결과의 규칙 ID는 USER:id) |
| `id()` | ID를 돌려준다. |
| `ruleId()` | 결과 규칙 ID(USER:id)를 돌려준다. |
| `type()` | 유형을 돌려준다. |
| `pattern()` | 정규식(사용자 설정값)을 돌려준다. |
| `group()` | 탐지 구간으로 쓸 그룹 번호(0이면 전체 일치)를 돌려준다. |
| `validator()` | 검증기를 돌려준다. |
| `contextKeywords()` | 문맥 키워드(근처에 있으면 점수 가산)를 돌려준다. |
| `negativeKeywords()` | 부정 키워드(근처에 있으면 점수 감산)를 돌려준다. |
| `excludePatterns()` | 이 패턴의 후보 전체 일치 오탐 제외 정규식(불변)을 돌려준다. |
| `contextRequired()` | 문맥 키워드가 반드시 있어야 하는지 알려 준다. |
| `score()` | 기본 점수를 돌려준다. |
| `priority()` | 우선순위(높을수록 먼저 실행, 같으면 ID 순)를 돌려준다. |
| `enabled()` | 활성 여부를 알려 준다. |
| `action()` | 패턴별 보호 액션(없으면 유형 정책)을 돌려준다. |
| `format()` | 패턴별 보호 포맷(없으면 유형 정책)을 돌려준다. |

<br>

### `Finding`

패키지: `io.javaprivacykit.detection` · 위치와 탐지 근거

```java
public detection.Finding(String, classification.PrivacyType, int, int, detection.OffsetUnit, detection.ConfidenceBand, int, java.util.List<String>, validation.ValidatorResult, classification.ProtectionState, policy.ProtectionAction, long);
public String ruleId();
public classification.PrivacyType type();
public int start();
public int end();
public detection.OffsetUnit offsetUnit();
public detection.ConfidenceBand band();
public int score();
public java.util.List<String> evidence();
public validation.ValidatorResult validator();
public classification.ProtectionState state();
public policy.ProtectionAction action();
public long policyRevision();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `Finding(String,classification.PrivacyType,int,int,detection.OffsetUnit,detection.ConfidenceBand,int,java.util.List<String>,validation.ValidatorResult,classification.ProtectionState,policy.ProtectionAction,long)` | 탐지 결과를 만든다. · 인자: ruleId - 규칙 ID(필수) · 인자: type - 유형(필수) · 인자: start - 시작 위치(포함, 0 이상) · 인자: end - 끝 위치(제외, start 이상) · 인자: offsetUnit - 위치 단위(필수) · 인자: band - 신뢰도 구간(필수) · 인자: score - 근거 점수 0~100(확률 아님) · 인자: evidence - 근거 코드 목록(원문 금지, null이면 빈 목록) · 인자: validator - 검증기 결과(필수) · 인자: state - 보호 상태(필수) · 인자: action - 적용 액션(필수) · 인자: policyRevision - 적용 정책 revision(0 이상) · 예외: PrivacyKitException - 인자 계약 위반(ErrorCode.INVALID_ARGUMENT) |
| `ruleId()` | 규칙 ID를 돌려준다. |
| `type()` | 유형을 돌려준다. |
| `start()` | 시작 위치(포함)를 돌려준다. |
| `end()` | 끝 위치(제외)를 돌려준다. |
| `offsetUnit()` | 위치 단위를 돌려준다. |
| `band()` | 신뢰도 구간을 돌려준다. |
| `score()` | 근거 점수(0~100, 확률 아님)를 돌려준다. |
| `evidence()` | 근거 코드 목록(변경 불가)을 돌려준다. |
| `validator()` | 검증기 결과를 돌려준다. |
| `state()` | 보호 상태를 돌려준다. |
| `action()` | 적용 액션을 돌려준다. |
| `policyRevision()` | 적용 정책 revision을 돌려준다. |
| `toString()` | 원문 없이 위치·유형·근거만 표시한다. |

<br>

### `ForcedRule.Builder`

패키지: `io.javaprivacykit.detection` · 규칙 빌더

```java
public detection.ForcedRule.Builder name(String);
public detection.ForcedRule.Builder group(String);
public detection.ForcedRule.Builder description(String);
public detection.ForcedRule.Builder type(classification.PrivacyType);
public detection.ForcedRule.Builder anchor(String);
public detection.ForcedRule.Builder pattern(String);
public detection.ForcedRule.Builder targetGroup(String);
public detection.ForcedRule.Builder skip(int);
public detection.ForcedRule.Builder skip(int, detection.ForcedRule.CharClass);
public detection.ForcedRule.Builder expect(String);
public detection.ForcedRule.Builder expectClass(detection.ForcedRule.CharClass, int);
public detection.ForcedRule.Builder notExpect(String);
public detection.ForcedRule.Builder notClass(detection.ForcedRule.CharClass);
public detection.ForcedRule.Builder target(int, detection.ForcedRule.CharClass);
public detection.ForcedRule.Builder targetRange(int, int, detection.ForcedRule.CharClass);
public detection.ForcedRule.Builder targetUntil(String, int);
public detection.ForcedRule.Builder or();
public detection.ForcedRule.Builder unit(detection.ForcedRule.Unit, java.nio.charset.Charset);
public detection.ForcedRule.Builder scope(detection.ForcedRule.Scope);
public detection.ForcedRule.Builder caseInsensitive(boolean);
public detection.ForcedRule.Builder firstOnly();
public detection.ForcedRule.Builder nth(int);
public detection.ForcedRule.Builder maxMatches(int);
public detection.ForcedRule.Builder priority(int);
public detection.ForcedRule.Builder enabled(boolean);
public detection.ForcedRule.Builder expires(java.time.LocalDate);
public detection.ForcedRule.Builder action(policy.ProtectionAction);
public detection.ForcedRule.Builder format(String);
public detection.ForcedRule.Builder testCase(String, String);
public detection.ForcedRule build();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `name(String)` | 이름 |
| `group(String)` | 그룹 |
| `description(String)` | 설명 |
| `type(classification.PrivacyType)` | 보호 유형(필수) · 인자: t - 개인정보 유형 |
| `anchor(String)` | 시작 문자열(1~256자) |
| `pattern(String)` | 안전 정규식(자체 선형 엔진, 역참조·전후방 탐색 등 거부). 시작 문자열과 함께 쓰면 시작 문자열 바로 뒤에서 일치해야 하며, 일치 구간 전체가 대상이 된다. · 인자: regex - 정규식 |
| `targetGroup(String)` | 정규식 규칙에서 보호할 캡처 그룹(번호 또는 이름). 나머지 일치 부분은 조건으로만 쓰고 보존한다. 예: pattern("CUST(?\\d{6})").targetGroup("no") · 인자: group - 그룹 |
| `skip(int)` | n 단위 건너뛰기(문자 종류 무관) · 인자: n - 수 |
| `skip(int,detection.ForcedRule.CharClass)` | n 단위 건너뛰기(건너뛰는 문자는 지정 클래스여야 함) · 인자: n - 수 · 인자: cls - 문자 종류 |
| `expect(String)` | 현재 위치에 문자열이 와야 함(조건, 보호 대상 아님) |
| `expectClass(detection.ForcedRule.CharClass,int)` | 현재 위치에 클래스 문자 n개가 와야 함(조건) · 인자: cls - 문자 종류 · 인자: n - 수 |
| `notExpect(String)` | 현재 위치에 문자열이 오면 안 됨(NOT, 위치 이동 없음) |
| `notClass(detection.ForcedRule.CharClass)` | 현재 위치의 문자가 클래스이면 안 됨(NOT, 위치 이동 없음) · 인자: cls - 문자 종류 |
| `target(int,detection.ForcedRule.CharClass)` | 고정 길이 대상(보호 구간) · 인자: length - 길이 · 인자: cls - 문자 종류 |
| `targetRange(int,int,detection.ForcedRule.CharClass)` | 가변 길이 대상(min~max, 클래스가 이어지는 동안 최대한) · 인자: min - 최소값 · 인자: max - 최대값 · 인자: cls - 문자 종류 |
| `targetUntil(String,int)` | 종료 문자열 직전까지 대상(최대 maxLength 단위, 종료 문자열은 보호하지 않음) · 인자: maxLength - 최대 길이 |
| `or()` | 대안 경로 시작(OR) |
| `unit(detection.ForcedRule.Unit,java.nio.charset.Charset)` | 단위(BYTE면 charset 사용) · 인자: u - 좌표 단위 · 인자: cs - 문자셋 |
| `scope(detection.ForcedRule.Scope)` | 검색 범위 · 인자: s - 범위 |
| `caseInsensitive(boolean)` | 시작 문자열·문자열 조건 대소문자 무시 · 인자: on - 사용 여부 |
| `firstOnly()` | 첫 일치만 적용 |
| `nth(int)` | n번째 일치에만 적용한다(1부터). · 인자: n - 수 |
| `maxMatches(int)` | 입력당 최대 일치 수(1~100000) · 인자: n - 수 |
| `priority(int)` | 우선순위 · 인자: p - 수 |
| `enabled(boolean)` | 활성 여부 · 인자: on - 사용 여부 |
| `expires(java.time.LocalDate)` | 만료일(이후 비활성) |
| `action(policy.ProtectionAction)` | 처리 액션(기본 MASK) · 인자: a - 보호 액션 |
| `format(String)` | 보호 포맷(유형별 노출 상한 검증) |
| `testCase(String,String)` | 합성 테스트 케이스(입력 → 기대 보호 결과) · 인자: input - 입력 |
| `build()` | 규칙을 검증해 만든다(구문·포맷·정규식 안전성). 실패하면 아무것도 등록되지 않는다. · 예외: PrivacyKitException - 검증 실패(ErrorCode.INVALID_CONFIG) · 반환: ForcedRule 결과 |

<br>

### `ForcedRule.CharClass`

패키지: `io.javaprivacykit.detection` · 문자 클래스

```java
public static final detection.ForcedRule.CharClass ANY;
public static final detection.ForcedRule.CharClass DIGIT;
public static final detection.ForcedRule.CharClass ALPHA;
public static final detection.ForcedRule.CharClass ALNUM;
public static final detection.ForcedRule.CharClass HANGUL;
public static final detection.ForcedRule.CharClass NON_SPACE;
public static detection.ForcedRule.CharClass[] values();
public static detection.ForcedRule.CharClass valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `ANY` | 모든 문자(줄바꿈은 LINE 범위에서 제외) |
| `DIGIT` | ASCII 숫자 |
| `ALPHA` | ASCII 영문자 |
| `ALNUM` | ASCII 영문자·숫자 |
| `HANGUL` | 한글 음절 |
| `NON_SPACE` | 공백이 아닌 문자 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `ForcedRule.Scope`

패키지: `io.javaprivacykit.detection` · 검색 범위

```java
public static final detection.ForcedRule.Scope LINE;
public static final detection.ForcedRule.Scope WHOLE;
public static final detection.ForcedRule.Scope RECORD;
public static final detection.ForcedRule.Scope FIELD;
public static detection.ForcedRule.Scope[] values();
public static detection.ForcedRule.Scope valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `LINE` | 줄 안에서만(조건·대상이 줄바꿈을 넘지 않음, 기본) |
| `WHOLE` | 전체 입력 |
| `RECORD` | 레코드 안에서만: CSV/TSV 행(인용 셀 안 줄바꿈 포함), Properties 논리 행(역슬래시 연속 행), JSON·XML·YAML 문서, 일반 텍스트는 한 행과 공백·탭으로 시작하는 연속 행(여러 줄 로그 레코드). 조건·대상이 레코드 경계를 넘지 않는다. |
| `FIELD` | 필드 값 안에서만: 구조 형식의 말단 값, 일반 텍스트의 key=value·key: value 값. 조건·대상이 값 경계를 넘지 않는다. |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `ForcedRule.Step`

패키지: `io.javaprivacykit.detection` · 조건·대상 단계(불변)

```java
public final detection.ForcedRule.StepKind kind;
public final int min;
public final int max;
public final detection.ForcedRule.CharClass charClass;
public final String literal;
```

<br>

### `ForcedRule.StepKind`

패키지: `io.javaprivacykit.detection` · 단계 종류(내부 실행 계획용, 공개 계약은 Builder 메서드)

```java
public static final detection.ForcedRule.StepKind SKIP;
public static final detection.ForcedRule.StepKind EXPECT;
public static final detection.ForcedRule.StepKind EXPECT_CLASS;
public static final detection.ForcedRule.StepKind NOT_EXPECT;
public static final detection.ForcedRule.StepKind NOT_CLASS;
public static final detection.ForcedRule.StepKind TARGET;
public static final detection.ForcedRule.StepKind TARGET_UNTIL;
public static detection.ForcedRule.StepKind[] values();
public static detection.ForcedRule.StepKind valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `SKIP` | 지정 개수만큼 건너뜀 |
| `EXPECT` | 고정 문자열이 있어야 함 |
| `EXPECT_CLASS` | 문자 종류가 지정 개수 있어야 함 |
| `NOT_EXPECT` | 고정 문자열이 없어야 함 |
| `NOT_CLASS` | 다음 문자가 문자 종류가 아니어야 함 |
| `TARGET` | 보호 대상(고정·가변 길이) |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `ForcedRule.Unit`

패키지: `io.javaprivacykit.detection` · 위치·길이 단위

```java
public static final detection.ForcedRule.Unit CODE_POINT;
public static final detection.ForcedRule.Unit BYTE;
public static detection.ForcedRule.Unit[] values();
public static detection.ForcedRule.Unit valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `CODE_POINT` | Unicode code point(기본) |
| `BYTE` | 지정 문자셋의 인코딩 바이트 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `ForcedRule`

패키지: `io.javaprivacykit.detection` · 위치/패턴 강제 규칙

```java
public static detection.ForcedRule.Builder builder(String);
public String id();
public String name();
public String group();
public String description();
public classification.PrivacyType type();
public String anchor();
public String pattern();
public String targetGroup();
public java.util.List<java.util.List<detection.ForcedRule.Step>> alternatives();
public detection.ForcedRule.Unit unit();
public java.nio.charset.Charset charset();
public detection.ForcedRule.Scope scope();
public boolean caseInsensitive();
public int nth();
public boolean all();
public int maxMatches();
public int priority();
public boolean enabled();
public java.time.LocalDate expires();
public policy.ProtectionAction action();
public String format();
public java.util.List<String[]> testCases();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `builder(String)` | 빌더를 만든다. · 인자: id - 규칙 ID(영문 대문자로 시작, 대문자·숫자·밑줄 2~64자) |
| `id()` | 규칙 ID를 돌려준다. |
| `name()` | 이름을 돌려준다. |
| `group()` | 그룹(일괄 활성화·조회용)을 돌려준다. |
| `description()` | 설명을 돌려준다. |
| `type()` | 보호 유형을 돌려준다. |
| `anchor()` | 시작 문자열(없으면 null)을 돌려준다. |
| `pattern()` | 안전 정규식(없으면 null)을 돌려준다. |
| `targetGroup()` | 정규식 규칙의 보호 대상 그룹(번호·이름, 없으면 null = 전체 일치)을 돌려준다. |
| `alternatives()` | 대안 경로별 단계 목록(OR × AND)을 돌려준다. |
| `unit()` | 단위를 돌려준다. |
| `charset()` | 바이트 단위 문자셋을 돌려준다. |
| `scope()` | 검색 범위를 돌려준다. |
| `caseInsensitive()` | 대소문자 무시 여부(시작 문자열·문자열 조건). |
| `nth()` | 이 규칙을 적용할 일치 순번을 돌려준다(1부터). 0은 순번 미지정으로, all()이면 모든 일치에, 아니면 첫 일치에 적용한다. · 반환: 적용할 일치 순번(미지정이면 0) |
| `all()` | 모든 일치 적용 여부(false면 첫 일치만). |
| `maxMatches()` | 입력당 최대 일치 수를 돌려준다. |
| `priority()` | 우선순위(클수록 우선, 같으면 ID 순)를 돌려준다. |
| `enabled()` | 활성 여부(만료일이 지나면 비활성으로 취급). |
| `expires()` | 만료일(없으면 null)을 돌려준다. |
| `action()` | 처리 액션을 돌려준다. |
| `format()` | 보호 포맷(없으면 유형 기본)을 돌려준다. |
| `testCases()` | 테스트 케이스 [입력, 기대 출력] 목록(합성 값)을 돌려준다. |

<br>

### `OffsetUnit`

패키지: `io.javaprivacykit.detection` · 위치 값의 단위.

```java
public static final detection.OffsetUnit UTF16;
public static final detection.OffsetUnit CODE_POINT;
public static final detection.OffsetUnit BYTE;
public static detection.OffsetUnit[] values();
public static detection.OffsetUnit valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `UTF16` | Java String/CharSequence 인덱스(UTF-16 코드 단위) |
| `CODE_POINT` | Unicode 코드 포인트 |
| `BYTE` | 지정 문자셋 인코딩의 바이트 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `RuleCatalog.RuleInfo`

패키지: `io.javaprivacykit.detection` · 규칙 1건

```java
public String id();
public classification.PrivacyType type();
public classification.DetectionMethod method();
public String validator();
public String detector();
public java.util.List<String> legalBasis();
public classification.LegalCategory legalCategory();
public boolean mandatory();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `id()` | 규칙 ID(탐지 결과의 ruleId와 같음)를 돌려준다. |
| `type()` | 유형을 돌려준다. |
| `method()` | 탐지 방식을 돌려준다. |
| `validator()` | 검증기 이름(없으면 빈 문자열)을 돌려준다. |
| `detector()` | 탐지기(NUMBER, TOKEN, SYSTEM, FIELD, KOREAN)를 돌려준다. |
| `legalBasis()` | 규칙이 보호하는 유형의 법적 근거 ID(유형 카탈로그 legal-basis.tsv 항목). 근거 상세는 TypeCatalog.legalBasis(String)로 조회한다. · 반환: 근거 ID 목록(변경 불가, 카탈로그에 없는 유형이면 빈 목록) |
| `legalCategory()` | 규칙 유형의 법적 분류(카탈로그에 없는 유형이면 null)를 돌려준다. |
| `mandatory()` | 필수 보호층 유형 규칙이면 true(비활성화·교체 불가). |

<br>

### `RuleCatalog`

패키지: `io.javaprivacykit.detection` · 내장 자동 탐지 규칙 카탈로그: 규칙 ID·유형·탐지 방식·검증기·탐지기·필수 보호 여부를 조회한다.

```java
public static detection.RuleCatalog builtIn();
public java.util.List<detection.RuleCatalog.RuleInfo> all();
public detection.RuleCatalog.RuleInfo find(String);
public java.util.List<detection.RuleCatalog.RuleInfo> byType(classification.PrivacyType);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `builtIn()` | 내장 규칙 카탈로그를 돌려준다. |
| `all()` | 전체 규칙을 돌려준다. |
| `find(String)` | ID로 찾은 규칙(없으면 null)을 돌려준다. · 인자: id - ID |
| `byType(classification.PrivacyType)` | 유형별 규칙을 돌려준다. · 인자: type - 개인정보 유형 |

<br>

### `ErrorCode`

패키지: `io.javaprivacykit.exception` · 언어 독립 오류 코드.

```java
public static final exception.ErrorCode INVALID_ARGUMENT;
public static final exception.ErrorCode INVALID_CONFIG;
public static final exception.ErrorCode UNSUPPORTED_TYPE;
public static final exception.ErrorCode LIMIT_EXCEEDED;
public static final exception.ErrorCode PROCESSING_FAILED;
public static final exception.ErrorCode ENCODING_ERROR;
public static final exception.ErrorCode AUTH_REQUIRED;
public static final exception.ErrorCode AUTH_FAILED;
public static final exception.ErrorCode INTEGRITY_FAILED;
public static final exception.ErrorCode IO_FAILED;
public static final exception.ErrorCode UNSUPPORTED_RUNTIME;
public static final exception.ErrorCode CLOSED;
public static final exception.ErrorCode POLICY_BLOCKED;
public static final exception.ErrorCode INTERNAL;
public static exception.ErrorCode[] values();
public static exception.ErrorCode valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `INVALID_ARGUMENT` | 잘못된 인자 |
| `INVALID_CONFIG` | 잘못된 설정 |
| `UNSUPPORTED_TYPE` | 알 수 없거나 지원하지 않는 유형 |
| `LIMIT_EXCEEDED` | 입력·작업량·크기 한도 초과 |
| `PROCESSING_FAILED` | 처리 실패 |
| `ENCODING_ERROR` | 문자셋·인코딩 오류 |
| `AUTH_REQUIRED` | 관리자 인증 필요 |
| `AUTH_FAILED` | 관리자 인증 실패 |
| `INTEGRITY_FAILED` | 무결성 검증 실패(설정 서명·감사 체인 등) |
| `IO_FAILED` | 입출력 실패 |
| `UNSUPPORTED_RUNTIME` | 지원하지 않는 실행 환경(JDK·Provider 등) |
| `CLOSED` | 이미 닫힌 객체 사용 |
| `POLICY_BLOCKED` | BLOCK 정책으로 처리 차단(업무 API 명시 실패, D-10) |
| `INTERNAL` | 내부 오류 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `PrivacyKitException`

패키지: `io.javaprivacykit.exception` · JPK 공개 API의 비검사 예외.

```java
public exception.PrivacyKitException(exception.ErrorCode, String);
public exception.PrivacyKitException(exception.ErrorCode, String, Throwable);
public exception.ErrorCode code();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `PrivacyKitException(exception.ErrorCode,String)` | 예외를 만든다. · 인자: code - 오류 코드(null 불가) · 인자: safeMessage - 원문을 포함하지 않는 안전한 설명 |
| `PrivacyKitException(exception.ErrorCode,String,Throwable)` | 원인 예외를 연결해 만든다. 원인의 메시지는 그대로 노출하지 않도록 호출자가 안전한 원인만 전달해야 한다. · 인자: code - 오류 코드(null 불가) · 인자: safeMessage - 원문을 포함하지 않는 안전한 설명 · 인자: cause - 원인(원문을 담은 예외를 그대로 넘기지 않는다) |
| `code()` | 오류 코드를 돌려준다. |

<br>

### `DataInspection.Field`

패키지: `io.javaprivacykit.integration` · 원문을 담지 않는 개별 헤더 값 또는 컬럼 검사 결과.

```java
public String name();
public int index();
public int valueStart();
public DetectionResult result();
public String reason();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `name()` | 보호 처리를 적용한 필드 이름을 돌려준다. |
| `index()` | HTTP의 값 순서 또는 JDBC 컬럼 번호. 1부터 시작한다. |
| `valueStart()` | 탐지 오프셋에서 값 시작을 가리키는 UTF-16 위치를 돌려준다. |
| `result()` | 공통 탐지 결과. 검사하지 못했으면 null. |
| `reason()` | 판정하지 못한 사유 코드를 돌려준다. |

<br>

### `DataInspection.Result`

패키지: `io.javaprivacykit.integration` · 각 필드의 검사 결과와 입력 전체의 완료 상태.

```java
public java.util.List<integration.DataInspection.Field> fields();
public detection.Completeness completeness();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `fields()` | 읽기 전용 필드 결과를 돌려준다. |
| `completeness()` | 검사 전체의 완료 상태를 돌려준다. |

<br>

### `DataInspection`

패키지: `io.javaprivacykit.integration` · 호출자가 지정한 HTTP 헤더와 JDBC 현재 행을 공통 엔진으로 검사하는 읽기 전용 연동 API.

```java
public static integration.DataInspection.Result headers(PrivacyKit, java.util.Map<String, ? extends Iterable<String>>);
public static integration.DataInspection.Result currentRow(PrivacyKit, java.sql.ResultSet);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `headers(PrivacyKit,java.util.Map<String,? extends Iterable<String>>)` | HTTP 헤더를 읽고 이름을 문맥으로 사용한다. 소켓이나 클라이언트에 접근하지 않는다. · 반환: 헤더별 탐지 결과 · 인자: kit - 보호 엔진 · 인자: headers - 헤더 목록 |
| `currentRow(PrivacyKit,java.sql.ResultSet)` | 현재 JDBC 행의 문자 컬럼만 제한 크기까지 읽는다. ResultSet을 이동하거나 닫거나 쓰지 않는다. · 반환: 컬럼별 탐지 결과 · 인자: kit - 보호 엔진 · 인자: row - 행 |

<br>

### `FileProtection.Entry`

패키지: `io.javaprivacykit.io` · 파일·디렉터리 보호 및 별도 출력. [사용 예제](../examples/FileProtectionExample.java)

```java
public String path();
public String output();
public detection.Completeness status();
public protection.InputFormat format();
public int findings();
public int changed();
public String reason();
public boolean written();
public java.util.List<String> warnings();
public java.util.List<ProtectionResult.Item> items();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `path()` | 입력 기준 상대 경로('/' 구분)를 돌려준다. |
| `output()` | 출력 파일 경로(쓰지 않았으면 예정 경로 또는 null)를 돌려준다. |
| `status()` | 상태(COMPLETE·PARTIAL·EMPTY·SKIPPED·FAILED)를 돌려준다. |
| `format()` | 적용 형식(건너뛴 파일은 null)을 돌려준다. |
| `findings()` | 탐지 건수를 돌려준다. |
| `changed()` | 바뀐 구간 수를 돌려준다. |
| `reason()` | 상태 사유 코드(예: BINARY, SIZE_LIMIT, OUTPUT_EXISTS, ENCODING_ERROR, 정상은 null)를 돌려준다. |
| `written()` | 출력 파일을 실제로 썼는지 알려 준다. |
| `warnings()` | 보호 경고(원문 없음)를 돌려준다. |
| `items()` | 파일별 제한된 보호 근거 목록. 스트리밍 파일의 위치는 해당 처리 구간 기준이다. |

<br>

### `FileProtection.Options`

패키지: `io.javaprivacykit.io` · 파일·디렉터리 보호 및 별도 출력. [사용 예제](../examples/FileProtectionExample.java)

```java
public static io.FileProtection.Options defaults();
public io.FileProtection.Options protectedPaths(java.nio.file.Path...);
public io.FileProtection.Options charset(java.nio.charset.Charset);
public io.FileProtection.Options outputCharset(java.nio.charset.Charset);
public io.FileProtection.Options format(protection.InputFormat);
public io.FileProtection.Options recursive(boolean);
public io.FileProtection.Options pathPatterns(String, String);
public io.FileProtection.Options overwrite(boolean);
public io.FileProtection.Options dryRun(boolean);
public io.FileProtection.Options maxFileBytes(long);
public io.FileProtection.Options continueOnError(boolean);
public io.FileProtection.Options protectOptions(protection.ProtectOptions);
public io.FileProtection.Options progress(java.util.function.Consumer<io.FileProtection.Entry>);
public io.FileProtection.Options cancelWhen(java.util.function.BooleanSupplier);
public java.nio.charset.Charset charset();
public java.nio.charset.Charset outputCharset();
public protection.InputFormat format();
public boolean recursive();
public boolean overwrite();
public boolean dryRun();
public long maxFileBytes();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `defaults()` | 기본 옵션(UTF-8 입출력, AUTO 형식, 비재귀, 덮어쓰기 금지, 1 GiB 한도, 오류 시 계속)을 돌려준다. |
| `protectedPaths(java.nio.file.Path...)` | 출력 대상에서 제외할 보호 경로를 지정한다. 파일은 같은 파일(링크·별칭 포함)에, 디렉터리는 그 안 어디에도 쓰지 않는다. 입력 파일·트리는 지정하지 않아도 항상 보호된다. 키·인증 파일, 설정 파일, 관리 저장소처럼 호출에 사용한 자료를 넘긴다. · 인자: paths - 보호 경로 · 반환: 새 옵션 |
| `charset(java.nio.charset.Charset)` | 입력 문자셋(엄격 해석)을 지정한다. · 반환: 새 옵션 |
| `outputCharset(java.nio.charset.Charset)` | 출력 문자셋(null이면 입력 문자셋)을 지정한다. · 반환: 새 옵션 |
| `format(protection.InputFormat)` | 입력 형식(AUTO는 2 MiB 이하에서 전체 구조 인식, 초과 시 CSV/TSV 레코드 단위 보호·그 밖의 구조 형식은 STRUCTURED_LIMIT 실패)을 지정한다. · 반환: 새 옵션 |
| `recursive(boolean)` | 하위 디렉터리까지 처리할지 지정한다. · 인자: r - 하위 디렉터리 포함 여부 · 반환: 새 옵션 |
| `pathPatterns(String,String)` | 상대 경로('/' 구분)와 전체 일치하는 안전 정규식 필터(FileScanner와 같은 의미, null은 제한 없음). · 인자: includePattern - 포함할 경로 · 인자: excludePattern - 제외할 경로(포함보다 우선) · 반환: 새 옵션 |
| `overwrite(boolean)` | 기존 출력 파일을 덮어쓸지 지정한다(입력 파일은 어떤 경우에도 쓰지 않는다). · 인자: o - 기존 출력 파일 덮어쓰기 허용(입력 파일은 어떤 경우에도 쓰지 않음) · 반환: 새 옵션 |
| `dryRun(boolean)` | 파일을 쓰지 않고 결과만 계산할지 지정한다. · 인자: d - 파일을 쓰지 않고 결과만 계산 · 반환: 새 옵션 |
| `maxFileBytes(long)` | 파일당 최대 바이트(초과는 SKIPPED)를 지정한다. · 반환: 새 옵션 |
| `continueOnError(boolean)` | 한 파일이 실패해도 나머지 파일을 계속 처리할지 지정한다(false면 첫 실패에서 중단). · 인자: c - 한 파일이 실패해도 나머지를 계속 처리(false면 첫 실패에서 중단) · 반환: 새 옵션 |
| `protectOptions(protection.ProtectOptions)` | 파일마다 적용할 보호 옵션(null이면 인스턴스 기본)을 지정한다. · 반환: 새 옵션 |
| `progress(java.util.function.Consumer<io.FileProtection.Entry>)` | 파일 하나를 마칠 때마다 호출할 진행 알림을 지정한다(알림에서 난 예외는 처리에 영향을 주지 않는다). · 인자: listener - 파일 하나를 마칠 때마다 호출(예외는 처리에 영향 없음) · 반환: 새 옵션 |
| `cancelWhen(java.util.function.BooleanSupplier)` | 취소 조건을 지정한다. 조건이 true를 돌려주면 다음 파일부터 처리를 멈추고, 진행 중인 파일은 쓰지 않고 정리한다. · 인자: flag - true를 돌려주면 다음 파일부터 처리를 멈춤(진행 중 파일은 쓰지 않고 정리) · 반환: 새 옵션 |
| `charset()` | 입력 문자셋을 돌려준다. |
| `outputCharset()` | 출력 문자셋(지정하지 않으면 입력 문자셋)을 돌려준다. |
| `format()` | 입력 형식을 돌려준다. |
| `recursive()` | 재귀 여부를 알려 준다. |
| `overwrite()` | 덮어쓰기 허용 여부를 알려 준다. |
| `dryRun()` | dry-run 여부를 알려 준다. |
| `maxFileBytes()` | 파일당 최대 바이트를 돌려준다. |

<br>

### `FileProtection.Result`

패키지: `io.javaprivacykit.io` · 파일·디렉터리 보호 및 별도 출력. [사용 예제](../examples/FileProtectionExample.java)

```java
public java.util.List<io.FileProtection.Entry> entries();
public boolean cancelled();
public int written();
public int failed();
public int skipped();
public int findings();
public detection.Completeness completeness();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `entries()` | 파일별 결과(처리 순서)를 돌려준다. |
| `cancelled()` | 취소로 일부만 처리했는지 알려 준다. |
| `written()` | 출력 파일을 쓴 수를 돌려준다. |
| `failed()` | 실패한 파일 수를 돌려준다. |
| `skipped()` | 건너뛴 파일 수를 돌려준다. |
| `findings()` | 탐지 건수 합계를 돌려준다. |
| `completeness()` | 전체 상태: 실패가 있으면 FAILED(전부 실패) 또는 PARTIAL, 취소·부분·건너뜀이 있으면 PARTIAL, 처리할 파일이 없으면 EMPTY. · 반환: 전체 상태 |

<br>

### `FileProtection`

패키지: `io.javaprivacykit.io` · 파일·디렉터리 보호 및 별도 출력. [사용 예제](../examples/FileProtectionExample.java)

```java
public static io.FileProtection.Result protect(PrivacyKit, java.nio.file.Path, java.nio.file.Path, io.FileProtection.Options);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `protect(PrivacyKit,java.nio.file.Path,java.nio.file.Path,io.FileProtection.Options)` | 파일 또는 디렉터리를 보호해 출력 경로에 쓴다. · 인자: kit - 보호 엔진(호출자 소유) · 인자: input - 입력 파일 또는 디렉터리(바꾸지 않음) · 인자: output - 출력 파일 또는 디렉터리(dry-run이면 쓰지 않음) · 인자: options - 옵션(null이면 기본) · 반환: 파일별 결과 · 예외: PrivacyKitException - 입력 없음·출력 경로 충돌 등 시작 전 오류(ErrorCode.INVALID_ARGUMENT) |

<br>

### `ObjectProtection.Result`

패키지: `io.javaprivacykit.io` · 보호된 불변 객체 사본과 결과 진단.

```java
public Object value();
public ProtectionResult protection();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `value()` | 보호된 Map, List, 스칼라 사본. 차단되었으면 null. |
| `protection()` | 보호 처리 상태, 정책 revision 및 안전 진단을 돌려준다. |

<br>

### `ObjectProtection`

패키지: `io.javaprivacykit.io` · 객체 보호

```java
public static io.ObjectProtection.Result protect(PrivacyKit, Object, protection.ProtectOptions);
public static <T> io.ObjectProtection.Result protectDto(PrivacyKit, T, spi.DtoAdapter<T>, protection.ProtectOptions);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `protect(PrivacyKit,Object,protection.ProtectOptions)` | Map, List, 배열 및 표준 스칼라 타입을 복사해서 보호한다. 수는 정수 Long/BigInteger 또는 BigDecimal로 표현한다. · 반환: 원본과 분리된 보호 결과 · 인자: kit - 보호 엔진 · 인자: source - 원본 · 인자: options - 옵션 |
| `protectDto(PrivacyKit,T,spi.DtoAdapter<T>,protection.ProtectOptions)` | 호출자가 제공한 DTO 어댑터를 한 번 호출해 필드만 대상으로 보호한다. · 반환: 보호된 불변 필드 맵과 처리 상태 · 인자: <T> - 대상 형식 · 인자: kit - 보호 엔진 · 인자: dto - 대상 객체 · 인자: adapter - 어댑터 · 인자: options - 옵션 |

<br>

### `StreamProtection.Result`

패키지: `io.javaprivacykit.io` · 텍스트 스트림 구간 보호. [사용 예제](../examples/TextStreamExample.java)

```java
public long charsRead();
public long charsWritten();
public int findings();
public int changed();
public int segments();
public boolean blocked();
public detection.Completeness completeness();
public java.util.List<String> warnings();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `charsRead()` | 읽은 문자 수를 돌려준다. |
| `charsWritten()` | 쓴 문자 수(보호 결과)를 돌려준다. |
| `findings()` | 탐지 건수 합계를 돌려준다. |
| `changed()` | 실제로 바뀐 구간 수 합계를 돌려준다. |
| `segments()` | 처리한 구간 수를 돌려준다. |
| `blocked()` | 차단(BLOCK) 정책이 적용된 구간이 있었는지 알려 준다. |
| `completeness()` | 전체 상태(EMPTY·COMPLETE·PARTIAL·FAILED 중 가장 나쁜 값)를 돌려준다. |
| `warnings()` | 경고 코드(중복 제거, 원문 없음)를 돌려준다. |

<br>

### `StreamProtection`

패키지: `io.javaprivacykit.io` · 텍스트 스트림 구간 보호. [사용 예제](../examples/TextStreamExample.java)

```java
public static io.StreamProtection.Result protect(PrivacyKit, java.io.Reader, java.io.Writer, protection.ProtectOptions);
public static io.StreamProtection.Result protect(PrivacyKit, java.io.InputStream, java.nio.charset.Charset, java.io.OutputStream, java.nio.charset.Charset, protection.ProtectOptions);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `protect(PrivacyKit,java.io.Reader,java.io.Writer,protection.ProtectOptions)` | 문자 스트림을 보호해 출력 Writer에 쓴다. 호출자의 Reader·Writer는 닫지 않는다. · 인자: kit - 보호 엔진(호출자 소유) · 인자: input - 입력(호출자 소유) · 인자: output - 출력(호출자 소유, 끝에 flush) · 인자: options - 호출별 보호 옵션(null이면 인스턴스 기본) · 반환: 요약 · 예외: PrivacyKitException - 읽기·쓰기 실패(ErrorCode.IO_FAILED), 중단(ErrorCode.PROCESSING_FAILED) |
| `protect(PrivacyKit,java.io.InputStream,java.nio.charset.Charset,java.io.OutputStream,java.nio.charset.Charset,protection.ProtectOptions)` | 바이트 스트림을 엄격한 문자셋 변환(잘못된 바이트·표현 불가 문자는 오류)으로 보호한다. 호출자의 스트림은 닫지 않는다. · 인자: kit - 보호 엔진 · 인자: input - 입력 바이트(호출자 소유) · 인자: inputCharset - 입력 문자셋(명시 필수) · 인자: output - 출력 바이트(호출자 소유, 끝에 flush) · 인자: outputCharset - 출력 문자셋(명시 필수) · 인자: options - 호출별 보호 옵션(null이면 인스턴스 기본) · 반환: 요약 · 예외: PrivacyKitException - 문자셋 오류(ErrorCode.ENCODING_ERROR) 등 |

<br>

### `StructuredInput.Result`

패키지: `io.javaprivacykit.io` · 구조화 보호 결과

```java
public int encodedValues();
public protection.InputFormat format();
public boolean structurePreserved();
public ProtectionResult protection();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `encodedValues()` | 이스케이프·문자 참조·URL 인코딩 표기를 디코딩해 보호하고 같은 표기로 다시 쓴 원본 구간 수(부가 통계)를 돌려준다. |
| `format()` | 실제 검사한 형식을 돌려준다. |
| `structurePreserved()` | 구조화 입력과 동일한 구조를 검증했는지 알려 준다. |
| `protection()` | 공통 엔진의 보호 결과(items()·changedCount()와 최초 입력 기준 UTF-16 좌표). 명시 형식의 값 경계·복합 값 제약과 검사 상태를 함께 확인한다. [제약 및 검증](../guide/09-inputs.md#구조화-입력의-선택) |

<br>

### `StructuredInput`

패키지: `io.javaprivacykit.io` · 구조화 입력 보호

```java
public static io.StructuredInput.Result protect(PrivacyKit, CharSequence, protection.InputFormat, protection.ProtectOptions);
public static io.StructuredInput.Result protectReader(PrivacyKit, java.io.Reader, protection.InputFormat, protection.ProtectOptions);
public static io.StructuredInput.Result protectStream(PrivacyKit, java.io.InputStream, java.nio.charset.Charset, protection.InputFormat, protection.ProtectOptions);
public static CharSequence recognized(CharSequence);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `protect(PrivacyKit,CharSequence,protection.InputFormat,protection.ProtectOptions)` | 보호 전후의 구조를 확인한다. 임의 치환이 키, 계층, 행·열 또는 데이터 종류를 바꾸면 출력하지 않는다. · 반환: 보호 결과와 실제 적용한 형식 · 인자: kit - 보호 엔진 · 인자: input - 입력 · 인자: requested - 요청 값 · 인자: options - 옵션 |
| `protectReader(PrivacyKit,java.io.Reader,protection.InputFormat,protection.ProtectOptions)` | 호출자의 Reader를 닫지 않고 한도 내에서 전체 논리 입력을 읽는다. 청크 경계에서 토큰이 끊기지 않는다. · 반환: 보호 결과와 실제 적용한 형식 · 인자: kit - 보호 엔진 · 인자: input - 입력 · 인자: format - 보호 포맷 · 인자: options - 옵션 |
| `protectStream(PrivacyKit,java.io.InputStream,java.nio.charset.Charset,protection.InputFormat,protection.ProtectOptions)` | 호출자의 InputStream을 닫지 않는다. 명시한 인코딩이 잘못된 입력은 안전 오류로 처리한다. · 반환: 보호 결과와 실제 적용한 형식 · 인자: kit - 보호 엔진 · 인자: input - 입력 · 인자: charset - 문자셋 · 인자: format - 보호 포맷 · 인자: options - 옵션 |
| `recognized(CharSequence)` | 내용으로 인식한 구조 형식(CSV·TSV·JSON·XML·Properties·YAML)을 함께 담은 입력을 돌려준다. 파일 검사·시뮬레이션이 protect의 AUTO와 같은 구조 문맥(머리글 열 역할 등)으로 탐지하게 한다. 구조가 확실하지 않으면 TEXT 형식으로 돌려준다. · 인자: text - 입력(2 MiB 이하에서만 구조를 인식한다) · 반환: 인식한 형식(구조가 확실하지 않으면 TEXT)을 담은 입력 |

<br>

### `Version`

패키지: `io.javaprivacykit.metadata` · 제품·설정 schema·카탈로그 버전(버전 분리, CLI version).

```java
public static metadata.Version current();
public String product();
public String schema();
public String catalog();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `current()` | 현재 JAR의 버전 정보를 돌려준다. · 반환: 버전 정보 · 예외: PrivacyKitException - 버전 리소스가 없거나 손상된 경우 |
| `product()` | 제품 버전을 돌려준다. |
| `schema()` | 설정 schema 버전을 돌려준다. |
| `catalog()` | 내장 카탈로그 버전을 돌려준다. |

<br>

### `DetectionMode`

패키지: `io.javaprivacykit.policy` · 탐지 모드.

```java
public static final policy.DetectionMode PRECISION;
public static final policy.DetectionMode BALANCED;
public static final policy.DetectionMode PROTECTION;
public static policy.DetectionMode[] values();
public static policy.DetectionMode valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `PRECISION` | 오탐 최소화 |
| `BALANCED` | 기본 균형 |
| `PROTECTION` | 미탐 최소화(불확실한 고위험 후보를 보호 우선으로 처리) |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `Policy.Builder`

패키지: `io.javaprivacykit.policy` · 정책 빌더(스레드 안전하지 않음, build 결과는 불변)

```java
public policy.Policy.Builder preset(policy.Policy.Preset);
public policy.Policy.Builder action(classification.PrivacyType, policy.ProtectionAction);
public policy.Policy.Builder format(classification.PrivacyType, String);
public policy.Policy.Builder ruleExcludePatterns(String, String...);
public policy.Policy.Builder excludeRule(String);
public policy.Policy.Builder ruleEnabled(String, boolean);
public policy.Policy.Builder disableRuleGroup(String);
public policy.Policy.Builder rulePriority(String, int);
public policy.Policy.Builder ruleAction(String, policy.ProtectionAction);
public policy.Policy.Builder ruleFormat(String, String);
public policy.Policy.Builder revision(long);
public policy.Policy build();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `preset(policy.Policy.Preset)` | 업무 프리셋을 적용한다(한 번만, 다른 설정보다 먼저). 이후 지정한 액션·포맷이 프리셋 값보다 우선한다. 필수 보호층은 어떤 프리셋으로도 약화되지 않는다. · 예외: PrivacyKitException - 두 번 지정하거나 다른 설정 뒤에 지정(ErrorCode.INVALID_CONFIG) |
| `action(classification.PrivacyType,policy.ProtectionAction)` | 유형별 액션(필수 보호층의 비보호 액션은 적용 시 기본 보호로 올라감) · 인자: type - 개인정보 유형 · 인자: a - 보호 액션 |
| `format(classification.PrivacyType,String)` | 유형별 마스킹 포맷(노출 상한 위반 시 거부) · 인자: type - 개인정보 유형 · 인자: spec - 포맷 정의 |
| `ruleExcludePatterns(String,String...)` | 내장 비필수 규칙별 오탐 제외 목록 설정(반복 호출은 교체, 빈 목록은 해제). · 인자: ruleId - 규칙 ID · 인자: regexes - 정규식 목록 |
| `excludeRule(String)` | 자동 탐지 규칙 제외(예: "PHONE_LANDLINE.pattern"). 필수 보호층 유형 규칙은 제외되지 않는다. · 인자: ruleId - 규칙 ID |
| `ruleEnabled(String,boolean)` | 내장 규칙의 탐지 여부를 설정한다. 필수 보호 규칙의 비활성화는 거부한다. · 인자: ruleId - 규칙 ID · 인자: enabled - 사용 여부 |
| `disableRuleGroup(String)` | 비필수 내장 규칙을 탐지기 그룹 단위로 끈다. 규칙별 명시 활성화는 유지한다. · 인자: group - 그룹 |
| `rulePriority(String,int)` | 내장 규칙의 동일 구간 경쟁 우선순위를 지정한다. · 인자: ruleId - 규칙 ID · 인자: priority - 우선순위 |
| `ruleAction(String,policy.ProtectionAction)` | 내장 규칙에 보호 액션을 지정하며 필수 보호층에 비보호 액션을 허용하지 않는다. · 인자: ruleId - 규칙 ID · 인자: action - 보호 액션 |
| `ruleFormat(String,String)` | 내장 규칙의 마스킹 포맷을 유형별 노출 상한으로 검증한다. · 인자: ruleId - 규칙 ID · 인자: format - 보호 포맷 |
| `revision(long)` | 정책 revision · 인자: rev - revision |
| `build()` | 정책을 돌려준다. |

<br>

### `Policy.Difference`

패키지: `io.javaprivacykit.policy` · 정책 간 차이 1건(원문·비밀 없음)

```java
public classification.PrivacyType type();
public String item();
public String from();
public String to();
public boolean reduction();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `type()` | 유형을 돌려준다. |
| `item()` | 항목(action, format, enabled, detection)을 돌려준다. |
| `from()` | 기준 정책 값을 돌려준다. |
| `to()` | 이 정책 값을 돌려준다. |
| `reduction()` | 보호 범위가 줄어드는 변경인지(값 변경 액션 → 비변경 액션). |

<br>

### `Policy.Preset`

패키지: `io.javaprivacykit.policy` · 업무 프리셋.

```java
public static final policy.Policy.Preset DEFAULT;
public static final policy.Policy.Preset WAS_LOG;
public static final policy.Policy.Preset FINANCE;
public static final policy.Policy.Preset MEDICAL;
public static final policy.Policy.Preset HR;
public static final policy.Policy.Preset SECRET;
public static final policy.Policy.Preset AUDIT;
public static final policy.Policy.Preset STRICT;
public static policy.Policy.Preset[] values();
public static policy.Policy.Preset valueOf(String);
public boolean protecting();
public String displayName(java.util.Locale);
public String description(java.util.Locale);
public String useCase(java.util.Locale);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `DEFAULT` | 국내 개인정보·민감정보·신용정보·비밀정보 기본 보호(내장 기본값) |
| `WAS_LOG` | WAS·애플리케이션 로그 보호 강화(파일 경로 탐지 활성, 인증·비밀 탐지 강화) |
| `FINANCE` | 금융·신용·거래정보 보호 강화 |
| `MEDICAL` | 의료·건강·민감정보 보호 강화 |
| `HR` | 인사·직원·급여 정보 보호 강화 |
| `SECRET` | 인증정보·비밀번호·토큰·비밀정보 탐지 강화(개인정보 범위 축소 없음) |
| `AUDIT` | 탐지·보고 중심 진단(비필수 유형은 탐지만, 보호 호출에서도 필수 보호층은 유지) |
| `STRICT` | 더 엄격한 보호(PROTECTION 모드, 옵트인 유형 활성, 가능한 범위 전체 마스킹) |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |
| `protecting()` | 실제 보호(값 변경)를 수행하는 프리셋이면 true, 탐지·보고 중심이면 false. |
| `displayName(java.util.Locale)` | 표시 이름(언어: 한국어이면 한국어, 그 밖에는 영어)을 돌려준다. · 인자: locale - 표시 언어 |
| `description(java.util.Locale)` | 설명을 돌려준다. · 인자: locale - 표시 언어 |
| `useCase(java.util.Locale)` | 권장 사용 환경을 돌려준다. · 인자: locale - 표시 언어 |

<br>

### `Policy`

패키지: `io.javaprivacykit.policy` · 정책·프리셋

```java
public static policy.Policy defaults();
public static policy.Policy of(policy.Policy.Preset);
public static policy.Policy.Builder builder();
public policy.ProtectionAction effectiveAction(classification.PrivacyType, policy.ProtectionAction);
public String effectiveFormat(classification.PrivacyType);
public boolean hasDetectionExclusions();
public boolean hasDetectionExclusions(classification.PrivacyType, String);
public java.util.List<policy.Policy.Difference> differencesFrom(policy.Policy);
public java.util.Set<String> excludedRules();
public boolean isBuiltInRuleDisabled(String);
public int rulePriority(String);
public policy.ProtectionAction ruleAction(String);
public String ruleFormat(String);
public java.util.Set<classification.PrivacyType> extraTypes();
public java.util.Set<classification.PrivacyType> strengthenedTypes();
public policy.DetectionMode preferredMode();
public policy.Policy.Preset preset();
public long revision();
public java.util.Map<classification.PrivacyType, policy.ProtectionAction> actions();
public java.util.Map<classification.PrivacyType, String> formatSpecs();
public static boolean modifying(policy.ProtectionAction);
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `defaults()` | 내장 기본 정책(DEFAULT 프리셋)을 돌려준다. |
| `of(policy.Policy.Preset)` | 프리셋만 적용한 정책(간편 설정). · 인자: preset - 프리셋 · 반환: 정책 |
| `builder()` | 새 정책 빌더를 만든다. |
| `effectiveAction(classification.PrivacyType,policy.ProtectionAction)` | 유형의 유효 액션을 정한다(필수 보호층·강제 규칙·정책·기본값 순). · 인자: type - 유형 · 인자: ruleAction - 강제 규칙 액션(없으면 null) · 반환: 유효 액션 |
| `effectiveFormat(PrivacyType)` | 유형에 적용되는 포맷 정의 문자열을 돌려준다. |
| `hasDetectionExclusions()` | 자동 탐지 제외 조건의 존재 여부를 알려 준다. |
| `hasDetectionExclusions(classification.PrivacyType,String)` | 해당 자동 후보에 적용할 제외 조건 존재 여부 (내부 엔진용). · 인자: type - 개인정보 유형 · 인자: ruleId - 규칙 ID |
| `differencesFrom(policy.Policy)` | 이 정책이 기준 정책과 다른 점(유형별 액션·포맷·활성·탐지 강화). 프리셋 비교(DEFAULT 대비)와 설정 변경 영향 분석에 쓴다. 설정의 정규식 값 자체는 노출하지 않는다. · 인자: base - 기준 정책(null이면 defaults()) · 반환: 차이 목록(카탈로그 순서) |
| `excludedRules()` | 제외된 자동 규칙 ID(비필수 유형에만 적용)를 돌려준다. |
| `isBuiltInRuleDisabled(String)` | 이름으로 지정한 규칙이 그룹·개별 설정에 의해 비활성화되었는지 알려 준다. · 인자: ruleId - 규칙 ID |
| `rulePriority(String)` | 동일 유형·구간 후보 경합에 적용할 내장 규칙 우선순위(기본 0)를 돌려준다. · 인자: ruleId - 규칙 ID |
| `ruleAction(String)` | 내장 규칙별 명시 액션(지정되지 않으면 null)을 돌려준다. · 인자: ruleId - 규칙 ID |
| `extraTypes()` | 프리셋이 추가로 활성화하는 유형을 돌려준다. |
| `strengthenedTypes()` | 탐지 강화 유형(현재 모드 임계 대신 PROTECTION 임계 적용)을 돌려준다. |
| `preferredMode()` | 프리셋 권장 탐지 모드(빌더에서 모드를 지정하지 않았을 때 적용, 없으면 null)를 돌려준다. |
| `preset()` | 프리셋을 돌려준다. |
| `revision()` | 정책 revision을 돌려준다. |
| `actions()` | 유형별 지정 액션(변경 불가)을 돌려준다. |
| `formatSpecs()` | 유형별 지정 포맷 정의 문자열을 돌려준다. |
| `modifying(policy.ProtectionAction)` | 값을 바꾸는 액션인지 · 인자: a - 보호 액션 · 반환: 조건을 만족하면 true |

<br>

### `PolicyScope`

패키지: `io.javaprivacykit.policy` · 업무 범위별 정책.

```java
public policy.PolicyScope(String, java.util.Map<String, String>, policy.Policy);
public String id();
public java.util.Map<String, String> match();
public policy.Policy policy();
public long score(policy.ScopeContext);
public static policy.PolicyScope select(java.util.List<policy.PolicyScope>, policy.ScopeContext);
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `PolicyScope(String,java.util.Map<String,String>,policy.Policy)` | 업무 범위 정책을 만든다. 호출자가 전달한 범위 정보가 모든 조건을 만족하면 이 범위의 정책을 쓴다. · 인자: id - 범위 ID([A-Z][A-Z0-9_]{1,63}) · 인자: match - 조건(차원 → 값, 1개 이상). 차원 이름은 ScopeContext.DIMENSIONS · 인자: policy - 이 범위에서 쓸 정책 · 예외: PrivacyKitException - 잘못된 ID·조건·정책(ErrorCode.INVALID_ARGUMENT) |
| `id()` | 범위 ID를 돌려준다. |
| `match()` | 조건(변경 불가)을 돌려준다. |
| `policy()` | 범위 정책을 돌려준다. |
| `score(policy.ScopeContext)` | 범위 정보가 모든 조건을 만족할 때의 일치 강도(조건 수 × 1,000,000 + 일치 값 길이 합), 만족하지 않으면 -1. · 인자: context - 신뢰된 호출자 범위 정보(null이면 일치하지 않음) · 반환: 일치 강도 또는 -1 |
| `select(java.util.List<policy.PolicyScope>,policy.ScopeContext)` | 범위 목록에서 가장 강하게 일치하는 범위. · 인자: scopes - 등록 순서의 범위 · 인자: context - 신뢰된 호출자 범위 정보(null 허용) · 반환: 선택된 범위, 없으면 null |

<br>

### `ProtectionAction`

패키지: `io.javaprivacykit.policy` · 탐지 결과에 적용하는 처리 정책.

```java
public static final policy.ProtectionAction DETECT;
public static final policy.ProtectionAction ALLOW;
public static final policy.ProtectionAction WARN;
public static final policy.ProtectionAction MASK;
public static final policy.ProtectionAction REDACT;
public static final policy.ProtectionAction REPLACE;
public static final policy.ProtectionAction HASH;
public static final policy.ProtectionAction HMAC;
public static final policy.ProtectionAction ENCRYPT;
public static final policy.ProtectionAction BLOCK;
public static final policy.ProtectionAction NOTIFY;
public static final policy.ProtectionAction CUSTOM;
public static policy.ProtectionAction[] values();
public static policy.ProtectionAction valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `DETECT` | 탐지만 기록 |
| `ALLOW` | 허용(필수 보호층은 해제 불가) |
| `WARN` | 경고 |
| `MASK` | 마스킹(포맷에 따른 부분·전체 가림) |
| `REDACT` | 제거 후 [REDACTED] 등 고정 표식으로 대체 |
| `REPLACE` | 지정 대체값으로 치환 |
| `HASH` | 해시(낮은 엔트로피 개인정보에는 기본 사용 금지) |
| `HMAC` | HMAC-SHA-256 가명 처리 |
| `ENCRYPT` | AEAD 암호화 |
| `BLOCK` | 차단(로그는 안전 이벤트로 대체, 업무 API는 명시 실패) |
| `NOTIFY` | 원문 없는 로컬 알림 |
| `CUSTOM` | 개발자가 API로 등록한 사용자 정의 처리 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `ScopeContext.Builder`

패키지: `io.javaprivacykit.policy` · ScopeContext 빌더(스레드 안전하지 않음)

```java
public policy.ScopeContext.Builder with(String, String);
public policy.ScopeContext.Builder instance(String);
public policy.ScopeContext.Builder application(String);
public policy.ScopeContext.Builder logger(String);
public policy.ScopeContext.Builder packageName(String);
public policy.ScopeContext.Builder channel(String);
public policy.ScopeContext.Builder httpPath(String);
public policy.ScopeContext.Builder field(String);
public policy.ScopeContext.Builder filePath(String);
public policy.ScopeContext.Builder businessCode(String);
public policy.ScopeContext.Builder country(String);
public policy.ScopeContext build();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `with(String,String)` | 차원 값을 지정한다. · 인자: dimension - DIMENSIONS의 이름 · 인자: value - 값(1~512자, 제어 문자 없음) · 예외: PrivacyKitException - 알 수 없는 차원·잘못된 값(ErrorCode.INVALID_ARGUMENT) |
| `instance(String)` | WAS·JVM 인스턴스 이름을 지정한다. |
| `application(String)` | 애플리케이션(웹 애플리케이션) 이름을 지정한다. |
| `logger(String)` | logger 이름을 지정한다. |
| `packageName(String)` | Java 패키지 이름을 지정한다. |
| `channel(String)` | 업무 채널을 지정한다. |
| `httpPath(String)` | HTTP 요청 경로(질의 문자열 제외)를 지정한다. |
| `field(String)` | 업무 필드 이름을 지정한다. |
| `filePath(String)` | 파일 경로를 지정한다. |
| `businessCode(String)` | 업무 코드를 지정한다. |
| `country(String)` | 국가 코드를 지정한다. |
| `build()` | 불변 범위 정보를 돌려준다. |

<br>

### `ScopeContext`

패키지: `io.javaprivacykit.policy` · 신뢰된 호출자 업무 범위 정보.

```java
public static final java.util.List<String> DIMENSIONS;
public static policy.ScopeContext empty();
public static policy.ScopeContext.Builder builder();
public String get(String);
public java.util.Map<String, String> values();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `DIMENSIONS` | 범위 차원 이름(설정 키와 같다) |
| `empty()` | 빈 범위 정보를 돌려준다. |
| `builder()` | 새 범위 정보 빌더를 만든다. · 반환: 새 빌더 |
| `get(String)` | 차원 값. · 인자: dimension - DIMENSIONS의 이름 · 반환: 값, 지정하지 않았으면 null |
| `values()` | 지정한 차원과 값(변경 불가, 삽입 순서)을 돌려준다. |

<br>

### `InputFormat`

패키지: `io.javaprivacykit.protection` · 구조 검증에 사용할 입력 형식.

```java
public static final protection.InputFormat AUTO;
public static final protection.InputFormat TEXT;
public static final protection.InputFormat JSON;
public static final protection.InputFormat XML;
public static final protection.InputFormat CSV;
public static final protection.InputFormat TSV;
public static final protection.InputFormat PROPERTIES;
public static final protection.InputFormat YAML;
public static protection.InputFormat[] values();
public static protection.InputFormat valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `AUTO` | 내용으로 형식을 자동 판별 |
| `TEXT` | 일반 텍스트 |
| `JSON` | JSON |
| `XML` | XML |
| `CSV` | CSV(쉼표 구분) |
| `TSV` | TSV(탭 구분) |
| `PROPERTIES` | Java Properties |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `ProtectOptions`

패키지: `io.javaprivacykit.protection` · 호출별 보호 설정

```java
public static protection.ProtectOptions defaults();
public protection.ProtectOptions mode(policy.DetectionMode);
public protection.ProtectOptions failClosed(boolean);
public protection.ProtectOptions recheck(boolean);
public protection.ProtectOptions policy(policy.Policy);
public protection.ProtectOptions maskOnly(boolean);
public policy.DetectionMode mode();
public boolean failClosed();
public boolean recheck();
public policy.Policy policy();
public boolean maskOnly();
public protection.ProtectOptions context(policy.ScopeContext);
public policy.ScopeContext context();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `defaults()` | 기본 옵션(실패 시 안전 대체, 보호 후 재검사)을 돌려준다. |
| `mode(policy.DetectionMode)` | 이번 호출의 탐지 모드 · 인자: m - 탐지 모드 · 반환: ProtectOptions 결과 |
| `failClosed(boolean)` | 검사하지 못한 구간(입력 한도·작업량 초과)을 안전 표식으로 바꿀지(기본 true). false로 하면 원문이 남을 수 있으며 결과 경고로 표시한다(명시 선택 필요). · 인자: on - 사용 여부 · 반환: ProtectOptions 결과 |
| `recheck(boolean)` | 보호 결과에 남은 개인정보를 재검사할지(기본 true) · 인자: on - 사용 여부 · 반환: ProtectOptions 결과 |
| `policy(policy.Policy)` | 이번 호출에만 쓸 정책(비영속). 필수 보호층은 이 정책으로도 해제되지 않는다. · 인자: p - 정책 · 반환: ProtectOptions 결과 |
| `maskOnly(boolean)` | 마스킹 전용(PrivacyKit.mask(CharSequence)과 같은 의미): 비가역 마스킹·REDACT·REPLACE만 적용하고 HMAC·ENCRYPT·HASH·CUSTOM·BLOCK·NOTIFY는 실행하지 않는다. 필수 보호층과 안전 대체는 그대로다. · 인자: on - 사용 여부 · 반환: ProtectOptions 결과 |
| `mode()` | 모드(null이면 인스턴스 설정)를 돌려준다. |
| `failClosed()` | 실패 시 안전 대체 여부를 알려 준다. |
| `recheck()` | 재검사 여부를 알려 준다. |
| `policy()` | 호출 정책(null이면 인스턴스 정책)을 돌려준다. |
| `maskOnly()` | 마스킹 전용 여부를 알려 준다. |
| `context(policy.ScopeContext)` | 이번 호출의 신뢰된 업무 범위 정보. 인스턴스에 등록한 io.javaprivacykit.policy.PolicyScope 중 일치하는 범위의 정책을 쓴다. policy(Policy)로 호출 정책을 직접 지정하면 그 정책이 우선한다. 입력 문자열 안의 값이 아니라 호출 코드가 알고 있는 실행 위치만 넣는다. 필수 보호층은 범위 정책으로도 해제되지 않는다. · 인자: c - 범위 정보(null이면 범위 선택 없음) · 반환: 새 옵션 |
| `context()` | 신뢰된 업무 범위 정보(null이면 없음)를 돌려준다. |

<br>

### `FileScanner`

패키지: `io.javaprivacykit.scan` · 파일·디렉터리 검사

```java
public static scan.ScanResult scan(PrivacyKit, java.nio.file.Path, scan.ScanOptions);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `scan(PrivacyKit,java.nio.file.Path,scan.ScanOptions)` | 공통 엔진으로 하나의 파일 또는 디렉터리를 탐지 전용으로 검사한다. · 인자: kit - 보호 엔진 · 인자: path - 경로 · 인자: options - 옵션 · 반환: ScanResult 결과 |

<br>

### `ScanOptions`

패키지: `io.javaprivacykit.scan` · 파일 검사 옵션

```java
public static scan.ScanOptions defaults();
public scan.ScanOptions charset(java.nio.charset.Charset);
public scan.ScanOptions recursive(boolean);
public scan.ScanOptions pathPatterns(String, String);
public scan.ScanOptions baselineKey(byte[]);
public java.nio.charset.Charset charset();
public boolean recursive();
public String include();
public String exclude();
public scan.ScanOptions checkpoint(java.nio.file.Path);
public java.nio.file.Path checkpoint();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `defaults()` | BOM을 인식하는 UTF-8 기본 검사. 하위 디렉터리는 방문하지 않는다. |
| `charset(java.nio.charset.Charset)` | 지정한 문자셋을 우선 적용하는 새 옵션을 돌려준다. · 인자: charset - 문자셋 |
| `recursive(boolean)` | 제한된 깊이까지 하위 디렉터리를 방문하는 새 옵션을 돌려준다. · 인자: recursive - 하위 디렉터리 포함 여부 |
| `pathPatterns(String,String)` | 상대 경로와 전체 일치하는 안전 정규식을 적용한다. 디렉터리 구분자는 슬래시를 사용한다. · 반환: 선택·제외 정규식을 지정한 새 옵션 · 인자: include - 선택 정규식 · 인자: exclude - 제외 정규식 |
| `baselineKey(byte[])` | 기준선에 사용할 32바이트 HMAC 키를 사본으로 보관한다. · 반환: 기준선 지문 생성을 활성화한 새 옵션 · 인자: key - 키 |
| `charset()` | 명시 문자셋. 없으면 null. |
| `recursive()` | 하위 디렉터리 검사 여부를 알려 준다. |
| `include()` | 선택 정규식. 없으면 null. |
| `exclude()` | 제외 정규식. 없으면 null. |
| `checkpoint(java.nio.file.Path)` | 증분 검사·취소 후 재개 기록 파일을 지정한다. 기록에는 경로 원문 대신 경로의 SHA-256, 크기, 내용 SHA-256과 제품·카탈로그 버전, 정책 revision, 검사 옵션 지문만 저장한다. 다음 검사에서 이 값이 모두 같고 이전에 발견 없이 완료한 파일만 다시 탐지하지 않는다. 발견이 있었거나 불완전했던 파일, 내용·정책·옵션이 바뀐 파일은 항상 다시 검사한다. 검사 중 주기적으로 원자적으로 저장하므로 취소된 검사를 같은 기록으로 다시 실행하면 완료한 파일을 건너뛰고 이어서 검사한다. · 인자: file - 기록 파일(없으면 새로 만든다) · 반환: 새 옵션 |
| `checkpoint()` | 증분·재개 기록 파일, 없으면 null을 돌려준다. |

<br>

### `ScanResult.Entry`

패키지: `io.javaprivacykit.scan` · 검사 가능한 자료와 의도적으로 검사하지 못한 자료를 구분하는 파일별 결과.

```java
public String path();
public detection.Completeness completeness();
public String reason();
public java.util.List<detection.Finding> findings();
public java.util.List<String> fingerprints();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `path()` | 보호한 상대 경로. 아카이브 항목과 상수 풀 위치도 포함할 수 있다. |
| `completeness()` | 해당 위치의 검사 상태를 돌려준다. |
| `reason()` | 안전한 사유 코드를 돌려준다. |
| `findings()` | 해당 항목의 문자 오프셋과 유형을 돌려준다. |
| `fingerprints()` | 발견 순서의 HMAC 지문. 기준선 키를 제공하지 않았으면 비어 있다. |

<br>

### `ScanResult`

패키지: `io.javaprivacykit.scan` · 파일 검사의 보호된 상대 경로·안전 진단·탐지 위치를 담는 결과.

```java
public detection.Completeness completeness();
public java.util.List<scan.ScanResult.Entry> entries();
public int scanned();
public int count();
public long policyRevision();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `completeness()` | 전체 검사 상태를 돌려준다. |
| `entries()` | 파일별 안전 결과를 돌려준다. |
| `scanned()` | 엔진에 전달한 논리 입력 수를 돌려준다. |
| `count()` | 보고한 탐지 건수를 돌려준다. |
| `policyRevision()` | 검사에 사용한 정책 revision을 돌려준다. |

<br>

### `SyntheticData.Kind`

패키지: `io.javaprivacykit.simulation` · 생성 종류

```java
public static final simulation.SyntheticData.Kind VALID;
public static final simulation.SyntheticData.Kind INVALID;
public static final simulation.SyntheticData.Kind BOUNDARY;
public static final simulation.SyntheticData.Kind NEGATIVE;
public static simulation.SyntheticData.Kind[] values();
public static simulation.SyntheticData.Kind valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `VALID` | 형식·검증기를 통과하는 값 |
| `INVALID` | 체크섬·날짜·자릿수·문자 집합·구조 등이 틀린 값(VALID와 다른 값, 탐지되지 않아야 하는 경우 포함) |
| `BOUNDARY` | 경계 형식(구분자 없음·전각 숫자·공백 변형) |
| `NEGATIVE` | 개인정보처럼 보이지만 아닌 값(주문번호·금액·버전·날짜 등) |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |

<br>

### `SyntheticData`

패키지: `io.javaprivacykit.simulation` · seed 기반 합성 데이터 생성기.

```java
public static simulation.SyntheticData seed(long);
public java.util.List<String> regex(String, int, int, simulation.SyntheticData.Kind, PrivacyKit, classification.PrivacyType);
public java.util.List<String> regex(String, int, int, simulation.SyntheticData.Kind);
public static java.util.List<classification.PrivacyType> supportedTypes();
public String value(classification.PrivacyType, simulation.SyntheticData.Kind);
public String sentence(classification.PrivacyType, simulation.SyntheticData.Kind);
public String text(int);
public String jsonLines(int);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `seed(long)` | 고정 seed로 재현 가능한 합성 데이터 생성기를 만든다. · 인자: seed - 재현용 seed · 반환: 생성기 |
| `regex(String,int,int,simulation.SyntheticData.Kind,PrivacyKit,classification.PrivacyType)` | 표준 안전 정규식(Java 호환 부분집합)에 맞는 합성 값을 만든다. 각 값은 정규식 전체 일치(NEGATIVE는 전체 불일치)를 확인한 뒤에만 받아들인다. 유형을 지정하면 정규식에서 추론하지 않고 주어진 보호 엔진의 유형 검증도 통과한 값만 쓴다. NEGATIVE는 이 정규식과 일치하지 않는다는 뜻일 뿐 개인정보가 전혀 없다는 뜻이 아니다. 요청 수량을 채우지 못하면 일부만 검증된 목록을 돌려주지 않고 실패한다. · 인자: pattern - 안전 정규식(표준 Java 호환 부분집합) · 인자: count - 생성 수(1~10000) · 인자: maxLength - 값 하나의 최대 UTF-16 길이(1~4096) · 인자: kind - VALID, BOUNDARY 또는 NEGATIVE(INVALID도 정규식 불일치 표본을 뜻한다) · 인자: validator - 유형 검증에 쓸 보호 엔진(선택, type과 함께 지정) · 인자: type - 의미 유형(선택) · 반환: 생성된 값의 불변 목록 · 예외: PrivacyKitException - 잘못된 인자·생성 수량 미달(INVALID_ARGUMENT), 지원하지 않는 정규식(INVALID_CONFIG), 작업량 한도 초과(LIMIT_EXCEEDED) |
| `regex(String,int,int,simulation.SyntheticData.Kind)` | 유형 검증 없이 안전 정규식에 맞는 합성 값을 만든다(regex(pattern, count, maxLength, kind, null, null)와 같다). · 인자: pattern - 안전 정규식(표준 Java 호환 부분집합) · 인자: count - 생성 수(1~10000) · 인자: maxLength - 값 하나의 최대 UTF-16 길이(1~4096) · 인자: kind - VALID, BOUNDARY 또는 NEGATIVE · 반환: 생성된 값의 불변 목록 · 예외: PrivacyKitException - 잘못된 인자·생성 수량 미달(INVALID_ARGUMENT), 지원하지 않는 정규식(INVALID_CONFIG), 작업량 한도 초과(LIMIT_EXCEEDED) |
| `supportedTypes()` | 생성할 수 있는 유형 목록을 돌려준다. |
| `value(classification.PrivacyType,simulation.SyntheticData.Kind)` | 유형별 값 1개. · 인자: type - 유형(supportedTypes()) · 인자: kind - 종류 · 반환: 합성 값 · 예외: PrivacyKitException - 지원하지 않는 유형(ErrorCode.UNSUPPORTED_TYPE) |
| `sentence(classification.PrivacyType,simulation.SyntheticData.Kind)` | 유형 문맥이 붙은 문장 1개(예: "고객 연락처: 010-..."). NEGATIVE는 오탐 유사 문장. · 인자: type - 개인정보 유형 · 인자: kind - 종류 · 반환: 결과 문자열 |
| `text(int)` | 여러 줄 텍스트 표본(유형·종류 무작위 혼합, 여러 값이 한 줄에 섞인 복합 줄 포함). · 인자: lines - 줄 수(1~10000) · 반환: 표본 |
| `jsonLines(int)` | JSON Lines 표본(구조화 입력 확인용, 한 줄에 객체 하나). · 인자: records - 레코드 수(1~10000) · 반환: 표본 |

<br>

### `CustomProtector`

패키지: `io.javaprivacykit.spi` · CUSTOM 액션 처리기.

```java
public abstract String protect(classification.PrivacyType, String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `protect(classification.PrivacyType,String)` | 값을 보호한 문자열을 돌려준다. · 인자: type - 유형 · 인자: value - 원래 값(처리 중에만 사용하고 보관·로그 금지) · 반환: 보호된 값(줄바꿈·제어문자 금지) |

<br>

### `DtoAdapter`

패키지: `io.javaprivacykit.spi` · 개발자가 명시적으로 등록하는 DTO의 읽기 어댑터.

```java
public abstract java.util.Map<String, ?> fields(T);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `fields(T)` | DTO 하나에서 보호 대상 필드를 꺼낸다. 원본 DTO는 바꾸지 않는다. · 인자: input - 입력 DTO · 반환: 보호 가능한 Map, List, 배열, 문자열, 수 및 불리언으로 구성된 필드 |

<br>

### `ProtectionEvent`

패키지: `io.javaprivacykit.spi` · NOTIFY·보호 이벤트(원문 없는 로컬 이벤트).

```java
public spi.ProtectionEvent(classification.PrivacyType, String, policy.ProtectionAction, int, int, long);
public classification.PrivacyType type();
public String ruleId();
public policy.ProtectionAction action();
public int start();
public int length();
public long policyRevision();
public String toString();
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `ProtectionEvent(classification.PrivacyType,String,policy.ProtectionAction,int,int,long)` | 이벤트를 만든다. 보호 엔진이 NOTIFY 처리 시 만들며, 리스너 구현을 단위 시험할 때 직접 만들 수도 있다(원문 값은 받지 않는다). 리스너 SPI와 같은 패키지에 두어 공개 퍼사드와 리스너 계약 사이의 순환 의존을 없앤다. · 인자: type - 유형(null 불가) · 인자: ruleId - 규칙 ID(null 불가) · 인자: action - 적용 액션(null 불가) · 인자: start - 원문 시작 위치(0 이상) · 인자: length - 길이(0 이상) · 인자: rev - 정책 revision · 예외: PrivacyKitException - 인자가 null이거나 위치·길이가 음수일 때(INVALID_ARGUMENT) |
| `type()` | 유형을 돌려준다. |
| `ruleId()` | 규칙 ID를 돌려준다. |
| `action()` | 적용 액션을 돌려준다. |
| `start()` | 시작 위치(UTF-16)를 돌려준다. |
| `length()` | 길이(문자)를 돌려준다. |
| `policyRevision()` | 정책 revision을 돌려준다. |

<br>

### `ProtectionListener`

패키지: `io.javaprivacykit.spi` · NOTIFY 이벤트 리스너.

```java
public abstract void onEvent(spi.ProtectionEvent);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `onEvent(spi.ProtectionEvent)` | 이벤트를 받는다(원문 없음). · 인자: event - 이벤트 |

<br>

### `ValidatorResult`

패키지: `io.javaprivacykit.validation` · 후보 값에 대한 검증기 결과.

```java
public static final validation.ValidatorResult PASSED;
public static final validation.ValidatorResult FAILED;
public static final validation.ValidatorResult NOT_APPLICABLE;
public static validation.ValidatorResult[] values();
public static validation.ValidatorResult valueOf(String);
```

**주요 사용 계약 (Javadoc 기반)**

| 메서드 | 의미·인자·반환·예외 |
|---|---|
| `PASSED` | 검증 통과 |
| `FAILED` | 검증 실패 |
| `NOT_APPLICABLE` | 해당 유형에 검증기가 없거나 적용 대상 아님 |
| `values()` | 선언 순서의 상수 배열을 돌려준다(호출마다 새 배열). · 반환: 상수 배열 |
| `valueOf(String)` | 이름이 정확히 같은 상수를 돌려준다(앞뒤 공백 불가). · 인자: name - 상수 이름 · 반환: 상수 · 예외: IllegalArgumentException - 없는 이름 · 예외: NullPointerException - name이 null |


[표준 정규식 설정·추천·합성 생성 상세 가이드](regex.md)
