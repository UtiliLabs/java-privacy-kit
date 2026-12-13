# 아키텍처

[홈](../../README.md) · [전체 목차](../user-guide.md)

```mermaid
flowchart TD
    A["API · CLI · Agent · 구조화 입력"] --> B["원문 스냅샷 · 정규화 · 입력 사실"]
    B --> C["최초 탐지기 · 의미 관계 · 형식 검증"]
    R["강제 · 사용자 · 레이아웃 규칙"] --> D["공통 후보 병합 · 경쟁 판정"]
    C --> D
    B --> I["독립 원본 감사 · 보호 의무"]
    D --> E["유효 보호 정책 · 편집 계획"]
    I --> E
    E --> F["보호 실행 · 원본/출력 편집 추적"]
    F --> J["원본 의무 및 실제 출력 독립 검사"]
    I --> J
    J --> G["결과 · 완전성 · 안전 실패"]
```

<br>

## 1. 공통 엔진 구조

API, CLI 및 Java Agent는 `PrivacyKit`이 사용하는 `internal.core` 공통 엔진 하나로 탐지·보호·검사를 수행합니다. 단계별 책임은 다음과 같습니다.

| 단계 | 책임 위치 |
|---|---|
| 조립·요청 | `CoreAssembly`, `CoreEngine`, `SourceText`, `RequestText`, `WorkLimit` |
| 형식·검증·값 분석 | `BuiltinFormats`, `FormatEvidence`, `Validators`, `LexicalIndex`, `NumericPartitions`, `ServiceTokenFacts`, `KoreanNames` |
| 명시 필드·자연어·SQL | `FieldEvidence`, `RoleDictionary`, `RelationEvidence`, `CredentialClauses`, `SqlRegions`, `SqlFacts`, `SqlValueFacts` |
| 구조·인코딩 | `StructuredFields`, `FieldStructure`, `JsonStructure`, `XmlStructure`, `YamlStructure`, `DelimitedStructure`, `PropertiesStructure`, `EncodedView`, `EncodedEvidence`, `Base64Payloads` |
| 사용자 및 강제 규칙 | `ConfiguredEvidence`, `PatternEvidence`, `ForcedEvidence`, `RulePattern`, `RegexExclusions`, `RecordLayouts` |
| 공통 후보·정책 | `Detector`, `CandidatePipeline`, `CandidateSink`, `CandidateCompetition`, `CandidateResolver`, `MandatoryProtection` |
| 편집 합성·보호 실행 | `EditComposition`, `EncodedSpan`, `MaskPlan`, `ValueProtection`, `StructuredEdits`, `EditPlan` |
| 독립 원문·출력 감사 | `IndependentAudit`, `AuditSecretRelations`, `AuditCredentialRoles`, `RawIdentityAudit`, `RawCardAudit`, `RawNumericCredentialAudit`, `SqlTupleAudit`, `DecodedAudit` |

최초 탐지기는 원본 좌표와 후보 근거를 제공하고, 공통 후보 판정과 유효 정책을 거쳐 보호 편집을 실행합니다. 독립 감사는 최초 탐지 후보와 의미 판정 결과를 입력받지 않고 원문에서 보호 의무를 다시 열거한 뒤, 실제 출력과 편집 증거로 의무 충족 여부를 판정합니다. 두 경로는 인용 경계·문자 속성·구조 위치 같은 중립 구문 사실만 공유합니다. 자연어 인증값은 탐지의 절 모델(`CredentialClauses`)과 감사 전용 값 중심 판정(`AuditCredentialRoles`)이 각각 따로 판단합니다.

강제 규칙은 설정마다 필수 리터럴의 네 문자 서명 색인을 한 번 구성합니다. 요청의 원문을 공통 탐색하여 필수 서명이 없는 규칙의 정밀 평가를 생략하며, 필수 리터럴을 안전하게 확정할 수 없는 규칙은 기존 bounded matcher로 평가합니다. 색인은 일치 후보 선별에만 사용하며 실제 원문 범위와 보호 여부는 기존 규칙 평가가 결정합니다. 모든 규칙에서 일정한 실행 시간을 보장하지는 않습니다.

설계상 `COMPLETE`는 검사 절차를 완료했다는 상태이며, 실제 입력의 오탐·미탐이 없음을 보증하지 않습니다. 하나라도 확인하지 못하면 해당 범위를 안전 표식으로 대체하거나 불완전 상태를 알립니다. 정책상 출력 차단 여부와 검사 완료 여부는 독립입니다. 검사 한도 등으로 불완전한 상태에서 차단하더라도 `PARTIAL`을 유지합니다.

<br>

### 복합 인코딩 보호

```mermaid
flowchart TD
    A["원문 구간 · 인코딩 단계"] --> B["EncodedSpan: 논리값과 단위 좌표 대응"]
    B --> C["구성원 좌표를 논리 좌표로 이동"]
    C --> D["논리값에서 겹침별 합성<br/>(동일 의도 · 전체 REDACT · MASK 합집합)"]
    D --> E["같은 표기로 재인코딩<br/>(바뀌지 않은 단위는 원래 표기 보존)"]
    E --> F["편집 증거: 논리 편집 목록"]
    F --> G["독립 감사: 원문·출력 각각 디코딩 후 논리값 판정"]
```

같은 인코딩 값 안의 여러 보호 대상은 논리값 하나에서 합성한 뒤 한 번 재인코딩합니다. 마스킹·대체·암호화·HMAC 등 모든 액션은 디코딩한 논리값에 적용하므로, 예를 들어 `user%40example.com`의 암호문을 복호화하면 `user@example.com`입니다.

| 인코딩 | 처리 범위 |
|---|---|
| JSON 문자열 escape | 이스케이프 JSON 조각 최대 3단계와 그 안 문자열 값 1단계(최대 4단계) |
| 단일 단계 혼합 표기 | UTF-8 URL 퍼센트 인코딩, XML 숫자·기본 문자 참조, 백슬래시 escape |
| Base64 | 명시 payload 필드(`payload` 등)의 정규 Base64 UTF-8 텍스트, 최대 4,096자. 그 안에서 위 표기 한 단계를 더 연다(payload 안 payload는 열지 않음) |

재귀 일반 디코딩과 새 인코딩은 사용하지 않습니다. 다음 경우에만 안전 대체를 적용합니다.

- 논리값으로 열 수 없는 구간(잘못된 escape, 짝 없는 대리 문자)
- 같은 원문 구간에 Base64 논리 후보와 원문 단계 후보가 함께 있는 경우, 고정폭 레코드 편집
- 서로 양립할 수 없는 액션이 겹친 경우(항목 사유 `CONFLICT_REDACT`, 그 겹침 묶음만 대체)
- 중복 키·문법 오류·깊이 한도를 넘는 이스케이프 JSON 조각(`INPUT_STRUCTURE_INCOMPLETE`)
- 요청 공통 작업량 초과(`WORK_BUDGET_EXCEEDED`). 짧은 입력에 여러 단계 escape가 밀집하면 이 한도에 먼저 도달할 수 있습니다.

내부 클래스는 공개 API가 아닙니다. 공개 사용자 계약은 [Java API 참조](java-api-reference.md), [정규식 참조](regex.md), [설정 참조](configuration.md)에 따릅니다.

<br>

## 샘플 기반 추천 경로

```mermaid
flowchart TD
    A[샘플과 보호 범위] --> B[현재 유효 설정 확인]
    B --> C[기존 기능 기반 최소 후보 생성]
    C --> D[공통 설정 검증 및 시뮬레이터]
    D --> E[안전한 추천 결과]
    E --> F{사용자 명시 선택}
    F -->|운영 설정| G[기존 인증 및 설정 관리]
    F -->|독립 API| H[기존 YAML 병합]
```

추천은 명시적 요청에서만 실행합니다. 자동 로그 보호와 일반 탐지·마스킹 경로에 추천 분석 단계를 추가하지 않습니다. 외부 AI나 별도 추천 저장소 없이 기존 탐지·보호·설정·시뮬레이션을 재사용합니다. 후보 검증에는 부작용이 없는 별도 설정을 사용하며 실제 샘플 원문을 결과에 복제하지 않습니다.

<br>

## 2. 설정 격리

```mermaid
flowchart TD
    subgraph OPS["운영자 관리 영역"]
        C["cli-default.yml"] --> M["외부 운영 jpk.yml"]
        M -->|인증된 변경·영구 저장| CLI["CLI"]
        M -->|명시적 관리 홈 연결| AG["Java Agent(WAS / Java 애플리케이션)"]
        C -->|운영 홈 미연결 시 기본값| AG
    end
    subgraph DEV["독립 개발자 영역"]
        A["api-default.yml"] --> DCLI["독립 CLI: 추천·검증·시뮬레이션"]
        DCLI -->|확정 YAML 저장| O["개발자 YAML · Builder · Options"]
        A --> O
        O --> API["Java API"]
    end
    CLI --> E["공통 탐지 및 보호 엔진"]
    AG --> E
    API --> E
    DCLI --> E
```

CLI와 Java Agent(WAS / Java 애플리케이션)는 공통 운영 기본 설정을 사용하고 명시 관리 홈 연결 시에만 검증된 운영 revision을 공유합니다. 독립 API는 다른 기본 설정과 불변 인스턴스 스냅샷을 사용합니다. JAR는 설정 변경으로 수정되지 않습니다.

<br>

## 3. 일반 Java 및 WAS 로그 보호 적용 범위

```mermaid
flowchart TD
    A["애플리케이션 JVM 시작 옵션 설정"] --> B["애플리케이션 재시작 및 연동 상태 확인"]
    B --> C["합성 개인정보 로그 출력"]
    C --> D{"실제 출력 경로마다 보호 확인?"}
    D -->|확인| E["비동기 · 회전 · 재설정 · 재배포 확인"]
    D -->|미확인 또는 노출| F["지원 범위 확인 및 원인 조치"]
    F --> C
```

JVM 시작 옵션 설정 성공과 실제 로그 보호 성공은 다른 상태입니다. 일반 Java의 공통 로깅 연동과 WAS 고유 로그 연동을 구별합니다. WAS·로깅 프레임워크별 지원 경로, 실제 출력, 재구성 및 클래스 로더를 확인합니다. 직접 API 호출은 로그 연동과 구별합니다.

## 4. 신뢰 경계와 보안 한계

관리 보안의 신뢰 경계는 OS 사용자 계정과 파일 권한입니다. 관리 홈, 키 파일, 서명 저장소, 감사 기록은 OS 권한으로 접근을 제한합니다. 설정 서명과 무결성 검사는 권한 없는 사용자의 변경을 찾아내는 장치입니다. 접근 제한을 대신하지 않습니다.

| 주체 | JPK가 막을 수 있는 범위 |
|---|---|
| 관리 홈 권한이 없는 OS 사용자 | 설정·키·감사 파일을 읽거나 바꾸지 못하도록 권한 검사와 서명 검증으로 거부 |
| 관리 홈을 소유한 계정, OS 관리자(root·Administrator) | 보장하지 않음. 파일 교체, JVM 시작 옵션 변경, Agent 제거로 관리 기능을 우회할 수 있음 |
| JVM 제어권 보유자(같은 JVM의 코드, Attach API·디버거·계측 도구 사용자) | 보장하지 않음. 보호 전 원문에 접근하거나 보호 경로를 바꿀 수 있음 |
| 같은 JVM에서 실행되는 악성 코드·손상된 라이브러리 | 보장하지 않음. 신뢰할 수 있는 라이브러리와 설정만 배포 |

원문은 처리에 필요한 동안만 유지합니다. 인스턴스를 `close()`하면 키 자료를 지웁니다. Java `String`은 불변이므로 원문 문자열의 완전 삭제는 보장할 수 없습니다. 가비지 컬렉션 전까지 힙에 남을 수 있습니다.

보호 전 원문은 heap dump, core dump, JFR(Java Flight Recorder) 기록, 디버거·프로파일러 화면에 남을 수 있습니다. 외부 appender나 비동기 로그 큐가 보호 전에 보관한 이벤트에도 남을 수 있습니다. 운영 환경에서는 dump 생성 경로와 접근 권한을 제한합니다. 장애 분석용 dump와 기록 파일은 개인정보로 취급해 보관하고 삭제합니다.

<br>

## 5. 패키지 계층

공개 패키지와 내부 패키지는 한 방향으로만 의존합니다. 아래 계층은 위 계층을 참조하지 않으며 직·간접 순환 의존이 없습니다. 제품 시험이 컴파일된 클래스의 패키지 의존 그래프를 검사합니다.

| 계층 | 패키지 | 책임 |
|---|---|---|
| 기반 | `exception`, `metadata`, `validation`, `internal.json`·`yaml`·`resource`·`i18n`·`store` | 오류, 버전, 검증기, 구문·리소스·파일 기초 |
| 유형 | `classification` | 개인정보 유형 카탈로그와 법적 분류 |
| 텍스트·규칙 기초 | `internal.text`, `internal.rule` | 작업량 한도, 정규화 뷰, 안전 정규식, 값 형태 사실 / 마스킹 포맷, 보호 표식, 키, 필수 보호 판정, 내장 규칙·프리셋 정의 |
| 공개 설정 모델 | `policy` → `detection`·`protection`·`spi` | 정책·액션, 탐지 규칙·옵션, 보호 옵션·입력 형식, 확장 계약(`CustomProtector`, `ProtectionListener`·`ProtectionEvent`, `DtoAdapter`) |
| 엔진 | `internal.core` | 후보 수집·경쟁·편집·독립 검사 |
| 설정 | `internal.config` → `config` | YAML 설정 스냅샷과 스키마. 인스턴스에는 `PrivacyKit.builder(config)`로 적용 |
| 진입점 | 루트(`Jpk`, `PrivacyKit`) | 공개 API 진입점 |
| 상위 기능 | `advisor`, `simulation`, `io`, `scan`, `integration`, `internal.admin`·`display`·`agent` | 규칙 추천, 합성 데이터, 구조화·파일·스트림 입력, 검사, 연동, 관리 저장소 |
| 실행 | `cli`, `agent` | 명령행과 Java Agent 진입점 |

`internal`과 `cli` 패키지는 사용자 API가 아닙니다. 공개 계약은 [Java API 참조](java-api-reference.md)를 따릅니다.

<br>

[설정 참조](configuration.md) · [호환성](compatibility.md) · [WAS 로그 보호 가이드](../guide/10-agent.md)


[표준 정규식 설정·추천·합성 생성 상세 가이드](regex.md)

