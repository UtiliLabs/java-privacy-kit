# 설정 참조

[홈](../../README.md) · [전체 목차](../user-guide.md)

<br>

**이 문서에서 찾아보기**

- [1. 설정 소유권과 적용 순서](#1-설정-소유권과-적용-순서) · [자주 변경하는 설정만 빠르게 찾기](#자주-변경하는-설정만-빠르게-찾기) · [YAML 병합과 환경별 적용](#yaml-병합과-환경별-적용)
- [추천 설정은 별도 설정 체계가 아닙니다](#추천-설정은-별도-설정-체계가-아닙니다) · [2. Override 원칙](#2-override-원칙) · [3. 설정 키 상세](#3-설정-키-상세)
- [4. 검증과 변경](#4-검증과-변경) · [운영 기본값과 로그 보호 옵션](#운영-기본값과-로그-보호-옵션) · [한도 설정의 운영 검증](#한도-설정의-운영-검증)

<br>

## 1. 설정 소유권과 적용 순서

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

| 실행 방식 | 내장 기본 설정 | 변경 권한 및 범위 |
|---|---|---|
| 관리형 CLI | `cli-default.yml` | 인증된 외부 운영 설정 |
| 독립 CLI | `api-default.yml` | 개발자 YAML; 운영 홈 읽기·변경 없음 |
| WAS A: 내장 기본값 | `cli-default.yml` | 불변 기본값 |
| WAS B: 독립 YAML | `cli-default.yml` | 명시 독립 YAML |
| WAS C: 운영 설정 연결 | `cli-default.yml` | 명시 연결 관리 홈, WAS 측 읽기 전용 |
| 독립 API | `api-default.yml` | 개발자 YAML·Builder·호출별 옵션 |

JSON Schema를 파일로 추출할 때는 [CLI 출력 문자셋](../guide/02-cli.md)을 확인하세요. 텍스트 리다이렉션은 OS 문자셋을 따르므로 UTF-8 환경에서 `config schema`를 실행하고 한글 설명이 손실되지 않았는지 확인합니다. 문서와 함께 제공하는 [JSON Schema](../config/jpk-schema.json)는 UTF-8입니다.

제품 기본 설정의 원본은 JAR 리소스입니다. 문서 사본인 [jpk-default.yml](../config/jpk-default.yml)은 API 설정 작성에 참고합니다. 수정한 사본을 명시적으로 읽을 때만 적용됩니다.

운영 설정은 직접 편집하지 않고 관리자 인증 명령을 사용합니다. WAS 연동 전용 설정은 운영 설정의 `agent` 영역에서 관리하고 공통 규칙과 보호 정책을 중복 정의하지 않습니다.

```mermaid
flowchart LR
 A[API 기본값] --> P[선택 프리셋 · 프로파일]
 P --> B[개발자 YAML]
 B --> C[추가 YAML]
 C --> D[Builder]
 D --> E[호출별 Options]
 E --> F[최종 검증]
```

<br>

## 자주 변경하는 설정만 빠르게 찾기

| 목표 | 키 또는 명령 | 기본 사용 방법 |
|---|---|---|
| 업무별 기본 정책 선택 | `policy.preset` | DEFAULT, WAS_LOG 등 선택 |
| 휴대전화 보호 강화 | `policy.formats.PHONE_MOBILE` | `ALL` |
| 특정 유형 탐지 ON/OFF | `detection.enable` / `detection.disable` | 유형 ID 목록 |
| 회사 업무 식별자 추가 | `rules` | ID·유형·패턴·보호 방식 |
| 전문 레이아웃 적용 | `layouts` | 필요한 레코드만 정의 |
| 자동 로그 보호 운영 | `agent` | 기본값으로 시작, 필요한 항목만 조정 |

기본 YAML 전체는 참고용입니다. 일반 설정은 아래처럼 변경하는 항목만 작성합니다.

```yaml
policy:
  formats:
    PHONE_MOBILE: 'ALL'  # 다른 기본 설정은 그대로 사용
```

독립 API는 `PrivacyKit.fromYaml(Paths.get("override.yml"))`으로 읽습니다. 운영 CLI는 [인증된 변경 절차](../guide/11-operations.md#운영-설정을-안전하게-변경하기)를 따릅니다. 운영 설정을 바꾸기 전에는 항상 변경 범위를 확인합니다.

<br>

## YAML 병합과 환경별 적용

| 상황 | 적용 방식 |
|---|---|
| 공통 설정에서 일부 포맷만 변경 | `policy.formats`에서 변경할 유형만 지정 |
| 같은 규칙 ID의 형식만 변경 | `rules`에 같은 `id`와 새 `format` 지정 |
| 규칙 삭제 | `rules`에 같은 `id`와 `remove: true` 지정 |
| 기존 인스턴스 유지 | 기존 설정에 `withFiles`를 호출하여 반환된 새 설정으로 새 인스턴스 생성 |
| 해당 호출에만 정책 변경 | `ProtectOptions`의 지원 정책 옵션 사용 |

구체적인 파일 구성, 실행 방법 및 출력은 [업무 공통 YAML과 환경별 Override 실습](../guide/03-java-api.md#업무-공통-yaml과-환경별-override-실습)을 참고하세요. 실제 키와 값은 아래 스키마 표의 타입 및 제한을 따릅니다. 운영 관리 홈의 영구 변경에는 독립 API 대신 인증된 CLI 절차를 사용합니다.

<br>

## 추천 설정은 별도 설정 체계가 아닙니다

[샘플 기반 규칙 추천](../guide/07-rules.md#샘플로-마스킹-규칙-추천받기)의 출력은 아래 기존 설정 항목 중 필요한 변경만 담습니다. 추천 전용 기본 YAML이나 추천 저장소는 사용하지 않습니다.

| 추천 종류 | 기존 설정 |
|---|---|
| 유형 활성화·마스킹 포맷 | `detection`, `policy.formats` |
| 필드·구분자·강제 정규식 | `rules` |
| 사용자 탐지 패턴 | `patterns` |
| 업무 사전·고정폭 전문 | `dictionaries`, `layouts` |

추천된 부분 YAML은 적용 대상의 현재 설정을 기준으로 검증합니다. 다른 환경으로 옮겼을 때에는 그 환경의 기준 설정으로 다시 검증하세요. 누락된 기존 항목을 삭제하지 않으며 ID 충돌을 자동 덮어쓰지 않습니다. 실제 개인정보 값을 추천 설정이나 규칙 ID에 포함하지 않습니다.

<br>

## 2. Override 원칙

누락은 상속, 명시 false는 비활성, 일반 목록은 교체, ID 기반 규칙 목록은 지정 연산에 따릅니다. 알 수 없는 항목·타입·중복 키·지원하지 않는 구문은 거부합니다.

관리형 CLI와 Agent(선택·필수 모드, `home=`·`config=`)는 `detection.automatic: false`에서도 내장 필수 보호층을 유지합니다. 사용자 자동 패턴·사전·문맥·필드 키의 비필수 자동 후보는 생성하지 않고, 활성 강제 규칙과 명시 레이아웃은 별도 계약에 따라 처리합니다. 독립 Java API와 독립 CLI(`--api`, `--config`)의 자동 OFF는 자동 후보를 생략합니다. 필수 유형도 자동 발견되지 않을 수 있으므로 원문이 남을 수 있습니다. 동일 설정의 결과를 비교할 때 실행 범위와 유효 정책을 먼저 맞추세요. `detection.enabled: false`는 일반 자동·강제 탐지를 함께 끄며, `detection.forced: false`는 강제 규칙만 끕니다. 관리형 CLI와 Agent의 필수층은 유지됩니다.

YAML anchor, alias, tag, merge, 다중 문서는 사용하지 않습니다. 비활성화와 삭제는 구별합니다.

```yaml
# 자동 탐지만 비활성화 (활성 강제 규칙은 유지)
detection:
  automatic: false
# 업무 유형별 마스킹 형식만 변경
policy:
  formats:
    PHONE_MOBILE: 'ALL'
```

[API 기본 YAML](../config/jpk-default.yml) · [JSON Schema](../config/jpk-schema.json) · [운영 설정 절차](../guide/11-operations.md)

<br>

## 3. 설정 키 상세

아래 표의 `null`은 명시 기본값 없음/상위 규칙에 따른 값을 뜻하며 임의로 YAML null을 넣어도 된다는 의미가 아닙니다. 객체/목록 필드는 하위 항목 계약을 함께 확인하세요.

값 정규화 규칙은 다음과 같습니다.

| 대상 | 규칙 |
|---|---|
| ENUM 값, `policy.actions` 값 | 앞뒤 공백을 지우고 대문자로 바꿉니다. `redact`와 `REDACT`는 같습니다. |
| `policy.actions`·`policy.formats`의 유형 키, 유형 ID 목록 | 대소문자를 구분하지 않고 대문자로 바꿉니다. 같은 맵에서 바꾼 뒤 같은 유형이 두 번 나오면(`EMAIL`과 `email`) `DUPLICATE_KEY`로 거부합니다. |
| 맵 항목의 `null` | 그 유형의 명시 설정을 해제하고 앞 설정 층·기본값으로 되돌립니다. |
| STRING 필드의 숫자·불리언 | 문자열로 바꿉니다(`name: 123` → `"123"`). |

[JSON Schema](../config/jpk-schema.json)도 같은 규칙을 표현합니다. 정규화 뒤 중복, 정책 충돌, 정규식 안전성처럼 스키마로 표현할 수 없는 항목은 런타임이 추가로 검증합니다. 오류 메시지는 행·열, 오류 코드와 알려진 설정 이름 제안을 보여 줍니다. 미등록 키나 유형 ID가 아닌 키는 비밀값일 수 있으므로 식별자 형태(영문자 camelCase·소문자 이름·대문자 ID)일 때만 그대로 보이고, 그 밖에는 `(...)`로 표시합니다.

### 내장 프리셋 정의 (`presetDefinitions`)

배포 메타데이터입니다. 내장 API YAML이 단일 편집 정본이며 CLI와 문서용 사본은 같은 정의를 가집니다. 외부 YAML에서 다른 정의를 주입하면 거부합니다. 사용자 정책 변경은 기존 `policy.preset`, `policy.actions`, `policy.formats` 및 탐지 설정으로 합니다. 관리형 저장 및 Hot Reload도 기존 인증·검증 경로를 사용합니다.

| 키 | 종류 | 의미 |
|---|---|---|
| id | 프리셋 ID | 8개 내장 프리셋의 식별자 |
| enable | 유형 ID 목록 | 프리셋 선택 시 활성화할 옵트인 유형 |
| formats | 유형별 형식 맵 | 프리셋의 강화 포맷 |
| strengthenCategories / strengthenGroups / strengthenTypes | 목록 | 강화 대상 |
| mode | 탐지 모드 | 프리셋 선호 탐지 모드 |
| detectNonMandatory / strengthenAll / enableOptIn / fullMaskNonSecrets | BOOL | 기존 프리셋 강화 알고리즘의 선택 데이터 |

### 공통 버전 (`schemaVersion`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| schemaVersion | INT | 1 | 1..1 | 설정 스키마 버전(현재 1) |

<br>

### 설정 리비전 (`revision`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| revision | INT | 0 | 0..9223372036854775807 | 설정 리비전(CLI 관리 저장 시 자동 증가, 직접 수정하지 않음) |

<br>

### 탐지 (`detection`)

자동 로그 보호를 확장하는 단계별 YAML 예제는 [업무별 자동 탐지 YAML 설정](../guide/10-agent.md#업무별-자동-탐지-yaml-설정)을 참고하세요. 내장 탐지 메타데이터와 사용자 업무 설정은 구분되며, 새 업무 표현만 추가할 수 있습니다.

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| detection | OBJECT | null | [] | 탐지 설정 |
| detection.enabled | BOOL | true | [] | 일반 탐지 전체 활성 상태(관리형 필수 보호층은 유지) |
| detection.mode | ENUM | null | [PRECISION, BALANCED, PROTECTION] | 탐지 모드(PRECISION=오탐 최소, BALANCED=기본, PROTECTION=미탐 최소). 비우면 프리셋 권장 모드, 없으면 BALANCED |
| detection.automatic | BOOL | true | [] | 자동 탐지 실행 여부(끄더라도 강제 규칙은 동작) |
| detection.forced | BOOL | true | [] | 사용자 강제 규칙 실행 여부 |
| detection.contextBefore | INT | 24 | 0..256 | 문맥 키워드를 찾는 후보 앞쪽 거리(문자) |
| detection.contextAfter | INT | 8 | 0..256 | 문맥 키워드를 찾는 후보 뒤쪽 거리(문자) |
| detection.maxInputChars | INT | 16777216 | 1..2147483647 | 한 번에 검사할 최대 문자 수(초과분은 검사 불완전으로 안전 대체) |
| detection.enable | TYPE_LIST | [] | [] | 추가로 켤 유형(기본 비활성 옵트인 유형, 예: TRANSACTION_ID, FILE_PATH) |
| detection.disable | TYPE_LIST | [] | [] | 끌 유형(필수 보호층 유형은 끌 수 없음) |
| detection.contextKeywords | OBJECT_LIST | null | [] | 사용자 문맥 키워드(후보 근처에 있으면 해당 유형 근거) |
| detection.contextKeywords[].keyword | STRING | null | [] | 키워드(2~64자) |
| detection.contextKeywords[].type | STRING | null | [] | 유형 ID |
| detection.fieldKeys | OBJECT_LIST | null | [] | 사용자 필드 키 정규식(JSON 키·XML 요소·컬럼명 전체 일치 → 유형) |
| detection.fieldKeys[].pattern | STRING | null | [] | 키 정규식(공통 안전 엔진) |
| detection.fieldKeys[].type | STRING | null | [] | 유형 ID |

<br>

### 정책 (`policy`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| policy | OBJECT | null | [] | 보호 정책 |
| policy.preset | ENUM | DEFAULT | [DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT] | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |
| policy.actions | ACTION_MAP | null | [DETECT, ALLOW, WARN, MASK, REDACT, REPLACE, HASH, HMAC, ENCRYPT, BLOCK, NOTIFY, CUSTOM] | 유형별 보호 액션(필수 보호층의 비보호 액션은 보호로 올라감) |
| policy.formats | FORMAT_MAP | null | [] | 유형별 마스킹 표현식(PROT-04 문법, 유형별 노출 상한 검증) |
| policy.excludeRules | STRING_LIST | [] | [] | 보호 단계에서 제외할 내장 규칙 ID(비필수 유형만, 탐지 결과는 유지) |
| policy.disableRuleGroups | STRING_LIST | [] | [] | 끌 내장 규칙 그룹(NUMBER, TOKEN, SYSTEM, FIELD, KOREAN) 또는 등록된 사용자 강제 규칙 그룹(rules[].group). 필수층은 유지. patterns[].group은 정규식 캡처 지정이며 운영 그룹이 아니다. |
| policy.ruleOverrides | ID_LIST | null | [] | ID별 내장 규칙 설정(필수 규칙은 비활성화할 수 없음) |
| policy.ruleOverrides[].id | STRING | null | [] | rule list에 표시되는 정확한 내장 ID |
| policy.ruleOverrides[].enabled | BOOL | null | [] | 탐지 여부(그룹보다 우선, 생략 시 상속) |
| policy.ruleOverrides[].priority | INT | 0 | -2147483648..2147483647 | 동일 구간의 우선순위 |
| policy.ruleOverrides[].action | ENUM | null | [DETECT, ALLOW, WARN, MASK, REDACT, REPLACE, HASH, HMAC, ENCRYPT, BLOCK, NOTIFY, CUSTOM] | 보호 액션(생략 시 유형 정책) |
| policy.ruleOverrides[].format | STRING | null | [] | 규칙별 마스킹 포맷 |
| policy.ruleOverrides[].excludePatterns | STRING_LIST | [] | 최대 64개 | 해당 비필수 내장 룰 후보 원문 전체 일치 오탐 제외(OR) |
| policy.ruleOverrides[].remove | BOOL | false | [] | ID 설정을 제거하고 내장값 복원 |

<br>

### 보호 (`protect`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| protect | OBJECT | null | [] | 보호 실행 옵션 |
| protect.failClosed | BOOL | true | [] | 검사하지 못한 구간을 안전 표식으로 대체(끄면 원문이 남을 수 있음) |
| protect.recheck | BOOL | true | [] | 보호 후 남은 개인정보 재검사 |

<br>

### 사용자 패턴 (`patterns`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| patterns | ID_LIST | null | [] | 사용자 자동 탐지 패턴(id별 병합, remove: true로 삭제) |

<br>

### patterns[] (`patterns[]`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| patterns[].id | STRING | null | [] | 패턴 ID([A-Z][A-Z0-9_]{1,63}) |
| patterns[].createdRevision / updatedRevision / source | 관리 메타데이터 | null | 관리 저장소 생성 | 작성·변경 revision 및 변경 출처. 직접 지정하여 관리 이력을 위조하지 않는다. |
| patterns[].type | STRING | null | [] | 유형 ID(내장 또는 사용자 정의) |
| patterns[].pattern | STRING | null | [] | 정규식(작은따옴표 권장: '\d{4}') |
| patterns[].group | STRING | null | [] | 탐지 구간 그룹(번호·이름, 기본 전체 일치) |
| patterns[].validator | ENUM | NONE | [NONE, LUHN, RRN, FOREIGNER_RRN, BRN, CRN, IBAN, VIN, DATE, IPV4, IPV6, EMAIL] | 내장 검증기(rule validators로 목록 확인) |
| patterns[].context | STRING_LIST | [] | [] | 문맥 키워드(+20점) |
| patterns[].negative | STRING_LIST | [] | [] | 부정 키워드(-40점) |
| patterns[].excludePatterns | STRING_LIST | [] | 최대 64개 | 해당 사용자 패턴의 후보 원문 전체 일치 오탐 제외(OR) |
| patterns[].contextRequired | BOOL | false | [] | 문맥 키워드가 없으면 보고하지 않음 |
| patterns[].score | INT | 70 | 1..100 | 기본 점수(모드 임계: PRECISION 85, BALANCED 65, PROTECTION 40; 강화 유형은 40) |
| patterns[].priority | INT | 0 | -2147483648..2147483647 | 우선순위(높을수록 먼저) |
| patterns[].enabled | BOOL | true | [] | 활성 여부 |
| patterns[].action | ENUM | null | [DETECT, ALLOW, WARN, MASK, REDACT, REPLACE, HASH, HMAC, ENCRYPT, BLOCK, NOTIFY, CUSTOM] | 패턴별 보호 액션(없으면 유형 정책) |
| patterns[].format | STRING | null | [] | 패턴별 마스킹 표현식 |
| patterns[].remove | BOOL | false | [] | 병합 시 이 id를 삭제 |

<br>

### 강제 규칙 (`rules`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| rules | ID_LIST | null | [] | 강제 탐지 규칙(자동 탐지와 독립, id별 병합) |

<br>

### rules[] (`rules[]`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| rules[].id | STRING | null | [] | 규칙 ID |
| rules[].createdRevision / updatedRevision / source | 관리 메타데이터 | null | 관리 저장소 생성 | 작성·변경 revision 및 변경 출처. 직접 지정하여 관리 이력을 위조하지 않는다. |
| rules[].name | STRING | null | [] | 규칙 이름 |
| rules[].description | STRING | null | [] | 규칙 설명 |
| rules[].group | STRING | null | [] | 강제 규칙 운영 그룹(그룹 단위 활성화·비활성화). |
| rules[].type | STRING | null | [] | 유형 ID |
| rules[].anchor | STRING | null | [] | 시작 문자열 |
| rules[].pattern | STRING | null | [] | 정규식(시작 문자열과 함께 쓰면 바로 뒤에서 일치) |
| rules[].targetGroup | STRING | null | [] | 정규식 규칙의 보호 그룹(번호·이름) |
| rules[].steps | OBJECT_LIST | null | [] | 단계(skip·expect·expectClass·notExpect·notClass·target·targetMin/targetMax·until·or) |
| rules[].steps[].skip | INT | null | 0..4096 | 건너뛸 단위 수 |
| rules[].steps[].expect | STRING | null | [] | 이 위치에 와야 하는 문자열 |
| rules[].steps[].expectClass | ENUM | null | [ANY, DIGIT, ALPHA, ALNUM, HANGUL, NON_SPACE] | 이 위치에 와야 하는 문자 클래스(count개) |
| rules[].steps[].count | INT | null | 1..4096 | expectClass 개수 |
| rules[].steps[].notExpect | STRING | null | [] | 이 위치에 오면 안 되는 문자열 |
| rules[].steps[].notClass | ENUM | null | [ANY, DIGIT, ALPHA, ALNUM, HANGUL, NON_SPACE] | 이 위치에 오면 안 되는 문자 클래스 |
| rules[].steps[].target | INT | null | 1..4096 | 보호할 고정 길이 |
| rules[].steps[].targetMin | INT | null | 1..4096 | 가변 대상 최소 길이 |
| rules[].steps[].targetMax | INT | null | 1..4096 | 가변 대상 최대 길이 |
| rules[].steps[].class | ENUM | ANY | [ANY, DIGIT, ALPHA, ALNUM, HANGUL, NON_SPACE] | skip·target의 문자 클래스 |
| rules[].steps[].until | STRING | null | [] | 이 문자열 직전까지 보호(max 단위까지) |
| rules[].steps[].max | INT | null | 1..4096 | until 최대 길이 |
| rules[].steps[].or | BOOL | false | [] | 다음 대안 경로 시작(OR) |
| rules[].unit | ENUM | CODE_POINT | [CODE_POINT, BYTE] | 위치 단위(CODE_POINT 또는 BYTE) |
| rules[].charset | STRING | UTF-8 | [] | BYTE 단위 문자셋 |
| rules[].scope | ENUM | LINE | [LINE, WHOLE, RECORD, FIELD] | 검색 범위(LINE: 줄 안, RECORD: 레코드 안, FIELD: 필드 값 안, WHOLE: 전체) |
| rules[].caseInsensitive | BOOL | false | [] | 대소문자 무시 |
| rules[].match | STRING | all | [] | 적용 일치(all, first, nth:N) |
| rules[].maxMatches | INT | 10000 | 1..100000 | 입력당 최대 일치 수 |
| rules[].priority | INT | 0 | -2147483648..2147483647 | 우선순위 |
| rules[].enabled | BOOL | true | [] | 활성 여부 |
| rules[].expires | STRING | null | [] | 만료일(yyyy-MM-dd, 이후 비활성) |
| rules[].action | ENUM | MASK | [DETECT, ALLOW, WARN, MASK, REDACT, REPLACE, HASH, HMAC, ENCRYPT, BLOCK, NOTIFY, CUSTOM] | 보호 액션 |
| rules[].format | STRING | null | [] | 마스킹 표현식 |
| rules[].tests | OBJECT_LIST | null | [] | 합성 테스트 케이스(input → expected) |
| rules[].tests[].input | STRING | null | [] | 입력(합성 값만) |
| rules[].tests[].expected | STRING | null | [] | 기대 보호 결과 |
| rules[].remove | BOOL | false | [] | 병합 시 이 id를 삭제 |

<br>

### 업무 사전 (`dictionaries`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| dictionaries | ID_LIST | null | [] | 사용자 사전(탐지 후보 또는 문맥 보조) |

<br>

### dictionaries[] (`dictionaries[]`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| dictionaries[].id | STRING | null | [] | 고유 ID([A-Z][A-Z0-9_]{1,63}) |
| dictionaries[].name | STRING | null | [] | 사전 이름 |
| dictionaries[].description | STRING | null | [] | 설명 |
| dictionaries[].enabled | BOOL | true | [] | 활성 여부 |
| dictionaries[].type | STRING | null | [] | 개인정보 유형 ID |
| dictionaries[].entries | STRING_LIST | [] | [] | 합성 또는 업무 키워드 목록 |
| dictionaries[].purpose | ENUM | CANDIDATE | [CANDIDATE, CONTEXT] | 사전 사용 목적. CANDIDATE 일치는 같은 유형 CONTEXT 값이 문맥 범위에 있으면 확정, 없으면 PROTECTION 모드에서만 보고 |
| dictionaries[].caseSensitive | BOOL | false | [] | 대소문자 구분 |
| dictionaries[].matchMode | ENUM | BOUNDARY | [EXACT, BOUNDARY] | 전체 입력 또는 토큰 경계 일치 |
| dictionaries[].remove | BOOL | false | [] | ID 삭제 병합 지시 |
| dictionaries[].replace | BOOL | false | [] | ID 항목 전체 교체 병합 지시 |

<br>

### 전문 레이아웃 (`layouts`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| layouts | ID_LIST | null | [] | 고정폭 전문 레이아웃 |

<br>

### layouts[] (`layouts[]`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| layouts[].id | STRING | null | [] | 고유 ID([A-Z][A-Z0-9_]{1,63}) |
| layouts[].name | STRING | null | [] | 레이아웃 이름 |
| layouts[].description | STRING | null | [] | 설명 |
| layouts[].enabled | BOOL | true | [] | 활성 여부 |
| layouts[].charset | STRING | UTF-8 | [] | 전문 문자셋. BYTE 단위는 ASCII 호환 문자셋만(UTF-16·UTF-32 거부) |
| layouts[].offsetUnit | ENUM | CODE_POINT | [CODE_POINT, BYTE] | 길이·시작 위치 단위 |
| layouts[].recordLength | INT | null | 1..1048576 | 레코드 길이 |
| layouts[].selector | OBJECT | null | [] | 선택 조건. 길이는 항상 확인 |
| layouts[].selector.prefix | STRING | null | [] | 전문 헤더 접두어 |
| layouts[].selector.code | STRING | null | [] | 업무 코드 |
| layouts[].selector.codeStart | INT | null | 1..1048576 | 업무 코드의 1 기반 위치 |
| layouts[].fields | ID_LIST | null | [] | 1 기반 보호 필드 |
| layouts[].fields[].id | STRING | null | [] | 고유 ID([A-Z][A-Z0-9_]{1,63}) |
| layouts[].fields[].enabled | BOOL | true | [] | 활성 여부 |
| layouts[].fields[].start | INT | null | 1..1048576 | 필드 시작 |
| layouts[].fields[].length | INT | null | 1..1048576 | 필드 길이 |
| layouts[].fields[].type | STRING | null | [] | 개인정보 유형 ID |
| layouts[].fields[].action | ENUM | MASK | [MASK, REDACT] | 보호 방식 |
| layouts[].fields[].format | STRING | ALL;SEPARATORS:MASK | [] | 길이 보존 마스킹 형식 |
| layouts[].fields[].padding | STRING | * | [] | 길이 부족분을 채우는 문자 1개: `*`, `#` 또는 ASCII 공백(`' '`) |
| layouts[].fields[].remove | BOOL | false | [] | ID 삭제 병합 지시 |
| layouts[].fields[].replace | BOOL | false | [] | ID 항목 전체 교체 병합 지시 |
| layouts[].remove | BOOL | false | [] | ID 삭제 병합 지시 |
| layouts[].replace | BOOL | false | [] | ID 항목 전체 교체 병합 지시 |

<br>

### 활성 프로파일 (`activeProfile`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| activeProfile | STRING | null | [] | 현재 적용할 사용자 프로파일 ID |

<br>

### 업무 프로파일 (`profiles`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| profiles | ID_LIST | null | [] | 사용자 업무 프로파일 |

<br>

### profiles[] (`profiles[]`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| profiles[].id | STRING | null | [] | 고유 ID([A-Z][A-Z0-9_]{1,63}) |
| profiles[].name | STRING | null | [] | 프로파일 이름 |
| profiles[].description | STRING | null | [] | 설명 |
| profiles[].enabled | BOOL | true | [] | 활성 여부 |
| profiles[].extends | STRING | DEFAULT | [] | 상위 내장 프리셋 또는 사용자 프로파일 |
| profiles[].overrides | PROFILE_OVERRIDES | null | [] | 기존 탐지·보호 설정 Override |
| profiles[].remove | BOOL | false | [] | ID 삭제 병합 지시 |
| profiles[].replace | BOOL | false | [] | ID 항목 전체 교체 병합 지시 |

<br>

### 키 파일 (`keys`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| keys | OBJECT | null | [] | 키 파일 위치(키 원문은 설정에 넣지 않음, 상대 경로는 설정 파일 기준) |
| keys.hmac | OBJECT | null | [] | HMAC 가명 키 |
| keys.hmac.id | STRING | null | [] | 키 ID |
| keys.hmac.file | STRING | null | [] | 키 파일 |
| keys.encryption | OBJECT | null | [] | 암호화 키(같은 키로 복호화 가능) |
| keys.encryption.id | STRING | null | [] | 키 ID |
| keys.encryption.file | STRING | null | [] | 키 파일 |
| keys.decryption | ID_LIST | null | [] | 복호화 전용 키(키 교체 후 이전 봉투용) |
| keys.decryption[].id | STRING | null | [] | 키 ID |
| keys.decryption[].file | STRING | null | [] | 키 파일 |
| keys.decryption[].remove | BOOL | false | [] | 병합 시 이 id를 삭제 |

<br>

### 자동 로그 보호 (`agent`)

| 키 | 종류 | 기본값 | 허용값/범위 | 설명 |
|---|---|---|---|---|
| agent | OBJECT | null | [] | Java Agent(WAS 로그 자동 보호) 전용 설정(CLI·Agent 운영 설정 전용, 독립 Java API는 사용하지 않음) |
| agent.enabled | BOOL | true | [] | WAS 로그 자동 보호 사용(false면 연동을 설치하지 않고 상태를 DISABLED로 기록) |
| agent.required | BOOL | false | [] | 필수 보호 연동(JUL 출력 시작부 등)을 확보하지 못하면 JVM 시작을 거부(JVM 옵션 required=true로도 켤 수 있음) |
| agent.hotReload | BOOL | true | [] | 명시 연결한 관리 홈(home=)의 검증된 변경을 재시작 없이 적용(끄면 재시작 또는 config reload 요청 시 적용) |
| agent.pollMillis | INT | 500 | 100..60000 | 설정 변경 확인 및 로깅 재구성 보조 점검 주기(밀리초) |
| agent.maxConcurrentProtections | INT | 0 | 0..1024 | 동시 일반 로그 보호 작업 한도(0=제한 없음). 초과 시 overloadAction 적용, 재시작 적용 |
| agent.overloadAction | ENUM | MARKER | MARKER, MANDATORY_ONLY | 동시 한도 초과 시 안전 표식 또는 일반 자동 탐지만 일시 생략(필수·강제 보호 유지), 재시작 적용 |
| agent.maxConcurrentFallbacks | INT | 1 | 1..1024 | MANDATORY_ONLY 동시 처리 한도. 초과 시 안전 표식, 재시작 적용 |
| agent.accessLog | BOOL | true | [] | Tomcat AccessLogValve 자동 보호 시도(검증된 Tomcat 빌드만 변환, 그 밖에는 UNSUPPORTED 표시) |
| agent.stdio | BOOL | false | [] | System.out/err 직접 출력 보호(선택 사항, 켜면 모든 표준 출력을 줄 단위로 보호하므로 처리 비용이 늘어남) |
| agent.statistics | BOOL | true | [] | 운영 통계(유형·규칙·정책 revision·오류별 건수, 원문·고객 식별값 없음) 집계, 재시작 적용 |
| agent.statisticsSampling | INT | 1 | 1..1000 | 통계 표본 간격(N이면 보호 이벤트 N개 중 1개를 집계, 1=전체), 재시작 적용 |

<br>

## 4. 검증과 변경

```bash
# API 기본 설정을 외부 파일로 추출
java -jar java-privacy-kit-0.1.0.jar config api-default -o api-default.yml
# YAML 구문과 스키마 검증
java -jar java-privacy-kit-0.1.0.jar config validate -f api-default.yml
# 키 설명 조회
java -jar java-privacy-kit-0.1.0.jar config describe policy.preset
```

유효 설정의 값·출처·저장 revision과 연결된 WAS의 적용 revision을 구분합니다. 서명 오류나 손상 시 마지막 정상 설정 또는 명시 실패 정책을 확인합니다.

<br>

## 운영 기본값과 로그 보호 옵션

독립 API는 `DEFAULT`, CLI 및 자동 로그 보호의 운영 기본값은 `WAS_LOG` 프리셋입니다. `agent` 섹션은 운영자 영역에만 사용합니다. API에 연결하는 개발자 YAML에 자동 로그 보호 전용 설정을 넣지 않습니다.

| 변경 대상 | 동작 범위 |
|---|---|
| CLI `config set` / `apply` | 인증된 외부 운영 설정, 같은 관리 홈에 명시 연결된 WAS |
| API YAML / Builder / Options | 해당 독립 인스턴스 또는 호출 |
| WAS B 모드 외부 YAML | 명시적으로 그 파일을 사용한 WAS |
| 문서 `jpk-default.yml` 편집 | 명시 로딩할 때만 독립 API에 적용 |

운영 영역의 `agent.*` 옵션은 JVM 기동 시 읽는 설정과 정책 Hot Reload를 구분합니다. 저장 revision이 일치해도 실제 연동 상태를 확인하고, 로그 연동 옵션 변경은 재시작 후 확인합니다.

## 한도 설정의 운영 검증

입력 한도·탐지 유형·규칙 수를 조정할 때 먼저 합성 양성·음성 입력으로 검사 완전성과 보호 범위를 확인합니다. 한도 초과나 잔존 경고가 있으면 정상 보호 완료로 판단하지 않습니다.


[표준 정규식 설정·추천·합성 생성 상세 가이드](regex.md)
