# 사용자 정의 규칙

[홈](../../README.md) · [전체 목차](../user-guide.md)

---

<br>

**이 문서에서 찾아보기**

- [샘플로 마스킹 규칙 추천받기](#샘플로-마스킹-규칙-추천받기) · [복사하여 실행하는 독립 추천 실습](#복사하여-실행하는-독립-추천-실습) · [강제 규칙](#강제-규칙)
- [실무 예제 — 사번을 무조건 보호하기](#실무-예제--사번을-무조건-보호하기) · [비정형 로그 — 위치와 길이가 바뀌는 값을 보호하기](#비정형-로그--위치와-길이가-바뀌는-값을-보호하기) · [사용자 정규식 YAML 예제](#사용자-정규식-yaml-예제)
- [내장 규칙과 사용자 규칙의 구분](#내장-규칙과-사용자-규칙의-구분) · [업무 사전으로 문맥 탐지 보완](#업무-사전으로-문맥-탐지-보완)

<br>

## 샘플로 마스킹 규칙 추천받기

어떤 규칙을 작성해야 할지 모를 때 사용합니다. 보호하고 싶은 값부터 지정하면 JPK가 현재 정책으로 충분히 보호되는지 검사하고, 필요한 경우 가장 단순한 설정을 추천합니다.

기본 사용에는 정규식, YAML, 개인정보 유형 ID, 위치 계산이 필요하지 않습니다. 같은 종류의 값이 여러 형태로 나타난다면 샘플을 추가할 수 있습니다.

<br>

### 1. 추천 실행 — 준비할 것은 JAR와 샘플뿐입니다

Windows PowerShell과 Linux 터미널에서 동일한 명령으로 시작합니다.

```bash
java -jar java-privacy-kit-0.1.0.jar rule suggest --api
```

샘플 붙여넣기 또는 파일 입력을 선택합니다. 현재 설정 분석에 사용하는 영역(독립 기본값 또는 관리형 운영 설정)을 확인하세요. 독립 추천에는 관리자 등록이 필요하지 않으며, 관리형 영구 변경에는 인증이 필요합니다.

실제 개인정보를 명령행 인자로 입력하지 않습니다. 처음 사용한다면 아래 합성 예제로 실습하세요. 직접 붙여넣기에서는 별도 줄에 마침표(`.`) 하나만 입력하고 Enter를 누르면 샘플 입력을 마칩니다. 원문 자체에 마침표 한 줄이 포함되어 있다면 파일 입력을 사용합니다. Ctrl+C는 취소입니다. 표시된 샘플이라면 표시자 사용 여부에 답합니다. 긴 로그는 UTF-8 파일로 준비하는 편이 편리합니다.

<br>

### 2. 보호 대상 지정 — 하나부터 여러 개까지

**값 한 개를 직접 지정**

```text
담당자 사번은 EMP-123456입니다.
```

보호할 값으로 `EMP-123456`을 지정합니다. 같은 값이 여러 번 나타나면 전체 발생 또는 특정 발생을 선택합니다. 보호 대상이 원문에 없으면 다시 입력하거나 구간을 선택합니다.

<br>

**한 문장에 여러 값을 표시**

표시 입력 모드를 선택한 뒤 다음과 같이 `[[ ]]`로 원하는 값만 감쌉니다.

```text
담당자 [[김가람]]의 사번은 [[EMP-123456]]입니다.
```

한 문장 안에서도 각각의 보호 대상을 따로 분석합니다. 표시 문자는 선택용이며 실제 처리할 원문에는 포함되지 않습니다. 원문에 실제 `[[` 또는 `]]`가 있다면 각각 `\[[`, `\]]`로 표시하거나 값/구간 선택을 사용하세요. 표시자를 제거한 원문 기준으로 위치를 계산합니다.

<br>

**여러 줄 로그와 반복되는 업무 필드**

```text
INFO 사번=[[EMP-123456]] 고객번호=[[CUST-987654]] 상태=SUCCESS
INFO 사번=[[EMP-654321]] 고객번호=[[CUST-123987]] 상태=SUCCESS
```

사번끼리, 고객번호끼리 같은 업무 대상 그룹으로 묶을 수 있습니다. 두 그룹을 무조건 같은 규칙으로 만들지 않습니다. 각 레코드의 대상 개수나 형태가 달라도 독립 선택할 수 있습니다.

| 선택 방법 | 언제 사용하나요? |
|---|---|
| 값 입력 | 보호할 값이 짧고 명확할 때 |
| 표시 입력 | 문장 속 여러 값·여러 줄 로그를 한꺼번에 지정할 때 |
| 발생 순번·구간 | 동일한 값 중 일부만 보호할 때 |
| 필드 | JSON 또는 업무 레코드의 특정 항목 |
| 레코드 전체 | 해당 레코드 전체가 보호 대상일 때 |

여러 줄 전문이나 스택 트레이스는 입력 형식과 레코드 경계를 확인합니다. JSON 필드 또는 고정폭 레코드 선택에서는 [입력 형식 및 레이아웃](09-inputs.md)을 참고하세요. 위치 직접 지정은 필요할 때만 사용합니다(화면 줄·열은 1부터, Java API 문자열 범위는 UTF-16 0-based 반개구간).

<br>

### 유형을 지정하고 검증하기

대상을 등록하면 번호 또는 유형 코드로 선택합니다. `Enter`/`0`은 자동 또는 요청 기본 유형입니다. `?`로 전체 유형을 확인할 수 있습니다. 예: `PHONE_MOBILE`(휴대전화), `EMAIL`(이메일), `CUSTOM:BUSINESS_REF`(사용자 정의 업무 유형). 여러 대상을 표시했다면 자동으로 시작한 후 결과 메뉴 `7`에서 대상 번호를 선택해 각 유형과 형식을 바꿉니다(0은 전체). 메뉴 `6`은 요청 기본 가림 형식입니다. 이미 개별 지정한 형식은 메뉴 7에서 수정합니다.

결과에는 요청 유형, 실제 인식 유형, 요청 형식 및 내장 유형 검증 결과를 따로 표시합니다. 전화번호를 이메일로 잘못 선택하는 등 형식형 유형 충돌은 `NEEDS_REVIEW`로 남겨 수정 후 다시 추천합니다. 문맥 의존 또는 업무 정의 유형은 단독 값 검증에 실패할 수 있으므로 직접 선택한 보호 의도와 형식 검증은 별개입니다. 자동 분류를 강제하지 않습니다. 파일 기반 한 유형 요청은 `--type PHONE_MOBILE` 또는 `--type CUSTOM:BUSINESS_REF`를 사용합니다. 여러 서로 다른 유형은 대화형 메뉴 7 또는 Java API의 `targetIntent`를 사용합니다.

<br>

### 3. 추천을 더 정확하게 만들기

값의 다른 형태가 있다면 같은 그룹에 추가합니다. 보호하지 않아야 하는 정상 데이터도 음성 샘플로 제공할 수 있습니다.

대화형 메뉴의 **대상·샘플 추가**에서 기존 샘플의 대상을 추가하거나 새 양성·음성 샘플을 입력할 수 있습니다. 그룹 번호를 지정하면 그 그룹에 추가하는 대상의 유형과 가림 방식을 따로 선택할 수 있습니다. **가림 방식 변경**은 그룹에서 별도 형식을 지정하지 않은 대상에 적용합니다.

대상 입력에서 `field ref`를 입력하면 `ref` 키의 값들을, `record 2`를 입력하면 두 번째 행 전체를 선택합니다. JSON 문자열 필드의 좌표에는 원본 이스케이프가 포함됩니다. 일반 로그는 필드명과 구분자 앞뒤에 탭이 있는 경우도 선택할 수 있습니다. 값의 경계가 모호하거나 선택한 유형이 필드 이름에서 추론되는 유형과 다르면 표시(`[[...]]`) 또는 원문 구간 방식으로 실제 보호할 전체 범위를 먼저 확정하세요.

```text
INFO 사번=EMP-345678 고객번호=CUST-456789 상태=SUCCESS
INFO 작업코드=EMP-345678 상태=SUCCESS
```

두 번째 줄의 작업코드는 사번과 모양은 같지만 보호 대상이 아닌 합성 예입니다. 이 경우 단순한 값 패턴보다 필드 이름을 포함하는 조건이 적합한지 비교할 수 있습니다. 정상 예시는 기존 필수 보호 정책을 해제하는 허용 목록이 아닙니다.

| 샘플에 나타난 특성 | 추천 후보 |
|---|---|
| 기존 유형으로 충분히 보호 | 신규 규칙 없음 |
| 유형 활성화 또는 포맷만 변경하면 됨 | 최소 유형 설정 |
| 안정적인 필드명·구분자 | 문맥·강제 규칙 |
| 일정한 접두어·숫자 길이 | 안전 정규식 |
| 업무 단어 또는 고정폭 전문 | 사전 또는 레이아웃 |

고정폭 전문은 한 입력을 레코드 한 건으로 주고 필드를 표시한 뒤 `--fixed-width BYTE` 또는 `--fixed-width CODE_POINT`를 지정합니다. 바이트 전문은 `--charset MS949`처럼 원본 문자셋을 함께 지정할 수 있습니다. 필드 위치와 폭, 공개된 레코드 접두어가 일치할 때 레이아웃 후보를 검증합니다.

`TRX|AA|[[123456]]|OK`와 `TRX|BB|[[654321]]|OK`처럼 구분자로 나뉜 전문은 샘플 파일에 한 줄씩 적고 `rule suggest -f sample.txt --marked --explain`으로 확인합니다. `TRX`, `TX`, `REC` 레코드에서 앞 필드의 길이와 구분자가 일치하면 해당 위치의 필드만 보호하는 후보를 제시합니다. 이 예의 규칙을 적용하면 `TRX|CC|135792|OK`가 `TRX|CC|******|OK`가 됩니다. 번호만 바꾼 새 샘플과 앞 필드의 길이나 레코드 식별자가 다른 정상 샘플을 각각 시험하세요.

추천은 샘플의 근거를 바탕으로 결정합니다. 하나의 샘플로 시작할 수 있지만, 모든 실제 입력을 대표하는 것은 아닙니다. 근거가 부족하면 다른 샘플이나 조건을 요청할 수 있습니다.

<br>

### 4. 추천 결과 확인하기

아래는 모든 선택 구간이 충분히 보호되는 경우의 **합성 설명 예시**입니다. 화면의 실제 형식보다 상태와 보호 결과를 먼저 확인하세요.

| 확인 항목 | 확인할 내용 |
|---|---|
| 현재 정책 | 이미 충분히 보호되는 대상과 추가 변경이 필요한 대상 |
| 권장 설정 | 대상별 추천 방식, 이유, 적용 범위 |
| 미리보기 | 원하는 부분이 모두 가려지고 상태값 등 정상 데이터가 유지되는지 |
| 검증 결과 | 선택 대상 누락, 추가 보호, 기존 정책 충돌, 한도 초과 여부 |
| 다음 행동 | 추천 사용, 다른 추천, 샘플 추가, 저장, 취소 |

예를 들어 전체 가림을 선택한 경우 목표 결과는 다음과 같습니다.

```text
INFO 사번=********** 고객번호=*********** 상태=SUCCESS
INFO 사번=********** 고객번호=*********** 상태=SUCCESS
```

기본 선택은 지정 범위 전체 가림입니다. 형식 선택에서는 정규식이나 YAML을 직접 작성하지 않고 원하는 결과를 고릅니다. 공통 형식을 먼저 선택하고 다른 형식이 필요한 대상만 변경합니다.

| 원하는 보호 (합성 값 `ABC123456`) | 형식 | 목표 결과 |
|---|---|---|
| 전체 가림 | `ALL;SEPARATORS:MASK` | `*********` |
| 앞 3자리 유지 | `KEEP_FIRST:3` | `ABC******` |
| 뒤 4자리 유지 | `KEEP_LAST:4` | `*****3456` |
| 앞 2·뒤 2자리 유지 | `KEEP:2,2` | `AB*****56` |
| `#`으로 전체 가림 | `ALL;CHAR:#;SEPARATORS:MASK` | `#########` |

구분자 유지·특정 구간 및 기타 형식은 [마스킹 형식](06-protection.md)을 참고하세요. 필수 보호 수준은 완화할 수 없습니다. 선택한 실제 개인정보가 일부 노출되는 형식도 추천 화면에는 원문을 표시하지 않고 합성 예시·좌표로 확인합니다. 미보호 값은 추천 화면에서 다시 원문으로 표시하지 않습니다. 미리보기의 안전한 표시와 실제 후보의 보호 수준은 구별하여 확인합니다.

| 결과의 의미 | 사용자가 할 일 |
|---|---|
| 이미 보호됨 | 현재 설정 유지, 불필요한 규칙 추가 안 함 |
| 샘플 검증 통과 | 적용 범위와 정상 데이터 영향 확인 후 사용 |
| 추가 확인 필요 | 다른 샘플·정상 예시·보호 범위를 보완 |
| 추천 불가 또는 불완전 | 설정 적용하지 말고 실패 사유 해결 |

샘플 검증 통과는 운영 전체의 탐지 정확도를 보장하지 않습니다.

추천 결과에서 샘플별 대상 번호·UTF-16 시작/종료 위치와 보호 검증 결과를 확인합니다. `TRUNCATED` 표시가 있으면 상세 항목이 제한된 것입니다. 추가 샘플이 표시 입력이라면 그 샘플에서도 표시자 사용 의사를 확인하고, 잘못된 표시자는 수정한 뒤 진행합니다. 저장 없이 취소할 수 있습니다. 구조화 입력은 `--input-format`을 사용하거나 기본 AUTO를 유지합니다.

<br>

**실제 대화형 가림 메뉴 사용법**

결과 화면에서 `6`(가림 방식 변경)을 선택합니다. 다음 표의 번호로 기본 작업을 수행할 수 있습니다.

| 번호 | 기능 | 다음 입력 |
|---:|---|---|
| 1 | 전체 가림 | 없음 |
| 2 | 유형 기본 형식 | 없음 |
| 3 | 앞부분 보존 | 길이 1~32, 기본 4 → 가림 문자 |
| 4 | 뒷부분 보존 | 길이 1~32, 기본 4 → 가림 문자 |
| 5 | 앞뒤 보존 | 양쪽 동일 길이 1~32 → 가림 문자 |
| 6 | 상세 형식 | 예: `KEEP:2,3;CHAR:#` |
| 0 또는 Enter | 현재 가림 방식 유지 | 결과 화면으로 돌아감 |

가림 문자 선택은 `*`, `#`, `x`, `X` 중 하나를 사용하고 Enter는 기본 `*`입니다. 서로 다른 앞·뒤 보존 길이는 상세 형식을 사용합니다. 잘못된 메뉴 번호·길이·형식은 다시 입력할 수 있습니다. 결과 화면에서 `2`는 다른 추천, `3`은 대상·샘플 추가, `4`는 저장, `5`는 취소입니다. 저장 경로 오류가 발생하면 현재 샘플과 추천 후보를 유지한 채 새 경로를 요청합니다. 기존 파일 덮어쓰기를 거절해도 새 이름을 입력할 수 있습니다. `:back`은 추천 메뉴로 돌아가며, 입력 종료(EOF) 또는 Ctrl+C는 취소합니다. 입력 파일·기준 설정·운영 홈·키·실행 JAR 보호는 우회하지 않습니다.

<br>

### 5. 추천한 설정 적용 또는 저장하기

```mermaid
flowchart TD
    A[보호할 대상 선택] --> B[현재 정책과 추천 비교]
    B --> C{샘플 검증 결과 확인}
    C -->|추가 확인 필요| A
    C -->|검증 통과| D{사용 목적}
    D -->|운영 설정| E[변경 범위 확인 및 관리자 인증]
    D -->|독립 Java API| F[최소 YAML 저장]
    E --> G[적용 및 revision 확인]
    F --> H[새 API 인스턴스 생성]
    G --> I[새 샘플로 보호 확인]
    H --> I
```

**CLI 및 연결된 자동 로그 보호**

추천 화면에서 추천 사용을 선택합니다. 적용할 운영 홈, 추가되거나 변경되는 항목, 기존 규칙 보존 여부를 확인하고 관리자 인증 후 적용합니다. 추천 이후 운영 설정이 변경되면 최신 설정으로 다시 검증합니다. 적용이 실패하면 기존 정상 설정을 유지합니다.

독립 기준에서 **추천 사용**을 선택하면 YAML 저장으로 이어집니다. 다른 운영 환경에 가져오는 후보는 그 환경의 설정과 샘플로 다시 검증합니다. 규칙 ID 충돌이나 기준 revision 변경이 있으면 다시 추천합니다. 저장된 YAML을 운영 환경에 적용할 때에도 변경 비교와 인증을 거칩니다. 아래는 `recommended.yml`로 저장한 경우입니다. 다른 이름으로 저장했다면 모든 명령의 `-f` 뒤에 실제 저장 파일을 지정합니다. 공백이 있는 경로는 따옴표로 감쌉니다. 운영 설정을 비교하거나 적용할 때는 추천 시 사용한 것과 같은 운영 홈을 지정하세요. `--apply`를 이용해 다시 추천하며 적용하려면 `-o` 및 `--force`를 함께 사용하지 않습니다. 독립 API 안내의 `Paths.get("recommended.yml")`에는 실제 저장 경로가 Java 문자열 리터럴로 표시됩니다. 상대 경로는 Java 실행 작업 폴더 기준입니다.

```bash
# 저장한 변경안 검증
java -jar java-privacy-kit-0.1.0.jar config validate -f recommended.yml
# 현재 정책에서 달라지는 항목 확인
java -jar java-privacy-kit-0.1.0.jar config diff -f recommended.yml
# 의도한 변경만 있으면 관리자 인증 후 적용
java -jar java-privacy-kit-0.1.0.jar config apply -f recommended.yml
```

운영 홈이 명시적으로 연결되지 않은 Java Agent는 이 운영 설정을 자동으로 읽지 않습니다. [운영 설정 적용 확인](11-operations.md#was-운영-정책-반영-확인)을 참고하세요.

<br>

**독립 Java API**

추천 YAML을 저장하고 `PrivacyKit.fromYaml(...)`로 읽습니다. 기존 개발자 YAML이 있다면 기존 파일 뒤에 추가하며, 유효 설정의 병합 결과를 확인합니다. CLI에 등록하거나 관리자 비밀번호를 입력할 필요가 없습니다. [Java API 적용 예제](03-java-api.md#추천-설정을-java-api에서-사용하기).

<br>

### 6. 추천에 사용하지 않은 새 샘플로 확인하기

[추천 입력 예제](../examples/advisor-sample.txt)와 별도로 [새 검증 예제](../examples/advisor-verify.txt)를 준비했습니다. 실제 보호할 파일에는 선택 표시자 `[[ ]]`를 넣지 않습니다.

```bash
# 기존 운영 규칙과 추천 설정이 적용된 환경에서 검증
java -jar java-privacy-kit-0.1.0.jar protect -f advisor-verify.txt -o protected.txt
java -jar java-privacy-kit-0.1.0.jar verify -f protected.txt
```

사번·고객번호가 요구한 수준으로 보호되는지, 정상 상태와 작업코드는 추가 보호되지 않는지 확인하세요. 기존 정책에서 보호하는 정상 예시가 있다면 그 보호도 유지되어야 합니다. 출력 상태와 잔존 탐지, 경고까지 확인합니다. 실제 로그 보호에 사용하려면 대상 애플리케이션의 적용 revision과 실제 출력 경로도 확인합니다.

<br>

### 7. 적용한 추천 설정을 관리하기

추천 전용 관리 저장소를 사용하지 않습니다. 추천이 만든 변경안에 따라 기존 유형별 마스킹 설정 또는 사용자 규칙을 관리합니다. 추천 결과에 표시된 실제 규칙 ID와 변경 항목을 기준으로 선택합니다.

| 추천 결과 | 조회·변경 방법 |
|---|---|
| 유형별 포맷 변경 | `format effective -t 유형` / `format set -t 유형 --format 형식` |
| 강제 규칙 추가 | `rule configured` / `rule disable ID` / `rule enable ID` |
| 자동 패턴 추가 | `rule configured --kind automatic` / `rule disable ID --kind automatic` |
| 저장한 YAML | 실제 저장한 파일로 `config diff -f 파일` / `config apply -f 파일` |
| 변경 취소·복구 | 기존 백업과 변경 전후 비교 후 `config restore revision` |

자동 생성된 규칙의 ID, 적용 대상, 조건·형식 및 설정 기준을 먼저 확인합니다. `rule list`와 `rule info`의 내장 규칙 조회는 등록된 사용자 규칙의 조회와 다릅니다. 등록 규칙의 상세 설정은 인증된 `config effective`에서 확인하고 민감한 사용자 설정을 공유하지 않습니다. 규칙 시험은 실제 테스트 케이스가 실행되었는지 확인합니다. 케이스가 없으면 새 합성 샘플로 보호를 검증합니다.

여러 추천 중 다른 후보를 선택한 경우 선택 번호와 저장된 YAML의 내용이 같은지 확인합니다. 적용 단계에서는 기준 설정, 추천 후보, 저장 파일명과 실제 운영 revision을 각각 확인합니다. 저장 파일 이름을 변경했다면 이후 적용과 Java API에서도 그 실제 파일을 사용합니다. 저장 성공만으로 운영 적용을 완료한 것으로 판단하지 않습니다.

<br>

## 복사하여 실행하는 독립 추천 실습

운영 설정 초기화나 정규식 작성 없이, 합성 파일로 **추천 → 저장 → CLI 시뮬레이션 → 독립 API 적용 → 새 입력 검증**을 수행합니다. [코딩 전 CLI 검증 전체 흐름](04-simulator.md#개발-전에-cli로-검증하고-설정을-확정하기)을 참고하세요. JAR와 다음 파일들을 비어 있는 작업 폴더에 복사합니다.

- [advisor-sample.txt](../examples/advisor-sample.txt): 표시된 사번·고객번호 예시.
- [AdvisorApplyExample.java](../examples/AdvisorApplyExample.java): 저장 YAML을 사용하는 Java 프로그램.

```bash
# 독립 기본값을 이용해 읽기 전용 추천 (명시적으로 독립 API 범위 선택)
java -jar java-privacy-kit-0.1.0.jar rule suggest --api -f advisor-sample.txt --marked -j
# 샘플 검증 결과 및 보호 범위를 확인한 다음 YAML 저장
java -jar java-privacy-kit-0.1.0.jar rule suggest --api -f advisor-sample.txt --marked -o recommended.yml
# 기존 설정을 변경하지 않고 독립 API를 컴파일
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar AdvisorApplyExample.java
```

```powershell
# Windows PowerShell 실행
java -cp 'java-privacy-kit-0.1.0.jar;.' AdvisorApplyExample
```

```bash
# Linux/macOS 실행
java -cp 'java-privacy-kit-0.1.0.jar:.' AdvisorApplyExample
```

기본 전체 가림 후보를 선택했을 때 예상 결과는 `사번=********** 고객번호=*********** 상태=SUCCESS`입니다. 저장 파일이 없거나 후보가 `NEEDS_REVIEW`이면 적용하지 말고 샘플을 보완합니다. `recommended.yml`의 다른 내용이나 보호 형식을 선택한 경우 예제의 합성 기대 결과도 해당 요구에 맞게 검증해야 합니다. 운영에 적용하는 경우에는 초기화된 실제 홈을 명시한 상태에서 [추천 적용 단계](#5-추천한-설정-적용-또는-저장하기)를 따릅니다.

<br>

### 파일 기반 반복 실행

샘플 파일을 준비한 경우 다음 명령으로 표시된 대상을 추천에 사용합니다.

```bash
# 표시된 대상으로 추천 결과 확인(읽기 전용)
java -jar java-privacy-kit-0.1.0.jar rule suggest -f advisor-sample.txt --marked
# 정상 예시를 함께 주어 정상 데이터가 바뀌는 후보를 걸러 냄
java -jar java-privacy-kit-0.1.0.jar rule suggest -f advisor-sample.txt --marked --negative-file normal.txt
# 검증을 통과한 추천을 YAML로 저장(운영 설정은 바뀌지 않음)
java -jar java-privacy-kit-0.1.0.jar rule suggest -f advisor-sample.txt --marked -o recommended.yml
# 초기화된 운영 홈에 바로 적용(관리자 인증·확인 후 같은 샘플로 재검증)
java -jar java-privacy-kit-0.1.0.jar rule suggest -f advisor-sample.txt --marked --apply
```

`normal.txt`는 보호하면 안 되는 정상 로그만 담은 합성 파일입니다(예: `INFO 작업코드=EMP-345678 상태=SUCCESS`). 먼저 별도 텍스트 파일로 저장하세요. 같은 형식의 업무 코드가 이미 기존 정책에서 보호되고 있다면 그 정책은 해제하지 않습니다.

```bash
# 뒤 4자리만 유지하는 요청으로 비교(필수 최소 보호 수준을 준수)
java -jar java-privacy-kit-0.1.0.jar rule suggest -f advisor-sample.txt --marked --format KEEP_LAST:4 -e
# 모든 후보 및 상태를 JSON으로 확인
java -jar java-privacy-kit-0.1.0.jar rule suggest -f advisor-sample.txt --marked --negative-file normal.txt -j
```

추천의 `--format`은 실제 적용할 보호 형식이고 미리보기의 비노출 정책과는 다릅니다. 출력 YAML은 입력 샘플·음성 예시·기준 설정과 다른 새 경로로 저장합니다. `--force`도 원본·운영 설정·실행 JAR의 덮어쓰기를 허용하지 않습니다. 표시자 대신 값 목록 파일(`--target-file`, 한 줄에 한 값)이나 표시 없는 원문의 위치(`--select 1:9-1:18`, 양 끝 포함)로 대상을 지정할 수도 있습니다. 처음에는 하나의 지정 방법으로 시작하면 간단합니다. 모든 추천은 `-e`로, JSON 결과는 `-j`로 확인합니다.

| 결과의 화면 표시 | 의미 |
|---|---|
| `평가 기준` | 독립 기본값(`api-default`) 또는 운영 설정 revision |
| `검증: 대상 n/n 보호` | 후보를 적용했을 때 요청 수준으로 가려지는 대상 수 |
| `대상 밖 추가 보호`·`정상 샘플 변경` | 0이 아니면 다른 데이터도 가려지므로 확인 필요 |
| `최소 설정` | 현재 설정에 병합되는 변경만 담은 YAML |

세부 옵션은 `rule suggest --help` 및 [CLI 참조](../reference/cli-reference.md#rule-suggest)를 확인합니다. 입력과 추천 실행은 읽기 전용이며 설정 적용은 `--apply` 또는 화면의 추천 사용으로만 합니다.

실제 업무값을 규칙 ID, 정규식, YAML 사전 또는 추천 결과에 그대로 넣지 않습니다. 추천 기능 자체는 외부 서비스에 데이터를 보내지 않습니다. 사용자가 준비한 원본 파일의 접근 권한, 터미널 기록과 결과 파일 관리는 사용자 환경에서 확인해야 합니다.

[추천 결과를 이해하기 어려울 때](12-troubleshooting.md#규칙-추천-결과가-원하는-대로-나오지-않을-때)

<br>

## 강제 규칙

강제 규칙의 `group`은 운영 분류용 그룹이며 정규식 캡처 그룹 지정과 다릅니다. 정규식 강제 규칙의 보호 캡처는 `targetGroup`을 사용합니다. `rule disable group <ID>` / `rule enable group <ID>`로 등록된 강제 규칙 그룹의 활성 상태를 관리합니다. 관리자 인증이 필요한 운영 변경이며, 필수 보호 정책을 우회하는 기능은 아닙니다. `rule configured`에서 실제 그룹 및 `groupDisabled`(해당하는 경우)를 확인합니다. 동일 그룹명이 다른 종류의 정규식 캡처를 비활성화하지 않습니다.

관리형 CLI와 Agent(선택·필수 모드, `home=`·`config=`)는 `detection.automatic: false`에서도 내장 필수 보호층을 유지합니다. 사용자 자동 패턴·사전·문맥·필드 키의 비필수 자동 후보는 생성하지 않고, 활성 강제 규칙과 명시 레이아웃은 별도 계약에 따라 처리합니다. 독립 Java API와 독립 CLI(`--api`, `--config`)의 자동 OFF는 자동 후보를 생략합니다. 필수 유형도 자동 발견되지 않을 수 있으므로 원문이 남을 수 있습니다. 동일 설정의 결과를 비교할 때 실행 범위와 유효 정책을 먼저 맞추세요. `detection.forced: false` 또는 전체 탐지 OFF이면 강제 규칙도 비활성화됩니다. ID는 대문자 영문으로 시작하고 대문자·숫자·밑줄을 사용합니다.

```java
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.policy.ProtectionAction;
// id= 뒤의 숫자 4자리를 강제로 보호
ForcedRule rule = ForcedRule.builder("DEMO")
    .type(PrivacyType.of("DEMO_ID")) // 사용자 유형
    .anchor("id=")                 // 시작 문자열
    .target(4, ForcedRule.CharClass.DIGIT) // 대상 길이와 문자 종류
    .action(ProtectionAction.MASK) // 보호 동작
    .format("ALL")                 // 전체 가림
    .build();
try (PrivacyKit kit = PrivacyKit.builder().automaticDetection(false).rule(rule).build()) {
    System.out.println(kit.mask("id=1234")); // id=****
}
```

```bash
# 내장 및 등록 규칙 조회
java -jar java-privacy-kit-0.1.0.jar rule list
# 규칙 등록 옵션 확인
java -jar java-privacy-kit-0.1.0.jar rule add --help
# 검증기 목록
java -jar java-privacy-kit-0.1.0.jar rule validators
```

정규식은 안전 엔진의 지원 문법을 사용합니다. 패턴 역참조·무제한 lookaround를 Java Pattern과 동일하게 지원한다고 가정하지 않습니다. YAML 작은따옴표는 역슬래시 보존에 유용합니다.

<br>

## 실무 예제 — 사번을 무조건 보호하기

회사 사번의 형식을 알고 있다면 내장 이름·전화번호 탐지기를 수정할 필요가 없습니다. 다음 최소 설정을 `rule.yml`로 저장합니다.

```yaml
rules:
  - id: DEMO_EMPLOYEE        # 규칙 고유 ID
    type: EMPLOYEE_ID        # 사번 유형
    pattern: 'EMP-[0-9]{6}'  # EMP- 뒤에 숫자 여섯 자리
    action: MASK            # 마스킹 처리
    format: ALL             # 전체 가림
```

**Linux 합성 입력 준비**

```bash
# 정상 업무 데이터와 예제 사번을 함께 저장
printf '%s' 'task=DEMO employee=EMP-123456' > employee.txt
```

**Windows PowerShell 합성 입력 준비**

```powershell
[IO.File]::WriteAllText("$PWD\employee.txt", 'task=DEMO employee=EMP-123456', [Text.UTF8Encoding]::new($false))
```

```bash
# 강제 규칙 등록 (기존 운영 설정 유지, 관리자 인증)
java -jar java-privacy-kit-0.1.0.jar rule add --kind forced -f rule.yml
# 등록된 규칙 확인
java -jar java-privacy-kit-0.1.0.jar rule configured
# 합성 입력 보호
java -jar java-privacy-kit-0.1.0.jar protect -f employee.txt
```

**예상 결과:** `task=DEMO employee=***-******`. 업무명은 그대로 두고 사번만 보호합니다. 규칙을 끄거나 삭제할 때는 `rule disable DEMO_EMPLOYEE` 또는 `rule remove DEMO_EMPLOYEE`를 사용합니다. 먼저 비활성화하여 영향 범위를 확인할 수 있습니다.

독립 API에서 사용하려면 같은 `rule.yml`을 `PrivacyKit.fromYaml(Paths.get("rule.yml"))`으로 읽습니다. CLI에 등록할 필요가 없습니다.

<br>

## 비정형 로그 — 위치와 길이가 바뀌는 값을 보호하기

로그 시각, 로그 레벨, 스레드명, 요청 ID, 앞 필드 길이가 달라도 보호 대상이 동일한 문맥에 있으면 절대 위치를 지정할 필요가 없습니다. 샘플을 선택하는 위치와 실제 운영에서 사용하는 탐지 규칙은 서로 다릅니다. 고정폭은 고정폭 전문에만 사용하세요.

| 상황 | 선택할 규칙 | 보호 대상 결정 방식 |
|---|---|---|
| 로그 앞부분 길이·필드 순서가 달라짐 | 필드명 또는 시작 문자열 | 각 발생 위치에서 새로 검색 |
| `ref=`, `ref :` 뒤의 코드 길이가 다름 | 조건과 가변 길이 캡처 그룹 | 필드명·구분자는 보존하고 캡처만 가림 |
| `ID<값>`처럼 시작/끝 표시가 있음 | 구분자 + 캡처 그룹 | 두 구분자 사이의 값만 가림 |
| `TRX|가변필드|보호필드|상태` | 레코드 식별자 + 구분자 | 바이트 위치가 아니라 필드 순서로 찾음 |
| 식별자도 규칙도 없는 자연어 | 내장 탐지 + 문맥/샘플 | 자동 추론은 확정적 보호가 아님 |

### 1. 추천부터 시작하기

`rule suggest`에서 아래처럼 서로 다른 길이·위치의 값을 같은 그룹으로 지정합니다. 보호하지 않을 유사 필드도 음성 샘플로 추가합니다.

```text
INFO ref=[[QX-12]] status=OK
DEBUG worker=LONG ref = [[QX-123456]] status=OK
```

음성 샘플: `INFO otherref=QX-1234 status=OK`. 추가 검증 샘플: `TRACE request=LONGER ref=QX-1234 status=OK`. 알려진 일반 필드명은 공백·탭을 고려한 값 캡처를 추천할 수 있습니다. 관찰한 길이 범위를 넘는 값, 구분자 종류 변경, 대소문자 변경, 사용자 고유 필드명, 앞 필드 길이가 달라지는 구분자 전문은 자동 추천 결과가 포괄하지 않을 수 있습니다. 샘플에 없던 범위를 추측해 무조건 확대하지 않습니다. 서로 다른 길이를 추가하고 실제 신규 샘플로 확인하세요. 임의의 업무 식별자를 민감값일 가능성도 검토하지 않고 추천 YAML의 리터럴로 복제하지 않습니다.

### 2. 보호 범위를 확실히 알고 있을 때 직접 설정하기

[가변 로그 규칙 YAML](../examples/variable-log-rule.yml), [합성 입력](../examples/variable-log-input.txt), [예상 결과](../examples/variable-log-expected.txt)를 JAR와 같은 실습 폴더에 저장하세요. 세 규칙은 기존 내장 탐지를 비활성화하지 않습니다. `targetGroup: '1'`은 괄호 내부만 보호하고 나머지 문자는 탐지 조건으로 사용합니다. `match: all`은 반복 발생을 보호합니다. 길이 2~12, 3~24, 앞 필드 1~64는 이 합성 업무의 예시 계약이지 모든 로그의 공통 한도가 아닙니다. 실제 업무에서 허용되는 범위만 등록하세요. `caseInsensitive: true`는 대소문자를 무시합니다. 필드명 경계는 `otherref=` 같은 유사 키의 오탐을 방지합니다. 값에 공백·따옴표·다른 문자 종류가 허용되면 패턴 및 경계를 별도로 검증해야 합니다.

```text
INFO ref=QX-1234 status=OK                 → INFO ref=******* status=OK
DEBUG worker=LONG ref : QX-12 status=OK    → DEBUG worker=LONG ref : ***** status=OK
INFO otherref=QX-1234 status=OK            → 변경 없음
DEBUG worker=LONGER ID<AB12CD34> status=OK → DEBUG worker=LONGER ID<********> status=OK
TRX|LONGER|246810|OK                       → TRX|LONGER|******|OK
```

### 3. CLI 운영 설정에 등록하고 실제 파일 검증하기

비어 있는 실습 폴더에서 다음 순서로 실행합니다. 처음에는 별도 홈으로 검증하세요. 초기화·변경 비교·등록·설정 조회 시 화면에 요청되는 관리자 인증 및 확인을 수행합니다. 콘솔이 없는 자동화 환경은 기존 `--new-pass-file`·`--admin-pass-file` 등 권한 제한 비밀 파일 옵션을 사용합니다. 입력·규칙·출력 파일은 서로 다른 경로여야 합니다.

```bash
java -jar java-privacy-kit-0.1.0.jar --home ./demo-log-home init
java -jar java-privacy-kit-0.1.0.jar --home ./demo-log-home config diff -f variable-log-rule.yml
java -jar java-privacy-kit-0.1.0.jar --home ./demo-log-home rule add --kind forced -f variable-log-rule.yml
java -jar java-privacy-kit-0.1.0.jar --home ./demo-log-home rule configured
java -jar java-privacy-kit-0.1.0.jar --home ./demo-log-home protect -f variable-log-input.txt --input-format TEXT -o variable-log-protected.txt -n -j
java -jar java-privacy-kit-0.1.0.jar --home ./demo-log-home protect -f variable-log-input.txt --input-format TEXT -o variable-log-protected.txt -j
java -jar java-privacy-kit-0.1.0.jar --home ./demo-log-home verify -f variable-log-protected.txt
```

출력은 예상 파일과 직접 비교합니다. `verify`에서 잔존 탐지가 없더라도 미등록 형식까지 보호했음을 의미하지 않습니다. 범위 밖 값, 유사한 정상 키, 중복 발생, 다른 레코드, 한글·영문 로그, 긴 접두부를 각각 검증합니다. 운영 홈에 연결된 Agent만 등록 설정을 공유합니다. Agent의 실제 적용 revision과 콘솔/파일/접근 로그를 확인하세요. 독립 API는 운영 홈 등록 대신 `PrivacyKit.fromYaml(...)`을 사용합니다.

### 4. 독립 Java API에서 확인하기

[VariableLogRuleExample.java](../examples/VariableLogRuleExample.java)를 세 실습 파일과 같은 폴더에 둡니다.

```bash
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar VariableLogRuleExample.java
java -cp java-privacy-kit-0.1.0.jar:. VariableLogRuleExample
```

Windows PowerShell에서는 실행 명령의 classpath를 `-cp 'java-privacy-kit-0.1.0.jar;.'`로 지정합니다. 기대 출력은 `variable-log: OK`입니다. 새로운 업무 값으로 범위를 확장하기 전에는 복제한 설정에서 먼저 시험하세요.

<br>

## 사용자 정규식 YAML 예제

다음 내용을 `override.yml`에 저장합니다. `DEMO_MEMBER`는 예제용 사용자 유형이며 실제 회원번호를 사용하지 않습니다.

```yaml
patterns:
  - id: DEMO_MEMBER_RULE # 고유 규칙 ID
    type: DEMO_MEMBER # 사용자 정의 유형
    pattern: 'M-\d{8}' # M- 뒤 숫자 8자리
```

```java
import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.DetectionPattern;

public class RuleExample {
    public static void main(String[] args) throws Exception {
        DetectionPattern pattern = DetectionPattern.builder("DEMO_MEMBER_RULE")
            .type(PrivacyType.of("DEMO_MEMBER")) // 사용자 정의 유형
            .pattern("M-\\d{8}") // Java 문자열에서는 역슬래시 이스케이프
            .build();
        try (PrivacyKit kit = PrivacyKit.builder().pattern(pattern).build()) {
            System.out.println(kit.detect("M-12345678").countsByType());
        }
    }
}
```

```bash
# 컴파일
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar RuleExample.java
# Linux/macOS 실행
java -cp 'java-privacy-kit-0.1.0.jar:.' RuleExample
```

```powershell
# Windows 실행
java -cp 'java-privacy-kit-0.1.0.jar;.' RuleExample
```

<br>

### 규칙 변경 절차

| 단계 | CLI 명령 |
|---|---|
| 내장 규칙 검색 | `rule search PHONE` |
| 합성 규칙 시험 | `rule test` (관리자 인증) |
| 내장 규칙 설정 초기화 | `rule reset` (관리자 인증) |
| 등록된 규칙 확인 | `rule configured` |
| 정규식 검사 | `rule check --pattern-file regex.txt -f input.txt` |
| YAML 규칙 등록 | `rule add -f rule.yml` |
| 규칙 비활성화 | `rule disable DEMO_MEMBER_RULE` |
| 규칙 재활성화 | `rule enable DEMO_MEMBER_RULE` |
| 규칙 삭제 | `rule remove DEMO_MEMBER_RULE` |

운영 규칙 변경에는 관리자 인증이 필요합니다. 실제 적용 여부는 동일한 합성 입력을 변경 전후로 검사하여 확인합니다.

**실행 결과:** 사용자 패턴 예제의 탐지 집계는 `{DEMO_MEMBER=1}`입니다.

<br>

## 내장 규칙과 사용자 규칙의 구분

내장 검증기는 코드로 제공하고, 설정에서는 안정 ID를 통해 패턴 및 활성 상태를 관리합니다. 위치 규칙은 자동 탐지 신뢰도와 별도로 적용됩니다. 시작·종료 앵커 탐색과 위치 이동도 공통 작업량 예산을 소비합니다. 반복 앵커와 불일치 종료 조건에서 예산을 초과하면 불완전 상태로 처리되므로 `PARTIAL`과 경고를 확인하고 정책에 맞는 안전 대체 결과만 사용하세요. 규칙 추가·수정 후에는 합성 양성/음성 데이터, 중첩 조건, 경계 및 기존 규칙을 함께 확인합니다.

동일 구간에 여러 규칙이 적용될 수 있습니다. 먼저 일치한 규칙만 실행된다고 가정하지 말고, 강제 규칙·필수 정책·겹치는 보호 범위를 함께 검증합니다. 중복 규칙은 실제 업무에 필요한지 점검하고 시뮬레이터로 변경 전후 결과를 비교합니다.

| 정규식 요소 | 사용 원칙 |
|---|---|
| 문자 클래스·선택·그룹·반복 | 안전 엔진 지원 구문 범위 내 사용 |
| 이름 그룹·플래그·bounded lookaround | 지원 제한과 작업량 한도 확인 |
| 패턴 역참조·atomic·possessive | Java Pattern 전체 호환으로 가정하지 않음 |
| 치환 참조 | 패턴 내부 역참조와 구분 |

`rule check`는 실제 등록 전에 사용합니다. 등록은 관리자 인증 뒤 운영 revision을 변경하며, 독립 API는 YAML 또는 Builder 인스턴스에서만 적용합니다. [강제 규칙 실행 예제](../examples/ForcedExample.java)

<br>

### 규칙 충돌과 변경 이력 확인

운영 설정을 변경하기 전 `config diff -f candidate.yml -j`로 변경 경로와 규칙 경고를 확인하세요. `CONFIRMED`는 동일 탐색 조건, `SAMPLE_OVERLAP`은 합성 표본에서 보호 구간이 겹친 경우, `POTENTIAL`은 추가 확인이 필요한 경우입니다. 전체 정규식 교집합 판정은 아니며 경고가 제한되면 `truncated`가 표시됩니다.

`rule configured <ID> -j`에서 최초 작성·최종 변경 revision, 마지막 변경 출처 및 제외 조건 요약을 조회합니다. 관리 이력이 없는 기존 규칙의 작성 revision은 추정하지 않으며 민감한 리터럴은 숨깁니다. `rule disable group SALES`처럼 등록된 강제 규칙 운영 그룹을 제어할 수 있습니다. `patterns[].group`의 정규식 캡처 지정과 혼동하지 마세요.

<br>

### 내장 규칙·사전의 출처, 라이선스와 갱신

내장 규칙과 사전은 모두 JAR 안에 들어 있으며 실행 중 외부에서 내려받지 않습니다. 외부 개인정보 데이터셋, 제3자 사전, 외부 라이브러리를 포함하지 않습니다.

| 구성 | 출처 | 라이선스 | 갱신 방식 |
|---|---|---|---|
| 유형 카탈로그(유형·그룹·법적 분류·기본 활성·필수 보호층) | JPK가 직접 작성한 정의 | 제품과 같은 Apache License 2.0 | 제품 릴리스 |
| 법령 근거 목록 | 공개 법령의 이름·조문, 공식 출처 URL, 대조일, 시행일만 기록(법령 본문은 싣지 않음) | Apache License 2.0 | 제품 릴리스. 대조 상태는 `type info`의 근거 항목으로 확인 |
| 내장 탐지 규칙·검증기 | JPK가 직접 작성한 코드. 공개 표준과 공개 형식 규칙(예: 카드 번호 Luhn 검사)을 구현 | Apache License 2.0 | 제품 릴리스 |
| 서비스 토큰 접두어 형식 | 각 서비스 제공자의 공개 문서에 있는 접두어·길이·문자 규칙. 제공자 코드나 데이터는 포함하지 않음 | Apache License 2.0 | 제공자가 형식을 바꾸면 새 제품 릴리스로 반영 |
| 내장 문맥 키워드·필드 이름 사전 | JPK가 직접 작성한 한국어·영어 키워드 목록 | Apache License 2.0 | 제품 릴리스 |
| 사용자 사전·규칙·레이아웃 | 사용자가 작성한 YAML | 사용자 소유 | 사용자가 YAML 또는 CLI로 관리. 제품 업그레이드로 덮어쓰지 않음 |

사용 중인 내장 데이터 버전은 `java -jar java-privacy-kit-0.1.0.jar version`의 카탈로그 버전이나 Java API의 `Jpk.version().catalog()`로 확인합니다. 업그레이드할 때는 [JAR 업그레이드 전후 확인](11-operations.md#jar-업그레이드-전후-확인) 절차로 합성 데이터의 탐지·보호 결과를 비교합니다.

<br>

## 업무 사전으로 문맥 탐지 보완

사전은 회사마다 다른 업무 식별자나 문맥 키워드를 등록하는 기능입니다. 단독 문자열 일치만으로 모든 데이터를 보호하지 않습니다. 특정 값의 형식 검증이 필요한 유형은 내장 검증도 통과해야 합니다. 문맥(`CONTEXT`) 값과 같은 이름의 필드(`업무표식=값`)도 같으며, 카드·사업자·법인·IBAN·IP·MAC처럼 검증이 확정적인 유형은 체크섬·범위 검증에 실패한 값을 그 유형으로 탐지하지 않습니다. 내장 필드 키(`cardNumber`, `businessNo` 등)처럼 역할이 명시된 값은 검증에 실패해도 보수적으로 보호합니다.

| 속성 | 의미 |
|---|---|
| `purpose: CANDIDATE` | 탐지 후보 |
| `purpose: CONTEXT` | 주변 문맥 근거 |
| `matchMode: BOUNDARY` | 토큰 경계 일치(기본) |
| `matchMode: EXACT` | 전체 입력 일치 |
| `caseSensitive` | 대소문자 구분(기본 false) |

[dictionary.yml 다운로드](../examples/dictionary.yml) — 합성 후보 `Demo-Code`와 문맥 `업무표식`을 함께 등록합니다.

```bash
# 운영 설정 후보 검사 (관리자 인증)
java -jar java-privacy-kit-0.1.0.jar dictionary validate -f dictionary.yml
# 관리자 인증 및 확인 후 영구 등록
java -jar java-privacy-kit-0.1.0.jar dictionary add -f dictionary.yml
# 등록 상태와 항목 수 조회
java -jar java-privacy-kit-0.1.0.jar dictionary list
# 사전 설정을 별도 YAML로 내보내기
java -jar java-privacy-kit-0.1.0.jar dictionary export -o dictionary-backup.yml
```

업무 값을 무조건 보호해야 하는 경우에는 사전 대신 강제 규칙을 사용합니다. 내보낸 파일에 업무 용어가 포함될 수 있으므로 접근 권한을 제한합니다. `dictionary reset`은 운영 사전 초기화 명령이므로 적용 범위를 확인한 후 사용합니다.

[Java API 통합 예제](../examples/BusinessSettingsExample.java) · [설정 키 참조](../reference/configuration.md)

<br>

[이전: 마스킹 및 보호](06-protection.md) · [다음: 정책 및 프리셋](08-policy.md)

<br>

## 개별 탐지 룰의 오탐 제외

기본 자동 탐지에서 업무별 오탐이 확인된 경우에만 선택적으로 설정합니다. 내장 비필수 룰은 `policy.ruleOverrides[].excludePatterns`, 사용자 자동 탐지 패턴은 `patterns[].excludePatterns`를 사용합니다. 해당 룰에서 찾은 원문 후보(그룹 지정 시 그 그룹)의 전체 값과 정규식이 일치하면 해당 룰의 판정만 생략합니다. 다른 룰은 같은 값이나 다른 위치를 계속 검사합니다. 여러 정규식은 OR이며 일부 문자열 일치만으로는 제외하지 않습니다. 필수 유형에 대한 제외 설정은 거부하며 강제 규칙·레이아웃에는 적용하지 않습니다. 미설정 및 빈 목록은 추가 검사를 하지 않습니다.

```yaml
policy:
  ruleOverrides:
    - id: EMAIL.pattern
      excludePatterns: ['service@example\.invalid']
patterns:
  - id: DEMO_MEMBER_RULE
    type: DEMO_MEMBER
    pattern: 'M-[A-Z][0-9]{5}'
    excludePatterns: ['M-X[0-9]{5}']
    action: REDACT
    score: 95
```

`M-X12345 M-P12345 service@example.invalid`의 예상 보호 결과는 `M-X12345 [REDACTED] service@example.invalid`입니다. 다른 룰에서 이메일을 탐지하는 경우 보호할 수 있습니다. `rule list`로 정확한 내장 룰 ID를 확인하세요. 설정은 ID별로 병합되며 명시 목록은 교체, `[]`는 해제입니다. 목록당 64개까지 지원하며 안전 정규식 문법과 길이 제한은 탐지 정규식과 같습니다. 판정 한도 초과는 검사 불완전으로 처리합니다. 전역 자동 탐지 일괄 제외는 제공하지 않습니다. 전역 값 허용 목록도 제공하지 않습니다. 정확값은 `\Q값\E`, 포함 조건은 `.*\Q부분값\E.*`처럼 해당 룰의 전체 일치 정규식으로만 지정할 수 있습니다. 광범위한 부분 일치는 실제 개인정보를 놓칠 수 있으므로 권장하지 않습니다.

CLI 검증 및 미리보기(합성 예제):

```bash
java -jar java-privacy-kit-0.1.0.jar config validate -f exclusions.yml
java -jar java-privacy-kit-0.1.0.jar detect --config exclusions.yml -f input.txt -j
java -jar java-privacy-kit-0.1.0.jar sim --config exclusions.yml -f input.txt -o preview.txt
```

Java API와 WAS Agent에도 같은 후보별 계약이 적용됩니다. [Java API](03-java-api.md), [Agent](10-agent.md), [설정 참조](../reference/configuration.md)를 참고하세요.


### 시뮬레이션에서 실제 적용 룰 확인

`simulate --api --config rules.yml -f input.txt`의 현재/후보 항목은 룰 ID, 유형, 원문 UTF-16 범위, 근거 점수, 액션, 형식, 변경 여부 및 처리 사유를 표시합니다. `--json`에서는 각 `current.items` / `candidate.items`에 `ruleId`, `start`, `end`, `score`, `action`, `format`, `reasons`, `changed`가 포함됩니다. Java API는 `kit.simulate(input).current().items()`의 `finding().ruleId()` 및 `action()`·`format()`·`reasons()`·`changed()`로 같은 내용을 조회합니다. 오탐 제외된 룰은 최종 적용 항목으로 표시되지 않으며 다른 룰은 계속 탐지합니다. 점수는 확률이 아닙니다. 원문 값은 기본 설명에 출력하지 않습니다.


[표준 정규식 설정·추천·합성 생성 상세 가이드](../reference/regex.md)
