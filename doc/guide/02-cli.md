# CLI 사용법

[홈](../../README.md) · [전체 목차](../user-guide.md)

---

<br>

## 먼저 확인할 세 가지

1. 운영 설정으로 파일을 보호하려면 [최초 관리자 등록](01-getting-started.md#3-최초-운영-홈-초기화)을 합니다. 개발 전 설정 시험은 `--api`를 사용하면 초기화가 필요 없습니다.
2. 개인정보 원문은 명령행 인자가 아니라 파일 또는 표준입력으로 전달합니다.
3. 결과는 파일·stdout·stderr 및 종료 코드를 구분하여 확인합니다. `detect`의 종료 코드 1은 개인정보 발견이며 프로그램 장애가 아닙니다.

| 자주 쓰는 작업 | 짧은 명령 |
|---|---|
| 파일의 개인정보 찾기 | `det -f input.txt` |
| 마스킹된 결과 보기 | `m -f input.txt` |
| 보호 결과를 새 파일로 저장 | `protect -f input.txt -o protected.txt` |
| 보호 결과 다시 확인 | `verify -f protected.txt` |
| 보호 대상만 지정해 규칙 추천 | `rule suggest` |
| 특정 명령의 설명 확인 | `mask -h` |

위 표는 `java -jar java-privacy-kit-0.1.0.jar` 다음에 붙이는 명령입니다.

<br>

## 개발자와 운영자의 업무 구분

| 작업 목적 | 실행 범위 | 시작 방법 |
|---|---|---|
| 코드 작성 전에 개인정보 유형·가림 형식 시험 | 독립 API 기본값 또는 개발자 YAML | `validate --api`, `format preview --api` |
| 업무 샘플로 설정 생성 | 독립 API | `rule suggest --api` |
| 기존 개발자 YAML에 후보를 더해 결과 비교 | 독립 API | `sim --config base.yml --overlay-file environment.yml --candidate-file recommended.yml` |
| 후보 적용 후 탐지·잔존 검사 | 독립 API | `detect --config ...`, `verify --config ...` |
| 운영 파일·로그 정책 등록 및 실제 처리 | 관리형 운영 범위 | 초기화 → 인증이 필요한 설정 변경 → 실제 보호·검증 |

`--api`는 지원하는 시험 명령에만 지정합니다. `mask`, `protect`, `scan`, 운영 설정 영구 변경은 기존 운영 경로를 사용합니다. 개발자 YAML의 예상 보호 파일은 `sim ... -o preview.txt`로 별도 생성합니다. Java API·CLI·Agent는 공통 탐지·보호 엔진을 사용하지만 각 기본 정책·입력 형식·Agent 지원 경로는 같다고 가정하지 않습니다. [처음부터 코딩 없이 설정 확정하기](04-simulator.md#개발-전에-cli로-검증하고-설정을-확정하기).

<br>

## 명령 구조

`java -jar java-privacy-kit-0.1.0.jar [전역 옵션] 명령 [하위 명령] [옵션]`

| 옵션 | 의미 |
|---|---|
| -H / --home | 운영 저장소 경로 |
| -j / --json | UTF-8 JSON 결과 |
| -l / --lang | ko 또는 en |
| -f / --file | 입력 파일 |
| -o / --output | 출력 파일 |
| -h / --help | 명령별 도움말 |

```bash
# 명령별 도움말
java -jar java-privacy-kit-0.1.0.jar mask --help
# 파일 탐지 (초기화된 운영 홈, UTF-8 합성 input.txt 준비, 발견 시 종료 코드 1)
java -jar java-privacy-kit-0.1.0.jar det -f input.txt -j
# 원본과 별도의 출력 파일
java -jar java-privacy-kit-0.1.0.jar m -f input.txt -o protected.txt
# 유형 값만 담은 phone.txt를 준비한 뒤 형식 검사
java -jar java-privacy-kit-0.1.0.jar val -t PHONE_MOBILE -f phone.txt
```

<br>

## 업무별 명령 선택

| 목적 | 명령 | 결과 |
|---|---|---|
| 개인정보 발견 | `detect` / `det` | 유형과 위치 |
| 보호 상태 확인 | `verify` | 잔여 위험 |
| 마스킹 | `mask` / `m` | 보호 문자열 |
| 정책 기반 보호 | `protect` | 정책 실행 결과 |
| 유형 검증 | `validate` / `val` | 형식 검증 |
| 정책 비교 | `simulate` / `sim` | 비교 결과 |
| 업무용 보호 설정 추천 | `rule suggest` | 검증된 최소 설정 후보 |
| 파일 탐색 | `scan` | 검사 보고서 |

<br>

### Windows PowerShell 입력

```powershell
# 따옴표를 포함한 합성 문자열을 파일에 저장
[IO.File]::WriteAllText("$PWD\input.txt", 'phone="010-1234-5678"', [Text.UTF8Encoding]::new($false))
# 파일에서 읽어 보호 결과 출력
java -jar java-privacy-kit-0.1.0.jar mask -f input.txt
# 직전 프로그램 종료 코드 확인
$LASTEXITCODE
```

<br>

### Linux 입력

```bash
# 합성 입력을 UTF-8 텍스트 파일로 저장
printf '%s\n' 'phone="010-1234-5678"' > input.txt
# 보호 결과를 별도 파일로 저장
java -jar java-privacy-kit-0.1.0.jar mask -f input.txt -o protected.txt
# 직전 프로그램 종료 코드 확인
 echo $?
```

직접 입력은 EOF로 종료합니다(일반적인 Windows 콘솔은 Ctrl+Z 후 Enter, Unix 터미널은 Ctrl+D). 터미널과 셸에 따라 동작이 달라질 수 있으므로 긴 전문은 파일 입력을 권장합니다.

<br>

## 긴 문자열과 따옴표

파일 입력은 셸 인용 규칙과 무관하게 원문을 전달합니다. 표준입력은 EOF까지 읽습니다. 실제 개인정보를 셸 기록에 남기지 마세요.

```bash
# 합성 예제: 따옴표를 포함한 문자열
printf '%s' 'phone="010-1234-5678"' | java -jar java-privacy-kit-0.1.0.jar mask
```

JSON 또는 보호된 문자열 출력은 지정한 출력 계약에 따라 자동화에서 사용합니다. 종료 코드·`data.completeness`·경고·잔존 탐지와 실제 보호 범위를 함께 확인하세요. `mask`, `detect`, `verify`와 `protect --input-format`은 공통 엔진을 사용하지만 후자는 형식별 구조 검증을 추가하므로 [구조화 입력의 제약](09-inputs.md#구조화-입력의-선택)을 확인합니다. [전체 명령 참조](../reference/cli-reference.md).

<br>

## 규칙 추천을 빠르게 실행하기

```bash
# 터미널에서 샘플 입력, 대상 선택, 추천 확인
java -jar java-privacy-kit-0.1.0.jar rule suggest

# 파일/자동화용 상세 옵션 확인
java -jar java-privacy-kit-0.1.0.jar rule suggest --help
```

문장 하나에서 시작해 여러 대상이나 로그 레코드를 추가할 수 있습니다. 보호할 값을 명령행 인자에 직접 넣지 마세요. 비대화형 실행은 파일 또는 stdin과 명시적인 대상 지정 모드를 사용합니다. JSON 결과에는 실제 샘플 원문 대신 상태, 위치, 안전한 후보 설정과 진단을 사용합니다.

[대상 지정 및 적용 방법](07-rules.md#샘플로-마스킹-규칙-추천받기) · [명령 참조](../reference/cli-reference.md#rule-suggest)

지원 구조의 샘플을 추천에 사용할 때는 `rule suggest --input-format <형식>`으로 입력 형식을 지정할 수 있습니다. 생략하면 `AUTO`입니다. 실제 형식과 옵션은 `rule suggest --help`에서 확인합니다. 결과의 샘플별 대상 범위와 검증 상태를 함께 확인하세요.

<br>

## 어떤 설정을 확인하고 있나요?

설정을 조회하거나 시험할 때에는 기준을 먼저 확인합니다. 기본값과 현재 운영 정책이 다른 경우 아래 명령의 결과도 다를 수 있습니다.

| 목적 | 명령 |
|---|---|
| 내장 포맷과 프리셋 탐색 | `format get -t PHONE_MOBILE` / `policy show` |
| 인증된 운영 포맷 조회 | `format effective -t PHONE_MOBILE` |
| 운영 설정의 지정값·출처 | `config get policy.formats.PHONE_MOBILE` |
| 설정 변경 후 실제 마스킹 시험 | `mask -f input.txt` |
| 운영 저장·Agent 상태 | `status` / `doctor` |

`format get`과 `format preview`의 기본값 기반 결과를 현재 운영 설정의 증거로 사용하지 않습니다. 개발자는 `format preview --config base.yml --overlay-file environment.yml`로 독립 API 유효 설정의 형식을 시험할 수 있습니다. [코딩 전 CLI 실습](04-simulator.md#개발-전에-cli로-검증하고-설정을-확정하기) `config get`에 유형별 지정값이 없다면 `format effective`로 상속된 실제 형식을 확인합니다. `format preview --format ...`은 후보 표현식을 시험하는 데 사용합니다. [운영 적용 확인](11-operations.md)

<br>

관리형 CLI와 Agent(선택·필수 모드, `home=`·`config=`)는 `detection.automatic: false`에서도 내장 필수 보호층을 유지합니다. 사용자 자동 패턴·사전·문맥·필드 키의 비필수 자동 후보는 생성하지 않고, 활성 강제 규칙과 명시 레이아웃은 별도 계약에 따라 처리합니다. 독립 Java API와 독립 CLI(`--api`, `--config`)의 자동 OFF는 자동 후보를 생략합니다. 필수 유형도 자동 발견되지 않을 수 있으므로 원문이 남을 수 있습니다. 동일 설정의 결과를 비교할 때 실행 범위와 유효 정책을 먼저 맞추세요. 독립 개발자용 CLI의 결과를 관리형 Agent 적용 결과로 그대로 간주하지 않습니다. [실행 범위별 설정](10-agent.md#자동-탐지-off와-필수-보호층).

## 여러 로그 파일 보호

```bash
# 재귀 대상 미리 확인 (파일 생성 없음)
java -jar java-privacy-kit-0.1.0.jar protect -f logs -o protected-logs -r --include 'regex:.*[.]log' -n -j
# 별도 디렉터리로 저장
java -jar java-privacy-kit-0.1.0.jar protect -f logs -o protected-logs -r --include 'regex:.*[.]log' -j
```

입력·출력은 서로 다른 실제 디렉터리여야 합니다. 심볼릭 링크나 junction을 경유하지 않습니다. `-n`은 쓰지 않는 시험, `-r`은 재귀 처리, `--include`는 상대 경로 필터입니다. 종료 코드 3 또는 부분/실패 결과를 정상 처리 완료로 사용하지 않습니다. [파일 처리](09-inputs.md)

<br>

## 결과와 진단을 분리하는 자동화

| 코드 | 의미 | 호출자의 처리 |
|---:|---|---|
| 0 | 성공 | 결과와 검사 상태를 확인 |
| 1 | 발견 또는 정책 위반 | 검토·차단 분기로 처리 |
| 2 | 인자·설정 오류 | 명령·설정 수정 |
| 3 | 처리 실패 또는 부분 검사 | 결과를 정상 성공으로 사용하지 않음 |
| 4 | 인증 실패 | 초기화·인증·권한 확인 |
| 5 | 미지원 | 지원 환경/형식 검토 |

```powershell
# 검출 결과를 기계가 파싱할 수 있는 JSON으로 저장
java -jar java-privacy-kit-0.1.0.jar detect -f input.txt -j > findings.json
# 코드 1은 개인정보 발견을 의미하며 프로세스 오류와 구별
$LASTEXITCODE
```

Windows PowerShell 5.1의 `>`는 UTF-16LE 파일을 만들 수 있습니다. UTF-8 JSON이 필요한 자동화는 Java 프로세스 stdout 바이트를 직접 수집하거나 PowerShell 7의 네이티브 바이트 리디렉션(7.4 이상)을 사용하세요. 종료 코드도 별도로 확인합니다.

`format list`, `rule list`, `rule search`, `type list`의 사람용 목록은 셸이 전달한 `COLUMNS` 폭(없으면 대화형 터미널 80열)에 맞춰 설명을 다음 줄로 내립니다. 파이프나 파일로 보내면 줄을 바꾸지 않습니다. 자동화는 표 대신 `-j`를 사용합니다.

`--json`의 봉투는 `schema`, `command`, `ok`, `exitCode`, `data` 또는 `error`를 갖습니다. 마스킹/복호화 출력은 민감할 수 있으므로 JSON 전체를 일반 로그에 기록하지 않습니다.

`--mode` 및 `--preset`은 관리형 필수 보호를 낮추는 용도로 사용할 수 없습니다. 전체 옵션과 인증 경계는 [CLI 참조](../reference/cli-reference.md)를 확인합니다.

<br>

### 결과를 자동화에 사용하는 방법

```bash
# 탐지 결과만 JSON으로 받기 (발견 시 exit 1)
java -jar java-privacy-kit-0.1.0.jar detect -f input.txt -j
# 보호된 데이터는 결과 파일, 안내는 stderr로 구분
java -jar java-privacy-kit-0.1.0.jar protect -f input.txt -o safe.txt
```

`-j`는 단일 JSON 봉투를 반환합니다. `ok: true`와 `exitCode: 1`은 탐지가 정상적으로 실행되어 발견이 있었음을 뜻할 수 있습니다. `data.completeness` 및 보호 결과의 `blocked`, `warnings`, `residual`을 함께 확인합니다. 자동화는 JSON의 안정 필드와 종료 코드를 사용하고 한국어 메시지 문자열을 파싱하지 않습니다.

관리자 인증이 필요한 명령은 실제 터미널에서 실행합니다. 자동화의 비밀번호 파일은 접근 권한을 제한하고 비밀번호를 명령행 인자로 입력하지 않습니다. [운영 관리](11-operations.md)


<br>

[이전: 설치 및 첫 실행](01-getting-started.md) · [다음: Java API 사용법](03-java-api.md)

<br>

개별 룰의 오탐 제외 정규식은 별도 CLI 플래그가 아닌 공통 YAML로 구성합니다. `config validate`, `detect --config`, `sim --config`에서 먼저 검증하고 운영 설정에 반영합니다. [설정 실습](07-rules.md#개별-탐지-룰의-오탐-제외).


### 시뮬레이션에서 실제 적용 룰 확인

`simulate --api --config rules.yml -f input.txt`의 현재/후보 항목은 룰 ID, 유형, 원문 UTF-16 범위, 근거 점수, 액션, 형식, 변경 여부 및 처리 사유를 표시합니다. `--json`에서는 각 `current.items` / `candidate.items`에 `ruleId`, `start`, `end`, `score`, `action`, `format`, `reasons`, `changed`가 포함됩니다. Java API는 `kit.simulate(input).current().items()`의 `finding().ruleId()` 및 `action()`·`format()`·`reasons()`·`changed()`로 같은 내용을 조회합니다. 오탐 제외된 룰은 최종 적용 항목으로 표시되지 않으며 다른 룰은 계속 탐지합니다. 점수는 확률이 아닙니다. 원문 값은 기본 설명에 출력하지 않습니다.


[표준 정규식 설정·추천·합성 생성 상세 가이드](../reference/regex.md)

## verify 결과 해석

verify의 검사 상태와 미보호 탐지 수를 함께 확인합니다. DETECT_ONLY는 의도된 비변경이며, 정책보다 약한 부분 가림은 미보호로 보고할 수 있습니다. PARTIAL은 성공으로 처리하지 않습니다. JSON의 `policyRevision`은 검사에 쓴 정책 revision이며, 같은 설정으로 실행한 `protect -j`의 값과 같아야 같은 기준으로 검사한 것입니다.
