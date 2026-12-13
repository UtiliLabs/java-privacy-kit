# 설정 및 운영 관리

[홈](../../README.md) · [전체 목차](../user-guide.md)

---

<br>

**이 문서에서 찾아보기**

- [초기화 및 운영 변경](#초기화-및-운영-변경) · [백업을 만들고 복원하는 흐름](#백업을-만들고-복원하는-흐름) · [운영 설정을 안전하게 변경하기](#운영-설정을-안전하게-변경하기)
- [추천 설정을 운영에 반영하기](#추천-설정을-운영에-반영하기) · [인증 및 이관 업무](#인증-및-이관-업무) · [WAS 운영 정책 반영 확인](#was-운영-정책-반영-확인)
- [JAR 업그레이드 전후 확인](#jar-업그레이드-전후-확인) · [안전한 사용과 보안 제보](#안전한-사용과-보안-제보)

<br>

## 초기화 및 운영 변경

```bash
# 기본 운영 홈 초기화 (이미 초기화했다면 생략)
java -jar java-privacy-kit-0.1.0.jar init
# 운영 기본 설정 추출
java -jar java-privacy-kit-0.1.0.jar config default -o cli-default.yml
# 독립 API 기본 설정 추출
java -jar java-privacy-kit-0.1.0.jar config api-default -o api-default.yml
# 설정 검증
java -jar java-privacy-kit-0.1.0.jar config validate -f api-default.yml
# 상태 확인
java -jar java-privacy-kit-0.1.0.jar status
```

관리형 YAML을 직접 편집하지 않습니다. 항목 하나는 `config set`으로 바꾸고, 여러 항목은 바꿀 항목만 적은 YAML을 `config apply`로 적용합니다. 운영 설정과 마지막 정상 설정이 모두 손상되면 처리를 중단합니다.

설정 파일은 UTF-8로 저장해야 합니다. 출력 파일은 셸 리디렉션(`>`) 대신 `-o`로 만듭니다. Windows 셸 리디렉션은 OS 문자셋이나 UTF-16으로 저장할 수 있어 `INVALID_UTF8` 오류가 발생합니다.

```bash
# 백업 및 복구 옵션 확인
java -jar java-privacy-kit-0.1.0.jar config backup --help
java -jar java-privacy-kit-0.1.0.jar config restore --help
# 연결된 WAS 로그 보호 적용 상태 확인
java -jar java-privacy-kit-0.1.0.jar config reload --help
```

운영 저장 revision과 WAS 로그 보호에 실제 적용된 active revision을 비교합니다. 저장 성공만으로 실제 로그 보호 적용 성공을 판단하지 않습니다. 복구 코드 및 키는 별도 안전 저장소에 보관합니다.

<br>

## 백업을 만들고 복원하는 흐름

```bash
# 현재 운영 정책의 백업 생성 (관리자 인증)
java -jar java-privacy-kit-0.1.0.jar config backup
# 보유 백업 이름 확인
java -jar java-privacy-kit-0.1.0.jar config history
# 복원 명령의 백업 이름 지정 방식 확인
java -jar java-privacy-kit-0.1.0.jar config verify-backup --help
java -jar java-privacy-kit-0.1.0.jar config restore --help
```

백업의 실제 이름은 생성 결과에서 가져옵니다. 손상된 설정을 임의 편집하거나 서명을 삭제하지 않습니다. 검증된 백업을 복원한 다음 `status`, `config effective` 및 합성 입력 보호로 확인합니다. 다른 서버의 설정을 옮기는 작업은 백업 파일 복사 대신 인증된 `export`/`import` 절차를 사용합니다.

<br>

## 운영 설정을 안전하게 변경하기

설정 전체를 작성할 필요는 없습니다. 한 가지 단순 설정은 `config set`으로, 업무 규칙은 `rule add` 등 해당 명령으로 관리합니다. 관리자 인증 및 확인은 실제 터미널에서 진행합니다.

```bash
# 설정의 기본값·허용 형식과 설명 확인
java -jar java-privacy-kit-0.1.0.jar config describe detection.contextAfter
# 현재 운영 값 확인 (관리자 인증)
java -jar java-privacy-kit-0.1.0.jar config get detection.contextAfter
# 기존 운영 설정 백업
java -jar java-privacy-kit-0.1.0.jar config backup
# 예: 후보 뒤 문맥 범위만 변경
java -jar java-privacy-kit-0.1.0.jar config set detection.contextAfter 13
# 변경된 값 및 revision 재확인
java -jar java-privacy-kit-0.1.0.jar config get detection.contextAfter
```

유형별 형식·동작 지정(`policy.formats`, `policy.actions`)은 유형 키까지 적어 그 유형만 조회·변경·해제합니다. 다른 유형의 지정은 그대로 유지됩니다.

```bash
# 휴대전화 형식만 전체 가림으로 변경
java -jar java-privacy-kit-0.1.0.jar config set policy.formats.PHONE_MOBILE ALL
# 휴대전화 지정값과 출처 확인
java -jar java-privacy-kit-0.1.0.jar config get policy.formats.PHONE_MOBILE
# 휴대전화 지정만 해제하여 내장 형식으로 복원
java -jar java-privacy-kit-0.1.0.jar config unset policy.formats.PHONE_MOBILE
```

| 결과 | 의미 |
|---|---|
| `revision` 증가 | 관리형 설정 변경 저장 (Agent 활성 상태는 별도) |
| `changed: false` | 현재 설정과 같아 저장하지 않음 |
| 종료 코드 2 | 없는 항목·유형 또는 잘못된 값. 설정은 바뀌지 않음 |

<br>

### 현재 유효값과 지정값의 차이

`config get policy.formats.PHONE_MOBILE`은 해당 경로의 명시 지정값과 출처를 조회합니다. 값이 `null`인 것은 유형별 명시 지정이 없을 수 있다는 뜻이지 보호가 꺼졌다는 뜻은 아닙니다. 실제 운영 포맷은 `format effective -t PHONE_MOBILE`로 확인합니다. 내장값만 보고 싶을 때 사용하는 `format get`과 구별하세요.

설정 검색은 `policy.formats`와 같은 스키마 경로로도 검색할 수 있습니다. 찾지 못한 경우 전체 경로를 알고 있다면 `config describe policy.formats`로 맵의 사용 방법을 확인하고 [전체 설정 참조](../reference/configuration.md)를 사용합니다.

<br>

### 여러 설정을 YAML로 바꾸는 경우

바꿀 항목만 적은 YAML을 적용하면 현재 운영 설정 위에 병합됩니다. 파일에 없는 규칙·사전·레이아웃·프로파일·키 설정은 그대로 유지됩니다. 전체 기본 YAML을 복사할 필요가 없습니다.

```yaml
policy:                    # 보호 정책
  formats:                 # 유형별 마스킹 형식
    PHONE_MOBILE: 'ALL'     # 휴대전화 전체 가림(구분자 유지)
```

| 하려는 일 | 방법 |
|---|---|
| 값 추가·변경 | 해당 항목만 YAML에 적기 |
| 규칙·사전 등 ID 항목 하나 삭제 | `rule remove` 등 해당 명령 또는 YAML 항목에 `remove: true` |
| 유형 하나의 지정 해제 | `config unset policy.formats.<유형>` |
| 운영 설정 전체 초기화 | `config reset` |

`config validate`는 초기화와 인증 없이 파일 자체를 내장 기본값 기준으로 검사합니다(`base: cli-default`). `config diff`와 `config apply`는 같은 방식으로 현재 운영 설정과 병합한 결과를 비교하고 저장합니다. 독립 Java API에서는 [부분 YAML Override](03-java-api.md#yaml-override)를 이용합니다.

CLI가 운영 설정을 저장할 때는 YAML 주석을 보존하지 않습니다. `config apply`에 입력한 패치 파일 자체는 변경하지 않습니다.

```mermaid
flowchart TD
 A[현재 운영 설정과 백업 확인] --> B[변경 YAML 작성]
 B --> C[설정 검증]
 C --> D[config diff로 변경 범위 확인]
 D --> E{원하지 않는 삭제·변경이 있는가?}
 E -->|있음| B
 E -->|없음| F[관리자 인증 및 적용]
 F --> G[유효값·revision·합성 보호 결과 확인]
```

```bash
# 현재 설정 확인(다시 읽으면 같은 최종 설정이 되는 YAML)
java -jar java-privacy-kit-0.1.0.jar config show
# 후보 YAML 파일 검사
java -jar java-privacy-kit-0.1.0.jar config validate -f override.yml
# 의도하지 않은 변경 경로가 없는지 확인
java -jar java-privacy-kit-0.1.0.jar config diff -f override.yml
# 원하는 변경만 있는 경우에 한하여 인증 후 적용
java -jar java-privacy-kit-0.1.0.jar config apply -f override.yml
# 최종 적용 값과 항목별 출처 확인
java -jar java-privacy-kit-0.1.0.jar config effective
java -jar java-privacy-kit-0.1.0.jar mask -f input.txt
```

`override.yml`은 서명 저장소를 직접 수정하지 않습니다. 위 예제는 `input.txt`에 합성 전화번호가 들어 있다고 가정합니다. 변경 비교에 의도하지 않은 경로가 보이면 적용하지 말고 YAML을 고칩니다. 같은 파일을 다시 적용하면 `changed: false`가 표시되고 revision은 늘지 않습니다.

<br>

## 추천 설정을 운영에 반영하기

[규칙 추천](07-rules.md#샘플로-마스킹-규칙-추천받기)은 설정을 변경하지 않고 시작합니다. 추천 화면에서 적용을 선택했을 때 대상 운영 홈, 변경되는 경로, 현재 revision과 보존할 규칙을 확인하고 인증합니다. 추천 이후 revision이 달라졌다면 다시 비교하고 확인해야 합니다.

추천 YAML은 변경할 항목만 포함합니다. 전체 초기화나 운영 설정 파일 직접 편집은 필요하지 않습니다. 저장만 한 경우에는 실제 운영 정책이 변경되지 않습니다. 적용 후 저장 revision과 활성 revision을 확인하고, 연결된 Java Agent의 출력 경로에서 별도의 합성 로그로 검증합니다. 문제가 있으면 기존 백업·복원 절차를 사용합니다.

<br>

## 인증 및 이관 업무

관리자 비밀번호는 실제 터미널에서 화면에 표시되지 않는 입력으로 받습니다. 자동화 스크립트는 `--admin-pass-file`로 비밀번호 파일을 지정합니다. 이 파일은 현재 사용자만 읽을 수 있어야 하며(1 KiB 이하, UTF-8 한 줄), 조건을 만족하지 않으면 `IO_FAILED`로 거부됩니다.

Windows에서는 기본적으로 실제 터미널 입력을 사용합니다. 자동화가 필요한 경우 먼저 현재 사용자 전용 디렉터리를 만들고 상속 ACL을 제거하여 현재 사용자만 접근 가능한지 확인한 뒤, 비밀번호 파일을 생성합니다. 공유 폴더에서 파일을 먼저 만든 후 권한을 줄이는 방식은 사용하지 않습니다. Windows ACL 적용은 운영 계정과 파일시스템에 따라 확인해야 합니다.

```bash
# Linux Bash: 임시 전용 디렉터리에서 인증 파일 생성 및 정리
umask 077
passdir=$(mktemp -d) || exit 1
trap 'rm -f -- "$passdir/admin.pass"; rmdir -- "$passdir"' EXIT
read -rs -p "JPK admin password: " JPK_PASS
printf '%s' "$JPK_PASS" > "$passdir/admin.pass"
unset JPK_PASS
# 인증이 필요한 명령에 --admin-pass-file "$passdir/admin.pass" 지정
```

비밀번호 파일은 평문 인증 자료입니다. 권한 설정 실패 시 사용하지 마세요. 초기 등록에는 `--new-pass-file`, 기존 관리자 인증에는 `--admin-pass-file`을 사용합니다. 인증 파일을 저장소·공유 폴더·백업에 남기지 않습니다. 삭제는 저장 매체에서의 완전한 제거를 보장하지 않습니다.

| 업무 | 명령 | 권한 |
|---|---|---|
| 초기화 | `init` | 새 관리자·복구 코드 |
| 설정 변경 | `config set/apply/unset/reset` | 관리자 |
| 비밀번호 변경 | `admin password` | 기존 관리자 |
| 복구 | `admin recover` | 일회용 복구 코드 |
| 내보내기 | `export -o bundle.json` | 관리자 |
| 가져오기 미리보기 | `import -f bundle.json --dry-run` | 관리자 |
| 가져오기 적용 | `import -f bundle.json` | 관리자·확인 |
| 상태 | `status` / `doctor` | 일반 조회 |

```bash
# 설정 이관 파일 생성 (기존 파일이 아닌 새 경로 사용)
java -jar java-privacy-kit-0.1.0.jar export -o bundle.json
# 적용 전 충돌 확인
java -jar java-privacy-kit-0.1.0.jar import -f bundle.json --dry-run
# 실제 이관 적용: 관리자 인증 및 확인
java -jar java-privacy-kit-0.1.0.jar import -f bundle.json
```

`--select`는 설정 섹션 목록, `--replace`는 선택 섹션 교체, `--on-conflict`는 `error`, `keep`, `replace` 중 선택합니다. 키와 복구 코드는 설정 이관과 별개로 관리합니다.

가져오기 미리보기의 `serverSettings: EXCLUDED_SERVER_LOCAL`은 서버별 운영 설정이 이관 대상에서 제외됨을 나타냅니다. `conflicts`와 `ruleChanges`에서 ID별 충돌 및 ADDED/REMOVED/CHANGED/RENAMED 상태를 확인한 후 실제 적용합니다. 저장 성공만으로 Agent 활성 revision이 바뀌었다고 판단하지 않습니다.

이관 파일도 규칙이나 허용 값이 포함될 수 있어 민감한 운영 자료로 취급합니다.

### 감사 기록

관리자 인증, 비밀번호 변경·복구, 설정 리로드·백업 등 관리 작업은 운영 홈의 감사 로그에 원문 값 없이 해시 체인으로 기록됩니다. 기록 전에 로그 끝 항목이 마지막 해시와 이어지는지 확인합니다. 감사 파일 삭제·변조·불일치가 있으면 기록을 거부하고, 그 관리 작업도 `IO_FAILED`(`audit log write failed; change rejected`)로 중단합니다. 관리자 인증도 감사 기록을 남기므로 이 상태에서는 인증이 필요한 명령을 실행할 수 없습니다. 줄 기록 직후 중단된 기록과 끝의 불완전한 조각만 자동으로 정리합니다.

`doctor`의 `audit`이 `FAILED`이면 다음 순서로 처리합니다. 감사 체인을 다시 서명하는 명령은 제공하지 않습니다.

1. 운영 홈을 변경하지 말고 읽기 전용 사본을 증거로 보존합니다.
2. 파일 백업과 비교해 감사 파일 변경 경위를 조사합니다.
3. JPK 관리 작업이 없던 시점의 홈 전체 파일 백업(설정·상태·감사 파일 포함)을 함께 복원하거나, 새 홈을 초기화하고 보관한 운영 YAML로 다시 설정합니다. 감사 파일만 따로 고치거나 지우지 않습니다.

<br>

## WAS 운영 정책 반영 확인

```bash
# 동일 운영 홈에 인증된 정책 변경
java -jar java-privacy-kit-0.1.0.jar -H /opt/jpk/home config set detection.automatic true
# 저장 revision과 각 WAS의 적용 상태 확인
java -jar java-privacy-kit-0.1.0.jar -H /opt/jpk/home status -j
# 자동 재로드 OFF인 경우 명시 재로드 요청
java -jar java-privacy-kit-0.1.0.jar -H /opt/jpk/home config reload
```

`home=`으로 동일 저장소를 연결한 WAS만 운영 변경을 읽습니다. 독립 API에는 영향을 주지 않습니다. `agent.hotReload` 등 WAS 기동 옵션을 변경할 때는 재시작 후 활성 설정과 실제 로그를 확인합니다. 저장 완료와 보호 적용 완료를 분리해 확인합니다.

<br>

## JAR 업그레이드 전후 확인

기존 JAR를 실행 중인 JVM에서 덮어쓰지 않습니다. 기존 JAR 및 검증된 운영 백업을 보관하고 새 JAR를 별도 위치에 놓습니다. 새 JAR의 SHA-256·제품/설정 스키마 버전과 [호환성](../reference/compatibility.md)을 확인합니다. 기존 운영 홈은 백업한 후 동일 홈을 명시합니다. 운영에 바로 연결하기 전에 격리된 검증 홈에서 이관·설정 유효성 및 합성 보호를 검증합니다. 변경한 서버 JVM 옵션 및 정책 revision을 기록하고 문제가 발생하면 기존 JAR·검증된 설정·시작 옵션으로 복구합니다. 스키마가 달라진 경우 호환성 및 마이그레이션 계약을 확인하지 않고 단순 다운그레이드하지 않습니다.

<br>

## 안전한 사용과 보안 제보

- 자동 탐지는 모든 개인정보의 검출, 익명화 또는 법령 준수를 보장하지 않습니다. 보호된 결과도 다른 데이터와 결합하면 개인을 식별할 수 있습니다.
- JPK는 로컬 Java 프로세스에서 처리합니다. 사용자가 선택한 로그 저장소, 사용자 처리기 및 업무 프로그램의 외부 전송까지 통제하지는 않습니다.
- `COMPLETE`는 처리 상태이지 개인정보 보호의 증명이 아닙니다. `requireNotBlocked()`는 차단 여부만 확인합니다. 필수 보호 범위와 실제 출력 표본을 별도로 검증합니다.
- 입력 원본, 관리 홈, 설정, 키, 인증 자료, 배포 JAR와 결과 경로를 분리합니다. 키·비밀번호를 명령행에 직접 지정하지 않고 파일·보고서·백업의 접근 권한을 제한합니다.
- Java Agent는 실제 검증된 로깅 backend와 출력 경로에 한해 보호를 판단합니다. 직접 파일 쓰기 및 검증되지 않은 경로에 대해 보호를 가정하지 않습니다. [호환성](../reference/compatibility.md)을 확인하세요.
- 배포 승인 전 후보는 운영 적용 대상으로 간주하지 않습니다. 별도의 지원 기간이나 응답 SLA를 약속하지 않습니다.
- 관리 보안의 신뢰 경계는 OS 사용자 계정과 파일 권한입니다. OS 관리자, 관리 홈 소유 계정, JVM 제어권 보유자(같은 JVM의 코드, Attach API·디버거 사용자)는 관리 기능을 우회할 수 있으며 같은 JVM의 악성 코드는 방어하지 않습니다.
- Java `String`은 완전 삭제를 보장할 수 없습니다. heap dump, core dump, JFR 기록, 디버거, 외부 appender·비동기 큐에는 보호 전 원문이 남을 수 있으므로 생성 경로와 접근 권한을 제한하고 개인정보로 취급합니다. [신뢰 경계와 보안 한계](../reference/architecture.md#4-신뢰-경계와-보안-한계)

개인정보 노출, 필수 정책 우회, 인증·설정 위변조, 원본·키 파일 손상 등 보안 문제가 의심되면 실제 개인정보·키·관리자 정보·운영 경로를 공개하지 마세요. [공식 저장소의 Security 탭](https://github.com/UtiliLabs/java-privacy-kit/security)에서 비공개 취약점 제보 기능을 확인합니다. 비공개 제보 기능을 이용할 수 없으면 [일반 이슈](https://github.com/UtiliLabs/java-privacy-kit/issues)로 비공개 연락 방법만 문의하고 상세 내용은 공개하지 않습니다.

제보에는 최소 합성 재현 입력, 제품 버전 및 JAR SHA-256, JVM·OS·로깅 구성, 재현 절차와 기대/실제 결과를 포함합니다. 확인되지 않은 개인정보를 수집하거나 다른 사용자의 시스템을 대상으로 시험하지 않습니다.

<br>

관리형 CLI와 Agent(선택·필수 모드, `home=`·`config=`)는 `detection.automatic: false`에서도 내장 필수 보호층을 유지합니다. 사용자 자동 패턴·사전·문맥·필드 키의 비필수 자동 후보는 생성하지 않고, 활성 강제 규칙과 명시 레이아웃은 별도 계약에 따라 처리합니다. 독립 Java API와 독립 CLI(`--api`, `--config`)의 자동 OFF는 자동 후보를 생략합니다. 필수 유형도 자동 발견되지 않을 수 있으므로 원문이 남을 수 있습니다. 동일 설정의 결과를 비교할 때 실행 범위와 유효 정책을 먼저 맞추세요. 관리형 Agent 상태의 `generalAutomaticRequested`, `automaticMode`, `activeRevision`, `coverage`를 함께 확인합니다. [진단과 적용 시험](10-agent.md#자동-탐지-off와-필수-보호층).

[이전: 자동 로그 개인정보 보호](10-agent.md) · [다음: 오류 해결](12-troubleshooting.md)
