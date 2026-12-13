# CLI 명령 및 옵션 참조

[홈](../../README.md) · [전체 목차](../user-guide.md) · [CLI 사용 가이드](../guide/02-cli.md)

명령 구문: `java -jar java-privacy-kit-0.1.0.jar [전역 옵션] 명령 [하위 명령] [업무 옵션]`

`OPEN`은 관리자 인증 불필요(초기화 요구는 별도), `SETUP`은 초기 설치, `ADMIN`은 관리자 인증을 뜻합니다. 복구는 일회용 복구 코드 경로를 사용합니다.

<br>

**찾아보기:** [공통 옵션](#1-공통-옵션) · [명령 목록](#2-명령-목록) · [명령별 상세](#3-명령별-상세) · [기본값과 업무 규칙](#4-기본값과-업무-규칙)

## 1. 공통 옵션

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--help` | `-h` | 없음 | 도움말을 표시합니다 |
| `--json` | `-j` | 없음 | 결과를 JSON(UTF-8)으로 출력합니다 |
| `--quiet` | `-q` | 없음 | 부가 안내를 줄입니다 |
| `--verbose` | `-v` | 없음 | 진단 정보를 자세히 표시합니다 |
| `--lang` | `-l` | 필요 | 메시지 언어(ko\|en, 기본 ko) |
| `--home` | `-H` | 필요 | 관리형 설정 홈 경로 |

`--api`, `--config`, `--overlay-file`은 지원하는 명령에서만 사용할 수 있는 업무 옵션입니다. 운영 설정을 읽지 않고 독립 API 설정을 시험합니다. [개발 전 CLI 실습](../guide/04-simulator.md#개발-전에-cli로-검증하고-설정을-확정하기). `--lang` 기본 ko, `--json` 기본 OFF, 홈 기본값은 JAR 옆 `jpk-home/`입니다. `--opt=value`와 `--opt value`를 지원하며 짧은 옵션 묶음은 사용하지 않습니다.

잘못 입력한 옵션·명령·유형 ID는 종료 코드 2(`INVALID_ARGUMENT`)로 알리고 가까운 정식 이름을 제안합니다. 입력한 토큰은 식별자 형태(소문자 이름, 대문자 ID, 영문자 camelCase)일 때만 오류 메시지에 그대로 보이고, 숫자와 대소문자가 섞였거나 기호·공백이 있는 토큰은 비밀값일 수 있으므로 `(...)`로 표시합니다. 비밀번호 등 민감 값은 명령행 인자로 전달하지 마세요.

<br>

## 2. 명령 목록

#### 기본 및 데이터 처리

| 명령 | 별칭 | 접근 | 초기화 필요 | 설명 |
|---|---|---|---|---|
| [help](#help) | h | OPEN | 아니요 | 도움말을 표시합니다 |
| [version](#version) | ver | OPEN | 아니요 | 제품·설정 schema·유형 카탈로그 버전을 표시합니다 |
| [type](#type) | — | OPEN | 아니요 | 유형 카탈로그(법적 분류·위험·기본 활성·필수층·탐지 방식·기본 포맷·지원 상태)를 조회합니다 |
| [type list](#type-list) | ls | OPEN | 아니요 | 명령별 상세 참조 |
| [type info](#type-info) | show | OPEN | 아니요 | 명령별 상세 참조 |
| [detect](#detect) | det | OPEN | 운영만 | 텍스트의 개인정보·비밀정보를 탐지합니다(원문 출력 없음, 발견 시 종료 코드 1) |
| [verify](#verify) | — | OPEN | 운영만 | 보호되지 않은 개인정보가 남았는지 검사합니다(미보호 시 종료 코드 1) |
| [mask](#mask) | m | OPEN | 예 | 텍스트를 비가역 마스킹합니다. -t를 주면 줄마다 해당 유형 값으로 마스킹합니다 |
| [protect](#protect) | prot | OPEN | 예 | 정책 액션(마스킹·REDACT·HMAC·암호화 등)을 적용해 보호합니다 |
| [validate](#validate) | val | OPEN | 운영만 | 줄마다 값이 유형 형식에 맞는지 검사합니다(값은 다시 출력하지 않음) |
| [classify](#classify) | cls | OPEN | 운영만 | 줄마다 값의 보호 상태(원문·부분 가림·암호화 형태 등)를 분류합니다 |
| [simulate](#simulate) | sim | OPEN | 운영만 | 정책 적용 전 예상 결과와 정책 변경 전후 차이를 확인합니다(설정·원본 불변). 현재·후보의 액션, 포맷·보호 위치, 검사 완전성과 안전한 비교 요약을 확인합니다. 부분 검사·실패는 정상 완료로 보지 않습니다. |
| [encrypt](#encrypt) | enc | OPEN | 예 | 줄마다 값을 JPK1 봉투로 암호화합니다(키는 파일로만 받음) |
| [decrypt](#decrypt) | dec | ADMIN | 예 | 인증 후 보호된 출력 파일로 복호화 |
| [test](#test) | — | OPEN | 아니요 | seed 기반 합성 데이터를 생성합니다(정상·비정상·경계·오탐 유사, 실제 개인정보 아님) |
| [test generate](#test-generate) | gen | OPEN | 아니요 | 명령별 상세 참조 |

<br>

#### 규칙 및 정책

| 명령 | 별칭 | 접근 | 초기화 필요 | 설명 |
|---|---|---|---|---|
| [format](#format) | fmt | OPEN | 아니요 | 마스킹 표현식 목록·유형별 적용 포맷·검사·미리보기 |
| [format list](#format-list) | ls | OPEN | 아니요 | 명령별 상세 참조 |
| [format get](#format-get) | show | OPEN | 아니요 | 명령별 상세 참조 |
| [format check](#format-check) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [format preview](#format-preview) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [format set](#format-set) | — | ADMIN | 예 | 명령별 상세 참조 |
| [format reset](#format-reset) | — | ADMIN | 예 | 명령별 상세 참조 |
| [format effective](#format-effective) | — | ADMIN | 예 | 명령별 상세 참조 |
| [policy](#policy) | pol | OPEN | 아니요 | 업무 프리셋·정책 차이·유형별 적용 정책을 조회합니다 |
| [policy presets](#policy-presets) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [policy show](#policy-show) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [policy diff](#policy-diff) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [policy explain](#policy-explain) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [rule](#rule) | r,rules | OPEN | 아니요 | 내장 탐지 규칙·검증기를 조회하고 정규식을 사전 검증합니다 |
| [rule list](#rule-list) | ls | OPEN | 아니요 | 명령별 상세 참조 |
| [rule search](#rule-search) | — | OPEN | 아니요 | 내장 규칙 키워드 검색(2자 이상) |
| [rule info](#rule-info) | show | OPEN | 아니요 | 명령별 상세 참조 |
| [rule validators](#rule-validators) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [rule check](#rule-check) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [rule suggest](#rule-suggest) | — | 읽기 전용 / 적용 ADMIN | 독립 추천 불필요 / 운영 적용 필요 | 샘플 기반 보호 규칙 추천 |
| [rule add](#rule-add) | — | ADMIN | 예 | 명령별 상세 참조 |
| [rule edit](#rule-edit) | — | ADMIN | 예 | 명령별 상세 참조 |
| [rule enable](#rule-enable) | on | ADMIN | 예 | 명령별 상세 참조 |
| [rule disable](#rule-disable) | off | ADMIN | 예 | 명령별 상세 참조 |
| [rule remove](#rule-remove) | rm | ADMIN | 예 | 명령별 상세 참조 |
| [rule clone](#rule-clone) | — | ADMIN | 예 | 명령별 상세 참조 |
| [rule replace](#rule-replace) | — | ADMIN | 예 | 명령별 상세 참조 |
| [rule reset](#rule-reset) | — | ADMIN | 예 | 선택 규칙 설정 초기화 |
| [rule test](#rule-test) | — | ADMIN | 예 | 등록 강제 규칙의 합성 시험 |
| [rule configured](#rule-configured) | conf | ADMIN | 예 | 명령별 상세 참조 |

<br>

#### 초기화 및 운영 설정

| 명령 | 별칭 | 접근 | 초기화 필요 | 설명 |
|---|---|---|---|---|
| [init](#init) | — | SETUP | 아니요 | 관리자와 관리형 기본 설정을 초기화합니다. |
| [admin](#admin) | — | OPEN | 아니요 | 관리자 상태, 비밀번호 변경, 일회용 코드 복구 |
| [admin status](#admin-status) | stat | OPEN | 아니요 | 명령별 상세 참조 |
| [admin password](#admin-password) | pwd | ADMIN | 예 | 명령별 상세 참조 |
| [admin recover](#admin-recover) | — | OPEN | 예 | 명령별 상세 참조 |
| [config](#config) | cfg | OPEN | 아니요 | 기본 설정 추출, 검증, 운영 설정 조회 및 변경 |
| [config default](#config-default) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [config api-default](#config-api-default) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [config schema](#config-schema) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [config validate](#config-validate) | val | OPEN | 아니요 | 명령별 상세 참조 |
| [config search](#config-search) | — | OPEN | 아니요 | 명령별 상세 참조 |
| [config describe](#config-describe) | desc | OPEN | 아니요 | 명령별 상세 참조 |
| [config show](#config-show) | — | ADMIN | 예 | 명령별 상세 참조 |
| [config effective](#config-effective) | — | ADMIN | 예 | 명령별 상세 참조 |
| [config get](#config-get) | — | ADMIN | 예 | 명령별 상세 참조 |
| [config minimal](#config-minimal) | — | ADMIN | 예 | 명령별 상세 참조 |
| [config diff](#config-diff) | — | ADMIN | 예 | 명령별 상세 참조 |
| [config apply](#config-apply) | — | ADMIN | 예 | 명령별 상세 참조 |
| [config set](#config-set) | — | ADMIN | 예 | 명령별 상세 참조 |
| [config unset](#config-unset) | — | ADMIN | 예 | 명령별 상세 참조 |
| [config reset](#config-reset) | — | ADMIN | 예 | 명령별 상세 참조 |
| [config export](#config-export) | exp | ADMIN | 예 | 명령별 상세 참조 |
| [config import](#config-import) | imp | ADMIN | 예 | 명령별 상세 참조 |
| [config backup](#config-backup) | bak | ADMIN | 예 | 명령별 상세 참조 |
| [config history](#config-history) | hist | ADMIN | 예 | 명령별 상세 참조 |
| [config verify-backup](#config-verify-backup) | verify | ADMIN | 예 | 명령별 상세 참조 |
| [config restore](#config-restore) | res | ADMIN | 예 | 명령별 상세 참조 |
| [config reload](#config-reload) | — | ADMIN | 예 | 명령별 상세 참조 |
| [status](#status) | stat | OPEN | 아니요 | 관리형 초기화 및 설정 revision 확인 |
| [doctor](#doctor) | — | OPEN | 아니요 | 설정, 실행 환경, 감사 상태 진단 |
| [report](#report) | — | OPEN | 아니요 | 유형·규칙·정책 revision·오류별 운영 통계 조회(원문 없음) |
| [detection](#detection) | — | OPEN | 아니요 | 일반 탐지, 강제 규칙 및 유형 활성 상태 관리 |
| [detection status](#detection-status) | stat | OPEN | 예 | 명령별 상세 참조 |
| [detection enable](#detection-enable) | on | ADMIN | 예 | 명령별 상세 참조 |
| [detection disable](#detection-disable) | off | ADMIN | 예 | 명령별 상세 참조 |
| [export](#export) | exp | ADMIN | 아니요 | 서명된 설정을 비밀정보 없이 이관 파일로 내보냅니다. |
| [import](#import) | imp | ADMIN | 아니요 | 이관 파일 검사, 적용 미리보기, 선택적 병합 및 교체 |

<br>

#### 업무 설정 및 파일 검사

| 명령 | 별칭 | 접근 | 초기화 필요 | 설명 |
|---|---|---|---|---|
| [dictionary](#dictionary) | dict | OPEN | 아니요 | 업무 사전 등록, 검증 및 이관 |
| [dictionary list](#dictionary-list) | ls | ADMIN | 예 | 사전 ID 및 항목 수 조회 |
| [dictionary add](#dictionary-add) | — | ADMIN | 예 | 사전 YAML 등록·ID 병합 |
| [dictionary remove](#dictionary-remove) | rm | ADMIN | 예 | 사전 ID 삭제 |
| [dictionary import](#dictionary-import) | imp | ADMIN | 예 | 사전 YAML 가져오기 |
| [dictionary export](#dictionary-export) | exp | ADMIN | 예 | 사전 YAML 내보내기 |
| [dictionary validate](#dictionary-validate) | val | ADMIN | 예 | 사전 YAML 검사 |
| [dictionary reset](#dictionary-reset) | — | ADMIN | 예 | 사용자 사전 초기화 |
| [layout](#layout) | — | OPEN | 아니요 | 고정폭 전문 레이아웃 설정 및 검증 |
| [layout list](#layout-list) | ls | ADMIN | 예 | 레이아웃 목록 |
| [layout add](#layout-add) | — | ADMIN | 예 | 레이아웃 YAML 등록·ID 병합 |
| [layout test](#layout-test) | — | ADMIN | 예 | 합성 레코드의 선택·보호 상태 검사 |
| [layout remove](#layout-remove) | rm | ADMIN | 예 | 레이아웃 삭제 |
| [profile](#profile) | prof | OPEN | 아니요 | 업무 프로파일 상속, 선택 및 비교 |
| [profile list](#profile-list) | ls | ADMIN | 예 | 내장 프리셋·사용자 프로파일 목록 |
| [profile show](#profile-show) | — | ADMIN | 예 | 선택 프로파일과 설정 차이 |
| [profile create](#profile-create) | — | ADMIN | 예 | 신규 프로파일 YAML 등록 |
| [profile edit](#profile-edit) | — | ADMIN | 예 | 기존 프로파일 YAML 변경 |
| [profile clone](#profile-clone) | — | ADMIN | 예 | 프로파일 복제 |
| [profile activate](#profile-activate) | — | ADMIN | 예 | 운영 프로파일 선택 |
| [profile validate](#profile-validate) | val | ADMIN | 예 | ID 또는 YAML 검증 |
| [profile diff](#profile-diff) | — | ADMIN | 예 | 두 프로파일의 차이 경로 조회 |
| [scan](#scan) | — | OPEN | 예 | 원본을 보존하며 파일, 디렉터리, 아카이브를 검사합니다. |

<br>

## 3. 명령별 상세

<br>

### help

**권한:** OPEN · **초기화:** 불필요 · **별칭:** h

도움말을 표시합니다

구문: `help [명령 [하위 명령]]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar help protect
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar help --help
```

<br>

### version

**권한:** OPEN · **초기화:** 불필요 · **별칭:** ver

제품·설정 schema·유형 카탈로그 버전을 표시합니다

구문: `version`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar ver -j
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar version --help
```

<br>

### type

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

유형 카탈로그(법적 분류·위험·기본 활성·필수층·탐지 방식·기본 포맷·지원 상태)를 조회합니다

구문: `type [list|ls] [--group <그룹>]  |  type info|show <유형ID>`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar type ls
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar type --help
```

하위 명령: [`type list`](#type-list), [`type info`](#type-info)

<br>

### type list

**권한:** OPEN · **초기화:** 불필요 · **별칭:** ls

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar type list --search 전화 --limit 5
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar type list --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--group` | — | 필요 | 그룹으로 거릅니다(예: IDENTITY, SENSITIVE, CREDIT) |

<br>

### type info

**권한:** OPEN · **초기화:** 불필요 · **별칭:** show

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar type show EMAIL
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar type info --help
```

<br>

### detect

**권한:** OPEN · **초기화:** 운영 모드 필요, 독립 API 불필요 · **별칭:** det

텍스트의 개인정보·비밀정보를 탐지합니다(원문 출력 없음, 발견 시 종료 코드 1)

구문: `detect [-f 파일] [-t 유형,...] [--mode 모드] [--preset 프리셋] [-e]   (입력: stdin 또는 -f)`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar det -f example.txt -e
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar detect --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--api` | — | 없음 | 독립 API 내장 기본값 선택, 운영 저장소 미사용 |
| `--config` | — | 필요 | 독립 API 기준 YAML |
| `--overlay-file` | — | 필요 | 추가 기준 YAML(뒤 파일 우선) |
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |
| `--mode` | — | 필요 | 탐지 모드(PRECISION, BALANCED, PROTECTION) |
| `--preset` | — | 필요 | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |
| `--explain` | `-e` | 없음 | 처리 근거를 함께 표시합니다 |

<br>

### verify

**권한:** OPEN · **초기화:** 운영 모드 필요, 독립 API 불필요 · **별칭:** 없음

보호되지 않은 개인정보가 남았는지 검사합니다(미보호 시 종료 코드 1)

구문: `verify [-f 파일] [--preset 프리셋] [--action 유형=액션,...]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar verify -f protected.txt
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar verify --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--api` | — | 없음 | 독립 API 내장 기본값 선택, 운영 저장소 미사용 |
| `--config` | — | 필요 | 독립 API 기준 YAML |
| `--overlay-file` | — | 필요 | 추가 기준 YAML(뒤 파일 우선) |
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |
| `--mode` | — | 필요 | 탐지 모드(PRECISION, BALANCED, PROTECTION) |
| `--preset` | — | 필요 | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |
| `--action` | — | 필요 | 유형별 액션(예: EMAIL=HMAC,PHONE_MOBILE=REDACT) |

<br>

### mask

**권한:** OPEN · **초기화:** 필요 · **별칭:** m

텍스트를 비가역 마스킹합니다. -t를 주면 줄마다 해당 유형 값으로 마스킹합니다

구문: `mask [-f 파일] [-o 출력] [--preset 프리셋]  |  mask -t 유형 [--format 표현식] [-f 파일]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar mask -t PHONE_MOBILE --format KEEP_LAST:4 -f phone.txt
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar mask --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--force` | — | 없음 | 기존 출력 파일을 덮어씁니다 |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |
| `--format` | `--fmt` | 필요 | 마스킹 표현식(예: KEEP_LAST:4, KEEP:2,2;CHAR:#) |
| `--mode` | — | 필요 | 탐지 모드(PRECISION, BALANCED, PROTECTION) |
| `--preset` | — | 필요 | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |
| `--fail-open` | — | 없음 | 검사하지 못한 구간을 원문 그대로 둡니다(기본은 안전 표식으로 대체, 권장하지 않음) |

<br>

### protect

**권한:** OPEN · **초기화:** 필요 · **별칭:** prot

정책 액션(마스킹·REDACT·HMAC·암호화 등)을 적용해 보호합니다

구문: `protect [-f 파일/디렉터리] [-o 출력] [-r] [--include 패턴] [--exclude 패턴] [--preset 프리셋] [--action 유형=액션,...] [-n] [-e] [--key-file 파일]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar prot -f example.txt -o protected.txt
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar protect --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--force` | — | 없음 | 기존 출력 파일을 덮어씁니다 |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |
| `--mode` | — | 필요 | 탐지 모드(PRECISION, BALANCED, PROTECTION) |
| `--preset` | — | 필요 | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |
| `--action` | — | 필요 | 유형별 액션(예: EMAIL=HMAC,PHONE_MOBILE=REDACT) |
| `--explain` | `-e` | 없음 | 처리 근거를 함께 표시합니다 |
| `--dry-run` | `-n` | 없음 | 결과를 쓰지 않고 예상 처리만 표시합니다 |
| `--fail-open` | — | 없음 | 검사하지 못한 구간을 원문 그대로 둡니다(기본은 안전 표식으로 대체, 권장하지 않음) |
| `--key-file` | — | 필요 | 암호화 키 파일(32바이트 또는 32바이트의 Base64) |
| `--hmac-key-file` | — | 필요 | HMAC 가명 키 파일(32바이트 또는 32바이트의 Base64) |
| `--key-id` | — | 필요 | 키 ID(기본 k1) |
| `--input-format` | — | 필요 | 입력 형식 AUTO, TEXT, JSON, XML, CSV, TSV, PROPERTIES, YAML |
| `--recursive` | `-r` | 없음 | 하위 디렉터리 보호 |
| `--include` | — | 필요 | 상대 경로 포함 Glob 또는 `regex:` 패턴 |
| `--exclude` | — | 필요 | 상대 경로 제외 패턴(포함보다 우선) |

디렉터리 보호는 `-o`가 필수입니다. 실제 파일별 상태와 종료 코드를 함께 확인합니다. [파일 처리 예제](../guide/09-inputs.md)

<br>

### validate

**권한:** OPEN · **초기화:** 운영 모드 필요, 독립 API 불필요 · **별칭:** val

줄마다 값이 유형 형식에 맞는지 검사합니다(값은 다시 출력하지 않음)

구문: `validate -t 유형 [-f 파일]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar validate -t PHONE_MOBILE -f phone.txt
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar validate --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--api` | — | 없음 | 독립 API 내장 기본값 선택, 운영 저장소 미사용 |
| `--config` | — | 필요 | 독립 API 기준 YAML |
| `--overlay-file` | — | 필요 | 추가 기준 YAML(뒤 파일 우선) |
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |

<br>

### classify

**권한:** OPEN · **초기화:** 운영 모드 필요, 독립 API 불필요 · **별칭:** cls

줄마다 값의 보호 상태(원문·부분 가림·암호화 형태 등)를 분류합니다

구문: `classify [-f 파일]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar classify -f input.txt
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar classify --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--api` | — | 없음 | 독립 API 내장 기본값 선택, 운영 저장소 미사용 |
| `--config` | — | 필요 | 독립 API 기준 YAML |
| `--overlay-file` | — | 필요 | 추가 기준 YAML(뒤 파일 우선) |
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |

<br>

### simulate

**권한:** OPEN · **초기화:** 운영 모드 필요, 독립 API 불필요 · **별칭:** sim

정책 적용 전 예상 결과와 정책 변경 전후 차이를 확인합니다(설정·원본 불변)

구문: `simulate [--api] [--config YAML] [--overlay-file YAML] [--candidate-file YAML] [-o preview] [-f 파일] [--base-preset 기준] [--preset 후보] [--action 유형=액션,...]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar simulate -f input.txt --base-preset DEFAULT --preset STRICT
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar simulate --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--api` | — | 없음 | 독립 API 내장 기본값 선택, 운영 저장소 미사용 |
| `--config` | — | 필요 | 독립 API 기준 YAML |
| `--overlay-file` | — | 필요 | 추가 기준 YAML(뒤 파일 우선) |
| `--candidate-file` | — | 필요 | 독립 기준 설정에 병합할 비교 후보 YAML |
| `--output` | `-o` | 필요 | 독립 API의 후보(없으면 현재) 예상 결과를 새 비공개 파일에 저장, 덮어쓰기 불가 |
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |
| `--mode` | — | 필요 | 탐지 모드(PRECISION, BALANCED, PROTECTION) |
| `--base-preset` | — | 필요 | 비교 기준 프리셋(기본 DEFAULT) |
| `--preset` | — | 필요 | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |
| `--action` | — | 필요 | 유형별 액션(예: EMAIL=HMAC,PHONE_MOBILE=REDACT) |

<br>

### encrypt

**권한:** OPEN · **초기화:** 필요 · **별칭:** enc

줄마다 값을 JPK1 봉투로 암호화합니다(키는 파일로만 받음)

구문: `encrypt --key-file 파일 [--key-id ID] [-f 파일] [-o 출력]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar encrypt -f input.txt --key-file key.bin -o encrypted.txt
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar encrypt --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--force` | — | 없음 | 기존 출력 파일을 덮어씁니다 |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |
| `--key-file` | — | 필요 | 암호화 키 파일(32바이트 또는 32바이트의 Base64) |
| `--key-id` | — | 필요 | 키 ID(기본 k1) |

<br>

### decrypt

**권한:** ADMIN · **초기화:** 필요 · **별칭:** dec

인증 후 보호된 출력 파일로 복호화

구문: `decrypt -f <봉투 파일> -o <새 파일> [--key-file <파일>] [--admin-pass-file <파일>]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar decrypt -f encrypted.txt --key-file key.bin -o decrypted.txt
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar decrypt --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |
| `--key-file` | — | 필요 | 암호화 키 파일(32바이트 또는 32바이트의 Base64) |
| `--key-id` | — | 필요 | 키 ID(기본 k1) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### test

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

seed 기반 합성 데이터를 생성합니다(정상·비정상·경계·오탐 유사, 실제 개인정보 아님)

구문: `test generate|gen [--seed N] [--count N] [--as text|jsonl] [--pattern 정규식 | --pattern-file UTF-8파일] [--max-length N] [-t 유형 --kind VALID|INVALID|BOUNDARY|NEGATIVE] [-o 출력]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar test generate --seed 17 --count 3 -t PHONE_MOBILE --kind INVALID
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar test --help
```

하위 명령: [`test generate`](#test-generate)

<br>

### test generate

**권한:** OPEN · **초기화:** 불필요 · **별칭:** gen

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar test gen --seed 17 --count 2
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar test generate --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--seed` | — | 필요 | 재현용 seed(기본 1) |
| `--count` | — | 필요 | 생성 개수(1~10000, 기본 10) |
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |
| `--kind` | — | 필요 | 생성 종류(VALID, INVALID, BOUNDARY, NEGATIVE) |
| `--as` | — | 필요 | 출력 형태(text 또는 jsonl) |
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--force` | — | 없음 | 기존 출력 파일을 덮어씁니다 |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |

`--as`는 `text`(기본)와 `jsonl`만 허용하며 다른 값은 종료 코드 2입니다. `-t`와 `--kind`를 함께 주면 `text`는 그 값이 들어간 문장을, `jsonl`은 줄마다 값 하나를 JSON 문자열로 출력합니다. `VALID`는 형식·검증기를 통과하는 값, `INVALID`는 체크섬·날짜·자릿수 등이 틀려 `VALID`와 다른 값, `BOUNDARY`는 구분자 생략·전각 숫자 등 경계 형식, `NEGATIVE`는 개인정보처럼 보이지만 아닌 값입니다. 같은 seed는 같은 결과를 만듭니다.

<br>

### format

**권한:** OPEN · **초기화:** 불필요 · **별칭:** fmt

마스킹 표현식 목록·유형별 적용 포맷·검사·미리보기

구문: `format list|ls  |  get <유형> [--preset P]  |  check -t 유형 --format 표현식  |  preview -t 유형 [--format 표현식] [-f 파일]  |  effective -t 유형  |  set -t 유형 --format 표현식  |  reset -t 유형`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar format check -t PHONE_MOBILE --format KEEP_LAST:4
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar format --help
```

하위 명령: [`format list`](#format-list), [`format get`](#format-get), [`format check`](#format-check), [`format preview`](#format-preview), [`format set`](#format-set), [`format reset`](#format-reset), [`format effective`](#format-effective)

<br>

### format list

**권한:** OPEN · **초기화:** 불필요 · **별칭:** ls

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar format list
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar format list --help
```

<br>

### format get

내장 기본값 또는 명시한 프리셋의 포맷을 조회합니다. 관리형 유효 포맷은 `format effective`로 확인합니다.

**권한:** OPEN · **초기화:** 불필요 · **별칭:** show

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar fmt show EMAIL
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar format get --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |
| `--preset` | — | 필요 | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |

<br>

### format check

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar format check -t PHONE_MOBILE --format KEEP_LAST:4
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar format check --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |
| `--format` | `--fmt` | 필요 | 마스킹 표현식(예: KEEP_LAST:4, KEEP:2,2;CHAR:#) |

<br>

### format preview

내장 기본값·명시 프리셋 또는 독립 YAML 병합 설정 기준의 표현식 시험입니다. 운영 설정을 저장하거나 수정하지 않습니다. 현재 운영 포맷과 비교할 때 `format effective` 및 실제 `mask` 결과를 함께 확인합니다.

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar format preview -t EMAIL --format EMAIL_LOCAL -f input.txt
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar format preview --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--api` | — | 없음 | 독립 API 내장 기본값 선택, 운영 저장소 미사용 |
| `--config` | — | 필요 | 독립 API 기준 YAML |
| `--overlay-file` | — | 필요 | 추가 기준 YAML(뒤 파일 우선) |
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |
| `--format` | `--fmt` | 필요 | 마스킹 표현식(예: KEEP_LAST:4, KEEP:2,2;CHAR:#) |
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |
| `--preset` | — | 필요 | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |

<br>

### format set

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar format set -t PHONE_MOBILE --format KEEP_LAST:4
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar format set --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |
| `--format` | `--fmt` | 필요 | 마스킹 표현식(예: KEEP_LAST:4, KEEP:2,2;CHAR:#) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### format reset

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar format reset -t PHONE_MOBILE
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar format reset --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### format effective

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar format effective -t PHONE_MOBILE
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar format effective --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### policy

**권한:** OPEN · **초기화:** 불필요 · **별칭:** pol

업무 프리셋·정책 차이·유형별 적용 정책을 조회합니다

구문: `policy presets  |  policy show|diff [--preset P] [--base-preset B]  |  policy explain -t 유형 [--preset P]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar policy presets
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar policy --help
```

하위 명령: [`policy presets`](#policy-presets), [`policy show`](#policy-show), [`policy diff`](#policy-diff), [`policy explain`](#policy-explain)

<br>

### policy presets

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar policy presets
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar policy presets --help
```

<br>

### policy show

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar policy show --preset FINANCE
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar policy show --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--preset` | — | 필요 | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |
| `--base-preset` | — | 필요 | 비교 기준 프리셋(기본 DEFAULT) |

<br>

### policy diff

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar policy diff --preset STRICT --base-preset DEFAULT
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar policy diff --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--preset` | — | 필요 | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |
| `--base-preset` | — | 필요 | 비교 기준 프리셋(기본 DEFAULT) |

<br>

### policy explain

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar policy explain -t CARD_PAN --preset FINANCE
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar policy explain --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--preset` | — | 필요 | 업무 프리셋(DEFAULT, WAS_LOG, FINANCE, MEDICAL, HR, SECRET, AUDIT, STRICT) |
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |

<br>

### rule

**권한:** OPEN · **초기화:** 불필요 · **별칭:** r,rules

내장 탐지 규칙·검증기를 조회하고 정규식을 사전 검증합니다

구문: `rule list|ls [-t 유형]  |  search <검색어>  |  info <규칙ID>  |  validators  |  check --pattern 정규식|--pattern-file 파일 [-f 입력]  |  suggest [-f 샘플] --marked|--target-file 파일|--select 줄:열-줄:열 [-o 파일|--apply]  |  configured  |  add|edit -f YAML  |  enable|disable|remove <ID>  |  clone <원본ID> <새ID>  |  replace <내장ID> -f YAML  |  reset [--kind forced|automatic]  |  test`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule search phone
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule --help
```

하위 명령: [`rule list`](#rule-list), [`rule search`](#rule-search), [`rule info`](#rule-info), [`rule validators`](#rule-validators), [`rule check`](#rule-check), [`rule suggest`](#rule-suggest), [`rule add`](#rule-add), [`rule edit`](#rule-edit), [`rule enable`](#rule-enable), [`rule disable`](#rule-disable), [`rule remove`](#rule-remove), [`rule clone`](#rule-clone), [`rule replace`](#rule-replace), [`rule reset`](#rule-reset), [`rule test`](#rule-test), [`rule configured`](#rule-configured)

<br>

### rule list

**권한:** OPEN · **초기화:** 불필요 · **별칭:** ls

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule list -t PHONE_LANDLINE
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule list --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |

<br>

### rule search

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

규칙 ID, 유형 ID·한영 이름, 탐지 방식, 검증기에서 2자 이상의 키워드를 검색합니다.

```bash
# 전화번호 관련 내장 규칙 검색
java -jar java-privacy-kit-0.1.0.jar rule search PHONE
```

<br>

### rule info

**권한:** OPEN · **초기화:** 불필요 · **별칭:** show

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule info PHONE_LANDLINE.pattern
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule info --help
```

<br>

### rule validators

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule validators
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule validators --help
```

<br>

### rule check

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar r check --pattern "[A-Z]"
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule check --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--type` | `-t` | 필요 | 유형 ID(detect는 쉼표 목록) |
| `--pattern` | — | 필요 | 검사할 정규식 |
| `--pattern-file` | — | 필요 | 검사할 정규식 파일(UTF-8, 셸 인용 문제를 피할 때) |
| `--format` | `--fmt` | 필요 | 마스킹 표현식(예: KEEP_LAST:4, KEEP:2,2;CHAR:#) |
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |

<br>

### rule suggest

샘플과 보호할 대상 하나 이상을 지정하여 현재 정책을 검사하고 필요한 최소 설정 후보를 생성합니다. 기본 추천은 읽기 전용이며 독립 추천에는 관리자 초기화가 필요하지 않습니다. 관리형 설정 조회는 해당 접근 계약을 따르고, 영구 적용은 관리자 인증 및 변경 확인이 필요합니다.

```bash
# 대화형 시작
java -jar java-privacy-kit-0.1.0.jar rule suggest
# 표시된 샘플 파일로 추천
java -jar java-privacy-kit-0.1.0.jar rule suggest -f advisor-sample.txt --marked
# 상세 도움말
java -jar java-privacy-kit-0.1.0.jar rule suggest --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--api` | — | 없음 | 독립 API 내장 기본값 선택, 운영 저장소 미사용 |
| `--overlay-file` | — | 필요 | 추가 기준 YAML(뒤 파일 우선) |
| `--file` | `-f` | 필요 | 샘플 파일(없으면 stdin, UTF-8 기본) |
| `--charset` | — | 필요 | 샘플 파일 문자셋 |
| `--input-format` | — | 필요 | 샘플 해석 형식 AUTO(기본), TEXT, JSON, XML, CSV, TSV, PROPERTIES, YAML |
| `--marked` | — | 없음 | 입력의 `[[값]]` 표시를 보호 대상으로 사용(실제 `[[`는 `\[[`) |
| `--target-file` | — | 필요 | 보호할 값 목록 파일(한 줄에 하나, 모든 발생 위치) |
| `--select` | — | 필요 | 위치 `줄:열-줄:열`(1부터, 끝 열 포함, 쉼표로 여러 개) |
| `--negative-file` | — | 필요 | 보호하면 안 되는 정상 샘플(오탐 제외 룰로 자동 등록하지 않음) |
| `--type` | `-t` | 필요 | 보호 유형 코드 또는 `CUSTOM:ID`(생략 시 자동 분류) |
| `--format` | `--fmt` | 필요 | 요청 보호 수준(기본 `ALL;SEPARATORS:MASK`: 지정 범위 전체 가림) |
| `--config` | — | 필요 | 독립 API 기본값에 이 YAML을 더한 설정을 기준으로 추천 |
| `--output` | `-o` | 필요 | 검증된 추천의 최소 YAML을 별도 경로에 저장 |
| `--force` | — | 없음 | 기존 일반 출력 파일 교체; 입력·JAR·운영 및 인증 파일 제외 |
| `--apply` | — | 없음 | 샘플 검증을 통과한 추천을 운영 설정에 적용(관리자 인증·확인) |
| `--pick` | — | 필요 | 저장·적용할 추천 번호(1~3, 기본 1) |
| `--fixed-width` | — | 필요 | `BYTE` 또는 `CODE_POINT` 고정폭 전문의 필드 추천. 양성 샘플은 레코드 한 건씩 사용 |
| `--explain` | `-e` | 없음 | 대상별 위치·상태와 모든 추천 표시 |
| `--admin-pass-file` | — | 필요 | `--apply`용 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 적용 확인 |

평가 기준은 `--api`/`--config`/`--overlay-file`을 주면 독립 API 기본값과 지정 YAML 순서 병합, 초기화된 운영 홈이면 운영 설정, 그 밖에는 독립 기본값(`api-default`)입니다. 결과 첫 줄과 JSON `basis`에 표시합니다. 대화형이 아닌 입력은 `--marked`, `--target-file`, `--select` 중 하나가 필요하며 프롬프트를 출력하거나 무한 대기하지 않습니다(종료 코드 2). 보호할 실제 값을 명령행 인자로 전달하지 마세요. 직접 입력은 마침표만 있는 줄로 종료하고, 원문에 해당 줄이 있으면 파일을 사용합니다. 대화형·파일·stdin의 옵션 의미는 동일하며 선택 방식이 충돌하면 안내를 확인합니다.

추천 상태는 JSON `status`에 표시합니다. `ALREADY_PROTECTED` 또는 선택한 후보가 `VERIFIED`이면 종료 코드 0, `NEEDS_REVIEW` 또는 `UNAVAILABLE`이면 3입니다. 파일 저장(`-o`)과 운영 적용(`--apply`)은 한 실행에서 한 가지를 선택합니다. 독립 API 모드 또는 초기화되지 않은 홈에서 `--apply`는 종료 코드 2입니다. 대화형 메뉴 7에서 대상별 유형·형식을 수정하고, `TYPE_SELECTION_CONFLICT`이면 선택을 다시 확인합니다. 한도는 양성·음성 합계 샘플 50개, 대상 100개, 전체 100,000 UTF-16 코드 단위, 그룹 10개, 추천 3개입니다.

결과에는 현재 보호 수준, 추천 이유, 최소 변경 YAML, 대상별 검증 상태, 추가 보호와 충돌, 적용 방법이 포함됩니다. 추천을 저장만 해서는 운영 설정이 바뀌지 않습니다. 대화형 저장 오류·덮어쓰기 거절 후에는 경로를 다시 입력할 수 있고 `:back`으로 추천 메뉴에 돌아갑니다. 저장 후 안내는 실제 경로를 사용하며 Java 문자열과 셸 경로 인용을 구분합니다. 비대화형 `-o` 오류는 종료 코드와 진단으로 반환됩니다. [단계별 사용법](../guide/07-rules.md#샘플로-마스킹-규칙-추천받기).

<br>

### rule add

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule add --kind forced -f rule.yml
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule add --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--kind` | — | 필요 | 규칙 종류 forced 또는 automatic |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### rule edit

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule edit --kind forced -f rule.yml
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule edit --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--kind` | — | 필요 | 규칙 종류 forced 또는 automatic |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### rule enable

**권한:** ADMIN · **초기화:** 필요 · **별칭:** on

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule enable DEMO_EMP_ID
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule enable --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--kind` | — | 필요 | 규칙 종류 forced 또는 automatic |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### rule disable

**권한:** ADMIN · **초기화:** 필요 · **별칭:** off

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule disable DEMO_EMP_ID
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule disable --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--kind` | — | 필요 | 규칙 종류 forced 또는 automatic |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### rule remove

**권한:** ADMIN · **초기화:** 필요 · **별칭:** rm

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule remove DEMO_EMP_ID
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule remove --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--kind` | — | 필요 | 규칙 종류 forced 또는 automatic |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### rule clone

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule clone DEMO_EMP_ID DEMO_EMP_ID_COPY
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule clone --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--kind` | — | 필요 | 규칙 종류 forced 또는 automatic |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### rule replace

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule replace PHONE_LANDLINE.pattern -f rule.yml
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule replace --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### rule reset

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

옵션을 생략하면 내장 규칙별 설정·보호 제외·비활성 그룹을 초기화합니다. `--kind forced`는 등록 강제 규칙 전체, `--kind automatic`은 등록 사용자 자동 패턴 전체를 삭제합니다. 다른 설정은 유지합니다. 먼저 백업하고 변경 범위를 확인하세요.

| 옵션 | 약어 | 값 | 설명 |
|---|---|---|---|
| `--kind` | — | 필요 | forced 또는 automatic |
| `--admin-pass-file` | — | 필요 | 권한 제한 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

```bash
# 내장 규칙 설정만 초기화(관리자 인증 및 확인)
java -jar java-privacy-kit-0.1.0.jar rule reset
```

<br>

### rule test

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

등록된 강제 규칙에 포함된 합성 테스트를 실행합니다. 실제 실행된 케이스와 통과·실패·미실행 범위를 구분하여 확인합니다. 실패 규칙 ID를 반환하며 실패가 있으면 종료 코드 1입니다. 입력과 기대 출력이 다른 양성 케이스는 출력이 기대값과 같고 그 규칙 자신이 해당 값을 보호했을 때만 통과합니다. 다른 규칙이나 자동 탐지가 같은 결과를 만들어도 통과로 보지 않습니다. 테스트 케이스가 없는 규칙이나 실제 데이터 전체의 정확도를 보증하는 시험은 아닙니다.

| 옵션 | 약어 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한 제한 관리자 비밀번호 파일 |

```bash
# 등록 강제 규칙 시험(관리자 인증)
java -jar java-privacy-kit-0.1.0.jar rule test
```

<br>

### rule configured

**권한:** ADMIN · **초기화:** 필요 · **별칭:** conf

사용자 규칙 목록을 보거나 `rule configured <ID> -j`로 설정 항목, 시험 케이스 수, 출처(`source`), 최초 작성 revision(`createdRevision`), 최종 변경 revision(`updatedRevision`) 및 제외 조건 요약(`exclusions`)을 확인합니다. 이력이 없는 과거 규칙의 작성 revision은 추정하지 않습니다. 제외 리터럴·정규식·시험 입력 원문은 반환하지 않으며 일부 설명은 `[hidden]`으로 표시됩니다. 강제 규칙의 운영 그룹과 정규식 캡처 그룹은 별개입니다.

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar rule configured --kind forced
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar rule configured --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--kind` | — | 필요 | 규칙 종류 forced 또는 automatic |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### init

**권한:** SETUP · **초기화:** 불필요 · **별칭:** 없음

관리자와 관리형 기본 설정을 초기화합니다.

구문: `init [--new-pass-file <파일> --recovery-output <파일> --yes]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar init
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar init --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--new-pass-file` | — | 필요 | 권한이 제한된 새 관리자 비밀번호 파일 |
| `--recovery-output` | — | 필요 | 새 복구 코드를 저장할 신규 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### admin

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

관리자 상태, 비밀번호 변경, 일회용 코드 복구

구문: `admin status | password | recover`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar admin status
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar admin --help
```

하위 명령: [`admin status`](#admin-status), [`admin password`](#admin-password), [`admin recover`](#admin-recover)

<br>

### admin status

**권한:** OPEN · **초기화:** 불필요 · **별칭:** stat

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar admin status
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar admin status --help
```

<br>

### admin password

**권한:** ADMIN · **초기화:** 필요 · **별칭:** pwd

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar admin password
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar admin password --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--new-pass-file` | — | 필요 | 권한이 제한된 새 관리자 비밀번호 파일 |
| `--recovery-output` | — | 필요 | 새 복구 코드를 저장할 신규 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### admin recover

**권한:** OPEN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar admin recover --recovery-code-file recovery-code.txt
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar admin recover --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--recovery-code-file` | — | 필요 | 권한이 제한된 일회용 복구 코드 파일 |
| `--new-pass-file` | — | 필요 | 권한이 제한된 새 관리자 비밀번호 파일 |
| `--recovery-output` | — | 필요 | 새 복구 코드를 저장할 신규 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### config

**권한:** OPEN · **초기화:** 불필요 · **별칭:** cfg

기본 설정 추출, 검증, 운영 설정 조회 및 변경

구문: `config default | api-default | schema | validate -f <파일> | search <검색어> | describe <항목> | show | effective | get <항목> | minimal | diff -f <파일> | apply -f <파일> | set <항목> <값> | unset <항목> | reset | export | import | backup | history | verify-backup <리비전> | restore <리비전> | reload`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar cfg default
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config --help
```

하위 명령: [`config default`](#config-default), [`config api-default`](#config-api-default), [`config schema`](#config-schema), [`config validate`](#config-validate), [`config search`](#config-search), [`config describe`](#config-describe), [`config show`](#config-show), [`config effective`](#config-effective), [`config get`](#config-get), [`config minimal`](#config-minimal), [`config diff`](#config-diff), [`config apply`](#config-apply), [`config set`](#config-set), [`config unset`](#config-unset), [`config reset`](#config-reset), [`config export`](#config-export), [`config import`](#config-import), [`config backup`](#config-backup), [`config history`](#config-history), [`config verify-backup`](#config-verify-backup), [`config restore`](#config-restore), [`config reload`](#config-reload)

<br>

### config default

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar cfg default -o jpk-example.yml
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config default --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--force` | — | 없음 | 기존 출력 파일 덮어쓰기 허용 |

<br>

### config api-default

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar cfg api-default -o jpk-api.yml
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config api-default --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--force` | — | 없음 | 기존 출력 파일 덮어쓰기 허용 |

<br>

### config schema

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config schema -o jpk-schema.json
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config schema --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--force` | — | 없음 | 기존 출력 파일 덮어쓰기 허용 |

<br>

### config validate

**권한:** OPEN · **초기화:** 불필요 · **별칭:** val

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar cfg val -f jpk-example.yml
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config validate --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |

<br>

### config search

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config search maxInputChars
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config search --help
```

<br>

### config describe

**권한:** OPEN · **초기화:** 불필요 · **별칭:** desc

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config describe detection.contextAfter
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config describe --help
```

<br>

### config show

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config show
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config show --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### config effective

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config effective
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config effective --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### config get

설정의 실제 키 값과 출처를 확인합니다. 일반 키 예: `config get detection.contextAfter`. 유형별 설정 키는 정확한 유형 ID를 사용합니다. 스키마의 설명은 `config describe`로 확인합니다.

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config get detection.contextAfter
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config get --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### config minimal

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

운영 기본값과 다른 항목만 추출합니다. 변경값이 없으면 빈 YAML이 반환될 수 있으며, 빈 YAML은 유효한 기본 설정 입력입니다.

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config minimal -o jpk-minimal.yml
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config minimal --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--force` | — | 없음 | 기존 출력 파일 덮어쓰기 허용 |

<br>

### config diff

운영 설정 변경 전 반드시 후보 파일의 변경 경로를 확인합니다. 원하지 않는 규칙 삭제나 설정 초기화가 포함된 경우 적용하지 않습니다. 규칙이 변경되면 JSON 미리보기의 `warnings`에 `CONFIRMED`(동일 탐색 조건), `SAMPLE_OVERLAP`(합성 표본의 보호 구간 중첩), `POTENTIAL`(교집합 여부 미확정)이 표시됩니다. 표본·경고 개수는 제한되며 `truncated`는 경고 목록이 잘렸음을 뜻합니다. 경고가 없더라도 모든 정규식의 비중첩이 입증된 것은 아닙니다.

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config diff -f jpk-example.yml
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config diff --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |

<br>

### config apply

검증된 운영 설정 변경에 사용합니다. 현재 설정·백업 및 변경 경로를 확인한 후 적용하고 실제 유효 설정과 합성 입력으로 결과를 확인합니다. [운영 설정 변경 절차](../guide/11-operations.md#운영-설정을-안전하게-변경하기).

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config apply -f jpk-example.yml
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config apply --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### config set

하나의 설정을 변경합니다. 예: `config set detection.contextAfter 13`. 관리자 인증과 변경 확인이 필요합니다.

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config set detection.contextAfter 13
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config set --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### config unset

명시 설정을 제거해 상위 기본값으로 복원합니다. 규칙 목록 항목은 해당 ID 기반 관리 명령을 사용합니다.

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config unset detection.contextAfter
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config unset --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### config reset

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config reset
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config reset --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### config export

**권한:** ADMIN · **초기화:** 필요 · **별칭:** exp

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config export -o bundle.json
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config export --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--select` | — | 필요 | 설정 섹션 목록(detection, policy, protect, patterns, rules) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### config import

**권한:** ADMIN · **초기화:** 필요 · **별칭:** imp

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config import -f bundle.json --dry-run
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config import --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--select` | — | 필요 | 설정 섹션 목록(detection, policy, protect, patterns, rules) |
| `--replace` | — | 없음 | 선택 섹션을 교체 |
| `--on-conflict` | — | 필요 | 같은 규칙·패턴 ID의 충돌 처리(error, keep, replace) |
| `--dry-run` | `-n` | 없음 | 결과를 쓰지 않고 예상 처리만 표시합니다 |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### config backup

**권한:** ADMIN · **초기화:** 필요 · **별칭:** bak

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config backup
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config backup --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### config history

**권한:** ADMIN · **초기화:** 필요 · **별칭:** hist

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config history
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config history --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### config verify-backup

**권한:** ADMIN · **초기화:** 필요 · **별칭:** verify

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config verify-backup 2
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config verify-backup --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### config restore

**권한:** ADMIN · **초기화:** 필요 · **별칭:** res

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config restore 2
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config restore --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### config reload

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar config reload
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar config reload --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### status

**권한:** OPEN · **초기화:** 불필요 · **별칭:** stat

관리형 초기화 및 설정 revision 확인

구문: `status`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar stat
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar status --help
```

`agents`에는 Agent JVM별 상태가 표시됩니다. 값 집합이 정해진 진단 필드만 보이고, 알 수 없는 값은 `UNKNOWN`입니다.

최상위 `configState`는 CLI가 읽은 운영 설정 상태입니다. 초기화 전이면 `DEFAULT`, 서명 검증된 설정이면 `OK`, 마지막 정상 설정으로 대체했으면 `DEGRADED`, 읽지 못하면 `FAILED`와 `errorCode`가 표시됩니다. Agent 상태 파일을 모두 읽지 못하면 `agentStatus`가 나타납니다. 상태 디렉터리를 읽지 못하면 `UNREADABLE`, 상태 파일이 조회 상한(256개)을 넘으면 최근 파일만 읽어 `PARTIAL`로 표시하고 읽지 않은 파일 수를 `agentsOmitted`에 표시합니다. 개별 파일을 해석하지 못하면 해당 항목의 `coverage`가 `UNKNOWN`입니다. 이때 `agents` 목록은 전체 JVM 상태가 아닙니다.

| 필드 | 의미 |
|---|---|
| `product`, `started` | Agent 제품 버전과 시작 시각(epoch ms) |
| `savedRevision`, `activeRevision`, `configState` | 저장된 설정, 실제 적용된 설정, 적용 상태(`OK`, 마지막 정상 설정 사용 `DEGRADED`, 변경 거부 `REJECTED`, Hot Reload를 끈 상태에서 저장만 된 변경 `PENDING_RELOAD`) |
| `julOutputHook`, `julRegistrationHook`, `julFormatterHook`, `juliOutputHook` | JUL 출력 시작부·Handler 등록·Formatter·Tomcat JULI 연결 상태 |
| `logbackOutputHook`, `log4jOutputHook` | `HOOKED`, `NOT_PRESENT`, `UNSUPPORTED`, `FAILED` |
| `logbackUnverifiedAppenders`, `logbackRejectedAppenders` | 보호를 확인하지 못했거나 거부한 Logback appender 수 |
| `protectionPoint` | 보호 지점(`JUL_FORMATTED_OUTPUT`) |
| `stdio` | 표준 출력 보호 상태(`INSTALLED`, `DISABLED`, `UNSUPPORTED_CHARSET`) |
| `javaVersion`, `server`, `agentLoader` | 실행 Java 버전, 시스템 속성으로 확인한 WAS 종류, Agent 로더 격리(`ISOLATED`/`SYSTEM`) |
| `agentLoaderClass` | Agent 클래스를 읽은 로더의 클래스 이름(부트스트랩 로더면 `BOOTSTRAP`). 경로·사용자 정보는 기록하지 않습니다. |
| `resourceDelegation` | JPK 클래스와 내장 리소스를 같은 JAR에서 읽으면 `SAME_SOURCE`, 다른 JAR에서 읽으면 `MIXED_DELEGATION`, 로더가 위치를 알려 주지 않거나 클래스·리소스 디렉터리가 분리된 개발 배치면 `UNKNOWN` |
| `applicationApi` | 애플리케이션 클래스패스의 JPK API 사본(`NOT_PRESENT`, Agent와 같은 `SAME_JAR`, 별도 `SEPARATE_JAR`) |
| `applicationApiVersion`, `versionCompatibility` | 사본이 있을 때 그 버전과 Agent 버전 호환 상태(`COMPATIBLE`, `MISMATCH`, 사본이 없으면 `NOT_APPLICABLE`, 버전을 읽지 못하면 `UNKNOWN`) |
| `heartbeat` | `RECENT`(최근 기록), `STALE`(기록이 오래됨), `EXITED`(같은 호스트에서 그 PID가 종료됨, Java 9 이상 CLI에서 판단), `STOPPED`, `DISABLED` |

<br>

### doctor

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

설정, 실행 환경, 감사 상태 진단

구문: `doctor`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar doctor -j
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar doctor --help
```

`doctor`는 `status`의 내용에 다음 진단을 더합니다. 진단 결과는 필드로 알리며 종료 코드는 0입니다.

| 필드 | 의미 |
|---|---|
| `protectionCanary` | 합성 값으로 현재 CLI 보호 경로를 확인한 결과. 원문이 없고 검사가 완전할 때만 `PROTECTED`, 입력 한도·작업량 초과 등으로 안전 대체되면 `PARTIAL`, 원문이 남거나 오류면 `FAILED` |
| `protectionCompleteness` | canary 보호 결과의 완전성 |
| `audit` | 감사 로그 체인 검증 결과(`OK`/`FAILED`) |
| `homePermissions` | 관리 홈이 소유자 전용이면 `OWNER_ONLY`, 아니면 `NOT_PRIVATE` |
| `charsets`, `defaultCharset` | 문자셋 가용성과 JVM 기본 문자셋 |
| `crypto` | AES-GCM, HmacSHA256, SHA-256 사용 가능 여부 |
| `apiLocation` | 실제 로딩된 JPK JAR 파일 이름(디렉터리 경로 제외) |
| `resourceDelegation` | CLI 자신의 클래스·리소스 로딩 경계(`SAME_SOURCE`, `MIXED_DELEGATION`, `UNKNOWN`) |
| `advice` | 문제별 해결 방법 코드와 영어 안내. 아래 표를 참고합니다. |

| `advice` 코드 | 조치 |
|---|---|
| `HOME_NOT_INITIALIZED` | `init`으로 관리자와 운영 설정을 만들거나 `--home`으로 초기화된 홈을 지정 |
| `CONFIG_FAILED` | `config validate`로 원인을 확인하고, 저장 설정이 손상됐다면 검증된 백업을 `config restore`로 복원 |
| `PROTECTION_INCOMPLETE`, `PROTECTION_FAILED` | `simulate`와 `config validate`로 입력 한도·작업량·정책 확인 |
| `AUDIT_FAILED` | 홈을 읽기 전용으로 유지하고 백업과 비교해 감사 변경 경위 조사 |
| `HOME_PERMISSIONS`, `CRYPTO_UNAVAILABLE` | 홈을 소유자 전용으로 제한, 표준 암호 공급자가 있는 JDK 사용 |
| `AGENT_STATUS_UNREADABLE`, `AGENT_STATUS_INCOMPLETE` | 상태 디렉터리 권한 확인, 종료된 인스턴스의 오래된 상태 파일 정리 |
| `AGENT_EXITED`, `AGENT_STALE` | 해당 JVM을 재시작하거나 오래된 상태 파일 정리 |
| `AGENT_API_SEPARATE_COPY`, `AGENT_API_VERSION_MISMATCH` | 애플리케이션에 포함된 별도 JPK JAR를 제거하거나 `-javaagent`와 같은 버전으로 맞춤 |
| `AGENT_RESOURCE_DELEGATION_MIXED` | JPK JAR의 클래스와 리소스를 같은 로더 위임으로 읽도록 배치 수정 |
| `AGENT_VERSION_MISMATCH` | `-javaagent` JAR와 CLI JAR 버전 일치 |

<br>

### report

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

유형·규칙·정책 revision·오류별 운영 통계 조회(원문 없음)

구문: `report`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar report -j
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar report --help
```

`--home`으로 연결한 Agent JVM이 상태 파일에 기록한 운영 통계를 모아 보여 줍니다. Agent 설정 `agent.statistics`가 `true`(기본값)일 때 보호 이벤트를 `agent.statisticsSampling`개마다 1건씩 집계합니다. 값·원문·위치·고객 식별값은 저장하지 않습니다.

| 필드 | 의미 |
|---|---|
| `instances` | Agent별 `instance`, `heartbeat`, `statistics`(`ENABLED` 또는 `DISABLED_OR_UNAVAILABLE`), `sampling` |
| `types`, `rules` | 보호한 유형 ID·규칙 ID별 건수의 Agent 합계 |
| `policies` | 보호에 쓴 정책 revision(`r<번호>`)별 건수 |
| `errors` | 완전하지 않은 결과의 완전성 상태와 경고 코드별 건수 |

분류마다 키는 Agent당 256개까지 기록하고, 넘는 키와 형식이 맞지 않는 키는 `OTHER`로 합산합니다. 연결한 Agent가 없으면 모든 분류가 빈 값입니다.

<br>

### detection

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

일반 탐지, 강제 규칙 및 유형 활성 상태 관리

구문: `detection status | enable | disable (all | automatic | forced | type <ID> | group <ID> | country <CODE>)`

`country <CODE>`는 유형 ID의 국가 접미사(예: `RRN_KR`) 또는 영문명의 국가 표기(예: `(KR)`)로 해당 국가에 속하는 내장 유형을 한 번에 켜거나 끕니다. 그룹 지정과 같이 관리형 필수 보호 유형은 끄지 않고 유지합니다.

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar detection status
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar detection --help
```

하위 명령: [`detection status`](#detection-status), [`detection enable`](#detection-enable), [`detection disable`](#detection-disable)

<br>

### detection status

**권한:** OPEN · **초기화:** 필요 · **별칭:** stat

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar detection stat
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar detection status --help
```

<br>

### detection enable

**권한:** ADMIN · **초기화:** 필요 · **별칭:** on

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar detection enable type PASSPORT
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar detection enable --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### detection disable

**권한:** ADMIN · **초기화:** 필요 · **별칭:** off

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar detection disable country KR
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar detection disable --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

<br>

### export

**권한:** ADMIN · **초기화:** 불필요 · **별칭:** exp

서명된 설정을 비밀정보 없이 이관 파일로 내보냅니다.

구문: `export -o <새 파일> [--select <섹션,...>] [--admin-pass-file <파일>]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar export -o bundle.json
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar export --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--select` | — | 필요 | 설정 섹션 목록(detection, policy, protect, patterns, rules) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

<br>

### import

**권한:** ADMIN · **초기화:** 불필요 · **별칭:** imp

이관 파일 검사, 적용 미리보기, 선택적 병합 및 교체

구문: `import -f <이관 파일> [--select <섹션,...>] [--replace] [--on-conflict error|keep|replace] [--dry-run | --yes]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar import -f bundle.json --dry-run
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar import --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--select` | — | 필요 | 설정 섹션 목록(detection, policy, protect, patterns, rules) |
| `--replace` | — | 없음 | 선택 섹션을 교체 |
| `--on-conflict` | — | 필요 | 같은 규칙·패턴 ID의 충돌 처리(error, keep, replace) |
| `--dry-run` | `-n` | 없음 | 결과를 쓰지 않고 예상 처리만 표시합니다 |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

결과에는 변경 경로(`paths`), 적용 여부(`applied`), `revision`과 함께 원본 제품 버전(`sourceProduct`), 원본 카탈로그 버전(`sourceCatalog`), 호환 판정(`compatibility`)이 표시됩니다. `SAME`은 같은 버전, `UPGRADE`는 이전 버전에서 내보낸 파일입니다. 현재보다 새로운 제품·카탈로그 버전이나 해석할 수 없는 버전에서 만든 파일은 체크섬이 맞아도 `INVALID_CONFIG`로 거부합니다. 이 경우 JPK를 같은 버전 이상으로 올린 뒤 가져옵니다.

<br>

### dictionary

**권한:** OPEN · **초기화:** 불필요 · **별칭:** dict

업무 사전 등록, 검증 및 이관

구문: `dictionary list | add -f <YAML> | remove <ID> | import -f <YAML> | export -o <YAML> | validate -f <YAML> | reset`

[업무 사전 가이드](../guide/07-rules.md)

<br>

### dictionary list

**권한:** ADMIN · **초기화:** 필요 · **별칭:** ls

사전 ID 및 항목 수 조회

구문: `dictionary list`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

[업무 사전 가이드](../guide/07-rules.md)

<br>

### dictionary add

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

사전 YAML 등록·ID 병합

구문: `dictionary add -f dictionary.yml`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

[업무 사전 가이드](../guide/07-rules.md)

<br>

### dictionary remove

**권한:** ADMIN · **초기화:** 필요 · **별칭:** rm

사전 ID 삭제

구문: `dictionary remove DEMO_TERMS`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

[업무 사전 가이드](../guide/07-rules.md)

<br>

### dictionary import

**권한:** ADMIN · **초기화:** 필요 · **별칭:** imp

사전 YAML 가져오기

구문: `dictionary import -f dictionary-backup.yml`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

[업무 사전 가이드](../guide/07-rules.md)

<br>

### dictionary export

**권한:** ADMIN · **초기화:** 필요 · **별칭:** exp

사전 YAML 내보내기

구문: `dictionary export -o dictionary-backup.yml`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--output` | `-o` | 필요 | 출력 파일(데이터 문자셋으로 저장, 기존 파일은 --force 필요) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

[업무 사전 가이드](../guide/07-rules.md)

<br>

### dictionary validate

**권한:** ADMIN · **초기화:** 필요 · **별칭:** val

사전 YAML 검사

구문: `dictionary validate -f dictionary.yml`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

[업무 사전 가이드](../guide/07-rules.md)

<br>

### dictionary reset

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

사용자 사전 초기화

구문: `dictionary reset`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

[업무 사전 가이드](../guide/07-rules.md)

<br>

### layout

**권한:** OPEN · **초기화:** 불필요 · **별칭:** 없음

고정폭 전문 레이아웃 설정 및 검증

구문: `layout list | add -f <YAML> | test [ID] [-f <레코드>] | remove <ID>`

[고정폭 전문 가이드](../guide/09-inputs.md)

<br>

### layout list

**권한:** ADMIN · **초기화:** 필요 · **별칭:** ls

레이아웃 목록

구문: `layout list`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

[고정폭 전문 가이드](../guide/09-inputs.md)

<br>

### layout add

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

레이아웃 YAML 등록·ID 병합

구문: `layout add -f layout.yml`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

[고정폭 전문 가이드](../guide/09-inputs.md)

<br>

### layout test

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

합성 레코드의 선택·보호 상태 검사

구문: `layout test [ID] [-f record.txt] [--charset 문자셋]`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--charset` | — | 필요 | 입력·출력 파일 문자셋(기본 UTF-8, 예: x-windows-949) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

ID를 명시하면 레이아웃에 정의된 문자셋을 사용하며 `--charset`을 함께 지정하지 않습니다. ID 생략 시 입력 문자셋으로 읽어 자동 선택합니다. 결과는 보호 상태 요약이며 원문 전문은 출력하지 않습니다.

[고정폭 전문 가이드](../guide/09-inputs.md)

<br>

### layout remove

**권한:** ADMIN · **초기화:** 필요 · **별칭:** rm

레이아웃 삭제

구문: `layout remove DEMO_RECORD`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

[고정폭 전문 가이드](../guide/09-inputs.md)

<br>

### profile

**권한:** OPEN · **초기화:** 불필요 · **별칭:** prof

업무 프로파일 상속, 선택 및 비교

구문: `profile list | show <ID> | create -f <YAML> | edit -f <YAML> | clone <원본> <새 ID> | activate <ID> | validate <ID> 또는 -f <YAML> | diff <기준 ID> <비교 ID>`

[업무 프로파일 가이드](../guide/08-policy.md)

<br>

### profile list

**권한:** ADMIN · **초기화:** 필요 · **별칭:** ls

내장 프리셋·사용자 프로파일 목록

구문: `profile list`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

[업무 프로파일 가이드](../guide/08-policy.md)

<br>

### profile show

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

선택 프로파일과 설정 차이

구문: `profile show DEMO_FINANCE`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

[업무 프로파일 가이드](../guide/08-policy.md)

<br>

### profile create

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

신규 프로파일 YAML 등록

구문: `profile create -f profile.yml`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

[업무 프로파일 가이드](../guide/08-policy.md)

<br>

### profile edit

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

기존 프로파일 YAML 변경

구문: `profile edit -f profile.yml`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

[업무 프로파일 가이드](../guide/08-policy.md)

<br>

### profile clone

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

프로파일 복제

구문: `profile clone DEMO_FINANCE DEMO_COPY`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

[업무 프로파일 가이드](../guide/08-policy.md)

<br>

### profile activate

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

운영 프로파일 선택

구문: `profile activate DEMO_FINANCE`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |
| `--yes` | `-y` | 없음 | 비대화형 변경 확인 |

[업무 프로파일 가이드](../guide/08-policy.md)

<br>

### profile validate

**권한:** ADMIN · **초기화:** 필요 · **별칭:** val

ID 또는 YAML 검증

구문: `profile validate DEMO_FINANCE 또는 profile validate -f profile.yml`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 입력 파일(없으면 stdin, 개인정보를 인자로 주지 마세요) |
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

[업무 프로파일 가이드](../guide/08-policy.md)

<br>

### profile diff

**권한:** ADMIN · **초기화:** 필요 · **별칭:** 없음

두 프로파일의 차이 경로 조회

구문: `profile diff DEFAULT DEMO_FINANCE`

| 옵션 | 짧은 이름 | 값 | 설명 |
|---|---|---|---|
| `--admin-pass-file` | — | 필요 | 권한이 제한된 현재 관리자 비밀번호 파일 |

[업무 프로파일 가이드](../guide/08-policy.md)

<br>

### scan

**권한:** OPEN · **초기화:** 필요 · **별칭:** 없음

원본을 보존하며 파일, 디렉터리, 아카이브를 검사합니다.

구문: `scan <경로> | -f <경로> [-r] [--include <glob> --exclude <glob>] [-o <신규 보고서>]`

```bash
# 업무 예제
java -jar java-privacy-kit-0.1.0.jar scan -f logs -r --include '*.log' -o report.json --report-format json
# 사용 가능한 옵션과 필수 인자 확인
java -jar java-privacy-kit-0.1.0.jar scan --help
```

| 옵션 | 약어/별칭 | 값 | 설명 |
|---|---|---|---|
| `--file` | `-f` | 필요 | 검사할 파일 또는 디렉터리 경로 |
| `--output` | `-o` | 필요 | 신규 보고서 경로(UTF-8 고정, 덮어쓰기 불가) |
| `--charset` | — | 필요 | 입력 파일 문자셋(기본 UTF-8, 예: x-windows-949). 보고서에는 적용되지 않는다. |
| `--recursive` | `-r` | 없음 | 하위 디렉터리까지 검사 |
| `--include` | — | 필요 | 선택 경로 glob 또는 regex:정규식 |
| `--exclude` | — | 필요 | 제외 경로 glob 또는 regex:정규식 |
| `--baseline` | — | 필요 | 신규 발견을 구분할 기준선 파일 |
| `--baseline-key-file` | — | 필요 | 권한을 제한한 32바이트 기준선 HMAC 키 파일 |
| `--write-baseline` | — | 필요 | 현재 발견을 저장할 신규 기준선 파일 |
| `--report-format` | — | 필요 | 보고서 형식 json, text, csv, html |
| `--checkpoint` | — | 필요 | 증분 검사·재개 기록 파일. 동일 버전·정책 revision·옵션에서 발견 없이 완료되고 변경되지 않은 파일은 재검사하지 않는다. 취소 후 같은 기록 파일로 재실행한다. |

<br>

## 4. 기본값과 업무 규칙

| 옵션 | 기본/허용값 |
|---|---|
| `--charset` | UTF-8, 지원 charset 명칭 |
| `--input-format` | AUTO 또는 명시 TEXT/JSON/XML/CSV/TSV/PROPERTIES/YAML |
| `--mode` | 현재 정책 설정, PRECISION/BALANCED/PROTECTION; 운영 보호 약화 제한 |
| `--preset` | 현재 정책, 8개 프리셋 |
| `--format` | 유형 기본 또는 DSL, typed mask에서는 `-t`와 사용 |
| `--action` | `EMAIL=HMAC,PHONE_MOBILE=REDACT` 형태 |
| `--force` | 기본 OFF, 기존 출력 덮어쓰기 의도 명시 |
| `--dry-run` | 기본 OFF, 실제 적용 없이 비교 |
| `--report-format` | json/text/csv/html |
| `--on-conflict` | error/keep/replace |

실제 업무 실행 예제는 [CLI](../guide/02-cli.md), [보호](../guide/06-protection.md), [규칙](../guide/07-rules.md), [입력](../guide/09-inputs.md), [운영](../guide/11-operations.md)을 참조하세요.


[표준 정규식 설정·추천·합성 생성 상세 가이드](regex.md)
