# 설치 및 첫 실행

[홈](../../README.md) · [전체 목차](../user-guide.md)

---

<br>

## 1. 사용 방식을 선택합니다

| 목적 | 필요한 준비 | 최초 관리자 초기화 |
|---|---|---|
| Java 코드에서 직접 보호 | JAR, 실행 JVM (예제 컴파일에는 JDK) | 필요 없음 |
| 보호 규칙을 처음 추천받기 | JAR, 실행 JVM, 샘플 문장 또는 로그 | 독립 추천은 필요 없음; 운영 적용 시 필요 |
| Java 개발 전 설정·시뮬레이션 | JAR, 합성 업무 입력, 선택적 개발자 YAML | 필요 없음 (`--api` 또는 YAML 명시) |
| 명령어로 파일 보호 | JAR, 실행 JVM, 쓰기 가능한 운영 홈 | 최초 1회 |
| 기존 프로그램 로그 자동 보호 | JAR, 지원 로깅 환경, JVM 시작 옵션 | 기본 독립 실행에는 필요 없음 |

이 절은 CLI로 합성 데이터를 처음 보호하는 방법입니다. 직접 API 사용은 [Java API 가이드](03-java-api.md), 서버 적용은 [자동 로그 보호](10-agent.md)를 참고합니다.

<br>

## 2. JAR와 실행 환경 준비

공식 JAR는 저장소의 `CI` 워크플로가 만듭니다. `main` 브랜치 Push 또는 `v<버전>` 태그 Push에서 8개 시험 환경(Ubuntu·Windows × Java 8/11/17/21)과 호환 확인이 모두 통과해야 배포 Artifact를 한 번 생성합니다. 태그는 제품 버전과 같아야 하며(`v0.1.0` ↔ `0.1.0`), 다르면 Artifact를 만들지 않습니다.

| 항목 | 내용 |
|---|---|
| Artifact 이름 | `java-privacy-kit-<버전>` (예: `java-privacy-kit-0.1.0`) |
| 포함 파일 | `java-privacy-kit-<버전>.jar`, `SHA256SUMS.txt` 두 개 |
| 보관 기간 | 생성 후 90일 |
| 받는 위치 | [GitHub Releases](https://github.com/UtiliLabs/java-privacy-kit/releases)의 게시 버전 또는 저장소 **Actions** → **CI** → 성공한 실행 → **Artifacts** |

Release에 JAR와 체크섬이 게시된 경우 두 파일을 직접 받습니다. CI Artifact를 이용하는 경우 GitHub에 로그인한 상태에서 zip으로 내려받습니다. 비어 있는 작업 디렉터리에 압축을 풀고 두 파일이 함께 있는지 확인합니다. 보관 기간이 지났거나 직접 빌드가 필요하면 소스에서 `./gradlew --no-daemon clean jar`(Windows는 `.\gradlew.bat --no-daemon clean jar`)를 실행해 `build/libs/`의 JAR를 사용합니다. 이 경우 비교할 SHA256SUMS.txt가 없으므로 사내 배포 절차에서 해시를 기록합니다.

<br>

```powershell
# Windows: Java 설치 및 실행 버전 확인
java -version
# SHA256SUMS.txt의 값과 JAR의 SHA-256이 같으면 True
$expected = ((Get-Content .\SHA256SUMS.txt -TotalCount 1) -split '\s+')[0].ToLower()
$actual = (Get-FileHash .\java-privacy-kit-0.1.0.jar -Algorithm SHA256).Hash.ToLower()
$expected -eq $actual
# 제품 버전과 실행 Java 확인 후 전체 도움말 확인
java -jar java-privacy-kit-0.1.0.jar version
java -jar java-privacy-kit-0.1.0.jar help
```

```bash
# Linux: Java 설치 및 실행 버전 확인
java -version
# SHA256SUMS.txt와 JAR가 같은 디렉터리에 있을 때 "OK"가 출력되어야 합니다
sha256sum -c SHA256SUMS.txt
# 제품 버전과 실행 Java 확인 후 전체 도움말 확인
java -jar java-privacy-kit-0.1.0.jar version
java -jar java-privacy-kit-0.1.0.jar help
```

해시가 다르거나 `version`의 제품 버전이 Artifact 이름과 다르면 사용하지 말고 다시 받습니다. 예제의 `0.1.0`은 실제 Artifact 버전으로 바꿉니다.

<br>

## 격리된 실습 환경에서 시작하기

실제 운영 설정을 건드리지 않고 실습하려면 JAR를 둔 **비어 있는 작업 폴더**에서 다음 예제를 순서대로 실행합니다. 이미 만든 `demo-home`이 있다면 재초기화하지 말고 다른 실습용 이름을 사용합니다. 모든 명령에 같은 `--home ./demo-home`을 붙여 기존 운영 정책과 섞이지 않게 합니다.

**Windows PowerShell**

```powershell
# 최초 한 번: 대화형 관리자 등록 및 복구 코드 보관
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home init
# UTF-8(BOM 없음) 합성 입력 생성
[IO.File]::WriteAllText("$PWD\demo-input.txt", 'phone=010-0000-1234; email=sample@example.invalid', [Text.UTF8Encoding]::new($false))
# 실제 쓰기 전 보호 정책과 목적지 검사
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home protect -f demo-input.txt -o demo-protected.txt -n -j
# 보호 결과 생성, 종료 코드 확인
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home protect -f demo-input.txt -o demo-protected.txt -j
$LASTEXITCODE
Get-Content -Encoding UTF8 demo-protected.txt
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home verify -f demo-protected.txt
```

**Linux / macOS 셸**

```bash
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home init
printf '%s\n' 'phone=010-0000-1234; email=sample@example.invalid' > demo-input.txt
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home protect -f demo-input.txt -o demo-protected.txt -n -j
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home protect -f demo-input.txt -o demo-protected.txt -j
echo $?
cat demo-protected.txt
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home verify -f demo-protected.txt
```

초기화 성공 후 dry-run에서는 결과 파일이 생성되지 않아야 합니다. 실제 처리에서는 `exitCode: 0`, `data.completeness: COMPLETE`, `changed: 2`와 `phone=010-****-1234; email=s*****@example.invalid`를 확인합니다. 이후 확인 명령에서 미보호가 없음을 검사합니다. 이미 존재하는 파일을 무조건 덮어쓰지 마세요. 조회나 보호가 실패하면 먼저 `java -jar java-privacy-kit-0.1.0.jar --home ./demo-home status` 및 [오류 해결](12-troubleshooting.md)을 확인합니다. 복구 코드와 초기화 홈은 실습 데이터와 함께 안전하게 관리하며 실제 운영용 홈과 혼동하지 않습니다.

<br>

## 업무용 보호 규칙을 쉽게 시작하기

정규식이나 설정 파일을 작성하기 전에 `rule suggest --api`를 실행하세요. 합성 샘플을 붙여넣고 보호할 값을 지정하면 기존 설정으로 충분한지 확인하고 필요한 변경안을 추천합니다. 독립 기본 설정을 이용한 추천만 하는 경우 운영 홈 초기화는 필요하지 않습니다. 운영 설정에 반영할 때에는 현재 운영 정책 확인과 관리자 인증이 필요합니다.

[샘플 기반 규칙 추천](07-rules.md#샘플로-마스킹-규칙-추천받기) · [CLI에서 설정을 확정한 후 Java API에 연동](04-simulator.md#개발-전에-cli로-검증하고-설정을-확정하기)

<br>

## 3. 최초 운영 홈 초기화

이후 3~4절은 운영 홈을 사용하는 흐름입니다. 앞의 격리 실습을 끝냈다면 같은 예제를 다시 실행할 필요는 없습니다. 실제 운영 홈을 새로 구성하려는 경우에만 이 절을 사용합니다.

```bash
# 최초 관리자 등록: Windows/Linux 공통, 실제 터미널에서 실행
java -jar java-privacy-kit-0.1.0.jar init
```

안내에 따라 새 비밀번호를 등록하고 복구 코드를 안전한 장소에 보관합니다. 초기화는 운영 홈을 생성하며 JAR를 수정하지 않습니다. 이미 초기화한 홈이라면 이 단계를 생략합니다. 일반 탐지·마스킹에는 매번 관리자 인증할 필요가 없습니다. 영구 정책 변경은 인증이 필요합니다.

<br>

## 4. 첫 번째 파일을 보호합니다

**Windows PowerShell**

```powershell
# 합성 테스트 로그를 UTF-8 파일로 저장
[IO.File]::WriteAllText("$PWD\input.txt", 'phone=010-0000-1234; email=sample@example.invalid', [Text.UTF8Encoding]::new($false))
# 개인정보가 포함된 위치 확인 (발견 시 종료 코드 1)
java -jar java-privacy-kit-0.1.0.jar detect -f input.txt
# 원본은 유지하고 새 결과 파일 생성
java -jar java-privacy-kit-0.1.0.jar protect -f input.txt -o protected.txt
# 결과 파일 읽기
Get-Content -Encoding UTF8 protected.txt
# 보호 상태 검사
java -jar java-privacy-kit-0.1.0.jar verify -f protected.txt
```

**Linux**

```bash
# 합성 테스트 로그 생성
printf '%s\n' 'phone=010-0000-1234; email=sample@example.invalid' > input.txt
# 개인정보 위치 확인
java -jar java-privacy-kit-0.1.0.jar detect -f input.txt
# 별도 결과 파일에 보호 결과 저장
java -jar java-privacy-kit-0.1.0.jar protect -f input.txt -o protected.txt
# 결과 파일 확인
cat protected.txt
# 보호 상태 검사
java -jar java-privacy-kit-0.1.0.jar verify -f protected.txt
```

**예상 보호 문자열**

```text
phone=010-****-1234; email=s*****@example.invalid
```

탐지 2건, 변경 2건, 검사 상태 `COMPLETE`이며 보호 상태 검사에서는 미보호 0건을 기대합니다. 결과는 탐지 가능한 범위와 정책에 대한 확인이며 모든 개인정보가 없음을 증명하지 않습니다. 기존 출력 파일이 있으면 새 이름을 지정하세요.

<br>

## 운영 홈과 배포 파일의 차이

| 대상 | 책임 |
|---|---|
| JAR | 불변 프로그램과 내장 기본 설정 |
| 운영 홈 | 관리자 검증값, 서명 설정, 백업, 감사 및 상태 |
| 입력 파일 | 원본 업무 데이터, 접근 권한 별도 관리 |
| 출력 파일 | 명시적으로 생성한 보호 결과 |

운영 홈은 `--home` → `-Djpk.home` → `JPK_HOME` → JAR 옆 `jpk-home/` 순으로 선택합니다. 명령마다 다른 홈을 혼용하지 않습니다. 초기화된 홈을 삭제하여 오류를 해결하지 말고 백업·복구 절차를 따릅니다.

```bash
# Linux/macOS 합성 데이터 생성
printf '%s' 'phone=010-0000-1234' > single-phone.txt
# 자동 마스킹 결과를 새 출력 파일에 기록
java -jar java-privacy-kit-0.1.0.jar mask -f single-phone.txt -o single-protected.txt
# 출력 검증: 보호되지 않은 개인정보를 발견하면 종료 코드 1
java -jar java-privacy-kit-0.1.0.jar verify -f single-protected.txt
```

이미 출력 파일이 있으면 다른 파일명을 사용하거나 지원되는 명령에서 의도적으로 `--force`를 선택합니다. 원본을 덮어쓰지 않습니다.
