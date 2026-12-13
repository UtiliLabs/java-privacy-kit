# 자동 로그 개인정보 보호 — Java Agent(WAS / Java 애플리케이션)

[홈](../../README.md) · [전체 목차](../user-guide.md)

---

<br>

**이 문서에서 찾아보기**

- [세 가지 실행 모드](#세-가지-실행-모드) · [일반 Java 애플리케이션 적용 방법](#일반-java-애플리케이션-적용-방법) · [먼저 합성 로그로 적용을 확인합니다](#먼저-합성-로그로-적용을-확인합니다)
- [WAS 적용 방법](#was-적용-방법) · [운영 설정 연결](#운영-설정-연결) · [공통 로그 보호 운영 옵션](#공통-로그-보호-운영-옵션)
- [업무별 자동 탐지 YAML 설정](#업무별-자동-탐지-yaml-설정)
- [자동 탐지 OFF와 필수 보호층](#자동-탐지-off와-필수-보호층) · [적용 확인](#적용-확인) · [설치 후 확인 순서](#설치-후-확인-순서)
- [로그 출력 경로별 확인](#로그-출력-경로별-확인) · [운영 적용과 되돌리기](#운영-적용과-되돌리기) · [명시적 보호 제외](#명시적-보호-제외)

<br>

## 세 가지 실행 모드

| 모드 | JVM 옵션 뒤 설정 | 정책 출처 |
|---|---|---|
| A | 없음 | CLI·자동 로그 보호 공통 운영 기본 설정 |
| B | `=config=/opt/jpk/override.yml` | 운영 기본값 + 독립 외부 YAML |
| C | `=home=/opt/jpk/home` | 명시 연결된 검증 관리 홈 |

동일한 관리 홈에 연결한 C만 CLI 운영 정책의 변경을 수신합니다. A/B는 CLI 홈 존재만으로 C가 되지 않습니다. 독립 Java API는 자동 로그 보호 운영 설정을 상속하지 않습니다. 로그 경로별 보호 상태, 실제 출력, 설정 revision을 함께 확인합니다.

```mermaid
flowchart TD
    A["WAS JVM 시작 옵션 설정"] --> B["서버 재시작 및 연동 상태 확인"]
    B --> C["합성 개인정보 로그 출력"]
    C --> D{"실제 출력 경로마다 보호 확인?"}
    D -->|확인| E["비동기 · 회전 · 재설정 · 재배포 확인"]
    D -->|미확인 또는 노출| F["지원 범위 확인 및 원인 조치"]
    F --> C
```

<br>

## 일반 Java 애플리케이션 적용 방법

WAS를 사용하지 않는 일반 Java 프로그램도 동일한 JAR 및 JVM 옵션으로 자동 로그 보호를 적용할 수 있습니다. 지원되는 표준 JUL 콘솔 로그 경로는 일반 Java main 실행에서 확인되었습니다.

```bash
# Linux: 기존 실행 가능 애플리케이션 JAR에 JVM 옵션 추가
java -javaagent:/opt/jpk/java-privacy-kit-0.1.0.jar -jar application.jar
```

```powershell
# Windows: JVM 옵션을 -jar 앞에 배치
java "-javaagent:C:\jpk\java-privacy-kit-0.1.0.jar" -jar application.jar
```

```bash
# main 클래스 방식: 기존 애플리케이션 클래스패스 유지
java -javaagent:/opt/jpk/java-privacy-kit-0.1.0.jar -cp app.jar com.example.Main
```

`application.jar`, `app.jar`, `com.example.Main`은 실제 애플리케이션의 파일명과 main 클래스로 바꿉니다. 위 명령은 JVM 적용 형태를 설명하며 각 애플리케이션의 패키징 및 로깅 backend 지원을 별도로 확인합니다. Spring Boot 독립 실행 JAR도 동일 JVM 옵션 형태를 사용하지만 실제 패키징·클래스 로더·Logback/Log4j2 등 연동이 검증된 경로만 보호 대상으로 판단합니다.

Spring Boot의 실행 JAR와 내장 서버에서도 실제 사용 중인 로깅 구현과 출력 경로를 구분합니다. 정상 기동이나 설정 적용 이후 한 번의 보호 성공만으로 최초 출력·로그 재구성·동적 Appender·내장 서버 접근 로그의 보호까지 보장하지 않습니다.

<br>

## 먼저 합성 로그로 적용을 확인합니다

운영 서버를 수정하기 전 일반 Java 프로그램에서도 기본 로그 보호를 확인할 수 있습니다. 아래 코드를 `LogDemo.java`로 저장합니다. JPK API를 호출하거나 업무 코드에 JPK를 추가하지 않습니다.

```java
import java.util.logging.Logger;

public class LogDemo {
    public static void main(String[] args) {
        // 표준 JUL로 합성 전화번호와 이메일을 출력합니다.
        Logger.getLogger(LogDemo.class.getName()).info(
                "phone=010-0000-1234; email=sample@example.invalid");
    }
}
```

```bash
# 표준 JDK만 사용하여 컴파일 (Windows/Linux 공통)
javac -encoding UTF-8 LogDemo.java
# JPK 없는 실행: 합성 원문 확인
java -cp . LogDemo
# 동일 JVM에서 JPK 자동 로그 보호 적용
java -javaagent:java-privacy-kit-0.1.0.jar -cp . LogDemo
```

로그 시간과 클래스 이름은 실행 환경에 따라 다릅니다. 보호 대상 메시지는 `phone=010-****-1234; email=s*****@example.invalid` 형태를 기대합니다. 초기화 상태가 부분 지원이면 위 한 경로의 성공만으로 전체 로그 보호를 판단하지 않습니다. 실제 애플리케이션의 출력 경로별로 확인합니다.

<br>

## WAS 적용 방법

JPK JAR를 WAS 서버에서 읽을 수 있는 경로에 배치하고 JVM 시작 옵션을 설정합니다. Java Agent(WAS / Java 애플리케이션)는 기존 애플리케이션 JVM 내부에서 로그를 보호하는 방식이며, 별도 프로그램이나 서비스 실행이 필요하지 않습니다. JAR 배치만으로 활성화되지는 않습니다.

지원되는 로그 연동에는 웹앱 WEB-INF/lib 추가가 필요하지 않습니다. 직접 API 호출에는 애플리케이션 클래스패스가 필요합니다.

```bash
# Tomcat Linux setenv.sh: 기존 옵션 유지
export CATALINA_OPTS="$CATALINA_OPTS -javaagent:/opt/jpk/java-privacy-kit-0.1.0.jar"
```

```bat
rem Tomcat Windows setenv.bat: 기존 옵션 유지
set "CATALINA_OPTS=%CATALINA_OPTS% -javaagent:C:\jpk\java-privacy-kit-0.1.0.jar"
```

<br>

## 운영 설정 연결

```bash
# 명시적으로 CLI 운영 홈 연결
export CATALINA_OPTS="$CATALINA_OPTS -javaagent:/opt/jpk/java-privacy-kit-0.1.0.jar=home=/opt/jpk/home"
```

위 두 설정은 대안입니다. 동시에 중복 등록하지 않습니다. 독립 YAML은 `config=경로`로 지정하며 `home=`과 함께 사용하지 않습니다. 같은 JVM에서 JPK를 여러 번 등록하지 말고 기존 JVM 옵션을 먼저 확인한 후 한 줄만 남기세요.

```mermaid
flowchart LR
 A[CLI 관리 설정] -->|home 명시 연결| B["Java Agent(WAS / Java 애플리케이션)"]
 B --> C[지원 로그 경로]
 D[독립 API YAML] --> E[웹앱 API]
```

<br>

### Windows Tomcat 관리형 연결

```bat
rem 서버 시작 옵션에 명시적 관리 홈 연결 (공백 없는 경로 예)
set "CATALINA_OPTS=%CATALINA_OPTS% -javaagent:C:\jpk\java-privacy-kit-0.1.0.jar=home=C:\jpk\home"
```

동일 JAR를 웹앱 API에서 직접 사용하는 경우 classloader 및 버전 호환성까지 확인합니다. `AGENT_PARTIAL_COVERAGE`를 전체 보호로 해석하지 않습니다. 지원되지 않는 직접 파일 쓰기, 초기 로그 및 사용자 정의 Handler의 출력은 별도로 확인합니다.

<br>

## 공통 로그 보호 운영 옵션

운영자용 `cli-default.yml`의 기본 정책은 `WAS_LOG`입니다. 별도의 WAS 또는 일반 Java 로그 보호 기본 YAML 원본은 사용하지 않습니다. A는 기본값, B는 명시한 독립 YAML, C는 인증된 관리 홈을 사용합니다.

| `agent` 설정 키 | 기본값 | 의미 |
|---|---|---|
| `enabled` | `true` | 자동 로그 개인정보 보호 활성화 |
| `required` | `false` | 필수 보호 모드 요청. 실제 초기화·출력 경로별 보호 및 실패 동작 확인 필요 |
| `hotReload` | `true` | 명시 연결한 운영 정책 자동 재로드 |
| `pollMillis` | `500` | 설정 및 보조 연동 점검 간격, 100~60,000 ms |
| `maxConcurrentProtections` | `0` | 일반 보호 동시 호출 한도(0=제한 없음, 1~1,024), 재시작 적용 |
| `overloadAction` | `MARKER` | 초과 시 `MARKER` 또는 `MANDATORY_ONLY`, 재시작 적용 |
| `maxConcurrentFallbacks` | `1` | 보조 필수 보호 동시 호출 한도(1~1,024), 재시작 적용 |
| `accessLog` | `true` | 지원되는 Tomcat 접근 로그 연동 시도 |
| `stdio` | `false` | 표준 출력 직접 보호 선택 기능 |
| `statistics` | `true` | 유형·규칙·정책 revision·오류별 건수 집계(원문 없음, 확인: [`report`](../reference/cli-reference.md#report)), 재시작 적용 |
| `statisticsSampling` | `1` | 통계 표본 간격(N이면 보호 이벤트 N건 중 1건 집계, 1~1,000), 재시작 적용 |

```yaml
# 독립 실행 모드 B용 운영 Override 예시
agent:
  # 기본 로그 보호 활성화
  enabled: true
  # 선택 모드에서 실제 출력 경로별 보호 여부 확인
  required: false
  # 직접 표준 출력은 기본적으로 보호 대상에서 제외
  stdio: false
```

```bash
# 위 YAML을 /opt/jpk/was.yml로 저장한 뒤 기존 JVM 옵션에 추가
export CATALINA_OPTS="$CATALINA_OPTS -javaagent:/opt/jpk/java-privacy-kit-0.1.0.jar=config=/opt/jpk/was.yml"
```

`stdio: true`이면 줄 끝까지 모은 표준 출력을 보호합니다. `flush()`가 호출되어도 미완성 줄은 유지합니다. 64 KiB를 넘거나 JVM 종료까지 완성되지 않은 줄은 안전 표식으로 대체합니다. 기존 표준 스트림을 보유한 Handler와 직접 파일 쓰기는 각각의 보호 경로를 확인합니다.

표준 출력 보호는 줄 끝(CR/LF)을 1바이트로 표현하는 문자셋(UTF-8, MS949 등)에서만 설치됩니다. stdout 또는 stderr 문자셋이 UTF-16 계열이면 설치하지 않고 `status`의 `stdio`에 `UNSUPPORTED_CHARSET`을 표시합니다. `required: true`와 `stdio: true`를 함께 지정했다면 미보호 표준 출력으로 실행하지 않도록 `[JPK:AGENT_REQUIRED_STDIO_UNAVAILABLE]`을 출력하고 JVM 기동을 거부합니다. 이 경우 `-Dstdout.encoding`·`-Dstderr.encoding`(Java 8~17은 `-Dsun.stdout.encoding`·`-Dsun.stderr.encoding`)을 UTF-8로 지정합니다.

### 보호 부하 제한과 안전 표식

기본값 `0`은 동시 보호를 별도로 제한하지 않습니다. 실제 경합이 확인된 경우에만 환경별 부하 시험으로 적정 한도를 정하세요. 예를 들어 다음 설정은 네 개의 일반 보호 호출과 한 개의 보조 호출을 허용합니다.

```yaml
agent:
  maxConcurrentProtections: 4
  overloadAction: MANDATORY_ONLY  # 또는 MARKER (기본값)
  maxConcurrentFallbacks: 1
```

| 상태 | 출력 |
|---|---|
| 일반 슬롯 확보 | 기존과 같은 정상 보호 출력 |
| 일반 슬롯 초과, `MARKER` | `[JPK:LOG_PROTECTION_FAILED]` |
| 일반 슬롯 초과, `MANDATORY_ONLY`, 보조 슬롯 확보 및 검사 성공 | `[JPK:AUTOMATIC_SKIPPED]` + 필수·강제 규칙·명시 레이아웃으로 보호한 로그 |
| 보조 슬롯도 초과 또는 보호 실패·불완전 | `[JPK:LOG_PROTECTION_FAILED]` |

**주의:** `MANDATORY_ONLY`는 일반 자동 탐지 대상(예: 전화번호)이 그대로 남을 수 있는 명시적 위험 선택입니다. 모든 개인정보가 보호되었다는 의미가 아닙니다. 필수 유형 및 강제 규칙은 계속 실행하지만 미등록 정보나 인식 불가능한 표현을 보장하지 않습니다. 정상 로그 보존보다 개인정보 보호가 중요한 환경에서는 기본 정책을 유지하세요. 안전 표식은 민감값만 가리는 마스킹과 달리 출력 단위 전체를 대체하므로 스택 트레이스도 사라질 수 있습니다. 별도 backend 메타데이터 보존 여부는 출력 경로에 따릅니다. `AUTOMATIC_SKIPPED` 접두어는 JSON 등 로그 형식을 바꿀 수 있으므로 수집기 호환성도 확인하세요.

일반 슬롯이 다시 확보되는 즉시 다음 호출부터 자동 정상 복귀합니다. 전역 자동 탐지 설정을 변경하지 않으며 복귀 타이머나 운영자 조작이 필요하지 않습니다. 필수 보호 엔진은 공통 스캔과 검증 일부를 재사용하므로 일반 후보를 비활성화해도 모든 탐지 연산이 제거되는 것은 아닙니다. 이미 수행된 포맷/출력 비용, 개별 호출 시간 또는 WAS 전체 CPU를 제한하는 기능은 아닙니다.

관리형 `status -j`에서 `maxConcurrentProtections`, `overloadAction`, `maxConcurrentFallbacks`를 확인합니다. `overloadSkipped`는 일반 슬롯 초과 횟수, `overloadDegraded`는 보조 보호 성공 횟수(처리 성공 `processed`에 포함), `failed`는 안전 표식으로 대체된 호출 등 실패 횟수입니다. 독립 YAML 모드에서는 관리 홈 상태 대신 로그 표식을 확인합니다. 호출 수는 업무 사건 수와 다를 수 있습니다. 반복 초과 시 로그량·메시지 길이·규칙 비용을 검토하고 필요 시 한도를 조정한 뒤 재시작하세요.

```bash
java -jar java-privacy-kit-0.1.0.jar config validate -f was.yml
java -jar java-privacy-kit-0.1.0.jar -H /opt/jpk/home status -j
```

운영 정책의 `activeRevision`과 JVM 기동 설정의 `startupRevision`을 함께 확인합니다. 재시작이 필요한 옵션은 상태의 `restartRequired`에 표시되며, 연결된 Java Agent가 정책을 읽었어도 `config reload`는 `RESTART_REQUIRED`를 반환합니다. 서버 재시작 후 해당 옵션의 활성 상태를 확인합니다.

상태 조회의 `lastSuccess`, `lastReload`는 최근 정상 보호와 설정 교체 시각을 구분합니다. `async: CLASS_OBSERVED`는 관련 클래스 관측일 뿐 비동기 경로의 보호 완료를 의미하지 않습니다. Log4j2 구조화 필드의 개수·크기 한도 또는 키 충돌은 `LOG4J2_FIELD_COUNT_LIMIT`, `LOG4J2_FIELD_SIZE_LIMIT`, `LOG4J2_FIELD_KEY_COLLISION` 진단과 안전 처리 여부를 확인하세요. 전체 로그 출력 경로를 별도 시험해야 합니다.

<br>

## 업무별 자동 탐지 YAML 설정

기본 자동 탐지는 별도 설정 없이 동작합니다. 기본 유형과 일반적인 필드명·별칭을 먼저 사용하고, 업무 전용 코드나 조직 내부 표현만 필요한 만큼 추가합니다. 내장 YAML을 수정하거나 JAR를 다시 만들 필요는 없습니다.

| 추가하고 싶은 정보 | 설정 키 | 적용 범위 |
|---|---|---|
| 새로운 필드명 또는 약어 | `detection.fieldKeys` | 키 정규식 전체 일치, 해당 필드 값의 유형 근거 |
| 후보 주변의 업무 표현 | `detection.contextKeywords` | 해당 유형의 문맥 근거, 단독으로 임의 값을 확정하지 않음 |
| 일정한 값 형식 또는 캡처 구간 | `patterns` | 자동 탐지 규칙, 필요하면 검증기·긍정/부정 문맥 지정 |
| 업무 용어 및 고유 표식 | `dictionaries` | 사전 후보 또는 문맥, 필요한 검증 근거도 충족해야 함 |
| 반드시 보호할 업무 값 | `rules` | 자동 탐지와 독립적인 강제 규칙 |

### 1. 합성 로그로 설정 확인

[설정 예제](../examples/was-detection.yml), [입력 예제](../examples/was-detection-input.txt), [기대 출력](../examples/was-detection-expected.txt)을 JAR와 같은 실습 디렉터리에 저장합니다. 예제는 `WAS_LOG` 정책을 명시해 독립 API/CLI와 Agent에서 같은 정책으로 시험할 수 있습니다. 운영 개인정보 및 실제 키는 사전·실습 로그에 넣지 않습니다.

```bash
java -jar java-privacy-kit-0.1.0.jar config validate -f was-detection.yml
java -jar java-privacy-kit-0.1.0.jar sim --config was-detection.yml -f was-detection-input.txt -o preview.txt -j
```

`preview.txt`는 새 파일로 지정합니다. `COMPLETE`, 차단 없음, 잔존 없음, 원하는 보호 결과와 정상 업무 필드 보존을 함께 확인합니다. `COMPLETE`만으로 모든 실제 개인정보의 부재를 보증하지 않습니다. 정규식은 YAML 작은따옴표로 감싸 역슬래시를 보존합니다. 후보 값과 주변 문맥은 실제 업무와 맞는 합성 양성·음성 데이터로 추가 검증합니다.

### 2. WAS에 적용

독립 설정(B 모드)은 다음과 같이 연결합니다. 기존 JVM 옵션은 유지하고 실제 파일의 절대 경로로 변경합니다.

```bash
export CATALINA_OPTS="$CATALINA_OPTS -javaagent:/opt/jpk/java-privacy-kit-0.1.0.jar=config=/opt/jpk/was-detection.yml"
```

```powershell
$env:CATALINA_OPTS = "$env:CATALINA_OPTS -javaagent:C:\jpk\java-privacy-kit-0.1.0.jar=config=C:\jpk\was-detection.yml"
```

관리형(C 모드)은 현재 운영 홈을 명시하고 [변경 검증·적용](11-operations.md#여러-설정을-yaml로-바꾸는-경우) 절차의 `config validate`, `config diff`, `config apply`를 사용합니다. 이미 설정된 키·규칙·사전·정책이 의도하지 않게 변경되지 않는지 비교합니다. `fieldKeys`와 `contextKeywords` 목록은 현행 병합 계약을 확인하여 기존 항목을 함께 보존하세요. `patterns`, `dictionaries`, `rules`는 ID 기반 병합을 사용합니다. `home=`와 `config=`는 동시에 지정하지 않습니다.

### 3. 실제 로그에서 확인

설정이 반영된 revision, 지원 로깅 경로 및 합성 로그의 보호 결과를 확인합니다. 독립 YAML은 서버 시작 설정이며 관리형 Hot Reload를 전제로 하지 않습니다. 변경 전 설정과 복구 경로를 보존합니다. 운영 정책이 필수 보호 대상이면 자동 탐지를 끄거나 허용 목록을 추가하는 방법으로 보호를 완화하지 않습니다. 실제 연동 지점이 미검증이면 기동 성공이나 설정 검증만으로 보호가 완료됐다고 판단하지 않습니다.

### 4. HTTP 및 국내 업무 로그 확인

다음은 `WAS_LOG` 정책의 합성 로그와 기대 보호 결과입니다. 개인정보 위치·순서가 바뀌거나 한 줄에 여러 값이 있어도 각 후보를 독립적으로 검사합니다.

```text
INFO 주민 등록 번호=000229-3000000 휴대 전화 번호=010-0000-1234 자동차 등록 번호=123가0000 status=OK
INFO 주민 등록 번호=******-******* 휴대 전화 번호=010-****-1234 자동차 등록 번호=123가**** status=OK
```

```text
192.0.2.11 - - [29/Nov/2026:00:00:00 +0900] "GET /api/login?password=QZ%20Synthetic HTTP/1.1" 200 123
***.*.*.** - - [29/Nov/2026:00:00:00 +0900] "GET /api/login?password=%5BREDACTED%5D HTTP/1.1" 200 123
```

HTTP 버전, 상태 코드, 요청 경로와 민감 쿼리의 원문 경계를 확인합니다. `%20` 등 인코딩된 값 내부의 문자는 실제 요청 구분자와 다릅니다. 인증 헤더의 보호 결과도 함께 확인하세요. Apache/Nginx와 같은 별도 프로세스의 로그 문자열은 API/CLI로 처리할 수 있지만, Java Agent가 해당 프로세스의 출력에 직접 연결되는 것은 아닙니다.

세부 옵션은 [사용자 정의 규칙](07-rules.md)과 [설정 참조](../reference/configuration.md)를 참고합니다.

<br>

## 자동 탐지 OFF와 필수 보호층

`required`는 로그 경로 연동 실패에 대한 안전 정책이고, `detection.automatic`은 일반 자동 탐지의 활성 상태입니다. 두 옵션은 다른 역할을 합니다.

관리형 CLI와 Agent(선택·필수 모드, `home=`·`config=`)는 `detection.automatic: false`에서도 내장 필수 보호층을 유지합니다. 사용자 자동 패턴·사전·문맥·필드 키의 비필수 자동 후보는 생성하지 않고, 활성 강제 규칙과 명시 레이아웃은 별도 계약에 따라 처리합니다. 독립 Java API와 독립 CLI(`--api`, `--config`)의 자동 OFF는 자동 후보를 생략합니다. 필수 유형도 자동 발견되지 않을 수 있으므로 원문이 남을 수 있습니다. 동일 설정의 결과를 비교할 때 실행 범위와 유효 정책을 먼저 맞추세요.

| 실행 범위 | 일반 자동 OFF | 필수 자동 후보 | 활성 강제 규칙 |
|---|---|---|---|
| Agent 선택·필수 / 관리형 CLI | 일반 후보 비활성 | 유지 | 유지 |
| 독립 Java API / 독립 CLI | 자동 후보 생략 | 자동 탐지하지 않음 | 유지 |

`detection.enabled: false`는 일반 자동·강제 탐지를 함께 비활성화합니다. 관리형 CLI와 Agent의 필수층 및 명시 레이아웃은 별도 계약을 따릅니다. `agent.enabled: false`는 Agent 연동 자체를 중단하며 `required=true`와 함께 사용할 수 없습니다.

다음 독립 Agent YAML은 일반 자동 탐지를 끄고 지정된 업무번호를 추가 보호합니다. 예제는 합성 데이터만 사용합니다.

```yaml
detection:
  automatic: false
rules:
  - id: DEMO_ORDER
    type: CUSTOMER_ID
    pattern: 'QAFORCE-[0-9]{6}'
    action: REDACT
agent:
  required: true
```

JVM 옵션: `-javaagent:/opt/jpk/java-privacy-kit-0.1.0.jar=config=/opt/jpk/was.yml,required=true`. Windows에서는 실제 절대 경로로 바꾸세요. `home=`과 동시에 지정하지 않습니다.

예를 들어 지원된 JUL 출력에 `password=QAZ-Canary phone=010-0000-1234 order=QAFORCE-123456 status=OK`가 기록되면 비밀번호와 업무번호는 보호되고 일반 전화번호와 정상 상태는 유지됩니다. 이름·전화 등 일반 자동 탐지 대상도 보호해야 한다면 자동 탐지를 끄지 마세요.

일반 자동 OFF로 시작하거나 관리형 정책이 해당 상태로 전환되면 `JPK:AGENT_AUTOMATIC_OFF_MANDATORY_ACTIVE` 진단이 출력됩니다. 관리형 Agent의 상태에서 `generalAutomaticRequested: false`, `automaticMode: MANDATORY_ONLY`를 확인할 수 있습니다. `GENERAL`은 일반 자동 탐지가 활성화된 설정, `DISABLED`는 연동 비활성 상태입니다. 이 상태는 엔진 설정 범위이며 모든 로그 경로가 실제 보호된다는 뜻이 아닙니다. `coverage`, 적용 revision 및 실제 출력 결과를 함께 확인합니다. 독립 Agent는 관리형 상태 파일을 생성하지 않으므로 시작 진단과 합성 로그를 확인합니다.

## 적용 확인

`AGENT_PARTIAL_COVERAGE`는 전체 보호를 의미하지 않습니다. 동적으로 추가되는 JUL Handler, 재설정되는 로깅 프레임워크, 접근 로그 및 직접 파일 쓰기는 실제 출력으로 확인합니다.

`required=true`는 보호가 필수인 환경의 설정입니다. 선택 모드와 달리 보호가 확보되지 않은 경로에서 원문을 출력해서는 안 됩니다. JVM 옵션 또는 독립 YAML/관리형 설정에서 지정합니다. `agent.enabled: false`와 함께 사용할 수 없습니다.

필수 보호가 절대 필요한 환경에서는 YAML 설정과 함께 JVM 옵션에도 `required=true`를 명시하세요. 읽을 수 없는 파일이나 초기 로더 오류 등 설정의 필수 여부를 확인할 수 없는 상황에서도 명시적 JVM 옵션은 기동 실패를 강제합니다. 읽을 수 있는 잘못된 YAML에서 인식된 `agent.required: true` 선언(인용 키, Unicode escape, UTF-8 BOM 포함)은 초기화 실패로 일반 모드로 약화되지 않습니다. 필수 선언이 확인되지 않는 선택 모드의 설정 오류는 명확한 실패 진단과 업무 지속을 허용합니다.

**중복 등록:** `AGENT_ALREADY_ACTIVE`는 뒤의 JPK 등록이 기존 등록을 대체하지 않았음을 의미합니다. 확인된 선택 설정은 기존 동작을 유지하지만, 추가 등록이 필수 보호를 요청하거나 추가 외부 설정의 필수 여부를 검증할 수 없으면 JVM 기동을 거부합니다(`AGENT_DUPLICATE_POLICY_UNVERIFIED`는 후자의 진단). 첫 Agent가 꺼져 있어도 두 번째 등록으로 자동 교체되지 않습니다. 따라서 첫 등록이 `agent.enabled: false`이고 추가 등록이 선택 모드이면 업무는 보호 없이 계속될 수 있고 로그 원문이 남습니다. `AGENT_ALREADY_ACTIVE`는 보호 성공 진단이 아니며 `AGENT_DISABLED`와 함께 나타날 때는 특히 주의합니다. JVM 시작 옵션에서 중복을 제거하고 필요한 설정을 한 등록에 명시한 후 다시 시험하세요.

**운영 적용 전 확인:** 필수 모드 지정만으로 보호가 확보됐다고 판단하지 마세요. 초기화 오류(`AGENT_START_FAILED`), `AGENT_PARTIAL_COVERAGE`, 검증되지 않은 Handler/Appender 또는 실제 원문 노출이 있으면 운영 데이터를 투입하지 않습니다. JVM이 정상 시작했다는 사실도 보호 완료를 의미하지 않습니다.

| 확인 대상 | 운영 인수 기준 |
|---|---|
| JUL 표준 콘솔·파일 및 Handler/Formatter 변경 | 최초 출력부터 합성 원문 미노출 |
| JUL 브리지 및 사용자 Handler | 실제 downstream 보호가 확인되거나 필수 모드에서 안전한 차단 |
| Logback·Log4j2 | 최초 출력, 동적 Appender, 비동기 큐 및 재구성까지 확인 |
| Tomcat JULI·접근 로그 | 실제 서버와 각 출력 목적지 확인 |
| 설정·키 로딩 및 초기화 오류 | 필수 모드에서 보호 없이 업무 기동하지 않음 |
| 보호 지점을 연결할 수 없는 backend·접근 로그 클래스 | 필수 모드에서 해당 클래스를 쓰지 않도록 차단(`AGENT_REQUIRED_BACKEND_BLOCKED`), 예: 검증하지 않은 Tomcat 빌드의 `AccessLogValve`. 접근 로그 연동이 필요 없으면 `agent.accessLog: false`를 명시 |

**로그 인젝션 중화:** JUL은 메시지·문자열 인자와 예외의 표시 문자열에 포함된 줄바꿈을 `\r`, `\n`, `\u0085`, `\u2028`, `\u2029`로 이스케이프합니다. Formatter가 만드는 이벤트 구분과 예외 스택의 여러 행을 유지하며, 비정상적으로 깊거나 넓은 예외 그래프에서 확인 한도를 넘은 가지는 생략 표식으로 바꿉니다. 원본 `LogRecord`는 그대로 유지하고 사본에는 지원 JDK의 64비트 스레드 ID도 보존합니다. Logback·Log4j2의 출력 레이아웃에는 각 backend의 인코딩 패턴을 적용할 수 있습니다.

직접 파일 쓰기와 네이티브 출력은 자동 로그 보호와 구분합니다. `stdio: true`는 별도 표준 출력 보호 옵션입니다. [호환성 및 적용 범위](../reference/compatibility.md)를 함께 확인합니다.

<br>

## 설치 후 확인 순서

| 순서 | 확인 사항 |
|---|---|
| 1 | 기존 CATALINA_OPTS 보존 및 `-javaagent` 중복 등록 방지 |
| 2 | WAS 재시작 및 WAS 로그 보호 초기화 진단 확인 |
| 3 | 합성 개인정보를 포함한 테스트 로그 출력 |
| 4 | 콘솔·파일·접근 로그 등 실제 목적지 확인 |
| 5 | 비동기 로그 및 로그 회전 이후 재확인 |
| 6 | 웹앱 재배포 및 독립 API 설정 격리 확인 |

```mermaid
flowchart LR
 A[웹앱 로그 호출] --> B[지원 프레임워크 연동]
 B --> C[보호 엔진]
 C --> D[실제 로그 출력]
 E[웹앱 직접 API] --> F[독립 API 설정]
```

서버 로그 파일 이름만으로 보호 여부를 판단할 수 없습니다. 직접 파일 쓰기나 지원되지 않는 로깅 경로는 WAS 로그 보호 적용 범위와 구분합니다.

<br>

자동 탐지 사전의 알려진 필드는 일반 `key=value`, 복합 필드명, 인용 키와 `[필드명]=값`을 사용할 수 있습니다. 예를 들어 `[계좌번호] = 000-123-456789 :: status=200`에서 합성 계좌의 보호 결과와 `:: status=200` 보존을 확인하세요. 이름·주소·업무별 식별값은 문맥이 부족할 수 있으므로 실제 운영 형식을 모사한 양성·음성 로그를 별도로 준비하고, 같은 유형의 반복·위치 이동·다중 행·인용 및 인코딩 변형도 검사하세요. 업무별 메타데이터는 기존 `fieldKeys`, `contextKeywords`, `patterns`, `dictionaries`, `rules` 설정으로 확장합니다.

## 로그 출력 경로별 확인

| 경로 | 확인 기준 |
|---|---|
| JUL 콘솔·파일 | 최초 출력, Handler 및 Formatter 교체 직후 |
| Tomcat JULI | 실제 서버 파일, 비동기 및 재구성 |
| Logback | Encoder 출력, 비동기 큐 전후, 신규 appender |
| Log4j2 | 실제 appender, MDC·예외·구조화 출력 |
| Tomcat 접근 로그 | 클래스 빌드 일치, URL·query·header·cookie 실제 출력 |
| 사용자 정의 출력 | 지원 여부와 별개로 합성 canary 원문 존재 확인 |

관리형 C 모드에서는 `status`와 `doctor`로 연동 및 저장/적용 revision을 확인합니다. `PARTIAL`, `DEGRADED`, `UNKNOWN`, `UNSUPPORTED`는 전체 보호 확인이 아닙니다. [호환성 및 적용 범위](../reference/compatibility.md)

관리형 상태에서 함께 확인할 항목입니다. 각 값의 전체 목록은 [CLI 참조의 status·doctor](../reference/cli-reference.md#status)에 있습니다.

| 항목 | 확인 기준 |
|---|---|
| `configState` | `PENDING_RELOAD`는 Hot Reload가 꺼져 저장한 설정이 아직 적용되지 않은 상태입니다. 재시작하거나 `config reload`로 적용합니다. |
| `agentStatus`, `agentsOmitted` | 값이 나타나면 Agent 목록이 전체가 아닙니다. 상태 디렉터리 권한과 오래된 상태 파일을 확인합니다. |
| `applicationApi`, `versionCompatibility` | 애플리케이션에 별도 JPK JAR가 있으면 `SEPARATE_JAR`이며 버전이 다르면 `MISMATCH`입니다. 같은 버전으로 맞추거나 별도 사본을 제거합니다. |
| `agentLoaderClass`, `resourceDelegation` | `MIXED_DELEGATION`은 JPK 클래스와 내장 리소스를 서로 다른 JAR에서 읽는 상태입니다. 같은 JAR를 한 로더 경로로 배치합니다. |

<br>

## 운영 적용과 되돌리기

1. 사용 중인 JVM·WAS·실제 로깅 backend 및 버전을 확인하고 [호환성 표](../reference/compatibility.md)와 대조합니다. 운영 데이터를 넣기 전 별도 환경에서 합성 로그를 사용합니다.
2. 기존 JVM 옵션과 설정 파일을 백업합니다. Tomcat 스크립트 기동이라면 `$CATALINA_BASE/bin/setenv.sh` 또는 `%CATALINA_BASE%\bin\setenv.bat`에 기존 옵션을 유지한 채 JPK 옵션을 한 번만 추가합니다. 파일이 없다면 생성합니다. 서비스 매니저로 실행하는 환경은 실제 서비스 JVM 옵션에 적용해야 하며 스크립트만 고치면 반영되지 않을 수 있습니다.
3. 독립 기본값(A), 외부 YAML(B), 관리 홈(C) 중 하나를 선택합니다. B와 C는 동시에 지정하지 않습니다. 관리형 C는 서버 서비스 계정이 설정·키·상태 경로를 읽고 필요한 상태를 기록할 수 있는 권한을 갖도록 설정합니다.
4. 재시작 후 실제 콘솔·파일·접근 로그와 애플리케이션 정상 응답을 확인합니다. 최초 출력, 예외, MDC, 동적 Appender, 비동기 및 재배포를 각각 확인합니다. Logback AsyncAppender는 출력 시 보호되어도 큐에 원본 이벤트가 남습니다. 메모리 원문 잔존이 금지되는 환경에는 이 방식에 의존하지 않습니다.
5. 보호 실패 또는 정상 로그 손상이 발견되면 운영 데이터 투입을 중단합니다. 문제의 설정과 JAR 해시를 기록하고 해당 운영 서비스의 시작 옵션·설정을 백업본으로 원복한 뒤 재시작합니다. 원복은 자동 로그 보호를 해제할 수 있으므로 승인된 대체 보호가 확보될 때까지 운영 로그를 노출하지 않습니다. 관리 설정 변경은 인증된 [백업·복원 절차](11-operations.md#백업을-만들고-복원하는-흐름)를 사용합니다.

`required=true`는 지원 범위 안의 실패 시 안전한 차단을 요청합니다. 직접 파일 쓰기, JNI, 외부 프로세스 및 이미 보관한 표준 출력 스트림을 모두 가로채는 보안 경계가 아닙니다. 일반 `System.out/err`을 보호하려면 `agent.stdio: true`를 명시하고 실제 출력 경로별로 확인합니다.

<br>

## 명시적 보호 제외

`agent.accessLog: false`는 접근 로그 보호를 명시적으로 제외하는 설정입니다. 해당 경로의 원문은 남을 수 있으며 `required: true`와 함께 사용해도 접근 로그가 보호되었다는 뜻이 아닙니다. 상태의 `accessLogEnabled` 및 실제 출력을 확인하고, 접근 로그 보호가 필수인 정책에서는 제외하지 않습니다. Logback AsyncAppender는 출력 단계 보호가 적용되어도 큐에 원본 이벤트가 남을 수 있습니다. 큐 원문 금지 정책에는 별도의 큐 이전 보호가 필요합니다.

<br>

[이전: 입력 및 파일 검사](09-inputs.md) · [다음: 설정 및 운영 관리](11-operations.md)

<br>

업무별 오탐은 YAML의 `policy.ruleOverrides[].excludePatterns` 및 `patterns[].excludePatterns`로 개별 룰에서만 제외할 수 있습니다. 필수·강제 보호는 우회할 수 없으며 설정 검증 후 일반·축소 보호 정책에 동일하게 반영합니다. [룰별 설정 예제](07-rules.md#개별-탐지-룰의-오탐-제외).
