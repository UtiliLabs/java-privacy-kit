# Java Privacy Kit (JPK)

**업무 데이터와 로그에 포함된 개인정보를 자동으로 찾아 보호하는 Java 라이브러리입니다.**

Java Privacy Kit(JPK)는 개인정보·민감정보·개인신용정보·비밀정보의 위치를 일일이 지정하지 않고 전체 문자열과 데이터를 분석합니다. 한국어·영어 및 혼합 문장의 일부 금융·인증·식별정보는 값과 문맥 관계를 함께 분석합니다. 지원되는 SQL 로그 문법에서는 자리표시자·조건식·타입 선언과 실제 비밀값을 구분하며 명시 INSERT 컬럼과 VALUES 리터럴을 연결합니다. 탐지한 정보의 유형과 설정된 정책에 따라 마스킹하며, 기업별 업무 규칙, 사전, 고정길이 전문과 업무 프로파일도 활용할 수 있습니다.

특히 지원되는 로깅 환경에서는 **기존 애플리케이션의 소스를 수정하지 않고 자동 로그 개인정보 보호**를 적용할 수 있습니다. 금융·공공·의료·기업 업무 시스템부터 일반 Java 프로그램과 배치 작업까지, 개인정보 보호가 필요한 환경에서 사용할 수 있습니다.

**Java 8+ 대상 · 단일 JAR · 외부 런타임 의존성 없음 · 로컬 처리 · Apache License 2.0**

[빠른 시작](#빠른-시작) · [사용자 가이드](doc/user-guide.md) · [자동 로그 보호](doc/guide/10-agent.md) · [배포 JAR 받기](doc/guide/01-getting-started.md#2-jar와-실행-환경-준비)

<br>

## 한 줄의 로그, 무엇이 달라질까요?

전화번호와 이메일이 섞여 있는 주문 로그를 그대로 전달하면 JPK가 보호할 정보를 찾아 유형별 마스킹을 적용합니다.

**보호 전**

```text
INFO order=ORDER-42 phone=010-0000-1234 email=sample@example.invalid status=OK
```

<br>

**보호 후**

```text
INFO order=ORDER-42 phone=010-****-1234 email=s*****@example.invalid status=OK
```

전화번호와 이메일의 위치를 지정하지 않았습니다. 주문번호, 상태값과 구분자는 그대로 유지됩니다. 위 결과는 합성 데이터에 독립 Java API의 기본 마스킹을 적용한 예입니다.

<br>

## JPK를 사용하는 이유

| 핵심 특징 | 도입 가치 |
|---|---|
| **자동 개인정보 탐지** | 필드 위치와 탐지 패턴을 일일이 지정하는 작업을 줄입니다. |
| **소스 수정 없는 로그 보호** | 지원 로그 경로에 JVM 옵션으로 적용하여 기존 시스템의 소스 변경 부담을 줄입니다. |
| **국내 업무 환경 특화** | 주민등록번호, 차량번호, 계좌번호 등 국내 식별정보와 금융정보를 고려합니다. |
| **업무별 보호 정책** | 사번·고객번호 등 자체 규칙과 사전, 전문 레이아웃 및 마스킹 형식을 설정합니다. |
| **단일 JAR 및 로컬 처리** | 별도 분석 서버나 외부 런타임 라이브러리 없이 처리합니다. |
| **샘플 기반 규칙 추천** | 보호할 값만 알려주면 적합한 설정을 추천하고 검증합니다. 정규식이나 YAML을 먼저 작성할 필요가 없습니다. |
| **코딩 전 설정 검증** | CLI로 유형·가림 형식·추천 YAML을 검증하고 동일 설정으로 Java API에 연동합니다. [개발 전 실습](doc/guide/04-simulator.md#개발-전에-cli로-검증하고-설정을-확정하기) |
| **운영 설정과 사전 검증** | CLI로 운영 정책을 관리하고 시뮬레이터로 적용 결과를 비교합니다. |

<br>

```mermaid
flowchart TD
    A["업무 데이터 · 로그 · 파일"] --> B["공통 입력 사실 및 원본 좌표"]
    B --> C["자동 탐지 · 의미 관계 · 유형 검증"]
    B --> I["독립 원본 감사"]
    R["사용자 정의 강제 규칙"] --> D["후보 경쟁 및 유효 보호 정책"]
    C --> D
    I --> D
    D --> E["보호 편집 계획 및 실행"]
    E --> F["독립 잔존 검사 · 완전성 판정"]
    F --> G["보호 결과 또는 안전 실패"]
```

<br>

## 보호할 값만 알려주면 설정을 추천합니다

회사마다 다른 사번·고객번호의 보호 규칙을 처음부터 작성할 필요는 없습니다. 샘플 문장이나 로그에서 보호하고 싶은 부분만 `[[ ]]`로 표시하거나 값을 직접 선택하세요.

```text
사번=[[EMP-123456]] 고객번호=[[CUST-987654]] 상태=SUCCESS
```

```bash
java -jar java-privacy-kit-0.1.0.jar rule suggest --api
```

JPK는 기존 정책으로 충분히 보호되는지 먼저 확인한 뒤 필요한 최소 설정을 추천합니다. 여러 문장과 로그 레코드도 함께 분석할 수 있습니다. 추천 이유와 보호 결과를 확인하고, 원하는 설정만 적용하거나 YAML로 저장합니다.

**추천은 읽기 전용으로 시작하며 설정은 사용자 확인 후에만 변경합니다.** 기본 이용 흐름은 샘플 입력 → 보호 대상 선택 → 결과 확인 → 적용 또는 저장 → 새 샘플로 확인입니다. 전체 가림이 기본이며, 필요한 경우 앞뒤 일부 유지·구분자·마스킹 문자도 선택할 수 있습니다. 독립 설정으로 추천·저장할 때는 관리자 초기화가 필요하지 않습니다. 운영 설정에 적용할 때만 [관리자 초기화 및 인증](doc/guide/02-cli.md)이 필요합니다. 저장 경로가 잘못되면 다른 경로를 입력하고, `:back`으로 추천 메뉴로 돌아갈 수 있습니다. 추천 YAML을 저장하는 것과 운영 설정을 적용하는 것은 별개입니다. 추천한 설정은 기존 규칙 관리에서 조회·변경·비활성화할 수 있습니다. 새 샘플로 보호 범위를 확인하고, 자동 로그 보호에 적용하는 경우 실제 활성 상태도 확인하세요. 샘플 검증은 다른 모든 업무 데이터의 보호를 보장하지 않습니다. 로그 위치·길이·구분자가 달라지는 업무에는 [비정형 로그 규칙 실습](doc/guide/07-rules.md#비정형-로그--위치와-길이가-바뀌는-값을-보호하기)을 참고하세요.

[규칙 추천 사용법 — 입력부터 실제 적용까지](doc/guide/07-rules.md#샘플로-마스킹-규칙-추천받기)

<br>

## 활용 분야

| 적용 환경 | 대표 활용 사례 |
|---|---|
| 금융·보험 | 거래 전문, 계좌·카드정보, 업무 로그 보호 |
| 공공·의료 | 민원·환자 관련 데이터의 불필요한 노출 방지 |
| SI·SM·레거시 시스템 | 기존 Java 프로그램과 WAS에 자동 로그 보호 적용 |
| 고객 관리·쇼핑몰 | 상담·주문·배송 데이터에 포함된 개인정보 보호 |
| 배치·데이터 이관·개발/테스트 | 파일 검사, 마스킹 결과 파일 생성, 업무 식별자 보호 |

<br>

## 보호 대상 및 제공 기능

### 보호 대상

| 구분 | 대표 항목 |
|---|---|
| 일반 개인정보 | 이름, 전화번호, 이메일, 주소, 생년월일, 차량번호 |
| 식별정보 | 주민등록번호, 외국인등록번호, 여권번호, 운전면허번호, CI·DI |
| 민감정보 | 건강·질병, 유전·생체정보 등 |
| 개인신용정보 | 계좌번호, 카드번호, 소득, 대출, 거래정보 등 |
| 인증·비밀정보 | 비밀번호, OTP, API 키, 인증 토큰, 개인키, DB 접속정보 등 |
| 업무 고유 정보 | 사용자 정의 규칙으로 지정한 사번, 고객 코드, 내부 식별자 등 |

내장 카탈로그에는 137개 유형이 등록되어 있습니다. 유형별 자동 탐지, 문맥 기반 탐지, 부분 지원 및 직접 지정 범위는 [전체 유형 참조](doc/reference/privacy-types.md)에서 확인할 수 있습니다.

<br>

### 주요 기능

| 기능 | 사용법 |
|---|---|
| 자동 탐지·형식 검증·분류 | [탐지 및 검증](doc/guide/05-detection.md) |
| 부분·전체·사용자 지정 마스킹 | [마스킹 및 보호](doc/guide/06-protection.md) |
| 샘플 기반 마스킹 규칙 추천 | [보호 대상 지정부터 적용까지](doc/guide/07-rules.md#샘플로-마스킹-규칙-추천받기) |
| 정규식·위치·길이 기반 강제 규칙 | [사용자 정의 규칙](doc/guide/07-rules.md) |
| 유형·규칙별 ON/OFF 및 정책 비교 | [보호 정책](doc/guide/08-policy.md) · [시뮬레이터](doc/guide/04-simulator.md) |
| 로그 파일·JSON(제한된 중첩 escape 포함)·XML·CSV·고정길이 데이터·스트림 | [입력 및 파일 처리](doc/guide/09-inputs.md) |
| 자동 로그 개인정보 보호 | [일반 Java 및 WAS 적용](doc/guide/10-agent.md) |
| 관리자 인증·설정 관리·이관·복구 | [운영 관리](doc/guide/11-operations.md) |

<br>

## 내 업무에 맞는 사용 방법

| 필요한 작업 | 가장 간단한 방법 |
|---|---|
| Java 코드에서 개인정보 가리기 | `Jpk.mask(문자열)` 한 줄 |
| 기존 로그 파일에서 개인정보 제거 | CLI로 입력 파일과 별도 출력 파일 지정 |
| 애플리케이션의 로그를 자동으로 보호 | JAR 배치 후 JVM 시작 옵션 한 줄 추가 |
| 회사 사번·고객번호 등의 보호 방법 찾기 | `rule suggest` 실행 후 보호할 값 표시 |
| 회사별 보호 기준 변경 | 필요한 항목만 YAML 또는 운영 명령으로 설정 |
| 코딩 전에 보호 방식과 설정 확정 | [CLI에서 유형 검증 → 규칙 추천 → YAML 저장 → 시뮬레이션 → Java 연동](doc/guide/04-simulator.md#개발-전에-cli로-검증하고-설정을-확정하기) |

기본 보호를 위해 전체 YAML을 작성하거나 모든 규칙을 등록할 필요는 없습니다. [업무 공통 YAML과 환경별 Override 실습](doc/guide/03-java-api.md#업무-공통-yaml과-환경별-override-실습)에서 파일 병합·규칙 ID 수정/삭제·호출별 정책의 실제 연동 예제를 확인할 수 있습니다. 자세한 설정은 필요한 경우에만 사용합니다. [업무별 시작 경로](doc/user-guide.md#목적별-바로-시작)

<br>

## 다운로드 및 사용 환경

[**배포 JAR 받기 및 SHA-256 확인**](doc/guide/01-getting-started.md#2-jar와-실행-환경-준비) · [설치 및 시작](doc/guide/01-getting-started.md)

| 항목 | 기준 |
|---|---|
| Java | Java 8 이상 대상 (예제 컴파일에는 JDK 필요) |
| 운영체제 | OS별 별도 JAR 불필요 (실행 환경별 검증 범위는 호환성 표 참조) |
| 의존성 | 외부 런타임 라이브러리 불필요 |
| 데이터 처리 | 로컬 처리, 외부 분석 서비스 전송 불필요 |
| 라이선스 | Apache License 2.0 |

배포 후보와 최종 릴리스는 구분합니다. 실제 JVM·WAS·로깅 구현별 검증 범위는 [호환성 문서](doc/reference/compatibility.md)를 확인하세요. 자동 탐지에는 오탐과 미탐 가능성이 있으므로 운영 적용 전 시뮬레이터와 실제 로그 출력 시험을 권장합니다. JPK는 로그 수집기나 모니터링 서버가 아니며, 법령 준수를 자동으로 보장하지 않습니다. 형식 검증도 개인정보의 실재 여부나 소유권을 확인하지 않습니다.

<br>

## 빠른 시작

기본 카드·계좌번호는 앞뒤 두 내용 문자만 표시하고 가운데를 가립니다. 예: `4111-1111-1111-1111` → `41**-****-****-**11`. 기존에 사용하던 뒤 네 자리 방식이나 전체 가림이 필요하면 부분 YAML만 지정하면 됩니다. Java 소스 변경이나 재컴파일은 필요하지 않습니다.

```yaml
policy:
  formats:
    CARD_PAN: 'KEEP_LAST:4'
    BANK_ACCOUNT: ALL
```

독립 API는 `PrivacyKit.fromYaml(path)`, CLI 개발자 미리보기는 `format preview --api --config`, 독립 Agent는 `config=경로`를 사용합니다. 관리형 운영 설정은 인증된 `config apply` 경로를 사용하세요. [포맷 설정 및 안전 상한](doc/guide/06-protection.md).

[배포 JAR](doc/guide/01-getting-started.md#2-jar와-실행-환경-준비)를 준비합니다. 아래 예제의 `java-privacy-kit-0.1.0.jar`는 실제 사용하는 파일명으로 바꿉니다.

같은 JAR 하나를 사용합니다. 자신의 업무에 맞는 아래 세 가지 시작 방법 중 하나만 선택하면 됩니다.

<br>

**처음 사용하는 분:** [실습용 운영 홈에서 첫 파일 보호](doc/guide/01-getting-started.md#격리된-실습-환경에서-시작하기) · [업무 샘플로 규칙 추천부터 적용까지](doc/guide/07-rules.md#복사하여-실행하는-독립-추천-실습) · [기존 Java 프로젝트에 JAR 추가](doc/guide/03-java-api.md#기존-프로젝트에-jar-추가하기) · [로그 보호 운영 체크리스트](doc/guide/10-agent.md#운영-적용과-되돌리기). 실습은 합성 데이터와 별도 결과 경로로 진행하세요.

### 1. Java API — 업무 코드에서 직접 보호

별도 YAML이나 관리자 등록 없이 기본 설정으로 사용할 수 있습니다. 다음 코드를 `QuickStart.java`로 저장합니다.

```java
import io.javaprivacykit.Jpk;                       // 간편 API
import io.javaprivacykit.classification.PrivacyType; // 개인정보 유형

public class QuickStart {
    public static void main(String[] args) {
        // 전화번호와 이메일이 섞여 있는 합성 업무 로그
        String log = "INFO order=ORDER-42 phone=010-0000-1234 email=sample@example.invalid status=OK";

        // 전체 로그에서 개인정보를 자동 탐지하고 마스킹
        System.out.println(Jpk.mask(log));

        // 유형을 알고 있다면 직접 지정하여 전체 마스킹
        System.out.println(Jpk.mask(PrivacyType.PHONE_MOBILE, "010-0000-1234", "ALL"));
    }
}
```

**컴파일 — Windows / Linux 공통**

```bash
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar QuickStart.java
```

**실행 — Windows PowerShell**

```powershell
java -cp 'java-privacy-kit-0.1.0.jar;.' QuickStart
```

**실행 — Linux**

```bash
java -cp 'java-privacy-kit-0.1.0.jar:.' QuickStart
```

**실행 결과**

```text
INFO order=ORDER-42 phone=010-****-1234 email=s*****@example.invalid status=OK
***-****-****
```

[Java API 사용법](doc/guide/03-java-api.md) · [실행 예제 모음](doc/examples/README.md)

<br>

### 2. CLI — 코드 없이 데이터 및 파일 보호

JAR를 둔 비어 있는 실습 폴더에서 최초 한 번 실습용 관리자 초기화를 수행합니다. 기존 운영 홈을 변경하지 않도록 아래 명령은 모두 `--home ./demo-home`을 사용합니다. 기존 `demo-home`이나 결과 파일이 있다면 새 실습 경로를 선택하세요. 전화번호와 이메일이 들어 있는 합성 입력 파일을 만들고 보호된 결과를 별도 파일로 저장합니다.

```powershell
# 최초 1회: 대화형 관리자 초기화
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home init

# Windows: UTF-8 합성 입력 파일 생성
[IO.File]::WriteAllText("$PWD\input.txt", 'phone=010-0000-1234; email=sample@example.invalid', [Text.UTF8Encoding]::new($false))

# 개인정보 탐지 (발견 시 종료 코드 1)
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home detect -f input.txt

# 원본 파일은 유지하고 보호 결과를 별도 저장
java -jar java-privacy-kit-0.1.0.jar --home ./demo-home mask -f input.txt -o protected.txt
```

Linux/macOS에서는 PowerShell의 파일 생성 명령 대신 다음 명령을 사용합니다. 초기화와 이후 JAR 명령은 동일합니다.

```bash
printf '%s\n' 'phone=010-0000-1234; email=sample@example.invalid' > input.txt
```

예상 결과는 `phone=010-****-1234; email=s*****@example.invalid`입니다. Windows는 `Get-Content -Encoding UTF8 protected.txt`, Linux/macOS는 `cat protected.txt`로 확인합니다.

`verify`는 정책상 부족한 부분 가림도 확인하며, 불완전한 검사 상태를 성공으로 보지 않습니다. 보호 결과를 확인한 후 `java -jar java-privacy-kit-0.1.0.jar --home ./demo-home verify -f protected.txt`로 잔존 탐지를 확인합니다. 상세한 상태 검사가 필요한 업무 처리에는 `java -jar java-privacy-kit-0.1.0.jar --home ./demo-home protect -f input.txt -o protected-check.txt -j`를 사용하고, 종료 코드와 JSON의 `data.completeness`·경고를 확인하세요(기존 결과가 있다면 새 파일명 사용).
지원되는 명시 인증 관계에는 역할·인용값·서술·부정 및 절 경계 분석과 최초 탐지와 다른 원문 값 중심 감사도 적용합니다. 명시적인 이전·현재 변경 관계에서는 영문·한글로만 구성된 값도 보수적으로 보호하며, SQL의 지원 정방향·역방향 값 비교를 검사합니다. 다만 모든 자연어·구조·인증정보의 독립 검출을 보증하지 않으며 `verify`의 성공은 전체 데이터에 비밀이 없다는 증명이 아닙니다.

[CLI 사용법](doc/guide/02-cli.md) · [전체 명령·옵션·약어](doc/reference/cli-reference.md)

<br>

### 3. Java Agent(WAS / Java 애플리케이션) — 자동 로그 개인정보 보호

JPK JAR를 JVM에서 읽을 수 있는 경로에 배치하고 기존 JVM 시작 옵션에 `-javaagent`를 추가합니다. 별도 프로그램이나 서비스가 아닌 기존 애플리케이션과 동일한 JVM 내부에서 동작합니다.

<br>

**일반 Java 애플리케이션**

```bash
# Linux: 기존 실행 가능 JAR에 JVM 옵션 추가
java -javaagent:/opt/jpk/java-privacy-kit-0.1.0.jar -jar application.jar
```

```powershell
# Windows: 기존 실행 가능 JAR에 JVM 옵션 추가
java "-javaagent:C:\jpk\java-privacy-kit-0.1.0.jar" -jar application.jar
```

<br>

**Tomcat 등 WAS**

```bash
# Linux: Tomcat setenv.sh에 추가 (기존 JVM 옵션 유지)
export CATALINA_OPTS="$CATALINA_OPTS -javaagent:/opt/jpk/java-privacy-kit-0.1.0.jar"
```

```bat
rem Windows: Tomcat setenv.bat에 추가 (기존 JVM 옵션 유지)
set "CATALINA_OPTS=%CATALINA_OPTS% -javaagent:C:\jpk\java-privacy-kit-0.1.0.jar"
```

관리형 CLI와 Agent(선택·필수 모드, `home=`·`config=`)는 `detection.automatic: false`에서도 내장 필수 보호층을 유지합니다. 사용자 자동 패턴·사전·문맥·필드 키의 비필수 자동 후보는 생성하지 않고, 활성 강제 규칙과 명시 레이아웃은 별도 계약에 따라 처리합니다. 독립 Java API와 독립 CLI(`--api`, `--config`)의 자동 OFF는 자동 후보를 생략합니다. 필수 유형도 자동 발견되지 않을 수 있으므로 원문이 남을 수 있습니다. 동일 설정의 결과를 비교할 때 실행 범위와 유효 정책을 먼저 맞추세요. [자동 OFF 동작 및 시험](doc/guide/10-agent.md#자동-탐지-off와-필수-보호층).

지원되는 로그 자동 보호만 사용하는 경우 애플리케이션의 `WEB-INF/lib`에 JPK를 추가할 필요가 없습니다. 직접 Java API를 호출하는 경우에는 애플리케이션 클래스패스에 JAR를 추가합니다.

필수 보호가 필요한 운영 환경은 JVM 옵션에 `required=true`를 지정하고, JPK `-javaagent`는 JVM당 한 번만 등록하세요. [실패 정책 및 중복 등록](doc/guide/10-agent.md#적용-확인)을 먼저 확인합니다.

서버 또는 프로그램을 재시작한 후 합성 로그로 최초 출력, 동적 Appender, 재설정 및 실제 출력 경로의 보호 여부를 확인하세요. Logback 비동기 큐에는 출력 전에 원본 이벤트가 남을 수 있으며, 표준 출력 직접 쓰기는 기본적으로 보호 대상이 아닙니다. [실제 적용 범위 및 제약](doc/reference/compatibility.md)을 확인하세요. 로깅 구현·버전·출력 경로에 따라 지원 범위가 다릅니다. 초기화 실패나 부분 보호 상태에서는 필수 보호가 확보됐다고 판단하지 않습니다.

[설치 및 적용 확인](doc/guide/10-agent.md) · [지원 범위 및 호환성](doc/reference/compatibility.md)

<br>

## 설정 및 운영

| 운영자: CLI · 자동 로그 보호 | 개발자: 독립 Java API |
|---|---|
| `cli-default.yml` 기본값 | `api-default.yml` 기본값 |
| 관리자 인증을 통한 외부 운영 설정 관리 | 개발자 YAML·Builder·호출별 Options로 Override |
| 명시적으로 연결된 실행 환경에 운영 정책 적용 | CLI 운영 설정을 자동 상속하지 않음 |

운영자용 기본 프리셋은 `WAS_LOG`, API용은 `DEFAULT`입니다. 같은 엔진을 사용하되 설정 상태는 분리합니다. 설정을 변경해도 배포 JAR는 수정되지 않으며, 독립 Java API 사용과 WAS 기동 시 관리자 비밀번호를 입력할 필요가 없습니다.

[설정 구조 및 적용 순서](doc/reference/configuration.md) · [운영 관리](doc/guide/11-operations.md)

<br>

## 상세 문서

**[전체 사용자 가이드](doc/user-guide.md)** — 업무별 상세 사용법과 실행 예제

| 참조 문서 | 참조 문서 |
|---|---|
| [Java API](doc/reference/java-api-reference.md) | [CLI 명령 및 옵션](doc/reference/cli-reference.md) |
| [설정 및 YAML](doc/reference/configuration.md) | [개인정보 유형](doc/reference/privacy-types.md) |
| [오류 해결](doc/guide/12-troubleshooting.md) | [제품 아키텍처](doc/reference/architecture.md) |
| [호환성 및 적용 범위](doc/reference/compatibility.md) | [실행 예제 모음](doc/examples/README.md) |

<br>

## 문의 및 기여

일반 결함·개선 제안은 [공식 저장소 이슈](https://github.com/UtiliLabs/java-privacy-kit/issues)에 제품 버전, 실행 환경, 기대 결과와 실제 결과, 최소 합성 재현 자료를 등록하세요. 실제 개인정보·업무 로그·키·인증정보는 첨부하지 않습니다.

보안 문제가 의심되면 공개 이슈에 상세 내용을 올리지 말고 [Security 탭](https://github.com/UtiliLabs/java-privacy-kit/security)의 비공개 제보 기능을 확인하세요. 이용할 수 없다면 일반 이슈로 비공개 연락 방법만 문의하세요. [안전한 사용과 보안 제보](doc/guide/11-operations.md#안전한-사용과-보안-제보)를 참고하세요.

소스 빌드에는 Java 8 toolchain과 Gradle 실행 JVM이 필요합니다. Linux/macOS는 `./gradlew --no-daemon clean build`, Windows PowerShell은 `.\gradlew.bat --no-daemon clean build`를 사용합니다. 기여 시 Apache License 2.0과 기존 저작권·고지를 유지하고 합성 데이터로 정상·예외·경계·회귀를 검증하며 공개 API·CLI·설정·문서를 함께 확인합니다. 운영 인증 자료 및 임시 산출물은 등록하지 않습니다.

공식 JAR와 SHA-256(`SHA256SUMS.txt`)은 저장소 CI 워크플로가 전체 시험 통과 후 생성합니다. 게시된 정식 버전은 [GitHub Releases](https://github.com/UtiliLabs/java-privacy-kit/releases)에서 확인하세요. [배포 JAR 받기](doc/guide/01-getting-started.md#2-jar와-실행-환경-준비).

관리: UtiliLabs


[표준 정규식 설정·추천·합성 생성 상세 가이드](doc/reference/regex.md)
