# Java API 사용법

[홈](../../README.md) · [전체 목차](../user-guide.md) · [코딩 전 CLI 설정 검증](04-simulator.md#개발-전에-cli로-검증하고-설정을-확정하기)

---

<br>

**이 문서에서 찾아보기**

- [어떤 API를 사용해야 하나요?](#어떤-api를-사용해야-하나요) · [기존 프로젝트에 JAR 추가하기](#기존-프로젝트에-jar-추가하기) · [간편 API와 인스턴스 API](#간편-api와-인스턴스-api)
- [YAML Override](#yaml-override) · [추천 설정을 Java API에서 사용하기](#추천-설정을-java-api에서-사용하기) · [독립 설정을 조합하는 실무 예제](#독립-설정을-조합하는-실무-예제)
- [업무 공통 YAML과 환경별 Override 실습](#업무-공통-yaml과-환경별-override-실습) · [호출 단위 설정과 결과 검사](#호출-단위-설정과-결과-검사) · [파일 보호와 대용량 텍스트 처리](#파일-보호와-대용량-텍스트-처리)
- [업무 사전·전문·프로파일 설정 API](#업무-사전전문프로파일-설정-api) · [업무 데이터로 전달하기 전 결과 확인](#업무-데이터로-전달하기-전-결과-확인) · [외부 전달 메시지 실습](#외부-전달-메시지-실습)
- [인스턴스 운영](#인스턴스-운영)

<br>

## 어떤 API를 사용해야 하나요?

| 원하는 결과 | 권장 시작 API | 추가 준비 |
|---|---|---|
| 기본 정책으로 문자열 가리기 | `Jpk.mask(text)` | 없음 |
| 전화번호 등 이미 아는 값만 가리기 | `Jpk.mask(type, value, format)` | 유형과 필요한 형식 |
| 호출마다 모드·정책을 바꿔 문자열 가리기 | `Jpk.maskText(text, options)` | `ProtectOptions` |
| 결과와 경고까지 확인 | `Jpk.protect(text)` | 반환 객체 확인 |
| 탐지 목록만 얻기 | `Jpk.detect(text)` | 없음 |
| 형식만 검증 | `Jpk.validate(type, value)` | 유형 |
| 업무별 설정을 계속 재사용 | `PrivacyKit.fromYaml(path)` | 필요한 항목만 담은 YAML |
| 업무마다 보호 수준을 나누고 같은 기준으로 검사 | `protect(text, options)`, `verify(text, options)` | `PolicyScope`, `ScopeContext` |
| 파일·스트림·고정길이 | `FileProtection`, `StreamProtection`, `protectRecord` | 해당 입력 방식의 옵션 |

먼저 간편 API를 사용하고, 설정·정책·결과 제어가 필요한 경우에만 인스턴스 API로 전환합니다. 별도의 CLI 관리자 등록이나 운영 홈은 독립 API에 필요하지 않습니다.

값의 의미를 이미 아는 개발자는 별도 자동 탐지나 유효성 검사 없이 유형을 직접 지정할 수 있습니다.

```java
import io.javaprivacykit.Jpk;
import io.javaprivacykit.classification.PrivacyType;

String masked = Jpk.mask(PrivacyType.CUSTOMER_ID, "AB", "MASK_FIRST:5"); // **
boolean valid = Jpk.validate(PrivacyType.PHONE_MOBILE, "AB").valid(); // false
```

위치 포맷의 지정 자리수보다 실제 값이 짧아도 예외 없이 처리합니다. 노출 상한은 우선하며, `null`이나 잘못된 포맷, 바이트 길이를 보존할 수 없는 입력은 별도 오류로 처리합니다. 형식 검증과 명시적 마스킹은 서로 다른 작업입니다. 상세 예시는 [포맷 작성 규칙](06-protection.md#포맷-작성-규칙)을 참고하세요.

<br>

## 기존 프로젝트에 JAR 추가하기

배포 JAR를 프로젝트의 `libs/` 폴더에 복사합니다. 예제의 파일명과 버전은 실제 파일에 맞춥니다. JPK 자체는 외부 런타임 의존성을 요구하지 않으며 Maven Central 등록을 전제하지 않습니다.

**Gradle (Groovy DSL)** — 기존 `build.gradle`의 의존성 블록에 추가합니다.

```groovy
dependencies {
    implementation files('libs/java-privacy-kit-0.1.0.jar')
}
```

**Gradle (Kotlin DSL)**

```kotlin
dependencies {
    implementation(files("libs/java-privacy-kit-0.1.0.jar"))
}
```

**Maven** — 조직의 Maven 저장소에 배포하는 것이 권장됩니다. 로컬 개발만 하는 경우 프로젝트 루트에서 다음 명령으로 로컬 Maven 저장소에 등록할 수 있습니다(아래 좌표는 로컬 예시이며 공식 원격 배포 좌표가 아닙니다).

```bash
mvn install:install-file -Dfile=libs/java-privacy-kit-0.1.0.jar -DgroupId=io.javaprivacykit -DartifactId=java-privacy-kit -Dversion=0.1.0 -Dpackaging=jar
```

기존 `pom.xml`의 `<dependencies>`에 추가합니다.

```xml
<dependency>
    <groupId>io.javaprivacykit</groupId>
    <artifactId>java-privacy-kit</artifactId>
    <version>0.1.0</version>
</dependency>
```

Maven 로컬 등록은 팀원·CI 환경에 자동 전파되지 않습니다. 조직 저장소 사용 또는 빌드 환경별 등록을 계획하세요. IDE 단독 프로젝트에서는 프로젝트 라이브러리/Build Path에 JAR를 등록하고 컴파일·실행 클래스패스에 같은 버전이 들어가는지 확인합니다. 웹앱의 업무 데이터 API 사용은 일반 라이브러리와 같은 방식이며 Agent 자동 로그 보호만 쓰는 경우 이 의존성을 추가하지 않습니다.

`ClassNotFoundException`은 실행 클래스패스, `NoSuchMethodError`는 실제 로딩된 JAR 버전과 중복 의존성을 먼저 확인합니다. [Agent와 API 공존 조건](10-agent.md) 및 [호환성](../reference/compatibility.md)을 확인하세요.

<br>

## 간편 API와 인스턴스 API

Jpk는 간편 정적 진입점입니다. PrivacyKit은 독립 설정과 키·콜백을 가진 인스턴스를 구성합니다. 사용 후 close합니다.

```java
import io.javaprivacykit.Jpk;
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;

public class Example {
    public static void main(String[] args) {
        // 전체 문자열 자동 탐지 및 마스킹
        System.out.println(Jpk.mask("phone=010-1234-5678"));
        // 독립 인스턴스 생성 및 자동 자원 정리
        try (PrivacyKit kit = PrivacyKit.create()) {
            // 데이터 유형을 이미 알고 있을 때 직접 지정
            System.out.println(kit.mask(PrivacyType.PHONE_MOBILE,
                    "010-1234-5678", "ALL"));
        }
    }
}
```

```bash
# Example.java 컴파일
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar Example.java
# Linux/macOS 실행
java -cp 'java-privacy-kit-0.1.0.jar:.' Example
```

```powershell
# Windows PowerShell 실행
java -cp 'java-privacy-kit-0.1.0.jar;.' Example
```

<br>

## YAML Override

예를 들어 기본 전화번호 가운데 마스킹 대신 모든 숫자를 가리고 싶다면 아래 세 줄을 `override.yml`로 저장합니다. 나머지 API 기본 설정은 그대로 상속됩니다.

```yaml
policy:                   # 보호 정책
  formats:                # 유형별 마스킹 형식
    PHONE_MOBILE: 'ALL'    # 휴대전화 전체 가림
```

`OverrideExample.java`로 저장합니다. 동일한 프로그램에서 기본값과 사용자 설정을 비교할 수 있습니다.

```java
import io.javaprivacykit.PrivacyKit;
import java.nio.file.Paths;

public class OverrideExample {
    public static void main(String[] args) {
        String input = "phone=010-0000-1234; email=sample@example.invalid";
        // 기본 설정과 필요한 항목만 바꾼 설정을 각각 생성합니다.
        try (PrivacyKit basic = PrivacyKit.create();
             PrivacyKit custom = PrivacyKit.fromYaml(Paths.get("override.yml"))) {
            System.out.println(basic.mask(input));  // 기본 전화번호 보호
            System.out.println(custom.mask(input)); // 전화번호 전체 가림
        }
    }
}
```

```bash
# Java 파일과 YAML을 같은 작업 폴더에 두고 컴파일
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar OverrideExample.java
# Linux 실행
java -cp 'java-privacy-kit-0.1.0.jar:.' OverrideExample
```

```powershell
# Windows PowerShell 실행
java -cp 'java-privacy-kit-0.1.0.jar;.' OverrideExample
```

**예상 결과**

```text
phone=010-****-1234; email=s*****@example.invalid
phone=***-****-****; email=s*****@example.invalid
```

전화번호 보호 방식만 바뀌며 이메일 기본 형식과 다른 인스턴스의 설정은 유지됩니다. 운영 CLI 및 자동 로그 보호 설정에는 영향이 없습니다. [설정 참조](../reference/configuration.md)

<br>

## 추천 설정을 Java API에서 사용하기

규칙 작성이 익숙하지 않다면 [샘플 기반 규칙 추천](07-rules.md#샘플로-마스킹-규칙-추천받기)을 먼저 이용하고 추천 YAML을 `recommended.yml`로 저장합니다.

추천과 적용은 구별됩니다. Java API에서는 `RuleAdvisor.suggest(kit, request)`로 현재 `PrivacyKit` 인스턴스의 설정 스냅샷을 기준으로 추천을 받습니다. 단일 샘플 간편 요청 또는 복수 샘플·음성 예시·보호 수준을 지정하는 요청을 사용할 수 있습니다. 요청 결과의 상태, 후보 설정, 원문 기준 좌표와 검증 결과를 확인합니다. [추천 API 계약](../reference/java-api-reference.md#샘플-기반-규칙-추천-api).

```java
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.advisor.RuleAdvisor;
import io.javaprivacykit.advisor.RuleSuggestion;
import io.javaprivacykit.advisor.RuleSuggestionRequest;
import io.javaprivacykit.advisor.RuleSuggestionResult;
import io.javaprivacykit.config.JpkConfig;

try (PrivacyKit kit = PrivacyKit.create()) {
    // [[ ]]로 보호할 값을 표시한 합성 로그와 보호하면 안 되는 정상 예시
    RuleSuggestionRequest request = RuleSuggestionRequest.builder()
            .marked("INFO 사번=[[EMP-123456]] 상태=SUCCESS")
            .marked("INFO 사번=[[EMP-654321]] 상태=SUCCESS")
            .negative("INFO 작업코드=EMP-345678 상태=SUCCESS")
            .build();
    // 읽기 전용 추천: kit과 설정은 바뀌지 않습니다.
    RuleSuggestionResult result = RuleAdvisor.suggest(kit, request);
    if (result.status() == RuleSuggestionResult.Status.VERIFIED) {
        RuleSuggestion best = result.best();
        System.out.print(best.yaml()); // recommended.yml로 저장할 최소 변경(실제 값 미포함, 끝 줄바꿈 포함)
        // 새 설정 스냅샷과 새 인스턴스에만 적용합니다.
        try (PrivacyKit applied = PrivacyKit.builder(best.applyTo(JpkConfig.defaults())).build()) {
            System.out.println(applied.protect("INFO 사번=EMP-777777 상태=SUCCESS").text());
        }
    }
}
```

```text
policy:
  formats:
    EMPLOYEE_ID: 'ALL;SEPARATORS:MASK'
INFO 사번=********** 상태=SUCCESS
```

`ALREADY_PROTECTED`이면 현재 설정으로 충분하므로 아무것도 적용하지 않습니다. `NEEDS_REVIEW`·`UNAVAILABLE`이면 `result.reasons()`를 먼저 확인하고, `result.best()`가 null이 아닐 때만 후보의 `reasons()`를 확인합니다. `best()`가 null일 수 있으므로 무조건 호출하거나 적용하지 않습니다.

직접 Builder로 구성한 정책도 추천의 기준입니다. 후보를 다른 설정에 적용할 때는 새 기준으로 재검증합니다. 추천 요청의 `Sample.text()`는 호출자가 제공한 원문이므로 요청 객체 전체를 일반 JSON 직렬화하거나 공유 캐시에 보관하지 않습니다. [AdvisorSuggestExample.java](../examples/AdvisorSuggestExample.java)는 직접 추천부터 새 합성 샘플 검증까지 수행하는 독립 실행 예제입니다. 저장한 설정을 읽는 방법은 일반 YAML Override와 같습니다. CLI가 표시하는 `Paths.get("...")`는 저장한 실제 경로를 Java 문자열로 표현합니다. 상대 경로는 실행 작업 폴더를 기준으로 해석하며, 다른 폴더에서 Java를 실행하는 경우 올바른 절대 경로를 지정하세요. 추천 기준과 적용 기준의 설정이 다르면 새 기준으로 다시 검증하세요.

```java
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;
import java.nio.file.Paths;

public class AdvisorApplyExample {
    public static void main(String[] args) {
        // 추천 화면에서 저장한 최소 YAML을 독립 설정으로 읽습니다.
        try (PrivacyKit kit = PrivacyKit.fromYaml(Paths.get("recommended.yml"))) {
            // 추천에 사용하지 않은 합성 샘플로 확인합니다.
            ProtectionResult result = kit.protect("사번=EMP-345678 고객번호=CUST-456789 상태=SUCCESS");
            // 불완전하거나 검토가 필요한 결과는 업무 데이터로 넘기지 않습니다.
            if (result.blocked() || result.completeness() != Completeness.COMPLETE
                    || !result.residual().isEmpty() || !result.warnings().isEmpty()) {
                throw new IllegalStateException("보호 결과 검토 필요");
            }
            // 지정했던 보호 수준과 정상 업무값 보존을 함께 확인합니다.
            String expected = "사번=********** 고객번호=*********** 상태=SUCCESS";
            if (!expected.equals(result.text())) {
                throw new IllegalStateException("추천 설정의 보호 수준 확인 필요");
            }
            System.out.println(result.text()); // 합성 데이터 실습에만 사용
        }
    }
}
```

위 예제는 사번·고객번호 전체 가림으로 검증한 추천을 저장한 경우입니다. 기존 개발자 설정이 `base.yml`에 있다면 `PrivacyKit.fromYaml(Paths.get("base.yml"), Paths.get("recommended.yml"))`으로 조합할 수 있습니다. 다른 인스턴스나 운영 CLI 설정은 변경되지 않습니다.

[예제 파일](../examples/AdvisorApplyExample.java) · [컴파일 및 실행](../examples/README.md#컴파일-및-실행)

<br>

## 독립 설정을 조합하는 실무 예제

관리형 CLI와 Agent(선택·필수 모드, `home=`·`config=`)는 `detection.automatic: false`에서도 내장 필수 보호층을 유지합니다. 사용자 자동 패턴·사전·문맥·필드 키의 비필수 자동 후보는 생성하지 않고, 활성 강제 규칙과 명시 레이아웃은 별도 계약에 따라 처리합니다. 독립 Java API와 독립 CLI(`--api`, `--config`)의 자동 OFF는 자동 후보를 생략합니다. 필수 유형도 자동 발견되지 않을 수 있으므로 원문이 남을 수 있습니다. 동일 설정의 결과를 비교할 때 실행 범위와 유효 정책을 먼저 맞추세요. 독립 API에서 필수 유형의 명시적 비활성화 제한과 자동 후보 생략은 다른 기능입니다.

아래 전체 코드를 `ConfigExample.java`로 저장합니다. `JpkConfig`는 설정을 구성하고 `PrivacyKit`은 해당 설정으로 업무를 처리합니다. 서로 다른 고객이나 업무 정책에는 별도 인스턴스를 사용합니다.

```java
import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.protection.ProtectOptions;

public class ConfigExample {
    public static void main(String[] args) throws Exception {
        // API 전용 기본 설정에서 시작
        JpkConfig base = JpkConfig.defaults();
        // 필요한 항목만 재정의한 새 설정 생성
        JpkConfig custom = base.override("detection:\n  automatic: false\n");
        // 두 인스턴스의 설정을 독립적으로 유지
        try (PrivacyKit a = PrivacyKit.builder(base).build();
             PrivacyKit b = PrivacyKit.builder().config(custom).build()) { // 두 형식은 같은 의미
            String input = "phone=010-1234-5678"; // 합성 입력
            System.out.println(a.detect(input).count()); // 기본 탐지
            System.out.println(b.detect(input).count()); // 자동 탐지 OFF
            ProtectionResult result = a.protect(input, ProtectOptions.defaults());
            // 차단·미완료·잔존·경고가 있으면 업무 데이터로 전달하지 않음
            if (result.blocked() || result.completeness() != io.javaprivacykit.detection.Completeness.COMPLETE
                    || !result.residual().isEmpty() || !result.warnings().isEmpty()) {
                throw new IllegalStateException("보호 결과 검토 필요");
            }
            System.out.println(result.text()); // 합성 입력 실습
            System.out.println(result.completeness()); // 검사 완전성
        }
        // 변경된 설정 경로만 조회
        System.out.println(custom.changedPaths(base));
    }
}
```

```bash
# 컴파일
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar ConfigExample.java
# Linux/macOS 실행
java -cp 'java-privacy-kit-0.1.0.jar:.' ConfigExample
```

```powershell
# Windows 실행
java -cp 'java-privacy-kit-0.1.0.jar;.' ConfigExample
```

| 설정 입력 | 호출 방법 |
|---|---|
| 내장 기본값 | `JpkConfig.defaults()` |
| 외부 YAML 파일 | `JpkConfig.load(path)` 또는 `PrivacyKit.fromYaml(path)` |
| 추가 파일 | `config.withFiles(path)` |
| 클래스패스 | `config.withResource(MyClass.class, "/jpk.yml")` |
| 스트림 | `config.withStream(input)` |
| Reader | `config.withReader(reader)` |
| YAML 문자열 | `config.override(yaml)` |
| 설정 출처 | `config.origin("detection.automatic")` |
| 적용 설정 | `config.value("detection.automatic")` |

`JpkConfig`로 설정을 완성한 뒤 `PrivacyKit.builder(config).build()`(또는 같은 의미의 `PrivacyKit.builder().config(config).build()`)로 인스턴스를 만듭니다. `config(...)`는 설정 문서가 관리하는 항목만 교체하며, 앞서 코드로 등록한 리스너·사용자 보호기와, 설정에 키 파일이 없을 때 코드로 지정한 키는 유지합니다. 코드 설정을 설정 파일보다 우선하려면 `config(...)` 뒤에 호출합니다. 설정을 읽을 때마다 운영 CLI 저장소를 수정하지 않습니다. 설정 파일에는 키 원문 대신 키 파일 경로를 사용합니다.

**실행 결과:** `1`, `0`, `phone=010-****-5678`, `COMPLETE`, `[detection.automatic]` 순으로 출력됩니다.

<br>

## 업무 공통 YAML과 환경별 Override 실습

내장 API 기본값은 복사하지 않아도 됩니다. [override-base.yml](../examples/override-base.yml)은 공통 업무 규칙과 전화번호 포맷, [override-environment.yml](../examples/override-environment.yml)은 환경에서 다른 항목만 정의합니다. 두 파일과 [YamlOverrideExample.java](../examples/YamlOverrideExample.java)를 JAR와 같은 작업 폴더에 저장합니다. 합성 데이터만 사용합니다.

```java
JpkConfig base = JpkConfig.load(Paths.get("override-base.yml"));
JpkConfig env = base.withFiles(Paths.get("override-environment.yml"));
try (PrivacyKit kit = PrivacyKit.builder(env).build()) {
    ProtectionResult result = kit.protect("phone=010-0000-1234 ref=QX-2468 job=ABC123 status=OK");
    // blocked, completeness, residual, warnings 및 합성 기대값을 확인합니다.
}
```

전체 예제는 `JpkConfig`, `PrivacyKit`, `ProtectionResult`, `ProtectOptions`, `Completeness`, `Paths`를 import하고 호출별 정책을 별도로 전달합니다. `JpkConfig`는 원본을 변경하지 않고 새 설정을 반환합니다. `withFiles`에 지정한 파일은 뒤의 파일이 앞의 값에 우선하며 같은 규칙 ID의 지정한 필드만 병합합니다. `remove: true`로 해당 ID를 삭제합니다. `replace: true`는 스키마가 허용하는 ID 목록에 한해 전체 항목 교체에 사용합니다. 기존 인스턴스의 정책이 자동 변경되지 않으며 새 설정에서 새 인스턴스를 생성합니다. Builder와 Options는 해당 메서드가 지원하는 범위에서만 값을 덮어씁니다. 운영 CLI 홈에 영구 저장하지 않습니다.

```powershell
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar YamlOverrideExample.java
java -cp 'java-privacy-kit-0.1.0.jar;.' YamlOverrideExample
```

```bash
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar YamlOverrideExample.java
java -cp 'java-privacy-kit-0.1.0.jar:.' YamlOverrideExample
```

실행 결과:

```text
base: phone=***-****-**** ref=******* job=****** status=OK
environment: phone=###-####-#### ref=####### job=ABC123 status=OK
one-call: phone=@@@-@@@@-@@@@ ref=####### job=ABC123 status=OK
environment-again: phone=###-####-#### ref=####### job=ABC123 status=OK
changed=[policy.formats.PHONE_MOBILE, rules]
origin=override-environment.yml
```

호출별 정책은 다음 호출에 남지 않습니다. `changedPaths(base)`로 변경 경로, `origin(key)`로 설정 출처를 확인합니다. 실제 업무에서는 가리고자 하는 값이 남지 않았는지와 정상 필드가 유지되는지 확인합니다. 규칙의 비활성화와 삭제는 다르므로 [설정 참조](../reference/configuration.md) 및 [비정형 로그 규칙](07-rules.md#비정형-로그--위치와-길이가-바뀌는-값을-보호하기)을 함께 확인하세요.

<br>

## 호출 단위 설정과 결과 검사

`ValidationResult`의 `completeness()`, `count()`, `policyRevision()`, `elapsedNanos()`로 검사 상태·입력 건수·정책 revision·경과 시간을 확인할 수 있습니다. `count()`는 탐지된 개인정보 개수가 아니라 이 단일 검증 요청의 입력 건수입니다(EMPTY이면 0, 그 밖에는 1). `RuleSuggestionRequest.Builder.inputFormat(InputFormat)`은 추천 입력 형식(기본 AUTO)을 지정하며, `RuleSuggestion.details()`는 원문 없이 샘플별 판정과 UTF-16 반열린 구간을 제공합니다. [Java API 전체 참조](../reference/java-api-reference.md).

| 선택 | 사용 목적 | 상태 범위 |
|---|---|---|
| `Jpk.mask` | 기본 마스킹 | 불변 API 기본값 |
| `PrivacyKit.create()` | 여러 업무 호출 | 인스턴스 |
| `PrivacyKit.builder()` | 상세 옵션과 규칙 | 생성 인스턴스 |
| `JpkConfig.load/override` | YAML 계층 조합 | 새 설정 객체 |
| `DetectOptions` / `ProtectOptions` | 특정 호출 | 해당 호출 |

`protect`는 정책 전체를 수행합니다. `mask`는 비가역 마스킹 편의 경로이며 암호화·HMAC 등 가역/별도 키 동작을 직접 실행하는 대체 명령이 아닙니다.

`ProtectionResult.blocked()`, `completeness()`, `warnings()`, `residual()`을 확인한 뒤 보호 결과를 전달합니다. 정상 데이터 보존과 필수 보호 범위도 별도의 합성 정답으로 확인합니다. `COMPLETE`는 검사 상태일 뿐 지원되지 않는 인코딩이나 문맥까지 보호했다는 보증이 아닙니다. JSON/XML 등 구조 입력은 `StructuredInput`으로 명시하고 [현재 인코딩 처리 제약](09-inputs.md#구조화-입력의-선택)을 반드시 확인합니다.

`requireNotBlocked()`는 차단 여부를 확인하며 모든 잔존 위험이 해결됐음을 보장하지 않습니다. 명시 JSON 인증 문자열의 보호 편집 확인은 자동 탐지가 활성인 경우 일반 재검사를 끄더라도 적용합니다. [보호 가이드](06-protection.md) 및 [JSON 숫자값 타입 보존](09-inputs.md#json-숫자값의-타입-보존)을 참고하세요.

[전체 실행 예제 모음](../examples/README.md)에는 강제 위치 규칙, 객체·JSON 보호, 스트림, 암호화까지 별도 클래스로 제공합니다.

<br>

## 업무 범위별 정책으로 보호하고 같은 기준으로 검사하기

한 인스턴스에서 업무마다 보호 수준이 다르면 `PolicyScope`로 업무 범위 정책을 등록합니다. 호출할 때는 `ProtectOptions.context(ScopeContext)`로 신뢰된 업무 정보를 전달합니다. 업무 정보는 입력 내용이 아니라 호출자 코드가 정합니다.

보호와 검사에는 같은 옵션을 사용합니다. `verify(text, options)`는 `protect(text, options)`와 같은 정책 우선순위(호출 정책 > 업무 범위 정책 > 인스턴스 정책), 모드, 마스킹 전용 설정과 필수 보호층을 적용합니다. 보호 결과를 재사용하지 않고 입력을 다시 탐지하므로, 다른 기준으로 약하게 가린 값도 미보호로 찾습니다.

```java
// 결제 업무(PAY)는 휴대전화번호를 전체 가림
Policy payPolicy = Policy.builder().action(PrivacyType.PHONE_MOBILE, ProtectionAction.REDACT).build();
PolicyScope pay = new PolicyScope("PAY", Collections.singletonMap("businessCode", "PAY"), payPolicy);
try (PrivacyKit kit = PrivacyKit.builder().scope(pay).build()) {
    // 신뢰된 호출자 정보로 업무 범위 지정
    ProtectOptions payOptions = kit.defaultOptions()
            .context(ScopeContext.builder().businessCode("PAY").build());
    ProtectionResult result = kit.protect("phone=010-0000-1234", payOptions); // phone=[REDACTED]
    // 같은 옵션으로 검사
    VerifyResult check = kit.verify(result.text(), payOptions);               // ok() == true
    // 기본 정책의 부분 가림은 PAY 기준에서 미보호(PARTIALLY_MASKED)
    VerifyResult weak = kit.verify(kit.protect("phone=010-0000-1234").text(), payOptions);
}
```

| 확인 항목 | 판단 |
|---|---|
| `check.ok()`가 `true` | 업무 범위 정책대로 보호됨 |
| `check.policyRevision()`과 `result.policyRevision()`이 같음 | 보호와 검사가 같은 정책 기준 |
| `weak.unprotected()`의 상태가 `PARTIALLY_MASKED` | 다른 기준의 부분 가림은 이 업무에서 보호 부족 |

`verify(text)`는 인스턴스 기본 옵션, 즉 `protect(text)`와 같은 기준입니다. `Jpk.verify`도 같은 두 형식을 제공합니다. 검사는 값 변환, 사용자 보호기, 리스너 알림을 실행하지 않습니다. 전체 실행 예제는 [ScopeVerifyExample.java](../examples/ScopeVerifyExample.java)입니다.

<br>

## 파일 보호와 대용량 텍스트 처리

문자열의 `Jpk.mask`는 간편 처리에 적합합니다. 디렉터리 보호에는 `FileProtection.protect`, Reader/Writer 또는 바이트 텍스트 스트림에는 `StreamProtection.protect`, 구조화 데이터에는 `StructuredInput.protect`를 사용합니다. 원본과 별도 출력 경로를 사용하며 각 결과의 상태를 확인합니다. 심볼릭 링크를 경유하는 출력과 긴 가변 길이 규칙의 스트림 경계는 [입력 및 파일 처리 가이드](09-inputs.md)의 안전 사용 조건을 확인합니다.

| 예제 | 활용 |
|---|---|
| [FileProtectionExample.java](../examples/FileProtectionExample.java) | 디렉터리, 필터, dry-run, 진행 알림, 파일별 결과 |
| [TextStreamExample.java](../examples/TextStreamExample.java) | 텍스트 Reader/Writer 보호 및 결과 요약 |

[입력 및 파일 처리](09-inputs.md) · [Java API 참조](../reference/java-api-reference.md)

<br>

## 업무 사전·전문·프로파일 설정 API

`JpkConfig`는 불변 설정 객체입니다. `withEntry`, `withoutEntry`, `withProfile` 등은 새 설정을 반환하며 기존 인스턴스 또는 CLI 운영 설정을 변경하지 않습니다.

| API | 역할 |
|---|---|
| `JpkConfig.Section` | DICTIONARIES / LAYOUTS / PROFILES |
| `entries(section)`, `entry(section, id)` | 설정 사본 조회 |
| `withEntry(section, values)`, `withoutEntry(section, id)` | ID 기반 추가·변경·삭제 |
| `withSection(section, path)`, `sectionYaml(section)` | 영역별 YAML 로딩·추출 |
| `reset(section)` | 영역의 로컬 설정 초기화 |
| `withProfile(id)`, `cloneProfile(source, target)` | 프로파일 선택·복제 |
| `compareProfiles(first, second)` | 설정 차이 경로 조회 |
| `selectLayout(record)` | 단일 전문 레이아웃 선택 |
| `protectRecord(record, id, options)`, `protectRecordBytes(bytes, id, options)` | 문자·바이트 레코드 보호 |

[BusinessSettingsExample.java](../examples/BusinessSettingsExample.java)와 세 YAML 예제를 같은 디렉터리에 저장하고 [실행 방법](../examples/README.md)을 따릅니다. 사전 일치에 문맥을 결합하는 방법, 전문 길이 보존, 상속된 업무 프리셋을 하나의 엔진에서 확인할 수 있습니다.

<br>

## 업무 데이터로 전달하기 전 결과 확인

다음 완성 예제는 단순 마스킹 문자열보다 상세한 결과가 필요한 서비스 코드의 시작점입니다. 파일명은 `SafeProtectionExample.java`입니다.

```java
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.ProtectionResult;
import io.javaprivacykit.detection.Completeness;

public class SafeProtectionExample {
    public static void main(String[] args) {
        // 합성 로그: 실제 고객 데이터를 예제에 사용하지 않습니다.
        String input = "phone=010-0000-1234; email=sample@example.invalid";
        // 동일 설정의 인스턴스를 업무 호출에 재사용합니다.
        try (PrivacyKit kit = PrivacyKit.create()) {
            // 보호된 텍스트뿐 아니라 차단 및 검사 상태를 받습니다.
            ProtectionResult result = kit.protect(input);
            // 빈 입력을 제외한 미완료 검사, 차단, 잔존 탐지, 경고는 검토합니다.
            if (result.blocked() || (result.completeness() != Completeness.COMPLETE
                    && result.completeness() != Completeness.EMPTY)
                    || !result.residual().isEmpty() || !result.warnings().isEmpty()) {
                // 실패한 원문이나 결과를 로그에 출력하지 않습니다.
                throw new IllegalStateException("보호 결과 검토 필요: " + result.completeness());
            }
            // 합성 데이터 실습에서만 결과를 표시합니다.
            System.out.println(result.text());
            System.out.println("changed=" + result.changedCount());
        }
    }
}
```

[실행 예제 파일](../examples/SafeProtectionExample.java) · [컴파일 및 실행](../examples/README.md#컴파일-및-실행)

```text
phone=010-****-1234; email=s*****@example.invalid
changed=2
```

이 예제는 엄격한 호출자 처리 기준의 예입니다. `requireNotBlocked()`는 BLOCK만 확인하므로 검사 한도, 경고, 잔존 탐지까지 자동으로 성공 처리하지 않습니다. 서비스의 승인 정책에 따라 결과를 처리하고, 원문을 포함한 예외·디버그 로그를 남기지 않습니다. `COMPLETE`도 탐지기가 모든 개인정보를 알아냈다는 증명은 아닙니다.

<br>

## 외부 전달 메시지 실습

[Java 예제](../examples/OutboundMessageExample.java), [최소 YAML](../examples/outbound-message.yml), [합성 입력](../examples/outbound-message.txt), [기대 출력](../examples/outbound-message-expected.txt)을 JAR와 같은 디렉터리에 저장합니다. 이 예제는 승인된 WAS_LOG 프리셋을 독립 API에서 사용하며, 실제 메시지를 발송하지 않습니다.

```powershell
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar OutboundMessageExample.java
java -cp "java-privacy-kit-0.1.0.jar;." OutboundMessageExample
```

Linux/macOS에서는 클래스패스 구분자를 `:`로 바꿉니다. 결과는 기대 출력과 비교합니다. 이메일 도메인이나 이름의 일부가 남는 것은 예제의 정책 포맷에 따른 것이므로, 발송 목적에 따라 전체 가림 정책이나 추가 업무 규칙을 승인·검증한 뒤 사용해야 합니다. 불완전 검사, 잔존 탐지, 경고, 차단은 발송하지 않으며 `COMPLETE`만으로 개인정보가 없다고 단정하지 않습니다.

<br>

[이전: CLI 사용법](02-cli.md) · [다음: 시뮬레이터](04-simulator.md)

## 배치 입력 및 독립 상태 조회

```java
try (PrivacyKit kit = PrivacyKit.create()) {
    java.util.List<String> lines = java.util.Arrays.asList(
        "phone=010-0000-1234", "status=READY");
    java.util.List<ProtectionResult> results = kit.protectBatch(lines);
    for (ProtectionResult result : results) {
        // 실제 전달 전 각 항목의 검사 상태를 별도로 확인한다.
        System.out.println(result.text());
    }
    System.out.println(kit.status().automaticDetection());
}
```

예상 출력: `phone=010-****-1234`, `status=READY`, `true` (기본 설정). `detectBatch`는 같은 순서로 탐지 결과를 반환한다. 각 항목의 좌표는 해당 항목 기준이며 원본 목록을 수정하지 않는다. 두 메서드는 호출별 옵션을 받을 수 있고, 결과 목록은 불변이다. null 목록은 오류, null 항목은 빈 입력이다. 한 항목이 레코드 레이아웃 경계 오류 등으로 거부되면 그 항목만 `[REDACTED]`·`FAILED`·`ITEM_REJECTED` 결과가 되고 다음 항목은 정상 처리된다. 한 번에 최대 100,000개를 받는다. 누적 입력과 결과는 각각 16,777,216자와 인스턴스 입력 한도 중 큰 값을 예산으로 사용한다. 결과에서는 출력 문자열 길이에 탐지·보호·잔존 항목당 167자를 더해 계산한다. 한도 초과 시 목록 전체를 반환하지 않고 `LIMIT_EXCEEDED`를 알린다. 이 예산은 호출별 계산 기준이다. 실제 힙 사용량은 결과 객체 수와 동시 호출 수에 따라 달라지므로 대량 입력은 여러 번 나누거나 스트림 API를 사용한다. 동시에 여러 배치를 실행할 때는 이전 결과 목록을 보유하는 시간도 고려해 호출 측에서 작업 수를 제한한다. `status()`는 독립 인스턴스의 설정/종료 상태이며 관리형 CLI·Agent 상태나 누적 통계가 아니다.

## 인스턴스 운영

초기 설정·규칙을 요청마다 새로 만들지 말고 동일한 불변 설정의 `PrivacyKit` 인스턴스를 재사용합니다. 실제 형식의 입력을 명시하고 결과 상태를 확인합니다.

<br>

## 개별 룰의 오탐 정규식

```java
import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.DetectionPattern;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.policy.ProtectionAction;

Policy policy = Policy.builder()
    .ruleExcludePatterns("EMAIL.pattern", "service@example\\.invalid")
    .build();
DetectionPattern pattern = DetectionPattern.builder("DEMO_MEMBER_RULE")
    .type(PrivacyType.of("DEMO_MEMBER"))
    .pattern("M-[A-Z][0-9]{5}")
    .excludePatterns("M-X[0-9]{5}")
    .score(95).action(ProtectionAction.REDACT).build();
try (PrivacyKit kit = PrivacyKit.builder().policy(policy).pattern(pattern).build()) {
    System.out.println(kit.protect("M-X12345 M-P12345 service@example.invalid").text());
}
```

제외 정규식은 해당 후보 전체 값에만 OR 조건으로 적용합니다. 사용자 패턴 빌더의 반복 호출은 목록에 추가하고 정책 빌더의 동일 ID 반복 호출은 교체합니다(인자 없는 호출은 해당 내장 룰 제외 목록 해제). 다른 룰과 필수·강제 보호는 유지합니다. [상세 계약과 YAML 예제](07-rules.md#개별-탐지-룰의-오탐-제외).


### 시뮬레이션에서 실제 적용 룰 확인

`simulate --api --config rules.yml -f input.txt`의 현재/후보 항목은 룰 ID, 유형, 원문 UTF-16 범위, 근거 점수, 액션, 형식, 변경 여부 및 처리 사유를 표시합니다. `--json`에서는 각 `current.items` / `candidate.items`에 `ruleId`, `start`, `end`, `score`, `action`, `format`, `reasons`, `changed`가 포함됩니다. Java API는 `kit.simulate(input).current().items()`의 `finding().ruleId()` 및 `action()`·`format()`·`reasons()`·`changed()`로 같은 내용을 조회합니다. 오탐 제외된 룰은 최종 적용 항목으로 표시되지 않으며 다른 룰은 계속 탐지합니다. 점수는 확률이 아닙니다. 원문 값은 기본 설명에 출력하지 않습니다.


[표준 정규식 설정·추천·합성 생성 상세 가이드](../reference/regex.md)
