# 실행 가능한 Java 예제

[홈](../../README.md) · [전체 목차](../user-guide.md)

예제는 합성 데이터만 사용합니다. JAR와 Java 예제 파일을 같은 작업 디렉터리에 두고 파일명에 맞게 실행합니다. `ScanExample`은 합성 `input.txt`를 준비합니다(UTF-8 텍스트 한 줄 `phone=010-0000-1234`). CryptoExample의 키는 실습용이며 운영 키 저장소를 대신하지 않습니다.

<br>

## 컴파일 및 실행

```bash
# 예제 하나를 컴파일
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar ConfigExample.java
# Linux/macOS에서 실행
java -cp "java-privacy-kit-0.1.0.jar:." ConfigExample
```

```powershell
# Windows에서 실행
java -cp "java-privacy-kit-0.1.0.jar;." ConfigExample
```

다른 예제는 동일 명령에서 클래스 이름을 변경합니다. `BusinessSettingsExample`은 [dictionary.yml](dictionary.yml), [layout.yml](layout.yml), [profile.yml](profile.yml)을 같은 작업 디렉터리에 두고 실행합니다.

<br>

## 업무별 실행 예제

| 예제 파일 | 활용 | 주요 확인 결과 |
|---|---|---|
| [Example.java](Example.java) | 한 줄 API 및 유형 지정 마스킹 | phone=010-****-5678 |
| [DetectionExample.java](DetectionExample.java) | 유형·위치·건수·상태 확인 | PHONE_MOBILE 1건, EMAIL 1건, COMPLETE |
| [BatchStatusExample.java](BatchStatusExample.java) | 독립 배치 및 상태 조회 | phone=010-****-1234, status=READY, true |
| [SafeProtectionExample.java](SafeProtectionExample.java) | 검사 상태·경고·잔존·차단 확인 | changed=2, 보호 문자열 |
| [ScopeVerifyExample.java](ScopeVerifyExample.java) | 업무 범위별 보호와 같은 기준의 검사 | phone=[REDACTED] / true true / false PARTIALLY_MASKED |
| [ConfigExample.java](ConfigExample.java) | 독립 YAML Override 및 인스턴스 격리 | 기본 탐지 1건 / 비활성 인스턴스 0건 |
| [YamlOverrideExample.java](YamlOverrideExample.java) | 업무 공통·환경별 YAML 병합, 규칙 삭제, 호출별 정책 | 공통/환경/호출별/환경 재실행 기대값 일치 |
| [SimulationExample.java](SimulationExample.java) | 정책 비교 및 무변경 시뮬레이션 | COMPLETE 및 비교 결과 |
| [AdvisorSuggestExample.java](AdvisorSuggestExample.java) | API 직접 추천·검증·독립 적용 | VERIFIED / positive=OK, negative=OK |
| [AdvisorApplyExample.java](AdvisorApplyExample.java) | 추천 YAML 저장 후 독립 API에서 확인 | 전체 가림 및 정상 상태값 보존 |
| [ForcedExample.java](ForcedExample.java) | 자동 탐지와 별개인 강제 규칙 | id=**** |
| [RegexSyntheticExample.java](RegexSyntheticExample.java) | 표준 정규식 YAML 및 seed 기반 생성 | [실행용 YAML](regex-configuration.yml), 전화·회원번호 보호 |
| [RuleExample.java](RuleExample.java) | 사용자 정의 정규식 유형 | DEMO_MEMBER=1 |
| [VariableLogRuleExample.java](VariableLogRuleExample.java) | 가변 길이·공백·유사 필드명 규칙 | variable-log: OK |
| [OutboundMessageExample.java](OutboundMessageExample.java) | 외부 전달 전 합성 메시지 보호 | 이름·전화·메일·비밀값 보호 및 정상 업무번호 보존 |
| [StructuredValueExample.java](StructuredValueExample.java) | 혼합 escape JSON·Properties·YAML·비정형 로그 | 검사 완료, 보호값 및 정상 상태 보존 |
| [BusinessSettingsExample.java](BusinessSettingsExample.java) | 사전·레이아웃·프로파일 통합 | 문맥 보호, DEMO********, COMPLETE, FINANCE |
| [ObjectExample.java](ObjectExample.java) | 객체 보호 및 원본 보존 | 보호된 전화번호, 원본 보존 true |
| [ScanExample.java](ScanExample.java) | 파일 검사 및 검사 보고서 확인 | 1 / 1 / COMPLETE / COMPLETE |
| [FileProtectionExample.java](FileProtectionExample.java) | 디렉터리 보호·미리보기·별도 결과 | previewWritten=0 / written=1 / COMPLETE |
| [TextStreamExample.java](TextStreamExample.java) | 텍스트 스트림 보호 | COMPLETE / 1 / 보호 문자열 |
| [StreamExample.java](StreamExample.java) | 스트림 및 JSON 구조 보존 | COMPLETE, 보호된 JSON |
| [CryptoExample.java](CryptoExample.java) | 암호화·복호화 및 검증 | true / true |

<br>

## 규칙 추천 실습 자료

| 파일 | 용도 |
|---|---|
| [advisor-sample.txt](advisor-sample.txt) | 표시된 사번과 고객번호를 추천에 입력 |
| [advisor-verify.txt](advisor-verify.txt) | 추천에 사용하지 않은 새 합성 로그와 정상 작업코드 |
| [AdvisorApplyExample.java](AdvisorApplyExample.java) | 추천 YAML을 읽고 실제 보호 수준 확인 |

[복사 실행형 추천 실습](../guide/07-rules.md#복사하여-실행하는-독립-추천-실습)에서 추천을 받은 다음, 사번·고객번호를 전체 가림으로 보호하는 검증된 설정을 `recommended.yml`로 저장합니다. `AdvisorApplyExample.java`와 JAR를 같은 작업 디렉터리에 놓고 위 공통 컴파일·실행 방식에서 클래스명만 바꾸어 사용합니다. 기존 정책 또는 추천 범위가 다르면 검증 조건에 맞게 합성 기대 결과를 조정합니다.

<br>

### 비정형 로그 실습

[가변 로그 규칙](variable-log-rule.yml) · [입력](variable-log-input.txt) · [예상 결과](variable-log-expected.txt) · [Java 예제](VariableLogRuleExample.java). 네 파일을 한 폴더에 저장하고 Java 예제를 실행합니다. [CLI/Java 적용 가이드](../guide/07-rules.md#비정형-로그--위치와-길이가-바뀌는-값을-보호하기).

### YAML Override 실습

[공통 YAML](override-base.yml) · [환경 YAML](override-environment.yml) · [Java 예제](YamlOverrideExample.java). 세 파일을 JAR와 같은 폴더에 두고 실행합니다. [적용 순서와 예상 결과](../guide/03-java-api.md#업무-공통-yaml과-환경별-override-실습).

### 외부 전달 메시지 실습

[Java 예제](OutboundMessageExample.java) · [YAML](outbound-message.yml) · [입력](outbound-message.txt) · [예상 결과](outbound-message-expected.txt). 네 파일을 JAR와 같은 디렉터리에 두고 `OutboundMessageExample`을 컴파일·실행합니다. 실제 발송 기능을 수행하지 않습니다. [외부 전달 전 검증 흐름](../guide/03-java-api.md#외부-전달-메시지-실습).

<br>

### WAS 자동 탐지 설정 실습

[합성 YAML](was-detection.yml) · [입력](was-detection-input.txt) · [기대 출력](was-detection-expected.txt). [설정 검증과 Agent 적용 절차](../guide/10-agent.md#업무별-자동-탐지-yaml-설정)를 따라 실행하세요.
