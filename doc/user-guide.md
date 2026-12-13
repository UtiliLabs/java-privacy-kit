# 사용자 가이드

[프로젝트 소개](../README.md) · [JAR 받기](guide/01-getting-started.md#2-jar와-실행-환경-준비)

<br>

## 1. 사용 방식 선택

| 방식 | 권장 대상 | 첫 단계 |
|---|---|---|
| 독립 CLI | 애플리케이션 개발자·설정 설계자 | [코딩 전 YAML 추천·검증·시뮬레이션](guide/04-simulator.md#개발-전에-cli로-검증하고-설정을-확정하기) |
| Java API | 애플리케이션 개발자 | [Java API](guide/03-java-api.md) |
| 관리형 CLI | 운영자·배치 작성자 | [설치 및 첫 실행](guide/01-getting-started.md) |
| Java Agent(WAS / Java 애플리케이션) | Java 애플리케이션·WAS 운영자 | [로그 보호 적용](guide/10-agent.md) |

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

<br>

## 목적별 바로 시작

처음부터 모든 기능을 배울 필요는 없습니다. 기본 보호를 먼저 실행하고 결과를 확인한 다음 필요한 설정만 추가하세요.

| 하고 싶은 일 | 따라 할 순서 | 완료 확인 |
|---|---|---|
| 프로그램에서 전화번호와 이메일 보호 | [간편 API](guide/03-java-api.md) → [결과 확인](guide/05-detection.md) | 보호된 문자열과 검사 상태 |
| 기존 로그 파일의 개인정보 제거 | [첫 실행](guide/01-getting-started.md) → [파일 보호](guide/09-inputs.md) | 새 결과 파일, 원본 보존 |
| 전화번호 전체 가림으로 변경 | [마스킹 형식](guide/06-protection.md) → [설정 변경](guide/11-operations.md) | 합성 입력의 전후 결과 |
| 회사 사번/고객번호 보호 | [샘플로 규칙 추천](guide/07-rules.md#샘플로-마스킹-규칙-추천받기) → 추천 확인·적용 | 지정 대상 보호, 정상 업무값 유지 |
| 개발 전 CLI 검증 | [개발자 설정 실습](guide/04-simulator.md#개발-전에-cli로-검증하고-설정을-확정하기) | 추천 YAML과 기존 설정의 실제 보호 결과 비교 후 API 연동 |
| 보호 형식을 직접 설계 | [강제 규칙](guide/07-rules.md#강제-규칙) → [시뮬레이터](guide/04-simulator.md) | 선택한 규칙과 실제 보호 결과 일치 |
| 고정길이 금융 전문 처리 | [레이아웃](guide/09-inputs.md#고정길이-전문-레이아웃) | 필드와 레코드 길이 보존 |
| Java 프로그램 또는 WAS 로그 보호 | [자동 로그 보호](guide/10-agent.md) | 실제 콘솔·파일 로그에서 확인 |
| 설정 백업·복원·이관 | [운영 관리](guide/11-operations.md) → [오류 해결](guide/12-troubleshooting.md) | revision과 적용 정책 확인 |

일상적인 기본 사용은 YAML이나 정규식을 작성하지 않아도 됩니다. 각 기능의 전체 옵션은 참조 문서에서 필요할 때 찾아보세요.

<br>

## 2. 순서대로 배우기

| 순서 | 가이드 | 내용 |
|---:|---|---|
| 01 | [설치 및 첫 실행](guide/01-getting-started.md) | JAR, JVM, 초기화, 첫 입력 |
| 02 | [CLI 사용법](guide/02-cli.md) | 명령·표준입력·파일·자동화·종료 코드 |
| 03 | [Java API](guide/03-java-api.md) | 간편 호출, 설정, 옵션, 인스턴스 |
| 04 | [시뮬레이터](guide/04-simulator.md) | 정책 비교와 부작용 없는 미리보기 |
| 05 | [탐지 및 검증](guide/05-detection.md) | 유형, 위치, 근거, 검사 완전성 |
| 06 | [마스킹 및 보호](guide/06-protection.md) | DSL, 보호 액션, 키, 잔존 검증 |
| 07 | [규칙 관리](guide/07-rules.md) | 샘플 기반 추천, 강제 규칙, 정규식, 사용자 정의 유형·사전 |
| 08 | [정책 및 프리셋](guide/08-policy.md) | 업무별 정책, 프로파일 상속, 예외 |
| 09 | [입력 및 파일 검사](guide/09-inputs.md) | JSON/XML, 고정폭 전문, 스트림, 디렉터리, 보고서 |
| 10 | [자동 로그 개인정보 보호](guide/10-agent.md) | 일반 Java 및 Tomcat 적용, 설정 연결, 출력 확인 |
| 11 | [설정 및 운영 관리](guide/11-operations.md) | 인증, revision, 이관, 백업·복구 |
| 12 | [오류 해결](guide/12-troubleshooting.md) | 오류 코드, 안전 실패 및 진단 |

<br>

## 설정을 만들고 사용하는 순서

| 단계 | 확인할 내용 | 관련 가이드 |
|---|---|---|
| 설정 선택 | 내장 기본값인지 운영 설정인지, 대상 유형 및 마스킹 형식 | [마스킹 및 보호](guide/06-protection.md) |
| 설정 만들기 | 보호 대상만 지정해 추천하거나 필요한 항목만 직접 변경 | [규칙 추천](guide/07-rules.md#샘플로-마스킹-규칙-추천받기) |
| 시험 | 지정한 범위의 보호, 정상 값 보존, 검사 완전성 | [시뮬레이터](guide/04-simulator.md) |
| 적용 | 파일 저장인지 운영 설정 등록인지 구분, 변경 범위와 권한 확인 | [운영 관리](guide/11-operations.md) |
| 재검증·관리 | 새로운 샘플로 실제 적용 확인, 필요 시 비활성화 또는 복원 | [규칙 관리](guide/07-rules.md) · [오류 해결](guide/12-troubleshooting.md) |

독립 API용 YAML은 운영 저장소를 변경하지 않습니다. 운영 설정을 저장한 경우에도 연결된 Java Agent에 실제 적용된 revision과 로그 출력까지 확인해야 합니다.

<br>

## 개발자 설정 실습

[업무 공통 YAML과 환경별 Override](guide/03-java-api.md#업무-공통-yaml과-환경별-override-실습) · [비정형 로그 규칙](guide/07-rules.md#비정형-로그--위치와-길이가-바뀌는-값을-보호하기) · [복사 실행 예제](examples/README.md).

<br>

## 3. 기능별 참조

| 참조 | 내용 |
|---|---|
| [CLI 참조](reference/cli-reference.md) | 전체 등록 명령·옵션·약어·인증 조건 |
| [Java API 참조](reference/java-api-reference.md) | 클래스별 공개 메서드·형식·관련 가이드 |
| [설정](reference/configuration.md) | 소유권, 모든 스키마 항목, 기본 YAML |
| [개인정보 유형](reference/privacy-types.md) | 전체 내장 카탈로그 및 기본 보호 형식 |
| [오류 및 종료 코드](reference/errors.md) | CLI/Java의 오류 분류와 조치 |
| [호환성](reference/compatibility.md) | 지원 범위와 실제 적용 조건 |
| [아키텍처](reference/architecture.md) | 엔진·정책·설정·WAS 연동 범위 |
| [실행 가능한 Java 예제](examples/README.md) | 독립 클래스와 컴파일 명령 |

<br>

## 4. 안전한 적용 순서

1. 합성 데이터로 기본 동작을 확인합니다.
2. 실제 업무의 유형·문맥·형식에 맞는 규칙과 정책을 선택합니다.
3. `simulate`로 변경 영향을 확인합니다.
4. 설정을 적용하고 재실행 또는 실제 애플리케이션 로그 출력으로 반영 여부를 검증합니다.
5. 검사 완전성, 미처리 항목과 잔존 위험을 확인하고 원본 및 결과 권한을 관리합니다.

<br>

## 빠른 문제 해결 및 운영 전 확인

| 상황 | 바로 찾아갈 설명 |
|---|---|
| JAR 설치·실습용 홈을 처음 만들기 | [격리된 실습 환경](guide/01-getting-started.md#격리된-실습-환경에서-시작하기) |
| Java 프로젝트에 의존성 추가 | [Gradle·Maven·IDE](guide/03-java-api.md#기존-프로젝트에-jar-추가하기) |
| 사번·고객번호를 YAML 없이 추천하고 검증 | [독립 추천 실습](guide/07-rules.md#복사하여-실행하는-독립-추천-실습) |
| 파일을 덮어쓰지 않고 결과 파일 생성 | [파일과 디렉터리 보호](guide/09-inputs.md#파일과-디렉터리-보호) |
| JSON 등에서 키·값·구조 보존 확인 | [구조화 입력과 결과 해석](guide/09-inputs.md#구조화-입력의-선택) |
| 실제 서버 적용, 실패 시 원복 | [운영 적용과 되돌리기](guide/10-agent.md#운영-적용과-되돌리기) |
| 설정 변경·백업·복구·업그레이드 | [운영 관리](guide/11-operations.md) |
| 오류 코드·잔존 탐지·미지원 경로 | [오류 해결](guide/12-troubleshooting.md) |

운영 데이터에 적용하기 전에는 정상 데이터 보존, 예상 보호 범위, 검사 상태, 경고, 출력 파일과 실제 활성 설정을 모두 확인합니다. `COMPLETE`는 실행 엔진의 검사 상태이며 미지원 표현까지 포함한 개인정보 부재 보증이 아닙니다.

<br>


[표준 정규식 설정·추천·합성 생성 상세 가이드](reference/regex.md)
