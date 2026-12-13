# 정책 및 프리셋

[홈](../../README.md) · [전체 목차](../user-guide.md)

---

<br>

## 프리셋 선택

조회 명령으로 프리셋을 먼저 비교합니다. 아래 시뮬레이션에는 초기화된 실습용 운영 홈과 합성 UTF-8 `input.txt`가 필요합니다. 실제 정책은 아직 변경하지 않습니다.

| 이름 | 목적 |
|---|---|
| DEFAULT | 일반 업무 |
| WAS_LOG | 로그·비밀정보 강화 |
| FINANCE | 금융 및 거래 |
| MEDICAL | 의료 및 건강 |
| HR | 인사 및 급여 |
| SECRET | 인증 및 비밀정보 |
| AUDIT | 탐지 중심 |
| STRICT | 강화 보호 |

```bash
# 프리셋 설명
java -jar java-privacy-kit-0.1.0.jar policy presets
# 상세 정책 명령 확인
java -jar java-privacy-kit-0.1.0.jar policy show --help
# 후보 정책 비교
java -jar java-privacy-kit-0.1.0.jar simulate -f input.txt --preset STRICT
```

관리형 CLI와 Agent(선택·필수 모드, `home=`·`config=`)는 `detection.automatic: false`에서도 내장 필수 보호층을 유지합니다. 사용자 자동 패턴·사전·문맥·필드 키의 비필수 자동 후보는 생성하지 않고, 활성 강제 규칙과 명시 레이아웃은 별도 계약에 따라 처리합니다. 독립 Java API와 독립 CLI(`--api`, `--config`)의 자동 OFF는 자동 후보를 생략합니다. 필수 유형도 자동 발견되지 않을 수 있으므로 원문이 남을 수 있습니다. 동일 설정의 결과를 비교할 때 실행 범위와 유효 정책을 먼저 맞추세요. 발견된 필수 후보의 보호 정책은 룰별 오탐 제외나 비보호 액션으로 우회하지 않습니다. AUDIT 결과를 안전하게 마스킹된 결과로 간주하지 않습니다.

<br>

## 정책을 변경하기 전 확인

관리형 설정은 필수 보호 정책을 우회할 수 없습니다. 오탐은 해당 탐지 룰의 `excludePatterns`로만 보정합니다. 전역 값 허용 목록은 제공하지 않습니다. `--action`은 단일 액션 이름이 아니라 `유형=액션` 목록입니다.

```bash
# DEFAULT와 STRICT 정책 차이 확인
java -jar java-privacy-kit-0.1.0.jar policy diff --base-preset DEFAULT --preset STRICT
# 특정 유형의 정책 근거 확인
java -jar java-privacy-kit-0.1.0.jar policy explain --preset STRICT -t PHONE_MOBILE
# 운영 설정을 바꾸지 않고 후보 정책 검사
java -jar java-privacy-kit-0.1.0.jar simulate -f input.txt --base-preset DEFAULT --preset STRICT
```

<br>

## 사용자 업무 프로파일

내장 프리셋은 기본 정책 모음이고, 업무 프로파일은 프리셋이나 다른 프로파일을 상속하는 사용자 설정입니다. `activeProfile`은 선택 ID입니다. 프로파일 선택 자체로 독립 API와 운영 설정이 공유되지 않습니다.

[profile.yml 다운로드](../examples/profile.yml)

```mermaid
flowchart TD
    A[실행 영역 기본 YAML] --> B[선택 프리셋]
    B --> C[상위 · 하위 프로파일]
    C --> D[명시 사용자 YAML]
    D --> E[Builder · 호출별 옵션]
    E --> F[필수 보호 및 최종 검증]
```

운영 프로파일 등록·활성화에는 관리자 인증이 필요합니다. 기존 정책의 백업 및 변경 범위를 먼저 [운영 관리](11-operations.md)에서 확인하세요.

```bash
# 프로파일 설정 검증
java -jar java-privacy-kit-0.1.0.jar profile validate -f profile.yml
# 운영 프로파일 등록
java -jar java-privacy-kit-0.1.0.jar profile create -f profile.yml
# 내장 기본과 유효 설정 차이 확인
java -jar java-privacy-kit-0.1.0.jar profile diff DEFAULT DEMO_FINANCE
# 인증 및 확인 후 운영 설정에 선택 반영
java -jar java-privacy-kit-0.1.0.jar profile activate DEMO_FINANCE
# 실제 유효 설정 확인
java -jar java-privacy-kit-0.1.0.jar config effective
```

상속 순환과 존재하지 않는 상위 ID는 거부됩니다. 선택 변경 후에도 명시 YAML 값이 우선합니다. 내장 프리셋은 직접 변경하지 않고 사용자 프로파일로 복제해 사용합니다. `profile activate DEFAULT`는 DEFAULT 프리셋 선택이며 모든 운영 설정 초기화와 같지 않습니다.

[설정 우선순위](../reference/configuration.md) · [실행 예제](../examples/BusinessSettingsExample.java)

<br>

[이전: 사용자 정의 규칙](07-rules.md) · [다음: 입력 및 파일 검사](09-inputs.md)

<br>

`policy.ruleOverrides[].excludePatterns`는 해당 내장 비필수 룰의 후보 판정만 제외합니다. 전역 값 허용 목록과 전역 자동 탐지 일괄 제외는 제공하지 않습니다. 기존 `policy.allow` 설정은 검증 오류이며, 해당 룰의 `excludePatterns`로 직접 이관합니다. [개별 룰 설정](07-rules.md#개별-탐지-룰의-오탐-제외). 


[표준 정규식 설정·추천·합성 생성 상세 가이드](../reference/regex.md)
