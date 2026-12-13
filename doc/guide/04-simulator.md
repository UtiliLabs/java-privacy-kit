# 시뮬레이터

[홈](../../README.md) · [전체 목차](../user-guide.md)

독립 개발자 시뮬레이션은 API 설정의 자동 OFF 계약을 그대로 사용합니다. 관리형 CLI 또는 Agent 적용 결과와 비교할 때는 일반 자동 탐지 및 필수층의 유효 범위를 맞추고 실제 출력도 확인하세요. [실행 범위 차이](10-agent.md#자동-탐지-off와-필수-보호층).

---

<br>

## 개발 전에 CLI로 검증하고 설정을 확정하기

CLI는 운영 관리자 전용 도구가 아닙니다. 개발자도 Java 코드를 작성하기 전에 같은 보호 엔진으로 유형·가림 형식·규칙·YAML을 시험할 수 있습니다. `--api`는 독립 API 기본값을 명시적으로 선택하며, `--config` 또는 `--overlay-file`을 지정해도 독립 API 영역을 사용합니다. 관리 홈이 존재해도 읽거나 초기화하지 않습니다.

```mermaid
flowchart TD
 A[합성 업무 샘플 준비] --> B{보호 방법을 아는가?}
 B -->|모름| C[rule suggest: 대상 유형·형식 선택 및 추천 YAML 저장]
 B -->|앎| D[validate / format preview / 직접 YAML 작성]
 C --> E[sim: 기본 설정과 후보 YAML 비교]
 D --> E
 E --> F{보호 범위·정상 데이터·잔존 검사 확인}
 F -->|수정 필요| C
 F -->|타당| G[Java API에 동일 YAML 순서로 연동]
 G --> H[통합 시험 및 운영 적용]
```

### 1. 합성 값의 유형과 원하는 가림 형식 확인

비어 있는 실습 폴더에 JAR를 놓고 합성 파일을 UTF-8로 만듭니다. 실제 개인정보는 사용하지 않습니다.

```powershell
# Windows PowerShell (BOM 및 줄바꿈 없는 합성 입력)
[IO.File]::WriteAllText("$PWD\phone.txt", '010-0000-1234', [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText("$PWD\marked.txt", 'ref=[[QX-1234]]', [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText("$PWD\verify.txt", 'INFO ref=QX-1234 status=OK', [Text.UTF8Encoding]::new($false))
```

```bash
# Linux/macOS (동일한 합성 입력)
printf '%s' '010-0000-1234' > phone.txt
printf '%s' 'ref=[[QX-1234]]' > marked.txt
printf '%s' 'INFO ref=QX-1234 status=OK' > verify.txt
```

```bash
java -jar java-privacy-kit-0.1.0.jar validate --api -t PHONE_MOBILE -f phone.txt -j
java -jar java-privacy-kit-0.1.0.jar format preview --api -t PHONE_MOBILE --format KEEP_LAST:4 -f phone.txt
```

`validate`는 해당 유형으로 값 전체를 인식하는지 검사합니다. `NOT_APPLICABLE`은 별도 체크섬 등 검증기가 없다는 뜻이지 실재 전화번호라는 뜻이 아닙니다. `format preview`는 유형을 직접 지정한 가림 형식 시험입니다. 자동 탐지 여부는 다음 단계에서 별도로 확인합니다.

### 2. 업무 규칙을 추천받거나 수동 작성

`marked.txt`에 `ref=[[QX-1234]]`를 저장합니다. `verify.txt`에는 표시 문자를 빼고 `INFO ref=QX-1234 status=OK`를 저장합니다(UTF-8, 이 예의 예상 결과는 줄바꿈 유무를 제외하고 동일).

```bash
java -jar java-privacy-kit-0.1.0.jar rule suggest --api --marked -f marked.txt --type CUSTOM:BUSINESS_REF -o recommended.yml
```

대화형은 `rule suggest --api`로 시작합니다. 기존 유형을 번호/코드로 선택하거나 자동 추론을 선택할 수 있고, `CUSTOM:BUSINESS_REF`처럼 업무 유형을 명시할 수 있습니다. 여러 종류를 표시했다면 결과 메뉴 7에서 대상별 유형과 형식을 수정합니다. 이미 알려진 유형의 가림만으로 다른 명시 유형 요청을 충족했다고 표시하지 않습니다. 요청 유형이 미인식되고 다른 형식형 유형이 인식되는 충돌은 먼저 선택을 확인해야 합니다. 추천 후보가 없으면 저장하지 않습니다. 수동 설정은 [강제 규칙](07-rules.md#강제-규칙)과 [YAML 설정](../reference/configuration.md)을 이용하세요.

**직접 YAML을 작성하는 경우**에도 동일한 시험 흐름을 사용합니다. 예를 들어 `recommended.yml` 대신 `manual.yml`을 다음과 같이 저장합니다. 이 규칙은 `ref=` 뒤의 `QX-`와 숫자 1~12자리라는 합성 업무 계약을 직접 정의한 예입니다(추천으로 얻은 범위를 임의로 확장한 것이 아닙니다).

```yaml
rules:
  - id: BUSINESS_REF_MANUAL
    type: BUSINESS_REF
    pattern: '(?<![A-Za-z0-9_.-])ref[ \t]{0,32}=[ \t]{0,32}(QX-[0-9]{1,12}(?![0-9]))'
    targetGroup: '1'
    action: MASK
    format: 'ALL;SEPARATORS:MASK'
```

이후 명령의 `recommended.yml`을 `manual.yml`로 바꿔 실행합니다. 수동 방식은 업무에서 허용하는 값의 형태와 길이를 정확히 아는 경우에 적합합니다. 정상 `otherref=...`와 허용 길이 밖의 값도 검증하세요.

### 3. 코딩하지 않고 실제 설정 효과 확인

```bash
# 현재 기본 설정과 추천 설정 적용 후를 비교 (안전한 요약)
java -jar java-privacy-kit-0.1.0.jar sim --api -f verify.txt --candidate-file recommended.yml -j
# 같은 후보의 예상 출력 문자열을 명시적으로 새 파일에 저장
java -jar java-privacy-kit-0.1.0.jar sim --api -f verify.txt --candidate-file recommended.yml -o preview.txt
# 이미 후보가 기준 설정으로 확정된 경우 탐지 및 보호 결과 잔존 검사
java -jar java-privacy-kit-0.1.0.jar detect --config recommended.yml -f verify.txt -e
java -jar java-privacy-kit-0.1.0.jar verify --config recommended.yml -f preview.txt -j
```

이 합성 예에서 현재 변경 건수는 0, 후보 변경 건수는 1이며 미리보기는 `INFO ref=******* status=OK`입니다. `detect`는 발견 시 종료 코드 1입니다. `verify` 0은 해당 검사에서 미보호 탐지값이 없다는 의미이며 전체 원문 부재를 보증하지 않습니다. 기본 `sim`은 원문을 표시하지 않으며, `-o`는 독립 설정에서만 명시 허용됩니다. 결과는 새 비공개 파일에 저장하며 기존 파일과 입력·기준 YAML·후보 YAML·키·운영 홈·JAR를 덮어쓸 수 없습니다. 불완전·차단·잔존 탐지·비결정적 결과는 파일 저장을 거부합니다. 미탐지 값 또는 의도적으로 남긴 값은 미리보기 파일에 남을 수 있으므로 합성 데이터로 시험하고 민감 파일로 관리하세요. `--force`는 시뮬레이터에서 지원하지 않습니다.

### 4. 기존 설정이 있을 때는 병합 순서 유지

```bash
# 업무 공통 YAML 및 환경별 YAML을 기준으로 추천
java -jar java-privacy-kit-0.1.0.jar rule suggest --config base.yml --overlay-file environment.yml --marked -f marked.txt -o recommended.yml
# 동일한 기준 위에 후보만 병합해 비교
java -jar java-privacy-kit-0.1.0.jar sim --config base.yml --overlay-file environment.yml --candidate-file recommended.yml -f verify.txt -o preview-final.txt -j
```

위 명령은 이미 보유한 `base.yml`과 `environment.yml`을 사용한 예입니다. 실행 가능한 별도 계층 실습은 [Java API 가이드의 YAML Override](03-java-api.md)와 [예제 목록](../examples/README.md)에 있습니다. 기준은 내장 API 기본값 → `base.yml` → `environment.yml`, 후보는 여기에 `recommended.yml`을 추가합니다. 후보는 최소 변경 YAML이므로 기존 설정 없이 단독 적용하지 않습니다. `--base-preset`은 현재 정책, `--preset`·`--action`은 후보 정책에 추가 반영됩니다. 같은 `--mode`는 두 인스턴스에 적용됩니다.

```java
// CLI에서 확정한 순서 그대로 연동한다. 각 인스턴스는 독립적이다.
try (PrivacyKit base = PrivacyKit.fromYaml(Paths.get("base.yml"), Paths.get("environment.yml"));
     PrivacyKit next = PrivacyKit.fromYaml(Paths.get("base.yml"), Paths.get("environment.yml"), Paths.get("recommended.yml"))) {
    SimulationResult result = base.simulateWith("INFO ref=QX-1234 status=OK", next);
    System.out.println(result.changes());
    System.out.println(result.candidate().completeness());
    // next.protect(...)가 실제 업무 보호 진입점이다.
}
```

위 코드는 `io.javaprivacykit.*`, `java.nio.file.Paths` import가 필요합니다. 기본값으로 시작한 첫 실습은 `PrivacyKit.fromYaml(Paths.get("recommended.yml"))` 하나로 연동합니다. 동일한 유효 설정에서 공통 엔진을 사용하되, Agent의 독립 운영 기본값과 API 기본값은 다릅니다. Agent는 실제 로깅 backend와 운영 정책을 별도로 확인합니다. 독립 API에서 시험한 결과가 자동으로 운영 Agent에 반영되는 것은 아닙니다.

<br>

## 정책 적용 전 확인

시뮬레이션은 현재 정책의 보호 결과와 후보 정책 차이를 확인하는 읽기 전용 시험입니다. 실제 데이터의 원문이 기본 진단이나 비교 화면으로 노출되지 않아야 합니다. 합성 예제로 시작하고, 현재·후보의 검사 상태와 변경 범위를 각각 확인하세요. 선택한 후보 정책에서 값을 남기는 경우에도 원문 노출 없는 비교 요약과 실제 보호 결과를 혼동하지 않습니다.

```bash
# 현재 정책 결과
java -jar java-privacy-kit-0.1.0.jar sim -f input.txt -j
# STRICT 후보 정책 비교
java -jar java-privacy-kit-0.1.0.jar sim -f input.txt --preset STRICT -j
```

```java
// 현재 인스턴스 정책으로 시뮬레이션
io.javaprivacykit.SimulationResult result = kit.simulate("phone=010-1234-5678");
// 탐지 건수 확인
System.out.println(result.detection().count());
```

결과의 completeness, conflicts, nondeterministic를 확인합니다. 암호화 키가 있으면 미리보기는 실제 암호화를 수행하지 않고 `[JPK:ENCRYPTED]`를 표시합니다. 실제 암호문은 난수 사용으로 달라질 수 있습니다. 키가 없으면 미리보기와 실제 보호 모두 `PARTIAL`, `ENCRYPTION_KEY_MISSING`, `[REDACTED]`로 알려 줍니다.

<br>

## 추천과 시뮬레이션의 차이

| 필요한 작업 | 선택 기능 |
|---|---|
| 보호할 값은 알지만 어떤 설정을 써야 할지 모름 | [샘플 기반 규칙 추천](07-rules.md#샘플로-마스킹-규칙-추천받기) |
| 이미 후보 설정을 알고 있고 적용 결과만 비교 | 시뮬레이터 |

추천은 현재 정책과 후보 정책을 기존 시뮬레이터로 비교합니다. 선택 구간 보호 수준, 정상 예시의 추가 보호, 기존 보호 감소 및 충돌을 함께 확인합니다. 기존 필수 보호는 유지하며 추천 검증 중 외부 통지나 사용자 콜백의 부작용을 실행하지 않습니다. 추천과 시뮬레이션은 모두 원문 비노출 및 부작용 없는 기본 시험 원칙을 따릅니다. 실제 보호 결과에 대한 명시적 접근은 결과가 민감할 수 있으므로 안전한 경로에서만 사용합니다.

<br>

## 후보 정책 비교 프로그램

`SimulationExample.java`로 저장합니다. 운영 설정을 변경하지 않고 동일한 합성 입력에 후보 정책을 비교합니다.

```java
import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.Policy;

public class SimulationExample {
    public static void main(String[] args) throws Exception {
        try (PrivacyKit kit = PrivacyKit.create()) {
            Policy candidate = Policy.of(Policy.Preset.STRICT); // 후보 정책
            SimulationResult result = kit.simulate("phone=010-1234-5678", candidate);
            System.out.println(result.detection().count()); // 탐지 건수
            System.out.println(result.current().completeness()); // 현재 검사 상태
            System.out.println(result.candidate().completeness()); // 후보 검사 상태
            System.out.println(result.changes().size()); // 변경 항목 수
            System.out.println(result.conflicts()); // 정책 충돌 확인
            System.out.println(result.nondeterministic()); // 비결정적 결과 여부
        }
    }
}
```

```bash
# 컴파일
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar SimulationExample.java
# Linux/macOS 실행
java -cp 'java-privacy-kit-0.1.0.jar:.' SimulationExample
```

```powershell
# Windows 실행
java -cp 'java-privacy-kit-0.1.0.jar;.' SimulationExample
```

**실행 결과:** `1`, `COMPLETE`, `COMPLETE`, `1`, `[]`, `false` 순으로 출력됩니다. 이 합성 휴대전화 입력에서 탐지는 1건이고 두 정책 모두 검사를 완료합니다. 변경 1건은 액션은 같은 `MASK`지만 포맷이 바뀐 차이입니다. 현재 정책은 가운데만 가리고(`phone=010-****-5678`), `STRICT` 후보는 전체를 가립니다(`phone=***-****-****`). `result.changes()`를 출력하면 `PHONE_MOBILE: MASK -> MASK (1)`처럼 유형별 차이를 확인할 수 있습니다. 충돌은 없고 비결정적 결과는 `false`입니다.

<br>

## 결과 해석

| 결과 | 판단 |
|---|---|
| `detection()` | 정책 비교에 사용된 탐지 결과 |
| `current()` / `candidate()` | 현재 및 후보 정책 처리 결과. `text()`를 명시 호출하면 보호 후 문자열을 반환 |
| `changes()` | 원문 위치에서 비교한 탐지, 액션, 포맷 및 보호 범위 차이 |
| `protectedPositions(false)` | 현재 정책이 확실히 보호한 원문 UTF-16 위치. 후보 정책의 위치는 `true`로 조회 |
| `conflicts()` | 충돌 정보 |
| `nondeterministic()` | 암호화처럼 매번 달라질 수 있는 처리 |

CLI 기본 출력과 JSON에는 원문 위치, 처리 건수, 상태 및 차이와 처리 시간(사람용 `처리 시간: 0.950 ms`처럼 소수점 아래 세 자리로 표시하며 JSON의 `elapsedMillis`는 숫자)을 표시합니다. 처리 시간은 실행 환경에 따라 달라지는 참고값입니다. 현재 또는 후보가 불완전하면 종료 코드 3, 차단만 있으면 1입니다. 실제 운영 변경은 관리자 인증 절차에서 별도 적용합니다.

| 확인 결과 | 다음 조치 |
|---|---|
| 현재·후보 모두 COMPLETE | 보호 위치·형식 및 정상 데이터 영향을 비교 |
| 부분 처리 또는 실패 | 제한·입력·설정 오류를 해결하고 다시 시험. 적용 보류 |
| 액션은 같지만 마스킹 형식이 다름 | 실제 가려지는 위치와 보호 수준의 차이를 확인 |
| AUDIT / ALLOW 후보 | 실제 출력이 개인정보를 남길 수 있음. 비교 결과를 보호 성공으로 해석하지 않음 |
| 충돌 또는 기존 보호 감소 | 현재 정책을 유지하고 후보 수정 |

CLI는 종료 코드와 현재·후보의 상태를 함께 확인합니다. 정상 데이터가 추가 가려지거나 기존 보호가 약해지는 변경은 별도로 검토합니다.

<br>

[이전: Java API 사용법](03-java-api.md) · [다음: 자동 탐지 및 검증](05-detection.md)


## 실제 탐지 룰 및 처리 이유 확인

기본 텍스트 출력과 `--json`의 `current.items` / `candidate.items`는 최종 적용 룰 ID, 유형, 원문 UTF-16 위치, 근거 점수, 액션, 포맷, 변경 여부 및 결정 사유를 제공합니다. `USER:`는 사용자 자동 탐지 룰, `FORCE:`는 강제 규칙입니다. 제외된 룰은 적용 결과에 나타나지 않습니다. 원문 값은 기본 설명에서 노출하지 않습니다. 텍스트에서는 민감 설정을 포함할 수 있는 복잡한 포맷 정의를 생략할 수 있으므로 전체 설정 포맷은 승인된 JSON/API 경로에서 확인합니다.

```java
for (ProtectionResult.Item item : kit.simulate(input).current().items()) {
    System.out.println(item.finding().ruleId() + " " + item.action() + " " + item.reasons());
}
```


[표준 정규식 설정·추천·합성 생성 상세 가이드](../reference/regex.md)
