# 오류 및 종료 코드

[홈](../../README.md) · [전체 목차](../user-guide.md)

---

<br>

**먼저 확인:** [검사 상태와 결과 사용 여부](#어떤-상태에서-결과를-사용해야-하나요) · [오류별 해결 방법](../guide/12-troubleshooting.md)

## CLI 종료 코드

| 종료 코드 | 의미 |
|---|---|
| 0 | 성공 |
| 1 | 개인정보 발견 또는 정책 위반 (명령 의미에 따름) |
| 2 | 인자·설정 오류 |
| 3 | 처리 실패 또는 부분 검사 |
| 4 | 인증 실패 |
| 5 | 미지원 |

여러 종료 사유가 겹치면 **2 > 4 > 5 > 3 > 1 > 0** 순으로 우선합니다. 예를 들어 개인정보 발견(1)과 부분 검사(3)가 함께 발생하면 종료 코드 3을 반환합니다.

결과를 표준 출력에 쓰지 못하면(파이프가 먼저 닫힘, 디스크 가득 참 등) 종료 코드 3으로 끝나고 표준 오류에 `[IO_FAILED]`를 출력합니다. 대화형 질문(예: `rule suggest`의 선택 메뉴)에 답하기 전에 입력이 끝나면(EOF) 아무것도 바꾸지 않고 종료 코드 2로 끝납니다. 메뉴에서 취소를 고르면 종료 코드 0입니다.

<br>

## 추천 결과 상태의 해석

추천의 업무 상태와 CLI 실행 성공은 구별합니다. 명령 실행이 성공해도 검증되지 않은 후보를 적용할 수 있다는 의미는 아닙니다. JSON의 상태·경고·검증 결과를 함께 확인합니다.

| 상태 의미 | 후속 조치 |
|---|---|
| 이미 충분히 보호됨 | 변경 없음 |
| 샘플 검증 통과 | 적용 대상 설정과 영향 확인 후 명시 적용 |
| 추가 확인 필요 | 샘플이나 보호 범위 보완 |
| 추천 불가·불완전 | 적용하지 않고 실패 원인 확인 |

잘못된 선택 범위는 인자 오류, 설정 검증 실패는 설정 오류, 처리 한도 초과나 부분 검증은 기존 안전 실패 계약에 따라 처리합니다. 구체적인 코드와 종료 상태는 명령의 도움말 및 공통 오류 계약을 확인하세요. [추천 오류 해결](../guide/12-troubleshooting.md#규칙-추천-결과가-원하는-대로-나오지-않을-때).

<br>

## Agent 자동 탐지 진단

`[JPK:LOG_PROTECTION_FAILED]`는 지원 출력 경로의 보호 실패/불완전 또는 선택한 동시 보호 한도 초과 시 해당 출력 단위를 대신하는 고정 문구입니다. 원문이나 일부 정상 필드를 복구할 수 있는 토큰이 아닙니다. `[JPK:AUTOMATIC_SKIPPED]`는 일반 자동 탐지가 일시 생략되고 필수·강제 보호만 적용된 로그에 붙는 접두어로, 일반 개인정보가 남을 수 있습니다. 일반 슬롯이 확보되면 자동 복귀합니다. 관리형 `overloadSkipped`, `overloadDegraded`와 `failed`를 확인하고 [보호 부하 제한과 안전 표식](../guide/10-agent.md#보호-부하-제한과-안전-표식)을 참고하세요.

`JPK:AGENT_AUTOMATIC_OFF_MANDATORY_ACTIVE`는 오류가 아닌 일반 자동 OFF 및 필수 보호층 유지 안내입니다. 일반 개인정보가 원문으로 남을 수 있으므로 실제 정책 범위를 확인하세요. `AGENT_PARTIAL_COVERAGE`와 `LOG_PROTECTION_FAILED`는 별도 연동·출력 상태입니다. [Agent 자동 OFF](../guide/10-agent.md#자동-탐지-off와-필수-보호층).

`JPK:AGENT_REQUIRED_START_FAILED`는 확인된 필수 모드의 초기화 실패로 기동을 거부한 상태입니다. `JPK:AGENT_START_FAILED`는 필수 선언이 확인되지 않은 선택 모드의 초기화 실패 진단입니다. 설정 파일·권한·키를 수정하고 합성 로그로 실제 보호를 확인하세요. 필수 환경에서는 설정을 읽을 수 없는 경우까지 대비해 JVM 옵션에 `required=true`를 명시하세요.

`JPK:AGENT_ALREADY_ACTIVE`는 중복 등록 감지입니다. 한 JVM에 JPK를 한 번만 등록하세요. 추가 필수 등록은 기동 거부하며 `JPK:AGENT_DUPLICATE_POLICY_UNVERIFIED`가 나오면 추가 외부 설정의 필수 여부를 확인할 수 없으므로 기동을 거부합니다. 중복 옵션을 제거하고 한 설정의 경로·무결성·권한을 확인한 후 재시작합니다.

## API 오류 코드

```java
package io.javaprivacykit.exception;

/**
 * 언어 독립 오류 코드(BASE-07, API-05). CLI JSON 출력·종료 코드 결정과 API 예외에 공통으로 쓴다.
 */
public enum ErrorCode {
    /** 잘못된 인자 */
    INVALID_ARGUMENT,
    /** 잘못된 설정 */
    INVALID_CONFIG,
    /** 알 수 없거나 지원하지 않는 유형 */
    UNSUPPORTED_TYPE,
    /** 입력·작업량·크기 한도 초과 */
    LIMIT_EXCEEDED,
    /** 처리 실패 */
    PROCESSING_FAILED,
    /** 문자셋·인코딩 오류 */
    ENCODING_ERROR,
    /** 관리자 인증 필요 */
    AUTH_REQUIRED,
    /** 관리자 인증 실패 */
    AUTH_FAILED,
    /** 무결성 검증 실패(설정 서명·감사 체인 등) */
    INTEGRITY_FAILED,
    /** 입출력 실패 */
    IO_FAILED,
    /** 지원하지 않는 실행 환경(JDK·Provider 등) */
    UNSUPPORTED_RUNTIME,
    /** 이미 닫힌 객체 사용 */
    CLOSED,
    /** BLOCK 정책으로 처리 차단(업무 API 명시 실패, D-10) */
    POLICY_BLOCKED,
    /** 내부 오류 */
    INTERNAL
}
```

API 예외의 code()를 확인하고 원문이나 키를 오류 로그에 남기지 않습니다.

<br>

## 어떤 상태에서 결과를 사용해야 하나요?

| 검사 상태 | 의미 | 조치 |
|---|---|---|
| COMPLETE | 설정된 검사 범위 처리 완료 | 차단·경고·잔존·정책도 확인 |
| EMPTY | 빈 입력 또는 빈 대상 | 입력 경로·필터가 의도와 맞는지 확인 |
| PARTIAL | 일부 구간·파일 미검사 또는 보호/재검사 불완전 | 결과를 전체 완료로 사용하지 않음 |
| SKIPPED / DISABLED | 정책상 생략 / 비활성화 | 해당 설정이 업무 목적에 맞는지 확인 |
| FAILED / UNSUPPORTED | 실패 / 미지원 | 안전한 결과인지 판단하고 원인 해결 |

`COMPLETE`는 알려지지 않은 모든 개인정보가 제거되었음을 증명하지 않습니다. [오류별 조치](../guide/12-troubleshooting.md)

보호 결과의 주요 경고·진단 코드는 다음과 같습니다. 모두 원문 값을 포함하지 않습니다.

| 코드 | 상태 | 의미 |
|---|---|---|
| `INDEPENDENT_AUDIT_UNCOVERED`, `EDIT_TRACE_MISMATCH` | PARTIAL | 독립 원문 감사 의무 또는 편집 증거를 실제 출력이 충족하지 못해 전체를 안전 표식으로 대체 |
| `INDEPENDENT_OUTPUT_AUDIT_FAILED` | PARTIAL | 보호 결과에서 고위험 값이 다시 발견되어 전체를 안전 표식으로 대체 |
| `INDEPENDENT_AUDIT_RECOVERED` | PARTIAL | 최초 탐지가 놓친 필수 값을 독립 감사로 찾아 해당 값만 보호. 결과의 값은 보호되었으나 탐지 누락을 알리므로 원인을 확인 |
| `INDEPENDENT_AUDIT_INCOMPLETE`, `INPUT_STRUCTURE_INCOMPLETE` | PARTIAL | 손상·미종결 구조(중복 키·문법 오류·깊이 한도를 넘는 이스케이프 JSON 조각 포함)나 지원 밖 SQL 표현으로 검사를 끝내지 못함. 따옴표가 닫히지 않은 인증값은 다음 키 앞까지 보호하고 이 경고를 남김 |
| `AUDIT_EMBEDDED_STRUCTURE_UNRESOLVED` | PARTIAL | 로그 안에 포함된 JSON 조각이 손상되어 구조를 확정할 수 없는데 그 안에 비밀번호 등 민감 키가 있음. 값 범위를 추측하지 않고 안전 대체 |
| `INPUT_STRUCTURE_INCOMPLETE_BYTE_SPLIT` | PARTIAL | 바이트 단위 강제 규칙의 이동·문자 조건이 멀티바이트 문자 중간에서 끝나 위치를 확정하지 못함. 규칙의 바이트 수와 문자셋을 확인 |
| `CUSTOM_PROTECTOR_UNSAFE`, `CUSTOM_PROTECTOR_FAILED` | PARTIAL | 사용자 정의 보호 결과에 원문(변형 포함)이 남거나 보호 함수가 실패해 그 값만 `[REDACTED]`로 대체 |
| `ITEM_REJECTED` | FAILED(배치 항목) | 배치 항목 하나가 입력 거부(예: `LAYOUT_SPLIT_CHARACTER`)됨. 그 항목은 `[REDACTED]`이며 다음 항목은 계속 처리 |
| `WORK_BUDGET_EXCEEDED`, `INPUT_LIMIT_EXCEEDED` | PARTIAL | 요청 작업량 또는 입력 문자 한도 초과. 미검사 구간은 `[JPK:UNSCANNED]`(`UNSCANNED_REPLACED`)로 대체 |
| `OUTPUT_ENCODING_INVALID` | PARTIAL | 사용자 보호 함수 등이 출력할 수 없는 문자(짝 없는 대리 문자)를 반환. 스트림 보호는 `ENCODING_ERROR` |
| `RESIDUAL_DETECTED`, `RESIDUAL_RECHECK_FAILED` | PARTIAL | 선택 재검사에서 보호되지 않은 값이 남았거나 재검사를 끝내지 못함 |
| `POLICY_BLOCKED` | COMPLETE(정책 차단) | 완료된 검사에서 차단 정책 유형 발견. 출력은 `[JPK:BLOCKED 유형]`. 불완전 검사 중 차단된 경우 차단 표식과 PARTIAL 및 원인 진단을 함께 확인한다. |

항목별 사유 `CONFLICT_REDACT`는 서로 양립할 수 없는 보호 액션이 겹쳐 묶음 전체를 안전 제거했음을 뜻합니다. [장애 대응](../guide/12-troubleshooting.md#인증값-보호-편집-검증-실패)을 참고하세요.
