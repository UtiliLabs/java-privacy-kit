# 마스킹 및 보호

[홈](../../README.md) · [전체 목차](../user-guide.md)

---

<br>

## 보호 방식

| 방식 | 의미 |
|---|---|
| MASK | 지정 형식으로 가림 |
| REDACT | 안전한 대체 표지 |
| HASH / HMAC | 해시 / 키 기반 가명 처리 |
| ENCRYPT | 키 기반 암호화 |
| BLOCK | 결과 차단 |
| DETECT / ALLOW / WARN / NOTIFY / CUSTOM | 정책에 따른 탐지·허용·경고·통지·확장 |

마스킹은 복호화할 수 없습니다. 아래 CLI 예제에서 `mask`는 초기화된 실습용 운영 홈과 UTF-8 `phone.txt`가 필요합니다. 초기화 없이 형식만 시험하려면 `format preview --api`를 사용하세요. 암호화 키와 HMAC 키는 별도 관리하며 예제에 실제 키를 넣지 않습니다.

```bash
# 전체 가림 표현식 검증
java -jar java-privacy-kit-0.1.0.jar format check -t PHONE_MOBILE --format ALL
# 유형 지정 마스킹 (초기화된 운영 홈 및 phone.txt 필요)
java -jar java-privacy-kit-0.1.0.jar mask -t PHONE_MOBILE --format ALL -f phone.txt
```

| 표현식 | 의미 |
|---|---|
| DEFAULT | 유형 기본값 |
| ALL | 전체 가림 |
| KEEP_FIRST:n / KEEP_LAST:n | 앞 / 뒤 n자 유지 |
| MASK_FIRST:n / MASK_LAST:n | 앞 / 뒤 n자 가림 |
| KEEP:a,b | 앞 a자, 뒤 b자 유지 |
| RANGE:start,length | 1부터 시작하는 범위 |

유형별 노출 상한과 구분자 처리 정책이 우선합니다. `FIRST`/`LAST`처럼 의미가 모호한 표현은 사용하지 않습니다.

<br>

사용자 정의 보호기(CUSTOM) 결과에 원문이 남으면 그 값만 `[REDACTED]`로 안전 대체하고 `PARTIAL`(`CUSTOM_PROTECTOR_UNSAFE`)을 반환합니다. 접두·접미어를 붙이거나 복제·대소문자 변경·URL/Base64 인코딩한 원문도 원문 잔존으로 판정합니다. 전각 문자 등 Unicode 호환 표기를 정규화해 비교합니다. 짧은 값도 기호와 함께 비교하며, 대문자로 바꿀 때 한 문자가 여러 문자로 늘어나는 경우도 검사합니다. 인증정보는 원본 일부를 그대로 반환하는 결과도 부분 노출입니다. 재검사(`recheck`)를 끄더라도 이 검증은 유지됩니다. 인증정보의 가역 보호가 필요한 경우 승인된 내장 암호화 정책을 사용하세요. 자동 탐지가 활성인 경우 명시 JSON의 일부 원자적 인증·고위험 값(비밀번호, OTP, PIN, CVV, API 키, client secret, refresh/reset token, session ID, 주민/외국인등록번호, 여권·운전면허, 카드·계좌, CI/DI; 일부 정수 스칼라 포함)은 원문 구간과 보호 편집을 별도로 대조합니다. `***`처럼 기호로만 구성된 비밀값도 정확한 내장 보호 표식 또는 봉투가 아니면 원문일 수 있습니다. 지원되는 XML 고위험 속성·중첩 요소의 문자 데이터와 CDATA, 명시 YAML·CSV·TSV의 지원 고위험 값, 명시 평문 인증 필드·인용 자연어 인증값·SQL 리터럴·지원 인증 헤더/쿠키 및 명확히 분리된 주민등록번호·카드번호도 원문 경계와 편집을 독립 대조합니다. 일반 TEXT의 YAML 목록은 명시 YAML 경로와 동일한 지원을 보장하지 않습니다. 이 검사는 모든 고위험 유형·입력 형식·복합 문법에 대한 독립 감사를 보장하지 않으며 일반 잔존 재검사를 대체하지 않습니다. 검증 실패 시 안전 표식과 PARTIAL 상태를 반환합니다.

원문에 인증 역할이 있는 비정형 입력에는 최초 탐지와 별도인 값 중심 감사가 적용됩니다. 문장 안 값 후보마다 앞뒤의 자격증명 명사, 술어, 조사 관계(서술·지정·채택·전이·입력)를 확인하며 최초 탐지의 후보나 판정을 쓰지 않습니다. 인용·숫자·기호가 없는 평문 값도 관계가 명시되면 값입니다(`The customer used apple as the password.`, `고객의 비밀번호는 사과입니다.`). 부정·조언 문형과 상태·속성·범주 표현(`비밀번호는 필수입니다.`, `생일을 비밀번호로 사용하지 마세요.`)은 값이 아닙니다. 인용 경계가 닫히지 않은 명확한 인증 관계는 검사 불완전으로 표시하며 기본 안전 실패 정책을 적용합니다.


## 형식 선택 — 먼저 기본값을 사용하세요

전화번호 가운데 가림 등 유형별 기본 마스킹은 별도 표현식을 지정하지 않아도 됩니다. 업무상 더 많은 부분을 가려야 한다면 `ALL`처럼 명확한 표현식을 사용합니다.

| 원하는 결과 | 지정할 형식 | 합성 휴대전화 결과 |
|---|---|---|
| 기본 전화번호 보호 | `DEFAULT` | `010-****-1234` |
| 모든 숫자 가림 | `ALL` | `***-****-****` |
| 구분자까지 가림 | `ALL;SEPARATORS:MASK` | `*************` |
| 가림 문자 변경 | `ALL;CHAR:#` | `###-####-####` |

```bash
# Linux: 유형 지정 시험값 준비
printf '%s' '010-0000-1234' > phone.txt
# 운영 설정을 바꾸지 않고 마스킹 형식만 미리보기
java -jar java-privacy-kit-0.1.0.jar format preview -t PHONE_MOBILE --format 'ALL;CHAR:#' -f phone.txt
```

```powershell
# Windows: 동일한 합성 시험값 준비
[IO.File]::WriteAllText("$PWD\phone.txt", '010-0000-1234', [Text.UTF8Encoding]::new($false))
# 미리보기 (표현식의 세미콜론은 작은따옴표 안에 유지)
java -jar java-privacy-kit-0.1.0.jar format preview -t PHONE_MOBILE --format 'ALL;CHAR:#' -f phone.txt
```

예상 결과는 `###-####-####`입니다. `KEEP_*`/`MASK_*`/`RANGE` 등 상세 형식은 유형별 노출 상한의 영향을 받으므로 미리보기로 실제 결과를 확인합니다.

<br>

## 후보 형식과 현재 운영 형식 구분

```bash
# 내장 기본 포맷 조회 (운영 설정을 읽는 명령이 아님)
java -jar java-privacy-kit-0.1.0.jar format get -t PHONE_MOBILE
# 후보 포맷을 합성 입력으로 시험 (영구 변경 없음)
java -jar java-privacy-kit-0.1.0.jar format preview -t PHONE_MOBILE --format ALL -f phone.txt
# 관리형 현재 유효 포맷 조회 (관리자 인증)
java -jar java-privacy-kit-0.1.0.jar format effective -t PHONE_MOBILE
# 변경을 원하는 경우에만 인증 및 확인 후 적용
java -jar java-privacy-kit-0.1.0.jar format set -t PHONE_MOBILE --format ALL
# 실제 운영 보호 결과 재검증
java -jar java-privacy-kit-0.1.0.jar mask -t PHONE_MOBILE -f phone.txt
```

`phone.txt`는 앞 절의 합성 입력을 사용합니다. `format preview`는 후보 시험이고 `format set`은 운영 변경입니다. 적용 후 유효 포맷과 실제 결과를 다시 확인하세요. 기존 값을 복원하려면 설정 변경 전 백업 또는 이전 표현식을 사용합니다. `format reset`은 해당 유형의 명시 지정을 해제하는 기능이며 이전 사용자 값을 복원하는 명령은 아닙니다.

<br>

## 포맷 작성 규칙

| 구문 | 의미 | 사용 예 |
|---|---|---|
| `CHAR:c` | 마스킹 문자 | `ALL;CHAR:#` |
| `SEPARATORS:KEEP` | 구분자 유지 | `KEEP:2,2;SEPARATORS:KEEP` |
| `SEPARATORS:MASK` | 구분자도 보호 | `ALL;SEPARATORS:MASK` |
| `BYTES:charset` | 바이트 단위 길이 고려 | `ALL;BYTES:UTF-8` |
| `REDACT` | 안전 대체 표지 | `REDACT` |
| `REDACT:표지` | 지정 표지로 대체(`[ ]`가 없으면 붙임) | `REDACT:CARD` → `[CARD]` |
| `REPLACE:값` | 고정 값으로 치환 | `REPLACE:0` |

치환 값과 표지는 원문을 드러내면 안 됩니다. 카드·계좌 유형은 0이 아닌 숫자를 4자까지만, 전체 보호만 허용하는 필수 유형(주민등록번호 등)은 0이 아닌 숫자를 쓸 수 없으며 위반하면 설정 오류(`INVALID_CONFIG`)입니다. `REPLACE:0`처럼 0만으로 된 자리 채움은 허용합니다. 실행 시 치환 값이 원문(인증정보 원문 전체, 카드·계좌 숫자 일부 등)을 드러내면 `[REDACTED]`로 안전 대체하고, 보호 결과에 `REPLACEMENT_UNSAFE` 경고와 `PARTIAL` 상태를 남깁니다.

값 하나를 직접 가리는 `mask(유형, 값, 포맷)`도 결과에 원문이 남으면 `[REDACTED]`를 돌려줍니다. 단, `DETECT_ONLY`(또는 기본 포맷이 `DETECT_ONLY`인 유형의 `DEFAULT`)를 명시하면 가리지 않는 것이 요청 의미이므로 값을 그대로 돌려줍니다. 필수 보호 유형에는 `DETECT_ONLY`를 지정할 수 없습니다(`INVALID_CONFIG`). 포맷 없이 호출하는 `mask(유형, 값)`은 탐지 전용 유형도 `ALL`로 가립니다.

`FIRST`·`LAST`는 사용하지 않고 `MASK_FIRST`·`KEEP_FIRST`처럼 의도를 명시합니다. 지정한 자리수보다 값이 짧아도 유효한 위치 포맷은 예외 없이 실제 값 범위에서 처리합니다. 유형별 최소 가림·노출 상한은 항상 우선합니다. 다음은 `CUSTOMER_ID`의 직접 지정 결과입니다.

| 값 | 포맷 | 결과 |
|---|---|---|
| `AB` | `MASK_FIRST:5` | `**` |
| `ABC` | `MASK_LAST:5` | `***` |
| `ABC` | `KEEP_LAST:5` | `**C` |
| `ABC` | `RANGE:2,5` | `A**` |
| `ABC` | `RANGE:5,3` | `**C` |
| `A-B` | `MASK_FIRST:5` | `*-*` |
| 빈 문자열 | `MASK_FIRST:5` | 빈 문자열 |

범위가 전혀 겹치지 않아도 노출 상한을 초과하는 부분은 추가 가림됩니다. 위치 숫자는 허용 문법 범위(가림 수 1~64, 보존 수 0~64, RANGE 시작·길이 1~64)를 지켜야 합니다. `null`은 빈 문자열과 달리 잘못된 인자입니다. 금융 번호 5종은 원문 내용의 최대 네 자 및 절반 이하만 노출할 수 있으며, 위치와 관계없이 상한을 초과하면 추가 가림합니다. 짧은 금융 번호에는 더 강한 노출 상한이 적용됩니다.

`BYTES`는 해당 문자셋으로 인코딩한 전체 바이트 수를 유지합니다. UTF-16 등 BOM이 있는 인코딩은 전체 문자열의 BOM을 한 번만 계산하며 문자를 분할하지 않습니다. 예를 들어 `홍1`에 `ALL;BYTES:UTF-8`을 적용하면 `****`가 됩니다. `ALL;BYTES:UTF-16`의 숫자 16자리 입력은 숫자 16자리와 같은 34바이트의 가림 문자열을 반환합니다. 문자셋으로 표현할 수 없는 값이나 지정 가림 문자로 정확한 길이를 만들 수 없는 입력은 안전 실패합니다. 직접 지정 API에서는 `PROCESSING_FAILED`를 확인하고 원문을 출력하지 마세요. 잘못된 포맷·문법·유형 상한 위반은 `INVALID_CONFIG`로 구분합니다.

<br>

## 암호화와 가명 처리

암호화는 인증된 AES-GCM envelope을 생성합니다. HASH는 SHA-256 전체 32바이트를 64자리 소문자 16진수로 반환합니다. 낮은 엔트로피의 개인정보에는 단순 해시보다 별도 키를 사용하는 HMAC을 권장합니다. 암호화·해시·HMAC 입력의 잘못된 UTF-16(짝 없는 surrogate)은 거부합니다. 동일 키 ID에는 동일 키 재료만 허용하며, 서로 다른 키로 회전할 때는 새 ID를 지정하세요. HMAC은 같은 키와 도메인에서 일관된 값을 만들지만 원문 복구 기능은 아닙니다. 키 ID와 접근 권한, 회전 및 복구 계획을 별도로 관리합니다. 키를 명령행 문자열로 전달하지 않습니다.

```bash
# 권한이 제한된 32바이트 키 파일을 호출자가 준비한 뒤 사용
java -jar java-privacy-kit-0.1.0.jar encrypt -f input.txt --key-file key.bin -o encrypted.txt
# 관리자 인증 후 별도 신규 파일로 복호화
java -jar java-privacy-kit-0.1.0.jar decrypt -f encrypted.txt --key-file key.bin -o decrypted.txt
# 유형별 정책 액션 지정 (키 파일은 보호된 경로에 준비)
java -jar java-privacy-kit-0.1.0.jar protect -f input.txt --action PHONE_MOBILE=HMAC --hmac-key-file key.bin --key-id qa
```

암호화 결과에는 원본 복구에 필요한 키가 포함되지 않습니다. 키 파일은 입력 및 결과 디렉터리와 분리하고, 암호화·HMAC·기준선 키와 설정 파일을 출력 대상으로 지정하지 않습니다. `--force`는 일반 결과 파일 교체 용도로만 사용합니다. 보호 결과의 경고와 완료 상태를 검사하고 키 부족 시 암호화 성공으로 해석하지 않습니다. [독립 API 예제](../examples/CryptoExample.java)

<br>

[이전: 자동 탐지 및 검증](05-detection.md) · [다음: 사용자 정의 규칙](07-rules.md)

### 기본 포맷과 사용자 지정

137개 내장 기본 포맷의 편집 정본은 API 기본 YAML의 `policy.formats`입니다. 운영 YAML의 공통 맵은 동일하지만 프리셋과 Agent 설정은 독립입니다. 기본 금융번호 5종은 `KEEP:2,2`로 앞뒤 두 내용 문자를 유지합니다. 위치와 관계없이 원문 내용 4자 및 절반을 넘지 않습니다. `KEEP_LAST:4` 등 허용 포맷을 기존 사용자 YAML에 명시하면 재컴파일 없이 신규 스냅샷에 적용됩니다. 프리셋보다 명시 설정이 우선하며 필수 보호층은 유지됩니다. `Finding.action()`의 기본 권장 액션과 실제 보호 계획의 액션은 구분해 확인합니다.

## 보호 결과 재확인

verify는 유효 정책을 사용해 보호가 필요한 원문과 불충분한 부분 가림을 확인합니다. 독립 감사가 확인한 범위가 탐지에 포함되지 않거나 실패 표식이 있으면 PARTIAL을 반환합니다. 암호화 봉투나 해시 모양은 진위 증명이 아니며, verify 성공은 검사 범위 내 정책 확인 결과이지 전체 데이터에 비밀이 없다는 보증이 아닙니다.

정책상 BLOCK과 오류에 따른 안전 출력 차단은 서로 다른 원인입니다. `ProtectionResult.blocked()`가 true라도 `completeness()`가 COMPLETE인지는 별도로 확인합니다. 검사 한도나 오류를 동반한 차단은 PARTIAL 상태를 유지하며, 일반 정책 차단과 동일한 성공으로 취급하지 않습니다. 오류 코드·진단과 함께 판단합니다.
