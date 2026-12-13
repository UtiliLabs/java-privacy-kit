# 개인정보 유형 카탈로그

[홈](../../README.md) · [전체 목차](../user-guide.md)

---

카탈로그의 지원 상태는 소스에 등록된 상태이며 모든 실제 입력에서 검증된 정확도를 의미하지 않습니다. CONTEXT_REQUIRED는 문맥 필요, EXPLICIT_ONLY는 직접 지정, PARTIAL은 일부 경로 지원입니다. 법적 분류는 제품 위험 등급과 구분합니다. 아래 문맥 키는 대표 합성 입력의 필드 예시이며 모든 가능한 별칭을 뜻하지 않습니다. 입력과 출력은 독립 API에서 `Jpk.mask(type, value)`로 직접 지정한 기본 마스킹 예입니다. 자동 탐지 결과와 구분하며 실제 발급 정보나 고객 데이터를 사용하지 않습니다. `\n`은 합성 멀티라인 값을 표에서 표시하기 위한 표기입니다. 실제 PEM 등은 실제 줄바꿈으로 입력합니다. 자동 탐지 여부는 문맥·활성 상태·형식에 따라 다르므로 직접 지정 예제를 자동 탐지 보증으로 해석하지 않습니다.


평문 `Cookie`·`Set-Cookie`의 지원 목록에서는 세미콜론으로 이어진 여러 쌍을 하나의 보호 범위로 처리합니다. 인증서와 개인키가 인접해 연속되는 지원 PEM 묶음은 여러 인증서·개인키를 포함하더라도 전체 묶음으로 보호합니다. 독립된 공개 인증서는 기존 `DETECT_ONLY` 정책을 따릅니다. 두 유형의 전체 지원 상태는 아직 `PARTIAL`입니다.

<br>

**이 문서에서 찾아보기**

- [개인 식별정보 (`IDENTITY`)](#개인-식별정보-identity) · [연락처 및 주소 (`CONTACT`)](#연락처-및-주소-contact) · [금융정보 (`FINANCE`)](#금융정보-finance)
- [조직 및 업무 식별정보 (`ORGANIZATION`)](#조직-및-업무-식별정보-organization) · [인증정보 (`AUTHENTICATION`)](#인증정보-authentication) · [서비스 비밀정보 (`SERVICE_SECRET`)](#서비스-비밀정보-service_secret)
- [시스템 정보 (`SYSTEM`)](#시스템-정보-system) · [민감정보 (`SENSITIVE`)](#민감정보-sensitive) · [개인신용정보 (`CREDIT`)](#개인신용정보-credit)
- [본인 확인 정보 (`IDENTITY_VERIFICATION`)](#본인-확인-정보-identity_verification) · [관계·업무 및 기타 식별정보 (`RELATION_WORK`)](#관계업무-및-기타-식별정보-relation_work)

<br>

## 개인 식별정보 (`IDENTITY`)

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `NAME_KR` · 한국인 이름 | ON / 아니요 | CONTEXT_REQUIRED | `NAME` | `성명`: `김가람` | `김*람` |
| `NAME_INTL` · 외국인·영문 이름 | ON / 아니요 | CONTEXT_REQUIRED | `NAME` | `fullName`: `Alex Example` | `A*** E******` |
| `RRN_KR` · 주민등록번호 | ON / 예 | DETECTABLE | `ALL` | `주민등록번호`: `000229-3000000` | `******-*******` |
| `FOREIGN_REG_KR` · 외국인등록번호 | ON / 예 | DETECTABLE | `ALL` | `외국인등록번호`: `000229-7000000` | `******-*******` |
| `PASSPORT` · 여권번호 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `passportNo`: `M00001234` | `*********` |
| `DRIVER_LICENSE` · 운전면허번호 | ON / 예 | DETECTABLE | `ALL` | `운전면허번호`: `12-01-000123-01` | `**-**-******-**` |
| `DOB` · 생년월일 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `dateOfBirth`: `2000-02-29` | `****-**-**` |
| `AGE` · 나이 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `age`: `34` | `**` |
| `GENDER` · 성별 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `gender`: `여성` | `**` |
| `NATIONALITY` · 국적 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `nationality`: `대한민국` | `****` |
| `VEHICLE_PLATE` · 자동차 등록번호 | ON / 아니요 | PARTIAL | `PLATE_SERIAL` | `차량번호`: `123가0000` | `123가****` |
| `VIN` · 차대번호 | ON / 아니요 | DETECTABLE | `KEEP:2,2` | `vin`: `1M8GDM9AXKP042788` | `1M*************88` |

### 국내 자동차·이륜자동차 번호판 세부 지원

| 형식 | 현재 지원 범위 | 합성 예제의 기본 보호 |
|---|---|---|
| 일반 2·3자리 차종, 영업용·렌터카 | 기존 용도 기호 및 공통 구문, 일부 구분자·전각 변형 검증 | `123허 1234` → `123허 ****` |
| 지역명 포함 일반 번호판 | 기존 지역명 목록과 공통 구문 | `서울 12바1234` → `서울 12바****` |
| 구형 지역명 이륜자동차 | 명시 번호판 역할이 있는 지역명·관할 구역 토큰·용도·일련번호 형태. 전체 관할 구역 목록 및 공식 별표 대조 미완료 | `이륜차번호=서울 관악 가 1234` → `이륜차번호=서울 관악 가 ****` |
| 2026년 전국단위 이륜자동차 | 차종 숫자 1자리, 비사업용 문자와 숫자 1자리, 일련번호 4자리의 문자열 형태. 별표 전체 대조 미완료 | `1가2 1234` → `1가2 ****` |
| 외교·군용·임시운행 | 자동 형식 지원 미완료 | 정확한 전체 값을 직접 지정하면 모호한 형식은 전체 내용 문자 보호 |

`PLATE_SERIAL`은 공통 번호판 구문이 전체 값을 인식한 경우에만 일련번호를 남김없이 가립니다. 형식이 불명확한 직접 지정값은 전체 내용 문자를 가립니다. 구형 이륜차의 지역명과 일반 한국어 문장이 혼동될 수 있으므로 번호판 역할을 요구합니다. 개별 구역의 실제 등록 가능성이나 발급 여부를 검증하지 않습니다. 전체 유형은 `PARTIAL`입니다.

공식 근거: [자동차 등록번호판 등의 기준에 관한 고시(제2025-676호)](https://www.law.go.kr/admRulLsInfoP.do?admRulSeq=2100000268520), 제5조 및 별표 13~15의2. 전국 단위 전환은 2026년 3월 20일 시행. 공식 별표 원문·세부 특수 형식 및 고정길이 전문 전체 검증은 완료되지 않았습니다.

<br>

## 연락처 및 주소 (`CONTACT`)

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `PHONE_MOBILE` · 휴대전화번호 | ON / 아니요 | DETECTABLE | `PHONE_MIDDLE` | `mobilePhone`: `010-0000-2468` | `010-****-2468` |
| `PHONE_LANDLINE` · 유선전화번호 | ON / 아니요 | DETECTABLE | `PHONE_MIDDLE` | `tel`: `02-000-2468` | `02-***-2468` |
| `PHONE_INTL` · 국제전화번호 | ON / 아니요 | DETECTABLE | `PHONE_MIDDLE` | `phone`: `+1-202-555-0199` | `+1-202-***-0199` |
| `FAX` · 팩스번호 | ON / 아니요 | CONTEXT_REQUIRED | `PHONE_MIDDLE` | `faxNumber`: `02-000-9876` | `02-***-9876` |
| `EMAIL` · 이메일 주소 | ON / 아니요 | DETECTABLE | `EMAIL_LOCAL` | `emailAddress`: `qa.person@example.invalid` | `q*.******@example.invalid` |
| `ADDRESS_ROAD` · 도로명주소 | ON / 아니요 | DETECTABLE | `ADDRESS_DETAIL` | `roadAddress`: `부산광역시 가상구 시험로 99` | `부산광역시 가상구 시험로 **` |
| `ADDRESS_LOT` · 지번주소 | ON / 아니요 | DETECTABLE | `ADDRESS_DETAIL` | `jibunAddress`: `부산광역시 가상구 시험동 10-2` | `부산광역시 가상구 시험동 **-*` |
| `POSTAL_CODE` · 우편번호 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `postalCode`: `00000` | `*****` |
| `GPS` · 위치 좌표 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `coordinates`: `37.0000,127.0000` | `**.****,***.****` |
| `ADDRESS_INTL` · 해외 주소 | ON / 아니요 | CONTEXT_REQUIRED | `ADDRESS_DETAIL` | `address`: `42 Example Street, Testville` | `** ******* ******, *********` |

<br>

## 금융정보 (`FINANCE`)

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `BANK_ACCOUNT` · 계좌번호 | ON / 예 | CONTEXT_REQUIRED | `KEEP:2,2` | `bankAccount`: `000-000000-2468` | `00*-******-**68` |
| `CARD_PAN` · 카드번호 | ON / 예 | DETECTABLE | `KEEP:2,2` | `cardNumber`: `4242 4242 4242 4242` | `42** **** **** **42` |
| `CARD_EXPIRY` · 카드 유효기간 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `cardExpiry`: `12/30` | `**/**` |
| `CVV` · 카드 보안코드 | ON / 예 | CONTEXT_REQUIRED | `REDACT` | `cvv`: `000` | `[REDACTED]` |
| `PIN` · 숫자 비밀번호(PIN) | ON / 예 | CONTEXT_REQUIRED | `REDACT` | `pinCode`: `0000` | `[REDACTED]` |
| `IBAN` · 국제은행계좌번호 | ON / 예 | DETECTABLE | `KEEP:2,2` | `iban`: `DE89370400440532013000` | `DE******************00` |
| `SWIFT_BIC` · 은행 식별코드 | ON / 아니요 | CONTEXT_REQUIRED | `DETECT_ONLY` | `swiftCode`: `DEUTDEFF` | `********` |
| `PAYMENT_ID` · 결제 식별자 | ON / 아니요 | CONTEXT_REQUIRED | `KEEP:2,2` | `paymentId`: `QA-PAY-2468` | `QA-***-**68` |
| `VIRTUAL_ACCOUNT` · 가상계좌번호 | ON / 예 | CONTEXT_REQUIRED | `KEEP:2,2` | `virtualAccount`: `000-000000-2468` | `00*-******-**68` |
| `SECURITIES_ACCOUNT` · 증권계좌번호 | ON / 예 | CONTEXT_REQUIRED | `KEEP:2,2` | `securitiesAccount`: `000-000000-2468` | `00*-******-**68` |

<br>

## 조직 및 업무 식별정보 (`ORGANIZATION`)

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `BUSINESS_REG_KR` · 사업자등록번호 | ON / 아니요 | DETECTABLE | `KEEP:2,2` | `사업자등록번호`: `111-11-11119` | `11*-**-***19` |
| `CORPORATE_REG_KR` · 법인등록번호 | ON / 아니요 | DETECTABLE | `DETECT_ONLY` | `법인등록번호`: `110111-0000002` | `******-*******` |
| `EMPLOYEE_ID` · 사번 | ON / 아니요 | CONTEXT_REQUIRED | `KEEP:2,2` | `employeeId`: `QA-EMP-42` | `QA-***-*2` |
| `CUSTOMER_ID` · 고객번호 | ON / 아니요 | CONTEXT_REQUIRED | `KEEP:2,2` | `customerId`: `QA-CUST-42` | `QA-****-42` |
| `MEMBER_ID` · 회원번호 | ON / 아니요 | CONTEXT_REQUIRED | `KEEP:2,2` | `memberId`: `QA-MEM-42` | `QA-***-*2` |
| `CONTRACT_ID` · 계약번호 | ON / 아니요 | CONTEXT_REQUIRED | `KEEP:2,2` | `contractId`: `QA-CON-42` | `QA-***-*2` |
| `INSURANCE_ID` · 보험 가입·증권번호 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `insuranceId`: `QA-INS-42` | `**-***-**` |
| `TRANSACTION_ID` · 거래번호(옵트인) | OFF / 아니요 | CONTEXT_REQUIRED | `KEEP:2,2` | `transactionId`: `QA-TXN-42` | `QA-***-*2` |
| `INTERNAL_CODE` · 기업 내부 코드 | ON / 아니요 | EXPLICIT_ONLY | `KEEP:2,2` | `internalCode`: `QA-INTERNAL-42` | `QA-********-42` |

<br>

## 인증정보 (`AUTHENTICATION`)

아래 마지막 열은 **직접 지정 보호** 결과입니다. 자동 탐지는 문맥과 실제 보호 구간을 평가하므로 동일한 값의 전체 치환 결과와 다를 수 있습니다. 예를 들어 합성 `authorization=Bearer QA_NOT_A_REAL_TOKEN_2468`는 `authorization=Bearer [REDACTED]`로, Basic 인증도 `Basic ` 접두어를 유지합니다. URI 사용자 정보는 해당 권한 구간을 가려 `url=https://[REDACTED]/path`가 되며, 연결 문자열 뒤의 정상 세미콜론을 유지할 수 있습니다. JWT·Bearer·SSH 키 등은 실제 문맥에 따라 관련 인증 유형의 후보도 보고될 수 있으므로 유형 하나만 비교하여 전체 보호를 판단하지 마세요.

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `PASSWORD` · 비밀번호 | ON / 예 | CONTEXT_REQUIRED | `REDACT` | `password`: `SYNTHETIC_TEST_ONLY` | `[REDACTED]` |
| `OTP` · 일회용 비밀번호 | ON / 예 | CONTEXT_REQUIRED | `REDACT` | `otp`: `000000` | `[REDACTED]` |
| `SESSION_ID` · 세션 ID | ON / 예 | CONTEXT_REQUIRED | `REDACT` | `sessionId`: `QA_SESSION_NOT_REAL` | `[REDACTED]` |
| `COOKIE` · 쿠키 | ON / 예 | PARTIAL | `REDACT` | `cookie`: `qa_session=DEMO_ONLY` | `[REDACTED]` |
| `AUTH_HEADER` · 인증 헤더 | ON / 예 | DETECTABLE | `REDACT` | `authorization`: `Bearer QA_NOT_A_REAL_TOKEN_2468` | `[REDACTED]` |
| `BASIC_AUTH` · Basic 인증 정보 | ON / 예 | DETECTABLE | `REDACT` | `authorization`: `Basic ZGVtbzpkZW1v` | `[REDACTED]` |
| `BEARER_TOKEN` · Bearer 토큰 | ON / 예 | DETECTABLE | `REDACT` | `accessToken`: `Bearer QA_NOT_A_REAL_TOKEN_2468` | `[REDACTED]` |
| `JWT` · JWT | ON / 예 | DETECTABLE | `REDACT` | `token`: `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.ZGVtbw` | `[REDACTED]` |
| `REFRESH_TOKEN` · 리프레시 토큰 | ON / 예 | CONTEXT_REQUIRED | `REDACT` | `refreshToken`: `QA_REFRESH_NOT_REAL` | `[REDACTED]` |
| `RESET_TOKEN` · 재설정 토큰 | ON / 예 | CONTEXT_REQUIRED | `REDACT` | `resetToken`: `QA_RESET_NOT_REAL` | `[REDACTED]` |
| `SSH_PRIVATE_KEY` · SSH 개인키 | ON / 예 | DETECTABLE | `REDACT` | `privateKey`: `-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----` | `[REDACTED]` |
| `PEM_PRIVATE_KEY` · PEM 개인키 | ON / 예 | DETECTABLE | `REDACT` | `privateKey`: `-----BEGIN PRIVATE KEY-----\nREVNT19OT1RfQV9LRVk=\n-----END PRIVATE KEY-----` | `[REDACTED]` |
| `API_KEY` · API 키 | ON / 예 | CONTEXT_REQUIRED | `REDACT` | `apiKey`: `QA_API_NOT_REAL_2468` | `[REDACTED]` |
| `CLIENT_SECRET` · 클라이언트 시크릿 | ON / 예 | CONTEXT_REQUIRED | `REDACT` | `clientSecret`: `QA_CLIENT_SECRET_NOT_REAL` | `[REDACTED]` |
| `CERTIFICATE` · 인증서(개인키 동반 가능) | ON / 예 | PARTIAL | `REDACT` | `certificate`: `-----BEGIN CERTIFICATE-----\nREVNT19DRVJU\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nREVNT19LRVk=\n-----END PRIVATE KEY-----` | `[REDACTED]` |
| `PUBLIC_CERTIFICATE` · 공개 인증서 | ON / 아니요 | DETECTABLE | `DETECT_ONLY` | `certificate`: `-----BEGIN CERTIFICATE-----\nREVNT19DRVJU\n-----END CERTIFICATE-----` | `-----***** ***********-----\n************\n-----*** ***********-----` |

<br>

## 서비스 비밀정보 (`SERVICE_SECRET`)

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `SERVICE_TOKEN` · 서비스 접근 토큰 | ON / 예 | PARTIAL(접두어 형식 자동 탐지, 접두어 없는 역사적 형식은 `token`·`githubToken` 등 명시 키 문맥만) | `REDACT` | `apiKey`: `AKIA000000000EXAMPLE` | `[REDACTED]` |

<br>

## 시스템 정보 (`SYSTEM`)

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `IPV4` · IPv4 주소 | ON / 아니요 | DETECTABLE | `ALL` | `clientIp`: `198.51.100.42` | `***.**.***.**` |
| `IPV6` · IPv6 주소 | ON / 아니요 | DETECTABLE | `ALL` | `clientIp`: `2001:db8:42::99` | `****:***:**::**` |
| `MAC` · MAC 주소 | ON / 아니요 | DETECTABLE | `ALL` | `macAddress`: `02:00:00:00:00:42` | `**:**:**:**:**:**` |
| `INTERNAL_HOST` · 내부 호스트명 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `host`: `qa01.example.internal` | `****.*******.********` |
| `INTERNAL_URL` · 내부 URL | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `url`: `https://qa01.example.internal/test` | `*****://****.*******.********/****` |
| `JDBC_URL` · JDBC URL | ON / 아니요 | DETECTABLE | `ALL` | `jdbcUrl`: `jdbc:postgresql://db.example.invalid:5432/demo` | `****:**********://**.*******.*******:****/****` |
| `DB_CREDENTIAL` · DB 접속 자격증명 | ON / 예 | PARTIAL | `REDACT` | `dbPassword`: `QA_DB_NOT_REAL` | `[REDACTED]` |
| `URI_USERINFO` · URI 사용자 정보 | ON / 예 | DETECTABLE | `REDACT` | `url`: `https://demo:QA_NOT_REAL@example.invalid/path` | `[REDACTED]` |
| `CONNECTION_STRING` · 연결 문자열 비밀 | ON / 예 | DETECTABLE | `REDACT` | `connectionString`: `Server=qa;Database=demo;User Id=demo;Password=QA_NOT_REAL;` | `[REDACTED]` |
| `FILE_PATH` · 파일 경로(옵트인) | OFF / 아니요 | DETECTABLE | `ALL` | `filePath`: `/opt/example/test.log` | `/***/*******/****.***` |

<br>

## 민감정보 (`SENSITIVE`)

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `RELIGION` · 종교 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `religion`: `가상종교` | `****` |
| `BELIEF` · 사상·신념 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `belief`: `가상신념` | `****` |
| `IDEOLOGY` · 이념 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `ideology`: `가상이념` | `****` |
| `POLITICAL_OPINION` · 정치적 견해 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `politicalOpinion`: `가상의 견해` | `*** **` |
| `PARTY_MEMBERSHIP` · 정당 가입·탈퇴 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `partyMembership`: `가상정당` | `****` |
| `UNION_MEMBERSHIP` · 노동조합 가입·탈퇴 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `unionMembership`: `가상노조` | `****` |
| `HEALTH_INFO` · 건강 정보 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `healthInfo`: `가상건강기록` | `******` |
| `DISEASE` · 질병 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `disease`: `가상질환` | `****` |
| `INJURY` · 부상 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `injury`: `가상부상` | `****` |
| `DISABILITY` · 장애 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `disability`: `가상분류` | `****` |
| `MENTAL_HEALTH` · 정신건강 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `mentalHealth`: `가상상담기록` | `******` |
| `MEDICATION` · 복용 약물 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `medication`: `가상약물` | `****` |
| `PRESCRIPTION` · 처방 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `prescription`: `가상처방` | `****` |
| `MEDICAL_HISTORY` · 병력 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `medicalHistory`: `가상진료기록` | `******` |
| `SEX_LIFE` · 성생활 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `sexLife`: `가상기록` | `****` |
| `SEXUAL_ORIENTATION` · 성적 지향 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `sexualOrientation`: `가상분류` | `****` |
| `GENETIC_INFO` · 유전정보 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `geneticInfo`: `QA-GENETIC-DEMO` | `**-*******-****` |
| `CRIMINAL_HISTORY` · 범죄경력 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `criminalHistory`: `가상기록` | `****` |
| `BIOMETRIC_ID` · 생체인식 특징정보 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `biometric`: `QA-BIOMETRIC-DEMO` | `**-*********-****` |
| `RACE` · 인종 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `race`: `가상분류` | `****` |
| `ETHNICITY` · 민족 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `ethnicity`: `가상분류` | `****` |
| `PATIENT_ID` · 환자번호 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `patientId`: `QA-PAT-42` | `**-***-**` |
| `MEDICAL_RECORD_ID` · 의무기록번호 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `medicalRecordNo`: `QA-MRN-42` | `**-***-**` |
| `DIAGNOSIS_CODE` · 진단코드 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `diagnosisCode`: `A00.0` | `***.*` |

<br>

## 개인신용정보 (`CREDIT`)

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `CREDIT_SCORE` · 신용점수 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `creditScore`: `750` | `***` |
| `CREDIT_GRADE` · 신용등급 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `creditGrade`: `3` | `*` |
| `CREDIT_HISTORY` · 신용거래 이력 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `creditHistory`: `가상신용기록` | `******` |
| `DELINQUENCY` · 연체 정보 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `delinquency`: `50000` | `*****` |
| `DEFAULT` · 채무불이행 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `defaultInfo`: `가상채무기록` | `******` |
| `DEBT` · 채무 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `debt`: `100000` | `******` |
| `LOAN_AMOUNT` · 대출 금액 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `loanAmount`: `250000` | `******` |
| `LOAN_BALANCE` · 대출 잔액 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `loanBalance`: `200000` | `******` |
| `INTEREST_RATE` · 적용 금리 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `interestRate`: `3.25` | `*.**` |
| `REPAYMENT` · 상환 정보 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `repayment`: `15000` | `*****` |
| `DEPOSIT` · 예금·입금 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `depositAmount`: `50000` | `*****` |
| `WITHDRAWAL` · 출금 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `withdrawal`: `30000` | `*****` |
| `REMITTANCE` · 송금 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `remittance`: `20000` | `*****` |
| `PAYMENT` · 결제 내역 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `paymentAmount`: `12000` | `*****` |
| `BALANCE` · 잔액 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `accountBalance`: `150000` | `******` |
| `TRANSACTION_HISTORY` · 거래 내역 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `transactionHistory`: `가상거래기록` | `******` |
| `INCOME` · 소득 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `annualIncome`: `36000000` | `********` |
| `SALARY` · 급여 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `salary`: `3000000` | `*******` |
| `PAYROLL` · 급여 명세 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `payroll`: `가상급여명세` | `******` |
| `ASSET` · 자산 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `asset`: `120000000` | `*********` |
| `TAX_INFO` · 세금·납세 정보 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `taxInfo`: `가상납세기록` | `******` |
| `INSURANCE_POLICY` · 보험 계약 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `insurancePolicy`: `QA-POLICY-42` | `**-******-**` |
| `INSURANCE_PREMIUM` · 보험료 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `insurancePremium`: `100000` | `******` |
| `INSURANCE_CLAIM` · 보험금 청구 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `insuranceClaim`: `QA-CLAIM-42` | `**-*****-**` |
| `INSURANCE_BENEFIT` · 보험금 지급 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `insuranceBenefit`: `1000000` | `*******` |
| `GUARANTEE` · 보증 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `guarantee`: `가상보증기록` | `******` |
| `COLLATERAL` · 담보 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `collateral`: `가상담보기록` | `******` |
| `CREDIT_LIMIT` · 신용·카드 한도 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `creditLimit`: `2000000` | `*******` |
| `CREDIT_INQUIRY` · 신용조회 기록 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `creditInquiry`: `가상조회기록` | `******` |

<br>

## 본인 확인 정보 (`IDENTITY_VERIFICATION`)

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `CI` · 연계정보(CI) | ON / 예 | CONTEXT_REQUIRED | `ALL` | `connectingInfo`: `QA_CI_NOT_REAL_0123456789` | `**_**_***_****_**********` |
| `DI` · 중복가입확인정보(DI) | ON / 예 | CONTEXT_REQUIRED | `ALL` | `duplicationInfo`: `QA_DI_NOT_REAL_0123456789` | `**_**_***_****_**********` |
| `IDV_ID` · 본인확인 식별값 | ON / 예 | CONTEXT_REQUIRED | `ALL` | `identityVerificationId`: `QA-IDV-42` | `**-***-**` |

<br>

## 관계·업무 및 기타 식별정보 (`RELATION_WORK`)

| 유형 ID · 이름 | 기본 활성 / 필수 | 탐지 지원 | 기본 형식 | 합성 입력 (문맥 키: 값) | 직접 지정 보호 |
|---|---|---|---|---|---|
| `FAMILY_INFO` · 가족·배우자·부양가족 정보 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `familyInfo`: `가상가족기록` | `******` |
| `LEGAL_GUARDIAN` · 법정대리인 정보 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `legalGuardian`: `가상대리인` | `*****` |
| `MINOR_INFO` · 미성년자 정보 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `minorInfo`: `가상미성년자기록` | `********` |
| `WORKPLACE` · 직장 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `workplace`: `가상회사` | `****` |
| `JOB_POSITION` · 직급·직위 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `jobPosition`: `가상직책` | `****` |
| `EDUCATION` · 학력 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `education`: `가상학력` | `****` |
| `SCHOOL` · 학교 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `school`: `가상학교` | `****` |
| `STUDENT_ID` · 학번 | ON / 아니요 | CONTEXT_REQUIRED | `KEEP:2,2` | `studentId`: `QA-STUDENT-42` | `QA-*******-42` |
| `DEVICE_ID` · 기기 식별자 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `deviceId`: `QA-DEVICE-42` | `**-******-**` |
| `ADVERTISING_ID` · 광고 식별자 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `advertisingId`: `00000000-0000-4000-8000-000000000042` | `********-****-****-****-************` |
| `PSEUDONYM_ID` · 가명 ID | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `pseudonymId`: `QA-PSEUDO-42` | `**-******-**` |
| `ALT_CUSTOMER_ID` · 대체 고객 식별자 | ON / 아니요 | CONTEXT_REQUIRED | `KEEP:2,2` | `altCustomerId`: `QA-ALT-42` | `QA-***-*2` |
| `USAGE_HISTORY` · 이용 내역 | ON / 아니요 | CONTEXT_REQUIRED | `ALL` | `usageHistory`: `가상이용기록` | `******` |


연결 문자열의 지원 세미콜론 쌍 구문에서는 항목 순서와 관계없이 전체 연결 묶음을 기본 `REDACT` 처리합니다. `Password=...;Server=...`와 `Server=...;Password = {...}`의 지원 인용/이스케이프 범위를 포함합니다. 연결 대상 없는 단독 비밀번호는 기존 비밀번호 정책을 적용합니다. `CONNECTION_STRING`과 `DB_CREDENTIAL`은 별도 유형이며 DB 자격증명 전체 지원 상태를 승격하지 않습니다.

쿠키 목록은 `Cookie: "alpha=QA"; beta=QA`처럼 개별 쌍에 인용부호가 있는 경우에도 목록 전체를 기본 `REDACT` 처리합니다. 전체 필드가 단일 인용 문자열인 경우 외부 인용부호를 보존합니다. DB 자격증명은 `app.dbcredential`, `service.config.database.credentials` 등 정확한 DB 역할 별칭의 계층형 키에서도 보호합니다. 여권번호는 기존 국내 구·신형 형식에서 명시 여권 문맥이 있는 대소문자 변형을 인식하며, 다른 주문번호 필드 또는 다음 행의 토큰을 여권 문맥만으로 확정하지 않습니다. 문맥이 없는 소문자 식별자는 기본적으로 확정하지 않습니다. 각 유형의 전체 지원 상태는 위 카탈로그 표를 따릅니다.
