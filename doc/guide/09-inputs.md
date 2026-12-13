# 입력 및 파일 처리

[홈](../../README.md) · [전체 목차](../user-guide.md)

---

<br>

**이 문서에서 찾아보기**

- [입력 형태](#입력-형태) · [출력 대상과 실행 전 시험](#출력-대상과-실행-전-시험) · [디렉터리 검사 프로그램](#디렉터리-검사-프로그램)
- [파일과 디렉터리 보호](#파일과-디렉터리-보호) · [구조화 입력의 선택](#구조화-입력의-선택) · [텍스트 스트림 보호](#텍스트-스트림-보호)
- [고정길이 전문 레이아웃](#고정길이-전문-레이아웃)

<br>

## 입력 형태

문자열, Reader, InputStream, JSON, XML, CSV, TSV, Properties, YAML 및 객체 처리 API를 구분합니다. 파일 검사는 원본을 변경하지 않는 Scan API입니다.

```bash
# 단일 파일 검사
java -jar java-privacy-kit-0.1.0.jar scan -f input.txt -j
# 디렉터리 재귀 검사 및 별도 보고서
java -jar java-privacy-kit-0.1.0.jar scan -f logs -r --include '*.log' -o report.json --report-format json
# 파일 보호 결과는 별도 파일에 기록
java -jar java-privacy-kit-0.1.0.jar mask -f input.txt -o protected.txt
```

```java
// JSON 구조를 고려한 보호
io.javaprivacykit.io.StructuredInput.Result r = io.javaprivacykit.io.StructuredInput.protect(
    kit, "{\"phone\":\"010-1234-5678\"}",
    io.javaprivacykit.protection.InputFormat.JSON,
    io.javaprivacykit.protection.ProtectOptions.defaults());
// 차단뿐 아니라 검사 완료 여부·잔존 탐지·경고까지 확인
io.javaprivacykit.ProtectionResult result = r.protection();
if (result.blocked() || result.completeness() != io.javaprivacykit.detection.Completeness.COMPLETE
        || !result.residual().isEmpty() || !result.warnings().isEmpty()) {
    throw new IllegalStateException("보호 결과 검토 필요");
}
// 합성 입력의 보호 결과만 표시
System.out.println(result.text());
```

아카이브·바이너리·고정길이 전문은 실제 형식 및 검사 완전성을 확인합니다. 스트림 API를 무제한 크기의 상수 메모리 처리로 간주하지 않습니다.

<br>

## 출력 대상과 실행 전 시험

- 원본과 실행 JAR, 운영 설정·인증 파일에는 결과를 쓰지 않습니다. 별도의 일반 결과 파일을 선택하세요.
- `--force`는 기존 일반 결과를 교체하는 경우에만 사용합니다. 링크·같은 파일·보호 대상 운영 파일은 교체 대상이 아닙니다.
- `protect -n`은 보호 처리 시험입니다. `-o`를 함께 지정하면 실제 쓰기를 하지 않고 대상 경로와 교체 가능성을 확인합니다. 시험 성공이 실제 저장이나 이후 경합 없는 쓰기를 보장하지는 않습니다.
- 결과가 부분 처리되었거나 실패한 경우 완료로 사용하지 않습니다. 원본을 유지하고 오류를 해결한 후 새 출력 경로에 재실행합니다.

## 디렉터리 검사 프로그램

`ScanExample.java`로 저장하고 작업 디렉터리에 `input.txt`를 생성합니다. UTF-8 일반 텍스트로 `phone=010-0000-1234` 한 줄을 저장하면 예제의 합성 입력으로 사용할 수 있습니다. `scan`은 보호 파일 생성과 다른 작업입니다. 검사 결과를 먼저 확인한 후 필요한 파일을 별도로 보호합니다.

```java
import io.javaprivacykit.*;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.scan.*;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;

public class ScanExample {
    public static void main(String[] args) throws Exception {
        try (PrivacyKit kit = PrivacyKit.create()) {
            ScanOptions options = ScanOptions.defaults()
                .charset(StandardCharsets.UTF_8) // 입력 문자셋
                .recursive(true) // 하위 디렉터리 포함
                .pathPatterns(".*[.]txt", null); // API는 정규식 사용
            ScanResult result = FileScanner.scan(kit, Paths.get("input.txt"), options);
            System.out.println(result.scanned()); // 검사 파일 수
            System.out.println(result.count()); // 발견 건수
            System.out.println(result.completeness()); // 전체 검사 상태
            for (ScanResult.Entry entry : result.entries()) {
                System.out.println(entry.completeness()); // 파일별 상태
            }
        }
    }
}
```

```bash
# 컴파일
javac -encoding UTF-8 -cp java-privacy-kit-0.1.0.jar ScanExample.java
# Linux/macOS 실행
java -cp 'java-privacy-kit-0.1.0.jar:.' ScanExample
```

```powershell
# Windows 실행
java -cp 'java-privacy-kit-0.1.0.jar;.' ScanExample
```

| 작업 | 선택 |
|---|---|
| 원본 변경 없이 발견 위치 확인 | `scan` / `FileScanner.scan` |
| 텍스트 파일 보호 결과 생성 | `mask -f ... -o ...` |
| JSON 등 구조 고려 보호 | `StructuredInput.protect` |
| 기존 출력 파일 덮어쓰기 | `scan` 보고서는 불가. 보호 출력 명령은 해당 명령의 `--force` 지원 여부 확인 |

파일명 자체도 민감정보일 수 있으므로 검사 보고서의 접근 권한을 제한합니다. 바이너리·압축 파일의 검사 실패를 발견 건수 0으로 해석하지 않습니다. 파일별 상태가 `COMPLETE`가 아니면 아래 사유 코드를 확인합니다.

CLI `scan -o <새 보고서 경로>`의 보고서는 UTF-8로 기록되며 기존 파일을 덮어쓰지 않습니다. `--charset`은 검사 대상의 문자셋 선택에 사용합니다. `--checkpoint`는 별도의 검사 재개 기록이며 보고서나 검사 원본과 구분합니다. 압축·바이너리 여부는 문자셋 해석보다 먼저 확인되므로 임의의 문자셋 지정으로 압축 파일을 일반 텍스트로 처리하지 않습니다.

| 사유 코드 | 상태 | 의미 |
|---|---|---|
| `ARCHIVE_STRUCTURE_INVALID` | PARTIAL | 손상된 압축 파일(ZIP 중앙 디렉터리와 항목의 CRC·크기 불일치, GZIP 뒤에 남은 바이트 등) |
| `ARCHIVE_DEPTH_LIMIT`, `ARCHIVE_RATIO_LIMIT`, `ARCHIVE_ENTRY_REJECTED` | PARTIAL | 중첩 깊이·압축률 한도 초과 또는 안전하지 않은 항목 이름 |
| `FILE_SIZE_LIMIT`, `TOTAL_SIZE_LIMIT`, `SCAN_ITEM_LIMIT`, `FINDING_LIMIT`, `PATH_MATCH_LIMIT` | PARTIAL | 파일·전체 크기, 검사 항목 수, 발견 수, 경로 선택 정규식 작업량 한도 초과 |
| `CANCELLED` | PARTIAL | 취소로 일부만 검사 |
| `MALFORMED_OR_UNSUPPORTED_INPUT` | UNSUPPORTED | 구조가 맞지 않는 클래스 파일 등 손상되었거나 지원하지 않는 입력 |
| `NON_REGULAR_FILE` | SKIPPED | FIFO 등 일반 파일이 아닌 입력은 열지 않고 건너뜀 |
| `SYMBOLIC_LINK`, `PATH_LIMIT` | SKIPPED | 심볼릭 링크 또는 경로 한도로 건너뜀 |
| `FILE_IO`, `SCAN_IO` | FAILED | 파일을 읽지 못함 |

**실행 결과:** 합성 휴대전화 한 줄을 담은 input.txt에서는 검사 1개, 발견 1건, 전체 및 파일 상태 `COMPLETE`입니다.

<br>

## 파일과 디렉터리 보호

`scan`은 발견 위치와 보고서를 얻는 검사 작업입니다. `protect`는 정책을 실행해 별도의 결과를 생성합니다. 원본 보존이 필요한 경우 일반 디렉터리 안의 파일을 대상으로 하고, 심볼릭 링크·junction을 거치는 입력 또는 출력 경로는 사용하지 않습니다.

```mermaid
flowchart TD
    A[입력 디렉터리] --> B[파일 선택 및 형식 판단]
    B --> C[별도 출력 경로 검증]
    C --> D[개별 파일 보호]
    D --> E[파일별 상태 및 결과]
    E --> F{전체 완료 여부}
    F -->|완료| G[보호 결과 확인]
    F -->|부분 또는 실패| H[미처리 및 실패 파일 확인]
```

```bash
# 입력 디렉터리 생성: 합성 데이터만 사용
mkdir -p demo-logs/sub
# 테스트 로그 준비
printf '%s\n' 'phone=010-0000-1234' > demo-logs/sub/a.log
# 대상과 예상 결과 확인: 파일을 생성하지 않음
java -jar java-privacy-kit-0.1.0.jar protect -f demo-logs -o demo-protected -r --include 'regex:.*[.]log' -n -j
# 실제 처리: 입력과 다른 새 디렉터리로 저장
java -jar java-privacy-kit-0.1.0.jar protect -f demo-logs -o demo-protected -r --include 'regex:.*[.]log' -j
```

```powershell
# Windows PowerShell: 합성 입력 준비
New-Item -ItemType Directory -Path demo-logs\sub -Force
# UTF-8, BOM 없는 테스트 로그
[IO.File]::WriteAllText("$PWD\demo-logs\sub\a.log", 'phone=010-0000-1234', [Text.UTF8Encoding]::new($false))
# 재귀 보호: 새 출력 경로 지정
java -jar java-privacy-kit-0.1.0.jar protect -f demo-logs -o demo-protected -r --include 'regex:.*[.]log' -j
```

`*.log`는 경로 구분자를 넘지 않는 Glob입니다. 하위 경로까지 포함할 때는 위의 `regex:.*[.]log`처럼 명시합니다. `--exclude`는 포함보다 우선합니다. 기존 결과를 의도적으로 교체할 때만 `--force`를 사용합니다. 출력 위치를 원본이나 입력 디렉터리 내부로 지정하지 않습니다. 운영 홈, 설정 파일, JAR, 암호화/HMAC 키·인증·복구 자료와 출력 디렉터리를 분리합니다. `--force`를 사용해도 이 자료는 출력 대상이 아닙니다. 출력 경로와 그 상위·하위 디렉터리에 심볼릭 링크 또는 junction이 없는 별도 디렉터리를 사용합니다. 원본과 출력이 같은 실제 파일을 가리키는 경로를 사용하지 않습니다.

`-n`(dry-run, API `dryRun(true)`)은 파일을 만들지 않지만 실제 실행과 같은 결과가 나오도록 출력 위치에 쓸 수 있는지(디렉터리 존재, 쓰기·탐색 권한, 읽기 전용 마운트)를 미리 확인합니다. 실제 실행이 실패할 위치이면 dry-run도 실패로 알립니다.

| 옵션 | 용도 | 기본값 |
|---|---|---|
| `-r` | 하위 디렉터리 포함 | OFF |
| `--include` / `--exclude` | 상대 경로 필터 | 제한 없음 |
| `-o` | 별도 출력 디렉터리 | 디렉터리 보호 시 필수 |
| `-n` | 예상 결과 계산, 쓰기 금지 | OFF |
| `-e` | 파일별 유형·규칙 ID·액션·판단 근거 표시 | OFF |
| `--force` | 기존 출력 교체 허용 | OFF |
| `--charset` | 입력·출력 문자셋 | UTF-8 |
| `--input-format` | 명시 입력 형식 | AUTO (배치 경로) |

Java API의 `FileProtection.Options`는 입력/출력 문자셋, 파일당 크기 제한, 오류 시 계속 여부, 진행 알림 및 파일 사이의 취소 조건을 추가로 제어합니다. `protectedPaths(Path...)`에는 호출자가 사용하는 설정 파일·키 파일·인증 자료·관리 홈을 지정합니다. 지정한 파일 및 실제 별칭과 지정한 디렉터리 내부는 출력 금지 대상입니다. 호출할 때마다 기존 추가 보호 목록을 대체하므로 전체 목록을 한 번에 전달합니다. 입력 파일·트리는 별도 지정하지 않아도 보호됩니다. 설정에서 실제 읽은 YAML·추가 YAML·키 파일은 인스턴스에 연결된 내부 보호 경로로 전달됩니다. 호출자가 별도로 읽은 자료 등 제품이 알 수 없는 경로는 `protectedPaths`에 추가합니다. 출력은 업무 자료 및 운영 홈과 물리적으로 분리합니다.

```java
FileProtection.Options options = FileProtection.Options.defaults()
        .protectedPaths(configPath, keyPath, managementHome)
        .overwrite(false);
// configPath, keyPath, managementHome은 호출자가 사용하는 실제 Path 객체
// 원본, 운영 자료 및 키와 다른 결과 경로로 FileProtection.protect(...)를 호출
```

위 호출은 새 옵션 객체를 반환하며 원래 옵션을 바꾸지 않습니다. 안전한 경로 옵션을 직접 지정하는 것만으로 모든 파일시스템 경합이 검증됐음을 의미하지 않습니다. [FileProtectionExample.java](../examples/FileProtectionExample.java)를 사용하면 독립 실행으로 기본 옵션과 보호 결과를 확인할 수 있습니다.

구조화 파일은 2 MiB까지 한 번에 처리합니다. 더 큰 파일에서 AUTO를 선택하면 앞부분으로 형식을 판별합니다. CSV/TSV는 머리글 열 역할을 유지한 레코드 단위로 보호하고(`RECORD_STREAMED` 경고), 레코드로 나눌 수 없는 JSON·XML·YAML·Properties는 출력 없이 `STRUCTURED_LIMIT`로 실패합니다. 일반 로그는 TEXT 스트림으로 보호합니다. API 파일당 기본 상한은 1 GiB이며 일반 단일 파일 CLI 읽기 경로는 64 MiB입니다. 탐색 깊이 한도에 도달하면 `DEPTH_LIMIT`와 부분 처리 상태가 표시됩니다. 설명은 파일당 최대 64건, 작업당 최대 2,048건으로 제한하며 전체 발견 건수는 별도로 표시합니다. 크기 제한·취소·실패·차단을 포함한 파일별 결과와 `completeness`를 확인합니다. 파일명과 출력 경로 자체도 민감할 수 있습니다.

<br>

## 구조화 입력의 선택

| 입력 형식 | 명시 옵션 | 주의점 |
|---|---|---|
| 일반 문자열·로그 | `TEXT` | 전체 문자열 탐지 |
| JSON / XML | `JSON` / `XML` | 입력·출력 구조 검증, XML 외부 엔티티 차단, escape·문자 참조 값을 논리값으로 보호([인코딩된 값의 보호](#인코딩된-값의-보호)) |
| CSV / TSV | `CSV` / `TSV` | 필드와 행 구조 확인 |
| Properties / YAML | `PROPERTIES` / `YAML` | 공백 포함 Properties 값과 여러 줄 YAML 값은 명시 형식 권장. 업무 데이터 YAML과 설정 YAML 구별 |
| 자동 | `AUTO` | 모호한 입력은 형식을 직접 지정 |

```bash
# JSON으로 해석해 보호 결과 저장 (input.json은 합성 JSON 파일)
java -jar java-privacy-kit-0.1.0.jar protect -f input.json --input-format JSON -o protected.json
# 검사 보고서는 원본과 다른 파일로 생성
java -jar java-privacy-kit-0.1.0.jar scan -f input.txt -o report.json --report-format json
```

`scan`은 `json`, `text`, `csv`, `html` 보고서 형식을 사용합니다. `--include`/`--exclude`는 CLI에서 Glob을 사용하며 `regex:` 접두어로 정규식을 명시할 수 있습니다.

`--checkpoint`(API `ScanOptions.checkpoint(path)`)는 증분·재개 기록 파일입니다. 검사 입력 파일이나 입력 디렉터리 안의 경로, JPK 체크포인트가 아닌 기존 파일은 지정할 수 없습니다(`INVALID_ARGUMENT`). 체크포인트와 기준선(`--baseline`)에는 제품·카탈로그 버전, 정책 revision과 함께 유효 탐지 설정(사용자 패턴·강제 규칙·사전·레이아웃 등)의 지문이 기록됩니다. 설정이 바뀌면 이전 체크포인트 기록을 재사용하지 않고 처음부터 검사합니다. 기준선은 불일치로 알리므로 새로 생성합니다.

검사를 취소하면 그때까지 검사를 마치고 탐지 결과가 없었던 파일의 기록을 저장합니다. 다시 실행하면 미완료 파일, 개인정보가 발견된 파일, 내용이 변경된 파일을 재검사합니다. 기록 저장에 실패하면 `IO_FAILED`가 표시되므로 저장 위치와 쓰기 권한을 확인하세요.

API의 `pathPatterns`는 정규식입니다. 스트림과 구조 검사에는 한도가 있으며 부분/실패 결과를 정상으로 해석하지 않습니다.

자연어가 없는 숫자·영문·기호 전문에도 동일한 형식 기반 탐지와 검증을 적용합니다. 명시 레이아웃이 있는 경우에는 문자/바이트 단위를 확인하고, 필드키 없는 나열에서 형식만으로 의미가 모호한 값은 업무 규칙을 이용하세요.

**구조 유효성과 개인정보 보호는 서로 다른 검증입니다.** 공통 탐지 엔진은 제한된 JSON escape, XML 문자 참조, Properties 연속 행, UTF-8 URL 퍼센트 인코딩을 원본 좌표에 대응시켜 보호합니다. 따라서 일반 Java API와 구조화 입력 경로도 같은 엔진을 사용합니다. `StructuredInput`은 추가로 입력과 출력의 구조를 검증합니다. 사용자 정의 XML 엔티티와 무제한 재귀 디코딩은 지원하지 않습니다. URL 질의 문자열의 대체값에서 `+`, `=`, `#`은 각각 `%2B`, `%3D`, `%23`으로 인코딩해 값의 경계를 보존합니다. 예를 들어 `GET /p?email=qa.sample@example.invalid&x=1`에서 이메일을 `A&B`로 치환하면 `email=A%26B&x=1`로 보존합니다. 같은 요청에 ` HTTP/1.1`이 붙어 있어 질의 항목 경계 검증에서 충돌이 감지되면 안전 표식 `[JPK:PROTECTION_INCOMPLETE]`와 `PARTIAL`을 반환합니다. 로그 안의 이스케이프 JSON 객체와 JSON 문자열로 중첩된 객체(Unicode escape 및 이스케이프 공백 포함)는 최대 3개 이스케이프 깊이의 제한된 구조 검사로 원본 값 범위를 대응시킵니다. 지원 깊이를 초과하거나 인식된 조각의 구조가 잘못되면 검사 불완전으로 처리합니다.

| 확인 항목 | 사용 시 주의 |
|---|---|
| 원본 좌표와 변경 건수 | 원본의 UTF-16 반개구간과 `items()`/`changedCount()`를 이용합니다. 혼합 인코딩·여러 값의 구체적인 위치 및 결과는 실제 데이터 형식으로 검증합니다. |
| `encodedValues()` | 디코딩 근거가 있는 변경 구간의 부가 통계. 전체 변경 건수나 탐지 건수의 대체값이 아닙니다. |
| 인용 CSV/TSV | 명시 형식의 쉼표·탭 구분, LF/CRLF/CR, 인용 셀의 여러 줄·이중 따옴표 및 인코딩 헤더를 원본 셀 경계로 처리합니다. 민감 헤더가 있는 행의 열 수 또는 인용 경계가 잘못되면 정상 완료로 반환하지 않습니다. |
| 혼합 인코딩 | escape된 JSON 키와 `%22`/`&quot;`가 함께 있는 문자열 값은 실제 원문 인용 경계를 기준으로 보호합니다. |
| Properties | 명시 `PROPERTIES`에서는 공백 포함 논리 값, `\` 연속 행과 escape된 키를 처리합니다. 점으로 구분된 키는 전체 키 및 마지막 경로 요소를 확인합니다. |
| YAML literal block | `\|`, `\|-`, `\|+`의 들여쓰기와 행 경계를 유지하며 보호합니다. `AUTO`도 literal block 본문을 포함한 YAML을 `YAML`로 인식합니다. folded block(`>`)·들여쓰기 표시(`\|2`) 등 지원하지 않는 YAML 문법은 명시 `YAML`에서 거부하고, `AUTO`에서는 `TEXT`로 처리합니다(`structurePreserved()`=false). 이때도 `password: \|` 뒤 들여쓴 본문 같은 자격증명 block 값은 보호합니다. |

CSV/TSV의 첫 비어 있지 않은 행에는 열 이름을 넣습니다. 예를 들어 CSV `password,status`의 다음 행에 `none,OK`가 있으면 `none`은 실제 비밀번호 문자열로 취급하여 `[REDACTED],OK`로 보호합니다. 인용된 `"false"`와 XML/Properties의 실제 문자열도 동일합니다. JSON의 `null`·불리언 스칼라와 완전한 `${ENV_PASSWORD}` 자리표시자는 실제 비밀 문자열과 구별합니다. 인코딩된 헤더(`pass%77ord`)는 동일한 셀 범위에서 해석하며 헤더 자체를 변경하지 않습니다.

열 수가 다른 행 또는 닫히지 않은 인용 셀을 받으면 원본 파일을 보존하고 올바른 구분자·열 구조로 수정한 뒤 다시 실행합니다. 명시 구조화 API는 불완전 보호를 `PROCESSING_FAILED` 또는 잘못된 구조를 `INVALID_ARGUMENT`로 반환할 수 있습니다. AUTO가 모호한 형식을 TEXT로 처리하면 `structurePreserved()`가 false이며, 인식한 민감 헤더 이후의 불완전 행은 `PARTIAL`과 안전 대체값이 될 수 있습니다. `COMPLETE` 및 구조 보존 여부를 각각 확인합니다.

`structurePreserved()`는 구조 검증 결과이며 모든 값의 의미, 미등록 개인정보, URL 구성 요소까지 검증했다는 뜻이 아닙니다. 알려진 비밀정보 부모 키 아래의 JSON 객체·배열은 내부 스칼라 값을 원본 좌표로 탐지합니다. XML은 민감 부모 요소의 하위 텍스트와 CDATA를, 명시 `YAML` 형식은 지원 문법 내의 민감 부모 키 아래 문자열·목록 값을 검사합니다. 구조 구분자와 정상 외부 필드를 보존합니다. JSON의 인용되지 않은 숫자 값처럼 정책 적용 후 구조를 유지할 수 없는 입력은 구조화 API에서 명시 실패할 수 있습니다. 일반 API에서 PARTIAL 결과를 정상 데이터로 전송하지 않습니다. 모든 사용자 정의 키·인코딩·복합 자료형이 지원되는 것은 아니므로 실제 입력으로 확인합니다. 불완전한 입력의 출력은 사용하지 마세요.

<br>

### 인코딩된 값의 보호

URL 퍼센트 인코딩, XML 문자 참조, JSON escape, 명시 payload의 Base64처럼 표기가 바뀐 값은 디코딩한 **논리값**에 보호 정책을 적용한 뒤 **같은 표기로 다시 씁니다**. 바뀌지 않은 부분은 원래 표기를 그대로 둡니다.

| 입력(합성 값) | 기본 정책 결과 |
|---|---|
| `redirect q=user%40example.com%2C010-1234-5678 done` | `redirect q=u***%40example.com%2C010-****-5678 done` |
| `<v>user&#64;example.com 010&#45;1234&#45;5678</v>` (XML) | `<v>u***&#64;example.com 010&#45;****&#45;5678</v>` |
| `log={\"card\":\"4111 1111 1111 1111\"}` | `log={\"card\":\"41** **** **** **11\"}` |
| `payload=` + Base64(`{"email":"user@example.com"}`) | `payload=` + Base64(`{"email":"u***@example.com"}`) |

- 같은 인코딩 값 안의 여러 값은 한 번에 합성해 다시 인코딩합니다. 정상 필드와 외부 구조는 바뀌지 않습니다.
- 암호화·HMAC도 논리값 기준입니다. `email=user%40example.com`의 암호문을 `decrypt`하면 `user@example.com`이고, 같은 이메일은 표기와 무관하게 같은 HMAC 값을 갖습니다.
- Base64는 `payload`·`base64Payload`·`encodedPayload` 필드의 정규 Base64 UTF-8 텍스트(최대 4,096자)만 엽니다. 값은 첫 공백에서 끝납니다. 일반 토큰은 해석하지 않습니다.
- 처리 단계 한도와 안전 대체 조건은 [아키텍처의 복합 인코딩 보호](../reference/architecture.md#복합-인코딩-보호)를 참고하세요. 손상된 이스케이프 JSON 조각(중복 키 등)은 `PARTIAL`(`INPUT_STRUCTURE_INCOMPLETE`)입니다.

<br>

### 공백·인코딩이 섞인 값의 실습

`AUTO`는 입력 내용만으로 형식을 판단합니다. 한 줄짜리 `password=abc def`나 `password=abc status=OK`처럼 로그와 Properties의 구별이 어려운 입력은 `TEXT`로 처리할 수 있습니다. 실제 Properties 문서라면 파일 확장자와 무관하게 **`PROPERTIES`를 명시**해야 합니다. 일반 로그는 `TEXT`로 지정해 독립 업무 필드까지 하나의 값으로 가리지 않도록 합니다. 비정형 로그의 가변 길이·앵커·구분자 보호는 [규칙 가이드](07-rules.md#비정형-로그--위치와-길이가-바뀌는-값을-보호하기)를 참고하세요.

합성 파일 `credentials.properties`:

```properties
password=sample demo secret
status=OK
```

```bash
# 기존 초기화된 CLI 운영 홈에서, 원본과 다른 결과 파일 사용
java -jar java-privacy-kit-0.1.0.jar protect -f credentials.properties --input-format PROPERTIES -o protected.properties -j
```

기본 비밀정보 정책의 예상 보호 결과:

```properties
password=[REDACTED]
status=OK
```

[StructuredValueExample.java](../examples/StructuredValueExample.java)는 JSON 혼합 escape, Properties 공백 포함 값, YAML literal block 및 정상 로그를 실제 보호한 뒤 검사 상태와 정상 필드 보존을 확인합니다. [공통 예제 실행 방법](../examples/README.md#컴파일-및-실행)을 따릅니다. 정책을 변경했다면 실제 보호 형식과 원문 노출 허용 범위에 맞게 검증합니다.

[스트림 예제](../examples/StreamExample.java) · [객체 예제](../examples/ObjectExample.java)

<br>

<br>

### 민감 부모와 값의 실제 경계

```json
{"password":{"value":"demo-secret-only"},"status":"OK"}
```

```xml
<root><password><value>demo-secret-only</value></password><status>OK</status></root>
```

```yaml
password:
  - demo-secret-only
status: OK
```

업무 데이터에는 `StructuredInput.protect(kit, text, InputFormat.JSON, null)`처럼 실제 형식(`JSON`, `XML`, `YAML`, `PROPERTIES`)을 지정합니다. 예제 문자열은 합성 값입니다. 인식된 부모 키 아래의 지원되는 스칼라 값(예: `customerName` 아래 `first`, `last` 문자열)에도 해당 유형의 보호 정책을 적용하고 `status`를 보존하는지 결과와 검사 상태를 확인합니다. `AUTO`와 일반 `mask(String)`은 동일한 형식 인식 범위를 보장하지 않으며, 특히 YAML 중첩 데이터는 명시 형식을 권장합니다. YAML 문자열 보호 결과에 필요하면 인용부호가 추가됩니다. 지원하지 않는 YAML 문법은 구조화 경로에서 실패할 수 있습니다.

`[REDACTED]`와 같은 표식 자체는 반복 처리 대상이 아닐 수 있으나 표식 뒤에 실제 값이 이어지면 별개로 보호해야 합니다. 비정형 로그에서 공백을 포함하는 값은 인용하거나 종료 구분자 및 가변 길이 강제 규칙을 지정합니다. 예: `password="demo secret only" status=OK`. 비인용 `password=abc def status=OK`처럼 명확한 다음 필드 또는 구분자가 있는 인증 비밀 값은 해당 경계까지 보호합니다. 인용되지 않은 `password`, `clientSecret`, `dbPassword` 인증 비밀 필드의 `key=value`와 `key: value`는 다음 명시 필드, 지원 구분자 또는 행 끝까지 보호합니다. 선두가 `/`, `=`, `[`, `{`인 값도 보호 대상입니다. 괄호형 값은 같은 행의 다음 명시 필드 경계를 넘지 않습니다. 완전한 `${ENV_PASSWORD}` 같은 환경변수 자리표시자는 유지하되 실제 값이 붙으면 보호합니다. 예: `INFO password=demo secret only` → `INFO password=[REDACTED]`. `password=demo secret only status=OK` → `password=[REDACTED] status=OK`. 경계가 없는 일반 문장도 비밀값의 일부로 간주하는 보안 우선 동작입니다. 민감 JSON 조각의 괄호 종류가 서로 다르면 일반 로그에서도 검사 불완전으로 처리합니다. 값 자체에 구분자(`&`, `;`, `,`, `|`, 인용부호, 닫는 괄호 등)가 있거나 정상 자유 문장과 분리해야 하면 값을 인용하거나 명시 규칙을 사용합니다.

<br>

## 텍스트 스트림 보호

`StreamProtection.protect`는 텍스트 스트림을 구간 단위로 처리합니다. Reader/Writer 또는 바이트 스트림과 명시 문자셋을 사용하며, 호출자가 제공한 스트림은 닫지 않습니다. 구조화 데이터에는 `StructuredInput`을 사용합니다. 바이트 출력은 정상 종료 시 인코더의 종료 바이트까지 기록합니다(예: ISO-2022-JP). 출력할 수 없는 문자 또는 잘못된 surrogate는 실패로 처리합니다. 스트림은 호출자가 닫으며, 실패 전 기록된 출력 접두부가 있을 수 있으므로 성공 상태 확인 없이 전체 출력을 사용하지 않습니다.

사용자 정의 강제 규칙, 자동 탐지 패턴 또는 사전·레이아웃 등 레코드 설정이 있으면 전체 입력을 최대 1,048,576 UTF-16 코드 단위까지 함께 평가합니다. 해당 한도를 초과하거나 내장 탐지에서 안전한 줄 경계를 확정할 수 없으면 `PROCESSING_FAILED`를 반환합니다. 확인이 끝난 스트림 구간은 이미 출력됐을 수 있습니다. 파일 배치는 해당 파일의 임시 출력만 정리합니다. 큰 입력의 레코드 경계가 명확하다면 업무 단위로 나눠 호출합니다.

[TextStreamExample.java](../examples/TextStreamExample.java) · [API 참조](../reference/java-api-reference.md)

<br>

## 고정길이 전문 레이아웃

레이아웃은 고정길이 레코드의 특정 업무 필드를 지정할 때 사용합니다. 일반 로그와 문자열은 레이아웃 설정 없이도 자동 탐지할 수 있습니다.

[layout.yml 다운로드](../examples/layout.yml) — `DEMO` 헤더와 8자 보호 필드를 가진 12자 합성 레코드입니다.

```text
입력 : DEMOabcdefgh
결과 : DEMO********
길이 : 12 → 12
```

```mermaid
flowchart LR
    A[레코드 입력] --> B[헤더 · 길이 · 업무 코드 확인]
    B --> C[필드 범위 확인]
    C --> D[공통 탐지 · 보호]
    D --> E[길이 및 문자 경계 확인]
```

```bash
# 합성 전문 준비 (마지막에 개행을 추가하지 않음)
printf '%s' 'DEMOabcdefgh' > record.txt
# 운영 레이아웃 등록
java -jar java-privacy-kit-0.1.0.jar layout add -f layout.yml
# 지정 레이아웃으로 실제 보호 가능 여부 검사
java -jar java-privacy-kit-0.1.0.jar layout test DEMO_RECORD -f record.txt
# 실제 보호 결과 파일 저장
java -jar java-privacy-kit-0.1.0.jar protect -f record.txt -o safe-record.txt
```

Windows에서는 합성 전문을 다음과 같이 만듭니다.

```powershell
[IO.File]::WriteAllText("$PWD\record.txt", 'DEMOabcdefgh', [Text.UTF8Encoding]::new($false))
```

`CODE_POINT`는 Unicode 코드 포인트, `BYTE`는 지정 문자셋의 바이트입니다. YAML 필드 시작은 1부터, API Finding은 UTF-16 기준 0부터 끝 제외 범위입니다. `layout test ID`는 해당 레이아웃 문자셋으로 파일을 해석하므로 `--charset`과 함께 지정하지 않습니다. 레이아웃이 복수 일치하거나 길이·인코딩·필드 경계가 맞지 않으면 오류를 처리하세요. `BLOCK`이나 구조를 보존할 수 없는 보호 결과는 정상 전문으로 전송하지 않습니다.

[실행 예제](../examples/BusinessSettingsExample.java) · [설정 참조](../reference/configuration.md)

<br>

<br>

### SQL 구문과 실제 값 구분

인식된 SQL 로그에서 `UPDATE users SET password = $1 WHERE id = 3`, `?`, `:password`, `@password`, `#{password}`, `${ENV_PASSWORD}`, 비인용 `NULL` 및 `password IS NULL`은 구문 또는 바인딩 자리표시자로 보존합니다. 지원되는 `COALESCE`, `CAST` 등의 함수에서는 바인딩·컬럼·타입 선언과 실제 인용 값을 구분합니다. `-- password is required` 같은 주석 설명은 유지하되 `-- password='demoSecret'` 같은 실제 값은 보호합니다. 실제 인용 리터럴 `password = 'NULL'` 및 `password = '?'`도 보호 정책을 적용합니다. 일반 로그 `password=NULL` 또는 `password=$1`은 SQL 문맥이 아니므로 보호합니다. 이 기능은 제한된 SQL 로그 분석이며 SQL은 명시 `InputFormat`이 아닙니다. 명시 절과 쉼표 뒤 할당으로 이어지는 지원 다중행 SQL, CASE 결과값과 조건식, PostgreSQL `$n::type` 및 지원 타입 길이 선언을 구분합니다. 별도 로그 이벤트는 동일 SQL 값으로 흡수하지 않습니다. 모든 방언·다중행 구문·복합 함수식 또는 보호된 결과의 실행 가능성을 보장하지 않습니다. 실제 실행 SQL을 보호 결과로 대체하지 마세요.

행 끝 `--` 주석, 주석 전용 행 및 빈 줄 뒤에 명시적으로 이어지는 SQL 조건·할당은 같은 SQL 구역으로 분석합니다. `password IS DISTINCT FROM 'demoSecret'` 및 `'demoSecret' IS NOT DISTINCT FROM password`와 같은 복합 비교에서는 연산자를 유지하고 실제 인용값만 보호합니다. `IS NULL`, `IS NOT NULL`, 바인딩은 그대로 유지합니다. PostgreSQL의 `$$demoSecret$$` 및 `$tag$demoSecret$tag$` 인용값은 내용만 보호하고 달러 구분자는 유지합니다. CASE 조건 및 지원 표현식에서도 같은 값 모델을 적용합니다. 닫는 구분자가 없는 인용값은 안전 실패로 처리하며 `$1` 및 `${pw}` 바인딩과 구분합니다.

명시 컬럼과 `VALUES` 튜플이 있는 INSERT도 지원되는 값 경계에서 컬럼 순서와 리터럴을 연결합니다. 예를 들어 `INSERT INTO qa (status,password) VALUES ('READY','Qa!Only123')`는 상태값을 유지하고 비밀번호를 `[REDACTED]`로 보호합니다. 다중 튜플, 지원 인용 식별자, CASE 결과, CAST 및 COALESCE의 일부 형태를 분석합니다. 바인딩과 비인용 NULL은 실제 값이 아닙니다. 컬럼 목록이 없으면 DB 스키마를 추론하지 않으며 모든 함수·방언·식의 계산 결과를 해석하지 않습니다.

`WITH q AS (SELECT id FROM jobs) UPDATE users SET password=(SELECT NULL FROM q)`와 같이 지원되는 CTE 뒤의 주 DML에서는 비값 서브쿼리를 보존합니다. `SELECT 'Qz!demo123' FROM q`가 비밀번호 할당값인 경우 해당 인용 리터럴 내부를 보호합니다. CTE 및 SQL이 아닌 일반 로그의 구분은 제한된 구조 근거를 사용합니다.


### JSON 숫자값의 타입 보존

기본 마스킹이 숫자 구문을 깨뜨리는 경우 명시 구조화 API는 안전 오류를 반환합니다. 개인신용 숫자 필드에 `ProtectionAction.REPLACE`와 `REPLACE:0`을 명시한 경우에는 정수·부호·소수·지수 표기 입력을 숫자형 0으로 대체할 수 있습니다. 이번 호출에서 실제로 변경된 단일 필드의 동일 유형·규칙·좌표만 재검사에서 대체값으로 인식합니다. 겹치는 후보, 원래 값이 0인 경우, 일반 텍스트 및 인증정보에는 이 예외를 적용하지 않습니다. 재검사 자체는 유지합니다. 별도로 실행한 `verify`는 이전 편집 출처를 알 수 없습니다.

```java
// import: io.javaprivacykit.PrivacyKit, io.javaprivacykit.classification.PrivacyType,
// io.javaprivacykit.policy.Policy, io.javaprivacykit.policy.ProtectionAction,
// io.javaprivacykit.io.StructuredInput, io.javaprivacykit.protection.InputFormat
Policy policy = Policy.builder()
    .action(PrivacyType.CREDIT_SCORE, ProtectionAction.REPLACE)
    .format(PrivacyType.CREDIT_SCORE, "REPLACE:0").build();
try (PrivacyKit kit = PrivacyKit.builder().policy(policy).build()) {
    StructuredInput.Result result = StructuredInput.protect(kit,
        "{\"creditScore\":785}", InputFormat.JSON, null);
    System.out.println(result.protection().text()); // {"creditScore":0}
}
```

업무에서 숫자 0의 의미와 후속 처리를 확인한 경우에만 이 정책을 명시하세요.

<br>

[이전: 정책 및 프리셋](08-policy.md) · [다음: 자동 로그 개인정보 보호](10-agent.md)
