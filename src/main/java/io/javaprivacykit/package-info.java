/**
 * Java Privacy Kit 공개 API 패키지.
 *
 * <p>로그·문자열·파일에 포함된 개인정보·인증정보를 탐지하고 보호(마스킹·치환·가명처리 등)하는 기능의
 * 공개 진입점과 그곳에서 생성하는 결과 모델을 둔다. 결과 모델의 생성자는 패키지 내부에서만 호출한다.
 * 그 밖의 공개 타입은 역할별 패키지에, 재사용하는 내부 구현은 {@code internal} 하위에 둔다.</p>
 *
 * <p>패키지 의존은 한 방향 계층이며 직·간접 순환을 허용하지 않는다(시험으로 확인). 아래 계층은 위 계층을 참조하지 않는다.</p>
 * <ol>
 *   <li>기반: {@code exception}, {@code metadata}, {@code validation}, {@code internal.json}·{@code yaml}·{@code resource}·
 *       {@code i18n}·{@code store}</li>
 *   <li>유형 분류: {@code classification}</li>
 *   <li>텍스트·규칙 기초: {@code internal.text}(작업량 한도·정규화 뷰·안전 정규식·값 형태), {@code internal.rule}(마스킹 포맷·
 *       보호 표식·키·필수 보호 판정·내장 규칙/프리셋 정의)</li>
 *   <li>공개 설정 모델: {@code policy} → {@code detection}·{@code protection}·{@code spi}</li>
 *   <li>탐지·보호 엔진: {@code internal.core}</li>
 *   <li>설정 문서: {@code internal.config} → {@code config}</li>
 *   <li>공개 진입점(이 패키지): 설정을 가져와 적용한다({@code PrivacyKit.builder().config(cfg)}).</li>
 *   <li>상위 기능: {@code advisor}, {@code simulation}, {@code io}, {@code scan}, {@code integration},
 *       {@code internal.admin}·{@code display}·{@code agent}, 그리고 {@code cli}·{@code agent}</li>
 * </ol>
 *
 * <p>Java 8 이상에서 외부 런타임 의존성 없이 동작한다.</p>
 */
package io.javaprivacykit;
