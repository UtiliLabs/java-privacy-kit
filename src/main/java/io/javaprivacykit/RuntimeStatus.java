package io.javaprivacykit;

import io.javaprivacykit.metadata.Version;
import io.javaprivacykit.policy.DetectionMode;

/** 독립 Java API 인스턴스의 불변 상태 조회 결과(API-01). 관리형 저장소나 Agent 상태가 아니다. */
public final class RuntimeStatus {
    private final boolean closed, automatic;
    private final DetectionMode mode;
    private final long revision;
    private final int types, patterns, rules, maxInputChars, budgetPerChar;
    RuntimeStatus(boolean closed,boolean automatic,DetectionMode mode,long revision,int types,int patterns,int rules,int maxInputChars,int budgetPerChar){
        this.closed=closed;this.automatic=automatic;this.mode=mode;this.revision=revision;
        this.types=types;this.patterns=patterns;this.rules=rules;this.maxInputChars=maxInputChars;this.budgetPerChar=budgetPerChar;
    }
    /**
     * 인스턴스의 종료 여부를 알려 준다.
     *
     * @return 인스턴스의 종료 여부
     */
    public boolean closed(){return closed;}
    /**
     * 인스턴스의 자동 탐지 설정.
     *
     * @return 인스턴스의 자동 탐지 설정
     */
    public boolean automaticDetection(){return automatic;}
    /**
     * 기본 탐지 모드를 돌려준다.
     *
     * @return 기본 탐지 모드
     */
    public DetectionMode mode(){return mode;}
    /**
     * 독립 정책 revision을 돌려준다.
     *
     * @return 독립 정책 revision
     */
    public long policyRevision(){return revision;}
    /**
     * 설정상 활성 유형 수를 돌려준다.
     *
     * @return 설정상 활성 유형 수
     */
    public int enabledTypeCount(){return types;}
    /**
     * 사용자 자동 패턴 수를 돌려준다.
     *
     * @return 사용자 자동 패턴 수
     */
    public int patternCount(){return patterns;}
    /**
     * 강제 규칙 수를 돌려준다.
     *
     * @return 강제 규칙 수
     */
    public int forcedRuleCount(){return rules;}
    /**
     * 입력 UTF-16 단위 상한을 돌려준다.
     *
     * @return 입력 UTF-16 단위 상한
     */
    public int maxInputChars(){return maxInputChars;}
    /**
     * 문자당 공통 작업량 예산 설정을 돌려준다.
     *
     * @return 문자당 공통 작업량 예산 설정
     */
    public int budgetPerChar(){return budgetPerChar;}
    /**
     * 제품/스키마/카탈로그 버전을 돌려준다.
     *
     * @return 제품/스키마/카탈로그 버전
     */
    public Version version(){return Version.current();}
    @Override public String toString(){return "RuntimeStatus[closed="+closed+", automatic="+automatic+", mode="+mode+", revision="+revision+", types="+types+", patterns="+patterns+", rules="+rules+"]";}
}
