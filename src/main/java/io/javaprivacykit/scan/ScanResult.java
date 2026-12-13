package io.javaprivacykit.scan;

import io.javaprivacykit.detection.Completeness;
import io.javaprivacykit.detection.Finding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** 파일 검사의 보호된 상대 경로·안전 진단·탐지 위치를 담는 결과. */
public final class ScanResult {

    /** 검사 가능한 자료와 의도적으로 검사하지 못한 자료를 구분하는 파일별 결과. */
    public static final class Entry {
        private final String path;
        private final Completeness completeness;
        private final String reason;
        private final List<Finding> findings;
        private final List<String> fingerprints;

        Entry(String path, Completeness completeness, String reason, List<Finding> findings) {
            this(path, completeness, reason, findings, Collections.<String>emptyList());
        }

        Entry(String path, Completeness completeness, String reason, List<Finding> findings, List<String> fingerprints) {
            this.path = path;
            this.completeness = completeness;
            this.reason = reason;
            this.findings = Collections.unmodifiableList(new ArrayList<Finding>(findings));
            this.fingerprints = Collections.unmodifiableList(new ArrayList<String>(fingerprints));
        }

        /**
         * 보호한 상대 경로. 아카이브 항목과 상수 풀 위치도 포함할 수 있다.
         *
         * @return 보호한 상대 경로. 아카이브 항목과 상수 풀 위치도 포함할 수 있다.
         */
        public String path() { return path; }

        /**
         * 해당 위치의 검사 상태를 돌려준다.
         *
         * @return 해당 위치의 검사 상태
         */
        public Completeness completeness() { return completeness; }

        /**
         * 안전한 사유 코드를 돌려준다.
         *
         * @return 안전한 사유 코드
         */
        public String reason() { return reason; }

        /**
         * 해당 항목의 문자 오프셋과 유형을 돌려준다.
         *
         * @return 해당 항목의 문자 오프셋과 유형
         */
        public List<Finding> findings() { return findings; }

        /**
         * 발견 순서의 HMAC 지문. 기준선 키를 제공하지 않았으면 비어 있다.
         *
         * @return 발견 순서의 HMAC 지문. 기준선 키를 제공하지 않았으면 비어 있다.
         */
        public List<String> fingerprints() { return fingerprints; }
    }

    private final Completeness completeness;
    private final List<Entry> entries;
    private final int scanned;
    private final int findings;
    private final long policyRevision;

    ScanResult(Completeness completeness, List<Entry> entries, int scanned, int findings, long policyRevision) {
        this.completeness = completeness;
        this.entries = Collections.unmodifiableList(new ArrayList<Entry>(entries));
        this.scanned = scanned;
        this.findings = findings;
        this.policyRevision = policyRevision;
    }

    /**
     * 전체 검사 상태를 돌려준다.
     *
     * @return 전체 검사 상태
     */
    public Completeness completeness() { return completeness; }

    /**
     * 파일별 안전 결과를 돌려준다.
     *
     * @return 파일별 안전 결과
     */
    public List<Entry> entries() { return entries; }

    /**
     * 엔진에 전달한 논리 입력 수를 돌려준다.
     *
     * @return 엔진에 전달한 논리 입력 수
     */
    public int scanned() { return scanned; }

    /**
     * 보고한 탐지 건수를 돌려준다.
     *
     * @return 보고한 탐지 건수
     */
    public int count() { return findings; }

    /**
     * 검사에 사용한 정책 revision을 돌려준다.
     *
     * @return 검사에 사용한 정책 revision
     */
    public long policyRevision() { return policyRevision; }
}
