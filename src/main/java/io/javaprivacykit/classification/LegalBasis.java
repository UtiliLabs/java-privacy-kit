package io.javaprivacykit.classification;

/**
 * 법령·근거 항목(KR-01, KR-13). 공식 출처 URL과 대조 상태·대조일을 함께 관리한다.
 * 법률 자문이나 준법 보증이 아니다.
 */
public final class LegalBasis {

    private final String id;
    private final String title;
    private final String article;
    private final String sourceUrl;
    private final String checkedDate;
    private final String effectiveDate;
    private final VerificationStatus status;

    LegalBasis(String id, String title, String article, String sourceUrl, String checkedDate, String effectiveDate,
               VerificationStatus status) {
        this.id = id;
        this.title = title;
        this.article = article;
        this.sourceUrl = sourceUrl;
        this.checkedDate = checkedDate;
        this.effectiveDate = effectiveDate;
        this.status = status;
    }

    /**
     * 근거 ID를 돌려준다.
     *
     * @return 근거 ID
     */
    public String id() {
        return id;
    }

    /**
     * 근거 이름을 돌려준다.
     *
     * @return 근거 이름
     */
    public String title() {
        return title;
    }

    /**
     * 조문·문서 구분을 돌려준다.
     *
     * @return 조문·문서 구분
     */
    public String article() {
        return article;
    }

    /**
     * 공식 출처 URL(없으면 "-")을 돌려준다.
     *
     * @return 공식 출처 URL(없으면 "-")
     */
    public String sourceUrl() {
        return sourceUrl;
    }

    /**
     * 공식 원문 대조일(대조 전이면 "-")을 돌려준다.
     *
     * @return 공식 원문 대조일(대조 전이면 "-")
     */
    public String checkedDate() {
        return checkedDate;
    }

    /**
     * 대조한 현행 법령·고시 판의 시행일(KR-01, M24). {@link #checkedDate()}는 공식 출처를 대조한 날짜이고 이 값은 그 판이 실제로
     * 시행된 날짜다.
     *
     * @return 시행일(yyyy-MM-dd). 공식 원문에서 확인하지 못했으면 빈 문자열(조회·Export에서 UNVERIFIED로 표시), 법정 근거가
     *         아니면 "-"
     */
    public String effectiveDate() {
        return effectiveDate;
    }

    /**
     * 시행일을 공식 원문에서 확인한 경우 true(빈 값이면 false, 법정 근거 아님 "-"도 false).
     *
     * @return 시행일을 공식 원문에서 확인한 경우 true(빈 값이면 false, 법정 근거 아님 "-"도 false)
     */
    public boolean effectiveDateVerified() {
        return effectiveDate.length() == 10;
    }

    /**
     * 대조 상태를 돌려준다.
     *
     * @return 대조 상태
     */
    public VerificationStatus status() {
        return status;
    }

    @Override
    public String toString() {
        return "LegalBasis[" + id + ", " + status + "]";
    }
}
