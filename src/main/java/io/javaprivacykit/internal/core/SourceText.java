package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.NormalizedText;
import io.javaprivacykit.internal.text.WorkLimit;

/** 엔진 요청 원문: 정규화 뷰(NormalizedText)에 입력 형식과 요청 단위 구조 분석 캐시(SQL 영역·구조 값·Base64 페이로드)를 더한다. */
public final class SourceText extends NormalizedText {
    private final io.javaprivacykit.protection.InputFormat format;
    private ListHolder sql;
    private io.javaprivacykit.protection.InputFormat resolvedFormat;
    private java.util.List<StructuredFields.Value> structuredValues;
    private java.util.List<Base64Payloads.Value> payloads;
    java.util.List<Base64Payloads.Value> payloads(WorkLimit work){if(payloads==null)payloads=Base64Payloads.read(this,work);return payloads;}
    io.javaprivacykit.protection.InputFormat resolvedFormat(){
        if(resolvedFormat==null)resolvedFormat=StructuredFields.identify(this);
        return resolvedFormat;
    }
    java.util.List<StructuredFields.Value> structuredValues(WorkLimit work){
        if(structuredValues==null)structuredValues=java.util.Collections.unmodifiableList(StructuredFields.parse(this,work));
        return structuredValues;
    }
    private static final class ListHolder { final java.util.List<SqlRegions.Region> regions; ListHolder(java.util.List<SqlRegions.Region> regions){this.regions=regions;} }
    java.util.List<SqlRegions.Region> sqlRegions(WorkLimit work){if(sql==null)sql=new ListHolder(SqlRegions.scan(view(),work));return sql.regions;}
    public SourceText(CharSequence value, int maxChars, WorkLimit limit) {
        this(value, maxChars, limit, io.javaprivacykit.protection.InputFormat.AUTO);
    }
    public SourceText(CharSequence value, int maxChars, WorkLimit limit, io.javaprivacykit.protection.InputFormat format) {
        super(value, maxChars, limit);
        this.format = java.util.Objects.requireNonNull(format);
    }
    public io.javaprivacykit.protection.InputFormat format() { return format; }
    public String toString() { return "SourceText[length=" + original().length() + "]"; }
}
