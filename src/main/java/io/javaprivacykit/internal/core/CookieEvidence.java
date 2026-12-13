package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;

/** Cookie 헤더 전체의 보호 후보를 제공한다. */
public final class CookieEvidence implements Detector {
    private final CookieFacts syntax=new CookieFacts();
    public void collect(SourceText input,LexicalIndex index,CandidateSink sink,WorkLimit work){
        for(CookieFacts.Header h:syntax.scan(input,work))sink.add(new Candidate(input.start(h.start),input.end(h.end),PrivacyType.COOKIE,"COOKIE.field",Candidate.Origin.STRUCTURE,99,0,ValidatorResult.NOT_APPLICABLE,null,null));
    }
}
