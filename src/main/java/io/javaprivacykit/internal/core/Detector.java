package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;


/** 후보 제공자 확장 경계. 보호·정책 결정에 직접 의존하지 않는다. */
public interface Detector {
    void collect(SourceText input, LexicalIndex index, CandidateSink sink, WorkLimit limit);
}
