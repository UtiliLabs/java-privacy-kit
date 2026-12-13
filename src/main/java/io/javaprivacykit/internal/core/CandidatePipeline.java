package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import java.util.*;

/** 요청 공통 파이프라인. 제공자 등록과 실행 순서는 인스턴스 생성 시 고정한다. */
public final class CandidatePipeline {
    private final List<Detector> sources;
    public CandidatePipeline(List<Detector> sources){this.sources=Collections.unmodifiableList(new ArrayList<Detector>(sources));}
    public List<Candidate> collect(SourceText text,LexicalIndex index,WorkLimit limit,int maxCandidates){
        CandidateSink sink=new CandidateSink(text,limit,maxCandidates);
        collectInto(text,index,sink,limit);
        return sink.snapshot();
    }
    boolean isEmpty(){return sources.isEmpty();}
    void collectInto(SourceText text,LexicalIndex index,CandidateSink sink,WorkLimit limit){
        for(Detector source:sources)source.collect(text,index,sink,limit);
    }
}
