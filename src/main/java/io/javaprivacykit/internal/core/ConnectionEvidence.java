package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;

/** 연결 문자열의 구문 사실을 보호 후보로 변환한다. 키 순서와 인용 형식은 구문 모델이 담당한다. */
public final class ConnectionEvidence implements Detector {
    public void collect(SourceText input,LexicalIndex index,CandidateSink sink,WorkLimit work){
        for(ConnectionFacts.Run run:ConnectionFacts.scan(input.view(),work)){
            boolean secret=false,target=false;
            for(ConnectionFacts.Pair pair:run.pairs){
                work.spend(1);target|=ConnectionFacts.target(pair.key);
                secret|=pair.valueEnd>pair.valueStart&&(pair.key.equals("password")||pair.key.equals("pwd")||pair.key.equals("passwd"));
            }
            if(secret&&target)sink.add(new Candidate(input.start(run.start),input.end(run.end),PrivacyType.CONNECTION_STRING,"CONNECTION_STRING.pairs",Candidate.Origin.STRUCTURE,98,0,ValidatorResult.NOT_APPLICABLE,null,null));
        }
    }
}
