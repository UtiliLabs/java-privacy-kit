package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.*;

/** 연속 PEM 블록의 구조를 분석해 개인키·인증서 묶음과 공개 단독 인증서를 구분한다. */
public final class PemEvidence implements Detector {
    private final PemFacts syntax=new PemFacts();
    public void collect(SourceText source,LexicalIndex index,CandidateSink sink,WorkLimit work){
        List<PemFacts.Block> blocks=syntax.scan(source,work);String s=source.view();
        for(int a=0;a<blocks.size();){
            int b=a+1;boolean key=blocks.get(a).privateKey(),cert=blocks.get(a).certificate();
            while(b<blocks.size()&&PemFacts.whitespace(s,blocks.get(b-1).end,blocks.get(b).start,work)){
                key|=blocks.get(b).privateKey();cert|=blocks.get(b).certificate();b++;
            }
            if(key&&cert)add(source,sink,blocks.get(a).start,blocks.get(b-1).end,PrivacyType.CERTIFICATE);
            else for(int i=a;i<b;i++){PemFacts.Block x=blocks.get(i);if(x.privateKey())add(source,sink,x.start,x.end,x.label.equals("OPENSSH PRIVATE KEY")?PrivacyType.SSH_PRIVATE_KEY:PrivacyType.PEM_PRIVATE_KEY);else if(x.certificate())add(source,sink,x.start,x.end,PrivacyType.PUBLIC_CERTIFICATE);}
            a=b;
        }
    }
    private static void add(SourceText s,CandidateSink sink,int start,int end,PrivacyType type){sink.add(new Candidate(s.start(start),s.end(end),type,type.id()+(type.equals(PrivacyType.CERTIFICATE)?".bundle":".pem"),Candidate.Origin.STRUCTURE,99,0,ValidatorResult.PASSED,null,null));}
}
