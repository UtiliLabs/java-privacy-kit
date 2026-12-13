package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.RuleMetadata;
import io.javaprivacykit.internal.text.PhoneFacts;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;

/** 연속 숫자의 포화 경로 수 DAG. 유일하고 완전한 유형 분할만 후보로 낸다. A saturated path-count DAG. */
final class NumericPartitions {
    private static final PrivacyType[] IDENTITIES={PrivacyType.RRN_KR,PrivacyType.FOREIGN_REG_KR,PrivacyType.BUSINESS_REG_KR,PrivacyType.CARD_PAN};
    private NumericPartitions(){}
    static void collect(SourceText source,LexicalIndex.Token token,CandidateSink sink,WorkLimit w){
        int n=token.end-token.start;if(n<=19)return;
        String s=source.view();w.spend(n);
        for(int i=token.start;i<token.end;i++)if(!SyntaxChars.digit(s.charAt(i)))return;
        // Saturate counts at two; there is no exponential enumeration of paths.
        byte[] paths=new byte[n+1];int[] next=new int[n];PrivacyType[] type=new PrivacyType[n];paths[n]=1;
        for(int i=n-1;i>=0;i--){
            w.spend(1);
            for(int len=10;len<=19&&i+len<=n;len++){
                w.spend(1);if(paths[i+len]==0)continue;
                String value=s.substring(token.start+i,token.start+i+len);
                for(PrivacyType t:IDENTITIES){
                    if(t.equals(PrivacyType.BUSINESS_REG_KR)?len!=10:t.equals(PrivacyType.CARD_PAN)?len<13:len!=13)continue;
                    w.spend(len);if(Validators.forType(t,value)!=ValidatorResult.PASSED)continue;
                    add(paths,next,type,i,i+len,t);
                }
                if(len==10||len==11){w.spend(len);PhoneFacts.Span phone=PhoneFacts.parse(value);if(phone!=null)add(paths,next,type,i,i+len,phone.type);}
            }
        }
        if(paths[0]!=1)return;
        for(int i=0;i<n;i=next[i]){
            w.spend(1);PrivacyType t=type[i];int a=token.start+i,b=token.start+next[i];
            sink.add(new Candidate(source.start(a),source.end(b),t,RuleMetadata.formatId(t.id()),Candidate.Origin.FORMAT,88,0,Validators.forType(t,s.substring(a,b)),null,null));
        }
    }
    private static void add(byte[] paths,int[] next,PrivacyType[] type,int i,int end,PrivacyType t){
        if(paths[i]==0){next[i]=end;type[i]=t;}
        paths[i]=(byte)Math.min(2,paths[i]+paths[end]);
    }
}
