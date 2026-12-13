package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;

/** SQL 컬럼과 실제 리터럴의 관계만 후보로 변환한다. */
public final class SqlEvidence implements Detector {
    private final SqlFacts syntax;private final RoleDictionary roles;
    public SqlEvidence(SqlFacts syntax,RoleDictionary roles){this.syntax=syntax;this.roles=roles;}
    public void collect(SourceText input,LexicalIndex index,CandidateSink sink,WorkLimit work){
        for(SqlValueFacts.Value value:syntax.values(input,work)){
            String col=value.key;int dot=col.lastIndexOf('.');if(dot>=0)col=col.substring(dot+1);
            if(value.a>=value.b)continue;
            for(PrivacyType declared:roles.lookup(col)){
                // 가상 역할(name·address·phone·ip 열)은 값 형식으로 실제 유형을 정한다.
                work.spend(1);PrivacyType type=RoleDictionary.resolve(declared,input.original().substring(input.start(value.a),input.end(value.b)),work);if(type==null)continue;
                if(value.unresolved){if(MandatoryProtection.appliesTo(type))throw new IllegalArgumentException("SQL_VALUE_UNRESOLVED");continue;}
                sink.add(new Candidate(input.start(value.a),input.end(value.b),type,"SQL."+type.id(),Candidate.Origin.STRUCTURE,96,0,ValidatorResult.NOT_APPLICABLE,null,null));
            }
        }
    }
}
