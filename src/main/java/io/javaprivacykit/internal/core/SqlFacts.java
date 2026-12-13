package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import java.util.*;

/** SQL 문장 경계와 공통 값 사실을 연결하는 조립부. 실행 또는 바인딩 평가를 하지 않는다. */
public final class SqlFacts {
    public boolean sqlLike(SourceText input,WorkLimit work){return !input.sqlRegions(work).isEmpty();}
    List<SqlValueFacts.Value> values(SourceText input,WorkLimit work){
        if(StructuredFields.format(input)!=io.javaprivacykit.protection.InputFormat.TEXT)return Collections.emptyList();
        String s=input.view();List<SqlValueFacts.Value> values=new ArrayList<SqlValueFacts.Value>();
        for(SqlRegions.Region r:input.sqlRegions(work)){
            List<SqlValueFacts.Token> tokens=SqlValueFacts.lex(s,r.start,r.end,work);
            if(tokens==null)throw new IllegalArgumentException("SQL_TOKENIZATION_INCOMPLETE");
            if(!tokens.isEmpty()){SqlValueFacts.Token tail=tokens.get(tokens.size()-1);if(tail.b-tail.a==1&&s.charAt(tail.a)==';')tokens=tokens.subList(0,tokens.size()-1);}
            if(!tokens.isEmpty()){SqlValueFacts.collect(s,r.start,work,values,tokens);SqlValueFacts.predicates(s,tokens,r.start,work,values);SqlValueFacts.aliases(s,tokens,work,values);}
        }
        return Collections.unmodifiableList(values);
    }
}
