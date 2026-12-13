package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** 지원 YAML 문법의 스칼라 좌표와 키 경로를 불변 사실로 제공한다. 정책 판정은 포함하지 않는다. */
final class YamlStructure {
    static final class Scalar {
        final List<String> keys;
        final int start,end;
        final boolean string,plainString;
        Scalar(List<String> keys,int start,int end,boolean string,boolean plainString){
            this.keys=Collections.unmodifiableList(new ArrayList<String>(keys));
            this.start=start;this.end=end;this.string=string;this.plainString=plainString;
        }
    }
    final List<Scalar> scalars;
    final boolean complete;
    private YamlStructure(List<Scalar> scalars,boolean complete){
        this.scalars=Collections.unmodifiableList(scalars);this.complete=complete;
    }
    static YamlStructure read(String s,WorkLimit budget){
        List<Scalar> facts=new ArrayList<Scalar>();
        if(!budget.charge(s.length()))return new YamlStructure(facts,false);
        try{
            io.javaprivacykit.internal.yaml.Yaml.visitData(s,(keys,a,b,string,plain)->{
                if(budget.charge(b-a+keys.size())&&!keys.isEmpty())facts.add(new Scalar(keys,a,b,string,plain));
            });
        }catch(io.javaprivacykit.internal.yaml.Yaml.YamlError e){return new YamlStructure(facts,false);}
        return new YamlStructure(facts,!budget.exceeded());
    }
}
