package io.javaprivacykit.internal.core;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.DetectionPattern;
import io.javaprivacykit.detection.ForcedRule;
import java.util.*;

/** 신규 엔진 제공자 등록의 단일 조립점. 제품 호출부는 이 경계로 연결한다. */
public final class CoreAssembly {
    private CoreAssembly() { }
    public static CoreEngine build(Map<String,PrivacyType> fieldAliases,Collection<DetectionPattern> patterns,Collection<ForcedRule> rules,
            int before,int after,int maxInput,int maxCandidates,long workPerChar,long maxWork){
        return build(fieldAliases,patterns,rules,before,after,maxInput,maxCandidates,workPerChar,maxWork,Collections.<Detector>emptyList());
    }
    public static CoreEngine build(Map<String,PrivacyType> fieldAliases,Collection<DetectionPattern> patterns,Collection<ForcedRule> rules,int before,int after,int maxInput,int maxCandidates,long workPerChar,long maxWork,Collection<Detector> extensions){
        RoleDictionary roles=new RoleDictionary(fieldAliases);FieldStructure fields=new FieldStructure();SqlFacts sql=new SqlFacts();
        FormatEvidence format=new FormatEvidence();FieldEvidence field=new FieldEvidence(fields,roles);RelationEvidence relation=new RelationEvidence();
        List<Detector> automatic=new ArrayList<Detector>(Arrays.<Detector>asList(format,field,relation,new ContextRelations(),new KoreanNames(),new SqlEvidence(sql,roles),new PemEvidence(),new CookieEvidence(),new ConnectionEvidence(),new PatternEvidence(patterns,before,after)));
        automatic.add(new EncodedEvidence(format,field,relation));
        automatic.addAll(extensions);
        ForcedEvidence forced=new ForcedEvidence(rules);List<Detector> explicit=forced.isEmpty()?Collections.<Detector>emptyList():Collections.<Detector>singletonList(forced);
        return new CoreEngine(automatic,explicit,new IndependentAudit(),maxInput,maxCandidates,workPerChar,maxWork);
    }
}
