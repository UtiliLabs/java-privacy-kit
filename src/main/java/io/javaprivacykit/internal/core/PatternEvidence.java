package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.detection.DetectionPattern;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.*;


/** 사용자 자동 규칙은 스냅샷 생성 시 컴파일하고 요청에서 공통 후보 모델만 반환한다. */
public final class PatternEvidence implements Detector {
    private static final class Compiled {
        final DetectionPattern definition;final RulePattern regex;final List<RulePattern> excludes;
        Compiled(DetectionPattern p){definition=p;regex=RulePattern.compile(p.pattern(),0);List<RulePattern> e=new ArrayList<RulePattern>();for(String ex:p.excludePatterns())e.add(RulePattern.compile(ex,0));excludes=Collections.unmodifiableList(e);}
    }
    private final List<Compiled> patterns;private final int before,after;
    public PatternEvidence(Collection<DetectionPattern> definitions,int before,int after){
        if(before<0||after<0||before>4096||after>4096)throw new IllegalArgumentException("CONTEXT_LIMIT");this.before=before;this.after=after;
        List<Compiled> p=new ArrayList<Compiled>();for(DetectionPattern d:definitions)if(d.enabled())p.add(new Compiled(d));patterns=Collections.unmodifiableList(p);
    }
    public void collect(SourceText input,LexicalIndex index,CandidateSink sink,WorkLimit limit){
        // 정규식 VM은 반복형이며 그룹·전후방 탐색 깊이가 제한되어 재귀 스택 오류 구조가 없다(JVM 오류를 정상 결과로 바꾸지 않음).
        String s=input.view();for(Compiled p:patterns){{
            DetectionPattern d=p.definition;RulePattern.Cursor m=p.regex.matcher(s,limit);while(m.find()){
                limit.spend(1);int a=m.start(d.group()),b=m.end(d.group());if(a<0||b<=a)continue;
                String v=s.substring(a,b);limit.spend(v.length());ValidatorResult validated=Validators.check(d.validator(),v);if(validated==ValidatorResult.FAILED)continue;
                int from=Math.max(0,a-before),to=Math.min(s.length(),b+after);for(int i=a-1;i>=from;i--)if(s.charAt(i)=='\n'||s.charAt(i)=='\r'){from=i+1;break;}for(int i=b;i<to;i++)if(s.charAt(i)=='\n'||s.charAt(i)=='\r'){to=i;break;}
                limit.spend(to-from);String context=s.substring(from,to).toLowerCase(Locale.ROOT);boolean positive=contains(context,d.contextKeywords(),limit),negative=contains(context,d.negativeKeywords(),limit);if(d.contextRequired()&&!positive)continue;
                // 제외 정규식은 정규화 보기 값이 아니라 원문 값 전체와 일치할 때만 적용한다(RX-04: 전각·제로폭 변형 원문은 제외되지 않음).
                String raw=input.original().substring(input.start(a),input.end(b));
                boolean excluded=false;for(RulePattern ex:p.excludes)if(ex.matcher(raw,limit).matches()){excluded=true;break;}if(excluded)continue;
                int score=Math.max(0,Math.min(100,d.score()+(positive?20:0)+(validated==ValidatorResult.PASSED?10:0)-(negative?40:0)));
                sink.add(new Candidate(input.start(a),input.end(b),d.type(),d.ruleId(),Candidate.Origin.CUSTOM,score,d.priority(),validated,d.action(),d.format()).evidence("USER_PATTERN"));
            }
        }}
    }
    private static boolean contains(String context,List<String> words,WorkLimit work){for(String word:words){work.spend(context.length()+1L);if(context.contains(word.toLowerCase(Locale.ROOT)))return true;}return false;}
}
