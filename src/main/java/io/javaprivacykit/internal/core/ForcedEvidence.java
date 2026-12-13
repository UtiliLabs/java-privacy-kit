package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.detection.ForcedRule;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.validation.ValidatorResult;
import java.nio.*;
import java.nio.charset.*;
import java.time.LocalDate;
import java.util.*;
import java.util.regex.*;

/** 강제 규칙 전용 실행기. 자동 점수나 자동 탐지 활성 여부에 의존하지 않는다. */
public final class ForcedEvidence implements Detector {
    private static final class Compiled {
        final ForcedRule rule;final RulePattern regex;final long key;
        Compiled(ForcedRule r){rule=r;regex=r.pattern()==null?null:RulePattern.compile(r.pattern(),r.caseInsensitive()?Pattern.CASE_INSENSITIVE|Pattern.UNICODE_CASE:0);
            String anchor=r.anchor();
            String literal=anchor!=null&&!anchor.isEmpty()?anchor:regex==null?"":regex.requiredLiteral();
            key=signature(literal);
        }
    }
    private final List<Compiled> rules;
    private final long[] keys;
    public ForcedEvidence(Collection<ForcedRule> definitions){
        List<Compiled> out=new ArrayList<Compiled>();
        for(ForcedRule r:definitions)if(r.enabled())out.add(new Compiled(r));
        rules=Collections.unmodifiableList(out);
        // 정렬 색인은 설정당 한 번 만든다. 요청마다 규칙 수에 비례한 비트만 할당한다.
        keys=out.stream().mapToLong(c->c.key).filter(key->key!=0).distinct().sorted().toArray();
    }
    // 대소문자를 넓게 접으면 일치 후보가 늘어날 수만 있다. 실제 확정은 항상 원래 VM이 한다.
    private static long roll(long word,char ch){
        return (word<<16)|Character.toLowerCase(Character.toUpperCase(ch));
    }
    private static long signature(String literal){
        if(literal.length()<4)return 0;
        long word=0;
        for(int i=literal.length()-4;i<literal.length();i++){
            char ch=literal.charAt(i);
            if(Character.isSurrogate(ch))return 0;
            word=roll(word,ch);
        }
        return word;
    }
    // 필수 리터럴의 마지막 네 문자가 원문 전체에 없으면 어떤 하위 레코드에서도 일치할 수 없다.
    private BitSet present(String input,WorkLimit work){
        if(keys.length==0||rules.size()<2)return null;
        BitSet hits=new BitSet(keys.length);
        long word=0;
        for(int i=0;i<input.length();i++){
            work.spend(1);
            word=roll(word,input.charAt(i));
            if(i<3)continue;
            int lo=0,hi=keys.length-1;
            while(lo<=hi){
                work.spend(1);
                int mid=(lo+hi)>>>1;
                if(keys[mid]<word)lo=mid+1;
                else if(keys[mid]>word)hi=mid-1;
                else{hits.set(mid);break;}
            }
        }
        return hits;
    }
    boolean isEmpty(){return rules.isEmpty();}
    /** 한 규칙의 일치 순번·발행 수(범위 단위가 여러 개여도 n번째·최대 일치 수는 입력 전체 기준으로 센다) */
    private static final class Count {
        int matched, emitted;
        boolean done;
        /** 바로 앞 일치의 끝(원본 좌표). 선택 발생 앞의 보호 표식 재평가 범위를 앞 일치 이후로 한정한다(M07). */
        int lastEnd;
    }
    public void collect(SourceText input,LexicalIndex index,CandidateSink sink,WorkLimit limit){
        String s=input.original();LocalDate date=LocalDate.now();List<int[]> records=null,fields=null;
        BitSet hits=present(s,limit);
        for(Compiled c:rules){
            limit.spend(1);
            if(hits!=null&&c.key!=0&&!hits.get(Arrays.binarySearch(keys,c.key)))continue;
            ForcedRule r=c.rule;if(r.expires()!=null&&date.isAfter(r.expires()))continue;
            if(c.regex==null&&(r.anchor()==null||r.anchor().isEmpty()))throw new IllegalArgumentException("FORCED_ANCHOR_REQUIRED");
            Count count=new Count();
            if(r.scope()==ForcedRule.Scope.RECORD||r.scope()==ForcedRule.Scope.FIELD){
                // 레코드·필드 범위: 입력 형식의 기존 구조 경계(CSV 행, Properties 논리 행, 필드 값 좌표)를 재사용해 단위마다 독립 평가한다.
                // 조건·대상은 단위 경계를 넘지 않으며 좌표는 원본 기준으로 되돌린다. 단위 목록은 요청마다 한 번만 만든다.
                List<int[]> units;
                if(r.scope()==ForcedRule.Scope.RECORD){if(records==null)records=records(input,limit);units=records;}
                else{if(fields==null)fields=fields(input,limit);units=fields;}
                for(int[] u:units){if(count.done)break;evaluate(s,s.substring(u[0],u[1]),u[0],c,sink,limit,count);}
                continue;
            }
            evaluate(s,s,0,c,sink,limit,count);
        }
    }
    /**
     * 한 규칙을 문자열 s(원본의 base 위치부터)에서 평가한다. LINE은 s 안의 줄 경계를, 그 밖은 s 전체를 범위로 쓴다.
     * full은 원문 전체다: 레코드·필드 단위 평가에서도 선택 순번은 단위를 넘어 이어지므로, 앞 단위의 보호 표식 재평가(M07)는 원문 좌표로 한다.
     */
    private static void evaluate(String full,String s,int base,Compiled c,CandidateSink sink,WorkLimit limit,Count count){
        ForcedRule r=c.rule;
        if(c.regex!=null&&r.anchor()!=null&&!r.anchor().isEmpty()){anchoredPattern(s,base,c,sink,limit,count);return;}
        if(c.regex!=null){
            // 정규식 VM은 반복형이며 그룹·전후방 탐색 깊이가 제한되어 재귀 스택 오류 구조가 없다(JVM 오류를 정상 결과로 바꾸지 않음).
            int from=0;while(from<=s.length()&&!count.done){int lineEnd=s.length();if(r.scope()==ForcedRule.Scope.LINE){lineEnd=from;while(lineEnd<s.length()&&s.charAt(lineEnd)!='\r'&&s.charAt(lineEnd)!='\n'){limit.spend(1);lineEnd++;}}RulePattern.Cursor m=c.regex.matcher(s.substring(from,lineEnd),limit);while(m.find()){
                limit.spend(1);String target=r.targetGroup();int a,b;if(target==null||target.isEmpty()){a=m.start();b=m.end();}else if(LiteralSyntax.digits(target)){a=m.start(Integer.parseInt(target));b=m.end(Integer.parseInt(target));}else{a=m.start(target);b=m.end(target);}
                if(a<0||b<=a)continue;count.matched++;int prev=count.lastEnd;count.lastEnd=base+from+b;
                if(!r.all()&&count.matched!=nth(r))continue;if(count.emitted>=r.maxMatches()){overflow(sink,r,base+from+a,base+from+b);continue;}emit(sink,r,base+from+a,base+from+b,!r.all()&&priorMarker(full,Math.max(0,prev),base+from+a,base+from+b,c,limit));count.emitted++;if(!r.all()){count.done=true;break;}
            }if(lineEnd==s.length())break;from=lineEnd+1;if(s.charAt(lineEnd)=='\r'&&from<s.length()&&s.charAt(from)=='\n')from++;}
            return;
        }
        String anchor=r.anchor();
        for(int i=0;i<=s.length()-anchor.length()&&!count.done;){limit.spend(1);if(!matches(s,i,anchor,r.caseInsensitive(),limit)){i+=Character.charCount(s.codePointAt(i));continue;}
            int from=i+anchor.length();if(r.scope()==ForcedRule.Scope.LINE&&lineBetween(s,i,from,limit)){i+=Character.charCount(s.codePointAt(i));continue;}int[] span=null;boolean split=false;
            // 바이트 위치가 멀티바이트 문자 중간이면 그 대안은 적용하지 않고 구조 불완전으로 기록한다(원문 유지 + 부분 완료, M65·FORCE-103).
            for(List<ForcedRule.Step> alt:r.alternatives()){try{span=execute(s,from,alt,r,limit);}catch(IllegalArgumentException e){split|=byteSplit(e,sink);span=null;}if(span!=null)break;}
            if(span!=null){count.matched++;count.lastEnd=base+span[1];if(r.all()||count.matched==nth(r)){if(count.emitted>=r.maxMatches())overflow(sink,r,base+span[0],base+span[1]);else{emit(sink,r,base+span[0],base+span[1],false);count.emitted++;}if(!r.all())count.done=true;}}
            else if(!split&&!r.all())for(List<ForcedRule.Step> alt:r.alternatives()){try{if(protectedOccurrence(s,targetStart(s,from,alt,r,limit),limit,r,count))break;}catch(IllegalArgumentException e){byteSplit(e,sink);}}
            i=from;
        }
    }
    /** 앵커+패턴 규칙: 앵커 바로 뒤 위치에 고정된 패턴 일치만 대상이다. LINE은 앵커 자체와 패턴이 모두 같은 행 안에 있어야 한다. */
    private static void anchoredPattern(String s,int base,Compiled c,CandidateSink sink,WorkLimit limit,Count count){
        ForcedRule r=c.rule;String anchor=r.anchor();
        for(int i=0;i<=s.length()-anchor.length()&&!count.done;){limit.spend(1);
            if(!matches(s,i,anchor,r.caseInsensitive(),limit)){i+=Character.charCount(s.codePointAt(i));continue;}
            int from=i+anchor.length(),end=s.length();
            // 줄바꿈을 포함한 앵커는 행 범위 규칙의 경계를 넘으므로 단계형 LINE과 같이 일치로 보지 않는다(FQA-29).
            if(r.scope()==ForcedRule.Scope.LINE&&lineBetween(s,i,from,limit)){i+=Character.charCount(s.codePointAt(i));continue;}
            if(r.scope()==ForcedRule.Scope.LINE){end=from;while(end<s.length()&&s.charAt(end)!='\r'&&s.charAt(end)!='\n'){limit.spend(1);end++;}}
            RulePattern.Match m=c.regex.prefix(s,from,end,limit);
            if(m!=null&&m.end()>m.start()){
                String target=r.targetGroup();int a,b;
                if(target==null||target.isEmpty()){a=m.start();b=m.end();}else if(LiteralSyntax.digits(target)){a=m.start(Integer.parseInt(target));b=m.end(Integer.parseInt(target));}else{a=m.start(target);b=m.end(target);}
                if(a>=0&&b>a){count.matched++;count.lastEnd=base+b;
                    if(r.all()||count.matched==nth(r)){if(count.emitted>=r.maxMatches())overflow(sink,r,base+a,base+b);else{emit(sink,r,base+a,base+b,false);count.emitted++;}if(!r.all()){count.done=true;return;}}}
            }else if(!r.all()){protectedOccurrence(s,ProtectionMarks.attached(s,from,limit),limit,r,count);if(count.done)return;}
            i=from>i?from:i+1;
        }
    }
    /**
     * RECORD 범위 단위(원본 좌표, 줄바꿈 제외): CSV/TSV는 인용 셀 안 줄바꿈을 포함한 행, Properties는 역슬래시 연속 행을 합친 논리 행,
     * JSON·XML·YAML은 문서 전체, 일반 텍스트는 한 행과 그 뒤 공백·탭으로 시작하는 연속 행(스택 추적 등 여러 줄 로그 레코드)이다.
     */
    private static List<int[]> records(SourceText input,WorkLimit work){
        String s=input.original();List<int[]> out=new ArrayList<int[]>();io.javaprivacykit.protection.InputFormat f=StructuredFields.format(input);
        if(f==io.javaprivacykit.protection.InputFormat.CSV||f==io.javaprivacykit.protection.InputFormat.TSV){
            DelimitedStructure.Table t=DelimitedStructure.read(s,f==io.javaprivacykit.protection.InputFormat.TSV?'\t':',',work);
            for(DelimitedStructure.Row row:t.rows){int e=row.cells.isEmpty()?row.start:row.cells.get(row.cells.size()-1).end;if(e>row.start)out.add(new int[]{row.start,e});}
            if(!t.complete)throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_FORCED_RECORD");
            return out;
        }
        if(f==io.javaprivacykit.protection.InputFormat.JSON||f==io.javaprivacykit.protection.InputFormat.XML||f==io.javaprivacykit.protection.InputFormat.YAML){out.add(new int[]{0,s.length()});return out;}
        boolean properties=f==io.javaprivacykit.protection.InputFormat.PROPERTIES;
        for(int i=0;i<s.length();){
            int start=i,e=lineEnd(s,i,work);
            while(e<s.length()){
                int next=nextLine(s,e);
                // Properties: 홀수 개 역슬래시로 끝난 행은 다음 행과 한 논리 행이다. 텍스트: 공백·탭으로 시작하는 다음 행은 같은 레코드다.
                boolean joined=properties?continued(s,start,e):next<s.length()&&(s.charAt(next)==' '||s.charAt(next)=='\t');
                if(!joined)break;e=lineEnd(s,next,work);
            }
            if(e>start)out.add(new int[]{start,e});
            i=e<s.length()?nextLine(s,e):e;
        }
        return out;
    }
    /** FIELD 범위 단위: 구조 형식은 말단 값, 일반 텍스트는 key=value·key: value 값(원본 좌표, 시작 순)이다. 겹치는 단위는 앞 단위만 쓴다. */
    private static List<int[]> fields(SourceText input,WorkLimit work){
        List<int[]> out=new ArrayList<int[]>();
        if(StructuredFields.format(input)!=io.javaprivacykit.protection.InputFormat.TEXT){for(StructuredFields.Value v:StructuredFields.read(input,work))if(v.end>v.start)out.add(new int[]{v.start,v.end});}
        else for(FieldStructure.Field f:new FieldStructure().scan(input,work)){int a=input.start(f.valueStart),b=input.end(f.valueEnd);if(b>a)out.add(new int[]{a,b});}
        out.sort((x,y)->x[0]!=y[0]?Integer.compare(x[0],y[0]):Integer.compare(y[1],x[1]));
        List<int[]> disjoint=new ArrayList<int[]>();int last=-1;for(int[] u:out){if(u[0]>=last){disjoint.add(u);last=u[1];}}
        return disjoint;
    }
    private static int lineEnd(String s,int i,WorkLimit work){while(i<s.length()&&s.charAt(i)!='\r'&&s.charAt(i)!='\n'){work.spend(1);i++;}return i;}
    private static int nextLine(String s,int e){if(e<s.length()&&s.charAt(e++)=='\r'&&e<s.length()&&s.charAt(e)=='\n')e++;return e;}
    private static boolean continued(String s,int a,int b){int n=0;while(b>a&&s.charAt(--b)=='\\')n++;return(n&1)!=0;}
    /**
     * 일치 수 한도(maxMatches) 초과: 한도를 넘은 일치는 보호 처리 대상에서 제외되므로 원문을 성공 출력하지 않는다.
     * 초과 일치 구간마다 미검사 표식으로 바꾸고 결과를 부분 완료(FORCED_MATCH_LIMIT)로 알린다.
     */
    /** 첫 일치 전용(firstOnly, nth=0)은 1번째 일치로 본다. */
    private static int nth(ForcedRule r){return r.nth()<=0?1:r.nth();}
    private static void overflow(CandidateSink sink,ForcedRule r,int a,int end){
        if(end>a)sink.add(new Candidate(a,end,r.type(),"FORCE:"+r.id(),Candidate.Origin.FORCED,100,r.priority(),ValidatorResult.NOT_APPLICABLE,io.javaprivacykit.policy.ProtectionAction.REDACT,null).evidence(MATCH_LIMIT));
    }
    static final String MATCH_LIMIT="FORCED_MATCH_LIMIT";
    /** 최초·n번째 선택 규칙의 일치는 위치에 따른 사용자 선택이므로 재검사에서 잔존 의무로 보지 않는다(선택 근거 표시). */
    static final String SELECTED_OCCURRENCE="FORCED_SELECTED_OCCURRENCE";
    /**
     * 앵커 규칙의 최초·n번째 선택(M07): 앵커 바로 뒤 대상 위치가 이미 보호 표식이면 그 발생도 순번에 센다. 보호 결과를 다시 보호하거나
     * 검사할 때 이미 가려진 선택 발생 때문에 다음 원문 발생이 선택되지 않고, 앵커와 무관한 위치의 표식은 순번에 영향을 주지 않는다.
     * 이 발생이 선택 순번이면 선택 대상이 이미 보호된 것이므로 더 찾지 않는다.
     */
    private static boolean protectedOccurrence(String s,int pos,WorkLimit limit,ForcedRule r,Count count){
        if(pos<0||!ProtectionMarks.markerAt(s,pos,limit))return false;
        count.matched++;
        if(count.matched==nth(r))count.done=true;
        return true;
    }
    /** 단계형 규칙에서 첫 대상(TARGET·TARGET_UNTIL) 단계 직전까지의 조건(EXPECT·SKIP 등)을 실행한 대상 시작 위치. 조건 불일치면 -1. */
    private static int targetStart(String s,int from,List<ForcedRule.Step> steps,ForcedRule r,WorkLimit work){int pos=from;
        for(ForcedRule.Step step:steps){work.spend(1);switch(step.kind){
            case EXPECT:if(!matches(s,pos,step.literal,r.caseInsensitive(),work))return -1;pos+=step.literal.length();break;
            case NOT_EXPECT:case NOT_CLASS:break;
            case SKIP:case EXPECT_CLASS:{int next=advance(s,pos,step.min,step.charClass,r,work);if(next<0)return -1;pos=next;break;}
            case TARGET:case TARGET_UNTIL:return r.scope()==ForcedRule.Scope.LINE&&lineBetween(s,from,pos,work)?-1:pos;
            default:return -1;
        }}
        return -1;
    }
    /** 이전 보호 표식 재평가 창 크기(표식 앞뒤 문자 수): 정규식의 앞뒤 문맥 조건을 판정할 만큼만 본다. */
    private static final int PROBE_WINDOW=256;
    /** 규칙 액션이 봉투 토큰(JPK1:·PSN:)을 만들 수 있는지: 암호화·HMAC만 해당한다(보호 표식 형태 판정은 ProtectionMarks). */
    private static boolean envelopes(ProtectionAction action){return action==ProtectionAction.ENCRYPT||action==ProtectionAction.HMAC;}
    /**
     * 앵커 없는 정규식의 최초·n번째 선택(M07): 바로 앞 일치 끝(gap)부터 선택 일치 사이의 보호 표식 가운데, 표식 자리에 선택 값을 넣었을 때
     * 같은 규칙이 정확히 그 자리를 대상으로 일치하는 표식만 이전 발생의 보호 결과로 본다. 규칙 문맥(키워드·전후방 조건)과 무관한 위치의
     * 표식은 순번을 밀지 않으므로 선택 발생의 원문 잔존을 제외하지 않는다. 표식 종류는 규칙 액션이 만들 수 있는 것만 인정한다.
     */
    private static boolean priorMarker(String s,int gap,int a,int b,Compiled c,WorkLimit limit){
        String value=s.substring(a,b);ForcedRule r=c.rule;
        for(int i=gap;i<a;){limit.spend(1);int end=ProtectionMarks.markerEnd(s,i,a,envelopes(r.action()),r.action()!=ProtectionAction.REDACT,limit);
            if(end<=i){i++;continue;}
            int lo=Math.max(gap,i-PROBE_WINDOW),hi=Math.min(a,end+PROBE_WINDOW);
            // 행 범위 규칙은 표식이 있는 행 안에서만 재평가한다.
            if(r.scope()==ForcedRule.Scope.LINE){int ls=i;while(ls>lo&&s.charAt(ls-1)!='\n'&&s.charAt(ls-1)!='\r'){limit.spend(1);ls--;}int le=end;while(le<hi&&s.charAt(le)!='\n'&&s.charAt(le)!='\r'){limit.spend(1);le++;}lo=ls;hi=le;}
            String probe=s.substring(lo,i)+value+s.substring(end,hi);limit.spend(probe.length());
            int ps=i-lo,pe=ps+value.length();RulePattern.Cursor m=c.regex.matcher(probe,limit);
            while(m.find()){limit.spend(1);int[] t=target(m,r);if(t[0]==ps&&t[1]==pe)return true;if(m.start()>pe)break;}
            i=end;}
        return false;
    }
    /** 정규식 일치의 대상 구간(대상 그룹 지정 시 그 그룹) */
    private static int[] target(RulePattern.Cursor m,ForcedRule r){String g=r.targetGroup();
        if(g==null||g.isEmpty())return new int[]{m.start(),m.end()};
        if(LiteralSyntax.digits(g)){int n=Integer.parseInt(g);return new int[]{m.start(n),m.end(n)};}
        return new int[]{m.start(g),m.end(g)};}
    private static void emit(CandidateSink sink,ForcedRule r,int a,int b,boolean afterProtected){Candidate c=new Candidate(a,b,r.type(),"FORCE:"+r.id(),Candidate.Origin.FORCED,100,r.priority(),ValidatorResult.NOT_APPLICABLE,r.action(),r.format());
        if(r.all()){sink.add(c);return;}
        // 선택 발생 표시. 앞쪽 같은 규칙 자리의 보호 표식으로 순번이 밀린 경우에만 검사 잔존 의무에서 제외할 근거를 함께 남긴다.
        c=c.evidence(SELECTED_OCCURRENCE);sink.add(afterProtected?c.evidence(AFTER_PROTECTED):c);}
    /** 앞쪽 같은 규칙 일치 자리의 보호 표식 때문에 순번이 밀린 선택 발생(앵커 없는 정규식 전용, M07) */
    static final String AFTER_PROTECTED="FORCED_SELECTED_AFTER_PROTECTED";
    private static int[] execute(String s,int from,List<ForcedRule.Step> steps,ForcedRule r,WorkLimit work){return executeFrom(s,from,steps,0,-1,-1,r,work);}
    private static int[] executeFrom(String s,int from,List<ForcedRule.Step> steps,int stepIndex,int start,int end,ForcedRule r,WorkLimit work){int pos=from;
        for(int ix=stepIndex;ix<steps.size();ix++){ForcedRule.Step step=steps.get(ix);work.spend(1);switch(step.kind){
            case EXPECT:if(!matches(s,pos,step.literal,r.caseInsensitive(),work))return null;pos+=step.literal.length();break;
            case NOT_EXPECT:if(matches(s,pos,step.literal,r.caseInsensitive(),work))return null;break;
            case NOT_CLASS:if(pos<s.length()&&accept(step.charClass,s.codePointAt(pos)))return null;break;
            case SKIP:case EXPECT_CLASS:{int next=advance(s,pos,step.min,step.charClass,r,work);if(next<0)return null;pos=next;break;}
            // 가변 대상: 뒤 긍정 조건은 짧은 길이로 재시도하고, 바로 뒤 부정 조건(NOT)은 문자 클래스가 이어진 최대 구간에서만 판정한다.
            case TARGET:{java.util.List<Integer> ends=new java.util.ArrayList<Integer>();int next=pos,used=0;while(next<s.length()&&used<step.max){work.spend(1);int cp=s.codePointAt(next);if(!accept(step.charClass,cp)||r.scope()==ForcedRule.Scope.LINE&&(cp=='\r'||cp=='\n'))break;int u=units(cp,r);if(u>step.max-used){/* 고정·최소 바이트 길이가 멀티바이트 문자 중간에서 끝나면 경계를 추측하지 않고 명시 실패한다(M65) */if(used<step.min&&u<UNMAPPABLE)throw new IllegalArgumentException(BYTE_SPLIT);break;}used+=u;next+=Character.charCount(cp);if(used>=step.min)ends.add(next);}int last=ix+1<steps.size()&&(steps.get(ix+1).kind==ForcedRule.StepKind.NOT_CLASS||steps.get(ix+1).kind==ForcedRule.StepKind.NOT_EXPECT)?ends.size()-1:0;for(int k=ends.size()-1;k>=last&&k>=0;k--){work.spend(1);int b=ends.get(k);int[] found=executeFrom(s,b,steps,ix+1,pos,b,r,work);if(found!=null)return found;}return null;}
            case TARGET_UNTIL:{int next=pos,units=0;while(next<s.length()&&units<=step.max){work.spend(1);if(matches(s,next,step.literal,r.caseInsensitive(),work))break;int cp=s.codePointAt(next);if(r.scope()==ForcedRule.Scope.LINE&&(cp=='\r'||cp=='\n'))return null;units+=units(cp,r);next+=Character.charCount(cp);}if(units>step.max||next<=pos||!matches(s,next,step.literal,r.caseInsensitive(),work))return null;start=pos;end=next;pos=next;break;}
            default:throw new IllegalArgumentException("UNSUPPORTED_FORCED_STEP");
        }if(r.scope()==ForcedRule.Scope.LINE&&lineBetween(s,from,pos,work))return null;}
        return start>=0&&end>start?new int[]{start,end}:null;
    }
    /** 바이트 단위 위치가 멀티바이트 문자 중간에 놓이는 입력의 실패 코드(구조 불완전 부분 완료로 알림, M65) */
    static final String BYTE_SPLIT="INPUT_STRUCTURE_INCOMPLETE_BYTE_SPLIT";
    /** 바이트 분할 실패만 기록하고(그 위치의 규칙 미적용) 다른 오류는 그대로 전파한다. */
    private static boolean byteSplit(IllegalArgumentException e,CandidateSink sink){if(!BYTE_SPLIT.equals(e.getMessage()))throw e;sink.incomplete(BYTE_SPLIT);return true;}
    /** units()의 인코딩 불가 문자 표시값 하한: 이 값 이상은 바이트 경계 문제가 아니라 문자셋 불일치다. */
    private static final int UNMAPPABLE=Integer.MAX_VALUE/4;
    private static int advance(String s,int pos,int target,ForcedRule.CharClass cls,ForcedRule r,WorkLimit work){int used=0,last=0;while(used<target&&pos<s.length()){work.spend(1);int cp=s.codePointAt(pos);if(!accept(cls,cp)||r.scope()==ForcedRule.Scope.LINE&&(cp=='\r'||cp=='\n'))return -1;last=units(cp,r);used+=last;pos+=Character.charCount(cp);}
        // 건너뛰기·문자 조건의 바이트 수가 멀티바이트 문자 중간에서 끝나면 위치를 추측하지 않고 명시 실패한다(M65).
        if(used>target&&last<UNMAPPABLE)throw new IllegalArgumentException(BYTE_SPLIT);
        return used==target?pos:-1;}
    private static int units(int cp,ForcedRule r){if(r.unit()==ForcedRule.Unit.CODE_POINT)return 1;Charset charset=r.charset();if(charset==null||charset.name().equalsIgnoreCase("UTF-16")||charset.name().startsWith("ISO-2022"))throw new IllegalArgumentException("BYTE_UNIT_CHARSET_UNSUPPORTED");try{return charset.newEncoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(Character.toChars(cp))).remaining();}catch(CharacterCodingException e){return Integer.MAX_VALUE/2;}}
    private static boolean accept(ForcedRule.CharClass cls,int cp){if(cls==null)return true;switch(cls){case ANY:return true;case DIGIT:return cp>='0'&&cp<='9';case ALPHA:return cp>='A'&&cp<='Z'||cp>='a'&&cp<='z';case ALNUM:return cp>='0'&&cp<='9'||cp>='A'&&cp<='Z'||cp>='a'&&cp<='z';case HANGUL:return cp>=0xAC00&&cp<=0xD7A3;case NON_SPACE:return !Character.isWhitespace(cp);default:return false;}}
    private static boolean matches(String s,int i,String a,boolean ignore,WorkLimit work){if(a==null||i<0||i>s.length()-a.length())return false;work.spend(a.length()+1L);return s.regionMatches(ignore,i,a,0,a.length());}
    private static boolean lineBetween(String s,int start,int end,WorkLimit work){for(int i=start;i<end;i++){work.spend(1);char c=s.charAt(i);if(c=='\r'||c=='\n')return true;}return false;}
}
