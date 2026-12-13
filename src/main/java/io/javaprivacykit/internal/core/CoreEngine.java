package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.KeyVault;
import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.detection.Completeness;
import java.util.*;

/** 엔진 조립점. API/CLI/Agent를 직접 참조하지 않으며 요청별 작업 상태만 생성한다. */
public final class CoreEngine {
    public interface ValueTransform {
        String apply(PrivacyType type,ProtectionAction action,String format,String value,WorkLimit work);
        /** 실행 결과(키 없음·보호기 실패·위험 경고)를 notes에 남기는 변환. 기본은 기록 없이 위 변환을 쓴다. */
        default String apply(PrivacyType type,ProtectionAction action,String format,String value,WorkLimit work,TransformNotes notes){return apply(type,action,format,value,work);}
    }
    public static final class Result {
        public final Completeness completeness;public final boolean blocked;public final List<CandidateResolver.Group> groups;public final List<Candidate> residual;
        private final String output;private BitSet removed=new BitSet(),changed=new BitSet();public final String diagnostic;
        // 실패 시에도 출력은 차단되므로 정책 차단 여부를 별도로 전달한다.
        public final boolean policyBlocked;
        private Result(Completeness status,boolean blocked,List<CandidateResolver.Group> groups,List<Candidate> residual,String text,String diagnostic){
            this(status,blocked,groups,residual,text,diagnostic,false);
        }
        private Result(Completeness status,boolean blocked,List<CandidateResolver.Group> groups,List<Candidate> residual,String text,String diagnostic,boolean policyBlocked){
            this.policyBlocked=policyBlocked;
            this.completeness=status;this.blocked=blocked;this.groups=Collections.unmodifiableList(new ArrayList<CandidateResolver.Group>(groups));this.residual=Collections.unmodifiableList(new ArrayList<Candidate>(residual));output=text;this.diagnostic=diagnostic;}
        public BitSet removed(){return (BitSet)removed.clone();}
        public boolean changed(int start,int end){int p=changed.nextSetBit(start);return p>=0&&p<end;}
        /**
         * 후보 하나의 실제 변경 여부. 인코딩 컨테이너 편집 안의 후보는 컨테이너 원문 구간이 아니라 논리 편집 증거에서 자기 논리 구간이
         * 실제로 바뀌었는지로 판정한다(같은 payload 안 미변경 값은 false).
         */
        public boolean changed(Candidate c){
            if(!changed(c.start,c.end))return false;
            if(edits==null||source==null)return true;
            try{WorkLimit w=work!=null?work:new WorkLimit(Math.max(1L<<16,source.length()*16L));
                EditPlan.Edit e=edits.enclosing(c.start,c.end,w);if(e==null||e.logical()==null)return true;
                EncodedSpan span=EncodedSpan.of(source.substring(e.start,e.end),e.depth(),w);if(span==null)return true;
                int a,b;
                if(e.depth()==EncodedSpan.BASE64){if(c.encodingDepth!=EncodedSpan.BASE64)return true;a=c.innerStart;b=c.innerEnd;}
                else{a=span.logicalStart(c.start-e.start);b=span.logicalEnd(c.end-e.start);}
                for(EditPlan.Edit x:e.logical()){w.spend(1);if(x.start<b&&a<x.end&&!span.logical().regionMatches(x.start,x.replacement(),0,x.replacement().length())||x.start<b&&a<x.end&&x.end-x.start!=x.replacement().length())return true;}
                return false;
            }catch(WorkLimit.Exhausted ex){return true;}
        }
        private EditPlan.Trace trace;
        private EditPlan.Output edits;private String source;
        private Result edited(EditPlan.Output out,String input){removed=out.removed();changed=out.changed();trace=out.trace();edits=out;source=input;return this;}
        /** 출력 좌표 구간이 보호 편집의 대체 결과 안인지(대체값 자체가 만든 잔여) */
        public boolean insideReplacement(int start,int end){return trace!=null&&trace.insideOutput(start,end);}
        /** 출력 구간 [start,end)를 대체 결과 안에 포함하는 편집의 원문 구간 {start,end}. 없으면 null. */
        public int[] replacedSource(int start,int end){return trace==null?null:trace.sourceOf(start,end);}
        /** 서로 다른 액션·포맷이 겹쳐 묶음 전체를 안전 제거([REDACTED])한 후보 */
        private Set<Candidate> conflicts=Collections.emptySet();
        private Result conflicts(Set<Candidate> c){conflicts=c;return this;}
        /** 이 요청의 공통 예산 잔량(같은 요청의 선택 재검사가 이어서 사용, 별도 예산 생성 금지) */
        private WorkLimit work;
        private Result work(WorkLimit w){work=w;return this;}
        public WorkLimit remainingWork(){return work;}
        /** 보호 변환 실행 결과(경고·항목 사유·부분 완료) */
        private TransformNotes notes=new TransformNotes();
        private Result notes(TransformNotes n){notes=n;return this;}
        public TransformNotes notes(){return notes;}
        public boolean conflicted(Candidate c){return conflicts.contains(c);}
        public String output(){return output;}
        public String toString(){return "CoreResult["+completeness+",blocked="+blocked+",groups="+groups.size()+"]";}
    }
    private final CandidatePipeline auto,forced;private final IndependentAudit audit;private final CandidateResolver resolver=new CandidateResolver();
    /** 결함 주입 경계: 1차 후보 스냅샷 변환(null이면 정상 경로). 독립 감사·계획·편집 검증에는 영향을 주지 않는다. */
    private java.util.function.UnaryOperator<List<Candidate>> firstPassFault;
    /** 같은 제공자·감사·한도를 공유하고 1차 후보만 바꾸는 엔진(결함 주입 시험 전용). */
    public CoreEngine withFirstPassFault(java.util.function.UnaryOperator<List<Candidate>> fault){CoreEngine e=new CoreEngine(this);e.firstPassFault=fault;return e;}
    private CoreEngine(CoreEngine o){auto=o.auto;forced=o.forced;audit=o.audit;maxInput=o.maxInput;maxCandidates=o.maxCandidates;workPerChar=o.workPerChar;maxWork=o.maxWork;}
    private final int maxInput,maxCandidates;private final long workPerChar,maxWork;
    public CoreEngine(List<Detector> automatic,List<Detector> explicit,IndependentAudit audit,int maxInput,int maxCandidates,long workPerChar,long maxWork){
        if(maxInput<1||maxCandidates<1||workPerChar<1||maxWork<1)throw new IllegalArgumentException("ENGINE_LIMITS");auto=new CandidatePipeline(automatic);forced=new CandidatePipeline(explicit);this.audit=Objects.requireNonNull(audit);this.maxInput=maxInput;this.maxCandidates=maxCandidates;this.workPerChar=workPerChar;this.maxWork=maxWork;
    }
    /** 요청 공통 작업량: 짧은 입력에도 탐지·입력/출력 이중 독립 감사·구조/인코딩 감사의 고정 비용(최소 65,536)을 주고, 길이에 비례해 늘리며 maxWork로 제한한다. */
    private static final long MIN_WORK=1L<<16;
    /** 한 요청의 원문 처리 단계 수: 최초 탐지, 입력 독립 감사, 출력 독립 감사, 선택 출력 재검사. 각 단계가 문자당 예산을 하나씩 갖는 단일 총예산이다. */
    private static final int PASSES=4;
    private WorkLimit budget(CharSequence text){long n=text==null?0:text.length();long per=workPerChar*PASSES;long cap=n>Long.MAX_VALUE/per?Long.MAX_VALUE:n*per;return new WorkLimit(Math.min(maxWork,Math.max(MIN_WORK,cap)));}
    public Result evaluate(CharSequence text,boolean automatic,boolean protect,CandidateResolver.Decisions policy,ValueTransform transform){
        return evaluate(text, io.javaprivacykit.protection.InputFormat.AUTO, automatic, protect, policy, transform);
    }
    public Result evaluate(CharSequence text,io.javaprivacykit.protection.InputFormat format,boolean automatic,boolean protect,CandidateResolver.Decisions policy,ValueTransform transform){
        return evaluate(text,format,automatic,protect,policy,transform,Collections.<Candidate>emptyList());
    }
    public Result evaluate(CharSequence text,io.javaprivacykit.protection.InputFormat format,boolean automatic,boolean protect,CandidateResolver.Decisions policy,ValueTransform transform,List<Candidate> explicit){
        return evaluateInternal(text,format,automatic,protect,policy,transform,explicit,budget(text));
    }
    private Result evaluateInternal(CharSequence text,io.javaprivacykit.protection.InputFormat format,boolean automatic,boolean protect,CandidateResolver.Decisions policy,ValueTransform transform,List<Candidate> explicit,WorkLimit work){
        List<CandidateResolver.Group> groups=Collections.emptyList();boolean outputAudit=false;CandidateSink observed=null;
        try{
            // 입력 한도 초과는 작업량 초과와 구분되는 진단으로 보고한다(미검사 원문은 동일하게 성공으로 내보내지 않음).
            if(text!=null&&text.length()>maxInput)return failure(Completeness.PARTIAL,groups,INPUT_LIMIT);
            SourceText input=new SourceText(text,maxInput,work,format);if(protect&&failureMarker(input.original()))return failure(Completeness.PARTIAL,groups,"AMBIGUOUS_FAILURE_MARKER");if(input.original().isEmpty())return new Result(Completeness.EMPTY,false,groups,Collections.<Candidate>emptyList(),"",null);
            if(!automatic&&forced.isEmpty()&&explicit.isEmpty())return new Result(Completeness.DISABLED,false,groups,Collections.<Candidate>emptyList(),protect?input.original():null,null);
            // 모든 제공자는 요청 전체에 하나의 후보 한도를 공유한다.
            observed=new CandidateSink(input,work,maxCandidates);
            for(Candidate c:explicit)observed.add(c);
            LexicalIndex index=new LexicalIndex(input,work);
            if(automatic)auto.collectInto(input,index,observed,work);
            forced.collectInto(input,index,observed,work);
            List<Candidate> firstPass=observed.snapshot();if(firstPassFault!=null)firstPass=firstPassFault.apply(new ArrayList<Candidate>(firstPass));
            groups=resolver.resolve(firstPass,policy,work);
            boolean matchLimit=false,unclosed=false;for(Candidate c:firstPass){matchLimit|=c.evidence.contains(ForcedEvidence.MATCH_LIMIT);unclosed|=c.evidence.contains(ValueBoundary.UNCLOSED_EVIDENCE);}
            // 바이트 위치가 문자 중간이라 적용하지 못한 강제 규칙(M65): 원문은 유지하고 구조 불완전 부분 완료로 알린다.
            boolean byteSplit=observed.incompleteCodes().contains(ForcedEvidence.BYTE_SPLIT);
            // 강제 규칙 일치 수 한도 초과: 이후 구간은 미검사이므로 탐지 결과도 부분 완료다.
            // 닫히지 않은 인용 인증 값(M35): 값 끝을 확정하지 못했으므로 탐지·검사도 구조 불완전 부분 완료로 알린다.
            // 탐지 완료 여부는 출력 차단과 독립적으로 결정한다.
            String diagnostic=matchLimit?ForcedEvidence.MATCH_LIMIT:unclosed?STRUCTURE_INCOMPLETE:byteSplit?ForcedEvidence.BYTE_SPLIT:null;
            if(!protect)return new Result(diagnostic==null?Completeness.COMPLETE:Completeness.PARTIAL,false,groups,Collections.<Candidate>emptyList(),null,diagnostic);
            // 독립 감사 후보는 최초 후보와 별도로 원문에서 수집한다.
            List<Candidate> obligations=automatic?audit.obligations(input,work,maxCandidates):Collections.<Candidate>emptyList();
            // 최초 후보가 덮지 못한 독립 감사 의무를 실제 편집 계획에 결합한다(유형 무관). PASSWORD 외 유형의 복구는 최초 탐지 누락이므로 부분 완료로 알린다.
            Recovery recovery=recoverObligations(groups,obligations,policy,work);groups=recovery.groups;
            List<EditPlan.Edit> edits=new ArrayList<EditPlan.Edit>();StructuredEdits structure=new StructuredEdits(input,work);Set<Candidate> conflicts=Collections.newSetFromMap(new IdentityHashMap<Candidate,Boolean>());TransformNotes notes=new TransformNotes();
            // 차단 정책: 원문을 출력하지 않고 차단된 유형만 알리는 표식으로 대체한다([JPK:BLOCKED EMAIL]).
            Set<String> blockedTypes=new TreeSet<String>();
            for(CandidateResolver.Group group:groups)for(CandidateResolver.Selection s:group.members)if(s.action==ProtectionAction.BLOCK)blockedTypes.add(s.candidate.type.id());
            if(diagnostic==null&&recovery.detectionMissed)diagnostic=AUDIT_RECOVERED;
            if(!blockedTypes.isEmpty())return new Result(diagnostic==null?Completeness.COMPLETE:Completeness.PARTIAL,true,groups,Collections.<Candidate>emptyList(),"[JPK:BLOCKED "+String.join(",",blockedTypes)+"]",diagnostic==null?"POLICY_BLOCKED":diagnostic,true);
            EditComposition composer=new EditComposition(transform,work,notes,conflicts);
            for(List<CandidateResolver.Selection> modify:editGroups(groups,work)){
                int start=Integer.MAX_VALUE,end=0;for(CandidateResolver.Selection s:modify){start=Math.min(start,s.candidate.start);end=Math.max(end,s.candidate.end);}
                boolean unscanned=false;for(CandidateResolver.Selection s:modify)unscanned|=s.candidate.evidence.contains(ForcedEvidence.MATCH_LIMIT);
                // 묶음 합성: 같은 인코딩 값 안의 구성원은 논리 좌표에서 합성·재인코딩하고 논리 편집 증거를 남긴다(S09). 양립 불가 액션만 충돌 대체.
                EditComposition.Piece piece=unscanned?new EditComposition.Piece("[JPK:UNSCANNED]",0,null,false):composer.compose(input.original().substring(start,end),start,modify);
                String replacement=piece.replacement;
                for(CandidateResolver.Selection s:modify)if(s.candidate.recordWidth>0){if(start!=s.candidate.start||end!=s.candidate.end)return failure(Completeness.PARTIAL,groups,"LAYOUT_OVERLAP");replacement=RecordLayouts.alreadyProtected(s.candidate,input.original().substring(start,end))?input.original().substring(start,end):RecordLayouts.fit(s.candidate,replacement);/* 이미 가림·padding뿐인 필드는 그대로 둔다(재보호 멱등, M29) */break;}
                if(replacement==null)throw new IllegalArgumentException("NULL_TRANSFORM");
                // 짝이 없는 UTF-16 대리 문자(사용자 보호 함수 결과 등)는 어떤 문자셋으로도 안전하게 출력할 수 없으므로 출력 인코딩 오류로 실패한다.
                if(malformedUtf16(replacement))return failure(Completeness.PARTIAL,groups,OUTPUT_ENCODING);
                // 인코딩 컨테이너 결과는 원본 표기 방식으로 이미 재인코딩했으므로 구조 escape를 다시 적용하지 않는다.
                replacement=structure.escape(start,end,replacement,piece.depth!=0,work);
                Set<PrivacyType> sourceTypes=new HashSet<PrivacyType>();for(CandidateResolver.Selection s:modify)sourceTypes.add(s.candidate.type);
                edits.add(new EditPlan.Edit(start,end,replacement,piece.depth,piece.opaque).from(sourceTypes).logical(piece.logical));
            }
            EditPlan plan=new EditPlan(edits);EditPlan.Output output=plan.apply(input,work);
            // 편집 증거 검증: 실제 출력이 계획 편집을 기록 위치대로 적용한 결과와 정확히 같아야 완료로 판정한다.
            if(!output.trace().verify(input.original(),output.text(),plan.edits(),work))return failure(Completeness.PARTIAL,groups,"EDIT_TRACE_MISMATCH");
            structure.validate(output.text(),work);List<Candidate> residual=audit.uncovered(obligations,input,output,policy,work);
            if(!residual.isEmpty())return failure(Completeness.PARTIAL,groups,"INDEPENDENT_AUDIT_UNCOVERED");
            // 일반 재검사 옵션과 무관하게 신규 출력의 고위험 값은 독립 감사한다.
            if(automatic){outputAudit=true;// 편집이 없으면 독립 원문 감사의 동일 좌표를 재사용한다. 최초 탐지 후보는 참조하지 않는다.
                SourceText protectedInput=edits.isEmpty()?input:new SourceText(output.text(),maxInput,work,format);
            for(Candidate c:protectedInput==input?obligations:audit.obligations(protectedInput,work,maxCandidates))if(!IndependentAudit.safeOutput(c,protectedInput,policy,work))return failure(Completeness.PARTIAL,groups,"INDEPENDENT_OUTPUT_AUDIT_FAILED");}
            // 일치 수 한도 초과·요청 보호 미수행(키 없음·보호기 실패)은 안전 대체했더라도 부분 완료다.
            // 닫히지 않은 인용 인증 값은 다음 필드 앞까지 보호하고 정상 필드를 보존하되 구조 불완전 부분 완료로 알린다(M35).
            boolean partial=diagnostic!=null||notes.isPartial();
            return new Result(partial?Completeness.PARTIAL:Completeness.COMPLETE,false,groups,residual,output.text(),diagnostic).edited(output,input.original()).conflicts(conflicts).notes(notes).work(work);
        }catch(WorkLimit.Exhausted e){if(groups.isEmpty()&&observed!=null)groups=resolver.unresolved(observed.snapshot());return failure(Completeness.PARTIAL,groups,outputAudit?"INDEPENDENT_OUTPUT_AUDIT_FAILED":"WORK_LIMIT");}catch(RuntimeException e){if(structureIncomplete(e))return failure(Completeness.PARTIAL,groups,"INPUT_STRUCTURE_INCOMPLETE");if(auditIncomplete(e))return failure(Completeness.PARTIAL,groups,"INDEPENDENT_AUDIT_INCOMPLETE");return failure(outputAudit?Completeness.PARTIAL:Completeness.FAILED,groups,outputAudit?"INDEPENDENT_OUTPUT_AUDIT_FAILED":"ENGINE_PROCESSING_FAILED");}
    }
    /** 독립 감사·SQL 구역이 입력 구조를 끝까지 확인하지 못한 경우(닫히지 않은 값·인용·미지원 SQL 표현 등): 엔진 오류가 아니라 검사 불완전(PARTIAL)이다. */
    private static boolean auditIncomplete(RuntimeException e){String m=e.getMessage();return e instanceof IllegalArgumentException&&m!=null&&(m.startsWith("AUDIT_")||m.startsWith("SQL_"));}
    /** 명시 구조 입력(JSON·XML·CSV/TSV·Properties·YAML·PEM)이나 이스케이프 JSON 조각(중복 키·문법 오류·깊이 한도)이 불완전하거나 손상된 경우: 엔진 오류가 아니라 검사 불완전(PARTIAL)이다. */
    private static boolean structureIncomplete(RuntimeException e){String m=e.getMessage();return e instanceof IllegalArgumentException&&m!=null&&(m.startsWith("INPUT_STRUCTURE_")||m.startsWith("ENCODED_JSON_"));}
    private static boolean failureMarker(String value){return value.equals("[REDACTED]")||value.contains("[JPK:UNSCANNED]")||value.contains("[JPK:PROTECTION_INCOMPLETE]")||value.equals("[JPK:INCOMPLETE]")||value.startsWith("[JPK:BLOCKED ")&&value.endsWith("]");}
    /** 최초 탐지가 놓친 감사 의무를 결합한 결과 */
    private static final class Recovery {final List<CandidateResolver.Group> groups;final boolean detectionMissed;Recovery(List<CandidateResolver.Group> g,boolean m){groups=g;detectionMissed=m;}}
    /** PASSWORD 외 유형의 감사 의무를 최초 탐지 대신 복구한 요청의 진단 코드(보호는 적용, 탐지 누락은 부분 완료로 알림) */
    public static final String AUDIT_RECOVERED="INDEPENDENT_AUDIT_RECOVERED";
    /** 손상·미종결 구조(닫히지 않은 인용 인증 값 포함)로 검사를 끝내지 못한 부분 완료 진단 코드 */
    public static final String STRUCTURE_INCOMPLETE="INPUT_STRUCTURE_INCOMPLETE";
    /**
     * 독립 감사 의무 중 최초 후보와 겹치지 않는 것을 같은 정책 해석·편집 계획에 결합한다. 겹치는 의무는 기존 편집의 실제 효과로
     * uncovered()가 판정한다(겹침 구간을 임의로 덮어쓰지 않음). 자연어 관계로만 드러나는 PASSWORD 복구는 정상 경로이고,
     * 그 밖의 유형 복구는 최초 탐지 누락이므로 detectionMissed로 표시한다.
     */
    private Recovery recoverObligations(List<CandidateResolver.Group> groups,List<Candidate> obligations,CandidateResolver.Decisions policy,WorkLimit work){
        List<Candidate> extra=new ArrayList<Candidate>();boolean missed=false;
        // 그룹 구간 색인으로 겹침만 이진 탐색한다(후보 수에 비례한 재스캔 없음).
        CoverageIndex covered=CoverageIndex.ofGroups(groups,work);
        for(Candidate c:obligations){work.spend(1);if(!policy.auditEnabled(c,work))continue;
            // Base64 컨테이너 의무는 같은 payload의 논리 구간 겹침으로 판정한다(원문 구간은 payload 전체로 같음).
            if(covered.overlaps(c.start,c.end,work)&&(c.encodingDepth!=EncodedSpan.BASE64||logicallyCovered(groups,c,work)))continue;
            extra.add(c);missed|=!c.type.equals(PrivacyType.PASSWORD);
        }
        if(extra.isEmpty())return new Recovery(groups,false);
        List<Candidate> all=new ArrayList<Candidate>();for(CandidateResolver.Group g:groups)for(CandidateResolver.Selection s:g.members)all.add(s.candidate);
        all.addAll(extra);if(all.size()>maxCandidates)throw new WorkLimit.Exhausted();return new Recovery(resolver.resolve(all,policy,work),missed);
    }
    /** Base64 컨테이너 의무 c와 겹치는 최초 선택이 있는지: 같은 payload 구간의 다른 단계 선택이거나 내부 논리 구간이 겹치는 Base64 선택 */
    private static boolean logicallyCovered(List<CandidateResolver.Group> groups,Candidate c,WorkLimit work){
        int lo=0,hi=groups.size()-1;CandidateResolver.Group g=null;
        while(lo<=hi){work.spend(1);int mid=(lo+hi)>>>1;CandidateResolver.Group x=groups.get(mid);if(x.start<=c.start){g=x;lo=mid+1;}else hi=mid-1;}
        if(g==null||g.end<=c.start)return true;
        for(CandidateResolver.Selection s:g.members){work.spend(1);Candidate m=s.candidate;if(m.end<=c.start||m.start>=c.end)continue;
            if(m.encodingDepth!=EncodedSpan.BASE64||m.start!=c.start||m.end!=c.end)return true;
            if(m.innerStart<c.innerEnd&&c.innerStart<m.innerEnd)return true;}
        return false;
    }
    private static List<List<CandidateResolver.Selection>> editGroups(List<CandidateResolver.Group> groups,WorkLimit work){
        List<List<CandidateResolver.Selection>> out=new ArrayList<List<CandidateResolver.Selection>>();List<CandidateResolver.Selection> current=null;int end=-1;
        for(CandidateResolver.Group group:groups)for(CandidateResolver.Selection s:group.members){work.spend(1);if(!CandidateResolver.modifies(s.action))continue;Candidate c=s.candidate;
            if(current==null||c.start>=end){current=new ArrayList<CandidateResolver.Selection>();out.add(current);end=c.end;}else end=Math.max(end,c.end);current.add(s);}
        return out;
    }
    public Result verify(CharSequence text,io.javaprivacykit.protection.InputFormat format,boolean automatic,CandidateResolver.Decisions policy,List<Candidate> explicit){
        return verify(text,format,automatic,policy,explicit,null);
    }
    /** 검사. shared가 있으면 같은 요청(보호 후 선택 재검사)의 남은 공통 예산을 이어서 쓰고, 없으면 독립 검사 요청의 예산을 만든다. */
    public Result verify(CharSequence text,io.javaprivacykit.protection.InputFormat format,boolean automatic,CandidateResolver.Decisions policy,List<Candidate> explicit,WorkLimit shared){
        String snapshot=text==null?"":text.toString();
        if(failureMarker(snapshot))return failure(Completeness.PARTIAL,Collections.<CandidateResolver.Group>emptyList(),"AMBIGUOUS_FAILURE_MARKER");
        WorkLimit work=shared!=null?shared:budget(snapshot);Result scan=evaluateInternal(snapshot,format,automatic,false,policy,null,explicit,work);if(scan.completeness!=Completeness.COMPLETE)return scan;
        try{SourceText input=new SourceText(snapshot,maxInput,work,format);List<Candidate> residual=new ArrayList<Candidate>();
            if(automatic)for(Candidate c:audit.obligations(input,work,maxCandidates))if(!IndependentAudit.safeOutput(c,input,policy,work))residual.add(c);
            // 최초·n번째 선택 강제 규칙: 앵커 규칙은 앵커 대상 자리의 보호 표식을 순번에 세어 선택하고, 앵커 없는 정규식은 같은 규칙이 일치하는
            // 자리의 보호 표식으로 순번이 밀린 경우(AFTER_PROTECTED)만 선택 대상이 아니다. 그 밖의 선택 발생은 원문이면 잔존이다(M07).
            for(CandidateResolver.Group group:scan.groups)for(CandidateResolver.Selection s:group.members)if(CandidateResolver.modifies(s.action)&&!(s.candidate.evidence.contains(ForcedEvidence.SELECTED_OCCURRENCE)&&s.candidate.evidence.contains(ForcedEvidence.AFTER_PROTECTED))){Candidate c=s.candidate;String value=EncodedSpan.value(input.original(),c,work);
                if(protectedValue(value,s,work))continue;
                // 원문 단계 값에 인코딩 표기(%XX·문자 참조·escape)가 남아 있으면 디코딩 논리값으로도 판정한다. 디코딩 값이 정책을 충족하면
                // 인코딩 표기는 단위별로 같은 문자를 나타내므로 더 많은 정보를 드러내지 않는다(보호 합성의 논리 좌표 판정과 같은 기준).
                EncodedSpan decoded=(c.encodingDepth==EncodedSpan.BASE64?c.innerDepth:c.encodingDepth)==0?EncodedSpan.of(value,EncodedSpan.DECODED,work):null;
                if(decoded!=null&&!decoded.logical().equals(value)&&protectedValue(decoded.logical(),s,work))continue;
                residual.add(c);}
            // 검사 자체는 끝까지 수행했으므로 완전성은 COMPLETE이며, 보호되지 않은 값은 residual로 따로 알린다.
            return new Result(Completeness.COMPLETE,false,scan.groups,residual,null,null);
        }catch(WorkLimit.Exhausted e){return failure(Completeness.PARTIAL,scan.groups,"WORK_LIMIT");}catch(RuntimeException e){if(structureIncomplete(e))return failure(Completeness.PARTIAL,scan.groups,"INPUT_STRUCTURE_INCOMPLETE");if(auditIncomplete(e))return failure(Completeness.PARTIAL,scan.groups,"INDEPENDENT_AUDIT_INCOMPLETE");return failure(Completeness.FAILED,scan.groups,"VERIFY_FAILED");}
    }
    /** 검사 값이 정책상 이미 보호된 표기인지(완전 제거·봉투 토큰·정책 포맷을 이미 충족한 가림) */
    private static boolean protectedValue(String value,CandidateResolver.Selection s,WorkLimit work){
        Candidate c=s.candidate;if(safe(value,c.type,s.action))return true;
        // 기대 보호 결과는 실제 편집과 같은 액션 실행 계약으로 계산한다(REDACT는 포맷과 무관하게 제거, MASK의 탐지 전용 포맷은 제거).
        String expected=ValueProtection.expected(c.type,s.action,s.format,value,work);
        // 고정폭 필드: 실제 편집과 같이 기대값도 레이아웃 폭 맞춤(fit) 결과다(폭을 넘는 [REDACTED]는 padding만 남음).
        // padding·공백뿐인 필드는 보호할 내용이 없다(독립 감사 uncovered와 같은 규칙).
        if(c.recordWidth>0){if(RecordLayouts.alreadyProtected(c,value))return true;if(expected!=null)expected=RecordLayouts.fit(c,expected);}
        return expected!=null&&expected.equals(value);
    }
    private static boolean safe(String value,PrivacyType type,ProtectionAction action){if(value.equals(MaskPlan.REDACTED)||value.equals(MaskPlan.ENCODED_REDACTED)||KeyVault.isEnvelopeToken(value))return true;return !MandatoryProtection.authentication(type)&&ProtectionMarks.classify(value)==io.javaprivacykit.classification.ProtectionState.FULLY_MASKED&&action==ProtectionAction.MASK;}
    /** 보호 결과 문자열에 짝이 없는 UTF-16 대리 문자가 있는 요청의 진단 코드 */
    public static final String OUTPUT_ENCODING="OUTPUT_ENCODING_INVALID";
    private static boolean malformedUtf16(String v){for(int i=0;i<v.length();i++){char c=v.charAt(i);if(Character.isHighSurrogate(c)){if(i+1<v.length()&&Character.isLowSurrogate(v.charAt(i+1))){i++;continue;}return true;}if(Character.isLowSurrogate(c))return true;}return false;}
    /** 입력 문자 수가 maxInputChars를 넘은 요청의 진단 코드 */
    public static final String INPUT_LIMIT="INPUT_LIMIT_EXCEEDED";
    private static Result failure(Completeness status,List<CandidateResolver.Group> groups,String reason){return new Result(status,true,groups,Collections.<Candidate>emptyList(),reason.equals("WORK_LIMIT")||reason.equals(INPUT_LIMIT)?"[JPK:UNSCANNED]":"[REDACTED]",reason);}
}
