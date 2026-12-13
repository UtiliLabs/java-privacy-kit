package io.javaprivacykit.internal.core;

import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.ProtectionState;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * 값 자체가 아닌 좌표·검증·근거 및 규칙 의도만 보관하는 불변 후보.
 * 근거(evidence)는 형식 검증·직접 필드 역할·관계·역할 반박 등 의미 판정 근거이며 후보 경쟁(CandidateCompetition)이 사용한다.
 * 변경 메서드는 항상 새 후보를 반환하므로 경쟁·병합이 원래 후보를 수정하지 않는다.
 */
public final class Candidate {
    public enum Origin { FORMAT, FIELD, RELATION, STRUCTURE, FORCED, CUSTOM, AUDIT, LAYOUT }
    /** 명시 필드명 근거(직접 필드 역할) */
    public static final String FIELD_NAME = "FIELD_NAME";
    public final int start, end, score, priority;
    public final PrivacyType type;
    public final String ruleId;
    public final Origin origin;
    public final ValidatorResult validation;
    public final ProtectionAction action;
    public final String format;
    /** 의미 판정 근거(불변, 순서 보존·중복 없음) */
    public final List<String> evidence;
    /** 탐지 시점에 확정된 원문 보호 상태. null이면 원문에서 다시 분류한다. */
    public final ProtectionState state;
    final int encodingDepth;
    /** Base64 컨테이너 후보({@link EncodedSpan#BASE64})의 디코딩 논리값 안 구간 [innerStart,innerEnd). 그 밖의 후보는 -1. */
    final int innerStart, innerEnd;
    /** Base64 컨테이너 후보의 디코딩 논리값 안에서 다시 적용할 인코딩 단계(0이면 논리값 그대로). 한 단계만 허용한다. */
    final int innerDepth;
    final int recordWidth; final java.nio.charset.Charset recordCharset; final String padding;
    public Candidate(int start, int end, PrivacyType type, String ruleId, Origin origin, int score,
                     int priority, ValidatorResult validation, ProtectionAction action, String format) {
        this(start,end,type,ruleId,origin,score,priority,validation,action,format,0,null,"*");
    }
    Candidate(int start,int end,PrivacyType type,String ruleId,Origin origin,int score,int priority,ValidatorResult validation,ProtectionAction action,String format,int recordWidth,java.nio.charset.Charset recordCharset,String padding){
        this(start,end,type,ruleId,origin,score,priority,validation,action,format,recordWidth,recordCharset,padding,0,-1,-1,0,Collections.<String>emptyList(),null);
    }
    private Candidate(int start,int end,PrivacyType type,String ruleId,Origin origin,int score,int priority,ValidatorResult validation,ProtectionAction action,String format,int recordWidth,java.nio.charset.Charset recordCharset,String padding,int encodingDepth,int innerStart,int innerEnd,int innerDepth,List<String> evidence,ProtectionState state){
        this.encodingDepth=encodingDepth;this.innerStart=innerStart;this.innerEnd=innerEnd;this.innerDepth=innerDepth;this.recordWidth=recordWidth;this.recordCharset=recordCharset;this.padding=padding;
        // 좌표는 반열린 구간 [start,end)이며 빈 구간·음수 좌표·범위 밖 점수는 후보가 될 수 없다.
        if (start < 0 || end <= start || score < 0 || score > 100) throw new IllegalArgumentException("CANDIDATE_RANGE");
        this.start=start; this.end=end; this.type=Objects.requireNonNull(type); this.ruleId=Objects.requireNonNull(ruleId);
        this.origin=Objects.requireNonNull(origin); this.score=score; this.priority=priority;
        this.validation=Objects.requireNonNull(validation); this.action=action; this.format=format;
        this.evidence=evidence; this.state=state;
    }
    /** 같은 의도와 근거를 원문 좌표·인코딩 깊이만 바꿔 복사한다(디코딩 뷰 → 원문 역매핑). */
    Candidate remap(int a,int b,int depth){return new Candidate(a,b,type,ruleId,origin,score,priority,validation,action,format,recordWidth,recordCharset,padding,depth,innerStart,innerEnd,innerDepth,evidence,state);}
    /** 디코딩 논리값 [a,b)에서 확정한 후보를 인코딩 컨테이너 원문 구간 [start,end)의 후보로 옮긴다(논리 구간은 내부 좌표, 후보 자신의 인코딩 단계는 내부 단계로 보존). */
    Candidate encodedIn(int start,int end,int depth,int a,int b){if(a<0||b<=a)throw new IllegalArgumentException("CANDIDATE_RANGE");return new Candidate(start,end,type,ruleId,origin,score,priority,validation,action,format,recordWidth,recordCharset,padding,depth,a,b,encodingDepth,evidence,state);}
    /** 근거를 추가한 새 후보. 이미 있으면 같은 후보를 반환한다. */
    public Candidate evidence(String item){
        if(evidence.contains(Objects.requireNonNull(item)))return this;
        List<String> next=new ArrayList<String>(evidence.size()+1);next.addAll(evidence);next.add(item);
        return new Candidate(start,end,type,ruleId,origin,score,priority,validation,action,format,recordWidth,recordCharset,padding,encodingDepth,innerStart,innerEnd,innerDepth,Collections.unmodifiableList(next),state);
    }
    /** 여러 근거를 순서대로 합친 새 후보 */
    public Candidate evidence(List<String> items){Candidate c=this;for(String item:items)c=c.evidence(item);return c;}
    /** 원문 보호 상태를 지정한 새 후보 */
    public Candidate state(ProtectionState value){return new Candidate(start,end,type,ruleId,origin,score,priority,validation,action,format,recordWidth,recordCharset,padding,encodingDepth,innerStart,innerEnd,innerDepth,evidence,value);}
    /** 검증 결과를 바꾼 새 후보 */
    public Candidate validator(ValidatorResult value){return new Candidate(start,end,type,ruleId,origin,score,priority,Objects.requireNonNull(value),action,format,recordWidth,recordCharset,padding,encodingDepth,innerStart,innerEnd,innerDepth,evidence,state);}
    /** 명시 강제 규칙 출처로 바꾼 새 후보(강제 보호 의도는 경쟁으로 제거되지 않는다) */
    public Candidate forced(){return new Candidate(start,end,type,ruleId,Origin.FORCED,score,priority,validation,action,format,recordWidth,recordCharset,padding,encodingDepth,innerStart,innerEnd,innerDepth,evidence,state);}
    /** 명시 액션을 지정한 새 후보 */
    public Candidate action(ProtectionAction value){return new Candidate(start,end,type,ruleId,origin,score,priority,validation,value,format,recordWidth,recordCharset,padding,encodingDepth,innerStart,innerEnd,innerDepth,evidence,state);}
    /** 같은 의도·근거를 다른 원문 구간으로 옮긴 새 후보 */
    public Candidate moved(int a,int b){return new Candidate(a,b,type,ruleId,origin,score,priority,validation,action,format,recordWidth,recordCharset,padding,encodingDepth,innerStart,innerEnd,innerDepth,evidence,state);}
    /** 명시 필드 역할 근거(필드 출처 또는 FIELD_NAME 근거) */
    public boolean explicitField(){return origin==Origin.FIELD||evidence.contains(FIELD_NAME);}
    public String toString() { return "Candidate["+type+","+start+","+end+","+origin+"]"; }
}
