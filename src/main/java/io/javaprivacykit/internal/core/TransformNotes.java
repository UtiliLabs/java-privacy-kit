package io.javaprivacykit.internal.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 요청 하나의 보호 변환 결과 기록. 키 없음에 따른 안전 대체, 사용자 보호기 실패, 해시 위험 같은 실행 결과를
 * 값 문자열과 분리해 결과 객체의 경고·항목 사유·완전성으로 전달한다. 원문 값은 기록하지 않는다.
 */
public final class TransformNotes {
    private final Set<String> warnings=new LinkedHashSet<String>();
    private final Map<Candidate,List<String>> reasons=new IdentityHashMap<Candidate,List<String>>();
    private Candidate current;private boolean partial;
    /** 이후 기록할 사유의 대상 후보 */
    void current(Candidate c){current=c;}
    /** 요청 경고(중복 없이 순서 보존) */
    public void warn(String code){warnings.add(code);}
    /** 현재 후보 항목의 처리 사유 */
    public void reason(String code){if(current==null)return;List<String> list=reasons.get(current);if(list==null){list=new ArrayList<String>();reasons.put(current,list);}if(!list.contains(code))list.add(code);}
    /** 요청한 보호를 그대로 수행하지 못했으므로 결과는 부분 완료다(값은 안전 대체됨). */
    public void partial(){partial=true;}
    public List<String> warnings(){return Collections.unmodifiableList(new ArrayList<String>(warnings));}
    public List<String> reasons(Candidate c){List<String> list=reasons.get(c);return list==null?Collections.<String>emptyList():Collections.unmodifiableList(list);}
    public boolean isPartial(){return partial;}
}
