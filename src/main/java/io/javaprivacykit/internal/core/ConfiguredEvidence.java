package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.*;

/** 설정 기반 사전·필드 키 확장. 원본 좌표 후보만 제공한다. */
public final class ConfiguredEvidence implements Detector {
    private final List<Object[]> keys=new ArrayList<Object[]>();private final List<Entry> entries=new ArrayList<Entry>();private final int before,after;
    private static final class Entry {final String id,value;final PrivacyType type;final boolean context,sensitive,boundary;Entry(String id,String v,PrivacyType t,boolean c,boolean s,boolean b){this.id=id;value=v;type=t;context=c;sensitive=s;boundary=b;}}
    public ConfiguredEvidence(Map<String,Set<String>> context,List<Object[]> keyRules,List<Map<String,Object>> dictionaries,int before,int after){this.before=before;this.after=after;for(Object[] row:keyRules)keys.add(row.clone());for(Map.Entry<String,Set<String>> x:context.entrySet())for(String t:x.getValue())entries.add(new Entry("context."+t,x.getKey(),PrivacyType.of(t),true,false,true));for(Map<String,Object> d:dictionaries){if(Boolean.FALSE.equals(d.get("enabled")))continue;Object list=d.get("entries");if(!(list instanceof Iterable))continue;for(Object v:(Iterable<?>)list)if(v instanceof String&&!((String)v).isEmpty())entries.add(new Entry("DICTIONARY:"+d.get("id"),(String)v,PrivacyType.of((String)d.get("type")),"CONTEXT".equals(d.get("purpose")),Boolean.TRUE.equals(d.get("caseSensitive")),!"EXACT".equals(d.get("matchMode"))));}}
    public void collect(SourceText input,LexicalIndex index,CandidateSink sink,WorkLimit work){String raw=input.original();if(!keys.isEmpty()||!entries.isEmpty()){if(StructuredFields.format(input)==InputFormat.TEXT){for(FieldStructure.Field f:new FieldStructure().scan(input,work))field(input.view().substring(f.keyStart,f.keyEnd),input.start(f.valueStart),input.end(f.valueEnd),raw,sink,work);}else for(StructuredFields.Value v:StructuredFields.read(input,work))field(v.key,v.start,v.end,raw,sink,work);}
        for(Entry e:entries){if(e.context)continue;for(int p=0;p<=raw.length()-e.value.length();p++){work.spend(1);if(!raw.regionMatches(!e.sensitive,p,e.value,0,e.value.length()))continue;work.spend(e.value.length());int end=p+e.value.length();if(e.boundary&&(!boundary(raw,p)||!boundary(raw,end)))continue;if(!input.boundary(p)||!input.boundary(end))continue;
            // EXACT 일치는 입력 전체(앞뒤 공백 제외)가 사전 값과 같을 때만 후보다(필드 값 전체 일치는 field()가 처리).
            if(!e.boundary&&!(raw.substring(0,p).trim().isEmpty()&&raw.substring(end).trim().isEmpty()))continue;
            // 형식 검증 유형의 사전 값은 탐지 후보와 무관하게 원문 값 자체를 검증한다(실패 값은 후보가 아니다).
            ValidatorResult v=ValidatorResult.NOT_APPLICABLE;if(ValidatedValue.required(e.type)){if(!ValidatedValue.matches(raw,e.type,p,end,work))continue;v=ValidatorResult.PASSED;}
            // 같은 유형의 문맥 사전 값이 앞뒤 문맥 범위 안에 있으면 확정 점수, 없으면 문맥 부족 점수(공통 탐지 모드 임계로 판정)다.
            boolean context=contextNear(raw,p,end,e.type,work);
            Candidate c=new Candidate(p,end,e.type,e.id,Candidate.Origin.CUSTOM,context?90:CONTEXTLESS,0,v,null,null);
            sink.add(context?c.evidence(DICTIONARY_CONTEXT):c);p=end-1;}}
    }
    /** 필드 키 후보: 사용자 fieldKey 규칙은 내장 키 사전에 없는 키만 대상이다(API-08). 문맥 사전 키는 caseSensitive 설정대로 비교한다(CFG-04). */
    private void field(String key,int a,int b,String raw,CandidateSink sink,WorkLimit work){if(b<=a)return;for(Object[] row:keys){work.spend(1);if(!RoleDictionary.builtInKey(key)&&((RulePattern)row[0]).matchesAll(key,Math.max(1,work.remaining()),work))emit(sink,PrivacyType.of((String)row[1]),"fieldKey."+row[1],a,b,ValidatorResult.NOT_APPLICABLE);}
        // 문맥 키워드·문맥 사전 값과 같은 이름의 필드("정산참조=값")만 해당 유형 후보다. 키워드 근처의 다른 필드 값은
        // 후보가 아니며, 문맥 근거는 사전 후보 판정(contextNear)에만 쓴다(보호 후 길이 변화로 재검사 결과가 달라지지 않음).
        // 확정 검증 유형(카드·사업자·법인·IBAN·IP·MAC)은 후보 사전과 같이 값 자체가 검증을 통과해야 그 유형 후보다(M64).
        for(Entry e:entries)if(e.context){work.spend(1);if((e.sensitive?key.equals(e.value):key.equalsIgnoreCase(e.value))&&!Validators.invalid(e.type,raw.substring(a,b)))emit(sink,e.type,e.id,a,b,ValidatorResult.NOT_APPLICABLE);}}
    /** 문맥 없는 사전 일치 점수: BALANCED(65)·PRECISION 임계 미만, PROTECTION(40) 임계 이상 */
    private static final int CONTEXTLESS=60;
    static final String DICTIONARY_CONTEXT="DICTIONARY_CONTEXT";
    /** [a,b) 주변(설정 앞뒤 문맥 범위)에 같은 유형의 문맥 사전 값이 있는지 */
    private boolean contextNear(String raw,int a,int b,PrivacyType type,WorkLimit work){for(Entry x:entries)if(x.context&&x.type.equals(type)&&near(raw,a,b,x,work))return true;return false;}
    private boolean near(String raw,int a,int b,Entry e,WorkLimit work){int start=Math.max(0,a-before),end=Math.min(raw.length(),b+after);for(int p=start;p<=end-e.value.length();p++){work.spend(1);if(p>=a&&p<b)continue;if(raw.regionMatches(!e.sensitive,p,e.value,0,e.value.length())&&(!e.boundary||boundary(raw,p)&&boundary(raw,p+e.value.length())))return true;}return false;}
    private static boolean boundary(String s,int p){return p==0||p==s.length()||!Character.isLetterOrDigit(s.codePointBefore(p))||!Character.isLetterOrDigit(s.codePointAt(p));}
    private static void emit(CandidateSink sink,PrivacyType t,String id,int a,int b,ValidatorResult v){sink.add(new Candidate(a,b,t,id,Candidate.Origin.CUSTOM,90,0,v,null,null));}
}
