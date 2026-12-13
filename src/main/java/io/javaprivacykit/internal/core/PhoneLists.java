package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.PhoneFacts;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.HashMap;
import java.util.Map;

/**
 * 전화번호 나열 관계 근거. 같은 행의 쉼표 나열 안에 구분자로 형식이 확정된 전화번호가 있으면, 구분자 없는 번호 항목도
 * 같은 목록의 전화번호로 본다. 이전 후보나 조회 순서에 의존하지 않고 원문 행 단위로 한 번 계산한다.
 */
final class PhoneLists {
    static final String EVIDENCE="PHONE_LIST_RELATION";
    private final String s;private final WorkLimit work;
    /** 행 시작 → 형식 확정 전화번호를 포함한 목록인지 */
    private final Map<Integer,Boolean> lines=new HashMap<Integer,Boolean>();
    PhoneLists(String text,WorkLimit work){this.s=text;this.work=work;}
    /** at에서 시작하는 항목이 형식 확정 전화번호를 포함한 같은 행 쉼표 목록의 전화번호 항목인지 */
    boolean supports(int at){
        if(at<0||at>=s.length())return false;
        int[] item=item(at);if(item==null||item[0]!=at)return false;
        if(PhoneFacts.parse(s.substring(item[0],item[1]))==null)return false;
        int line=at;while(line>0&&s.charAt(line-1)!='\n'&&s.charAt(line-1)!='\r'){work.spend(1);line--;}
        Boolean listed=lines.get(line);
        if(listed==null){listed=formattedList(line);lines.put(line,listed);}
        // 목록 근거는 다른 항목의 형식에서 온다: 항목 자체만 형식을 가진 단독 번호는 목록 근거가 아니다.
        return listed&&separatorCount(line)>0;
    }
    /** 항목 경계: 쉼표·행 경계로 나뉜 앞뒤 공백 제외 구간 */
    private int[] item(int at){
        int a=at;while(a>0&&s.charAt(a-1)!=','&&s.charAt(a-1)!='\n'&&s.charAt(a-1)!='\r'){work.spend(1);a--;}
        int b=at;while(b<s.length()&&s.charAt(b)!=','&&s.charAt(b)!='\n'&&s.charAt(b)!='\r'){work.spend(1);b++;}
        while(a<b&&s.charAt(a)==' ')a++;while(b>a&&s.charAt(b-1)==' ')b--;
        return b>a?new int[]{a,b}:null;
    }
    /** 행의 쉼표 항목 중 구분자('-')로 형식이 확정된 전화번호가 둘 이상의 항목 목록 안에 있는지 */
    private boolean formattedList(int line){
        int end=line;while(end<s.length()&&s.charAt(end)!='\n'&&s.charAt(end)!='\r')end++;
        work.spend(end-line+1L);
        String[] parts=s.substring(line,end).split(",",-1);if(parts.length<2)return false;
        int formatted=0,phones=0;
        for(String p:parts){String v=p.trim();if(v.isEmpty())return false;
            PhoneFacts.Span phone=PhoneFacts.parse(v);if(phone==null)return false;
            phones++;if(v.indexOf('-')>0)formatted++;}
        return formatted>0&&phones==parts.length;
    }
    private int separatorCount(int line){int n=0;for(int i=line;i<s.length()&&s.charAt(i)!='\n'&&s.charAt(i)!='\r';i++)if(s.charAt(i)==',')n++;return n;}
}
