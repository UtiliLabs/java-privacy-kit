package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import java.util.*;

/**
 * 시작 위치로 정렬한 구간 색인(보호 의무·후보 그룹의 포함/겹침 질의). 이미 정렬된 입력은 선형으로 구성하고 질의는 이진 탐색으로
 * 처리해 후보 수에 비례한 재스캔을 피한다. 구성 중 작업량이 소진되면 불완전 색인이 되어 모든 질의가 false(확인 불가)다.
 */
public final class CoverageIndex {
    private final int[] starts,ends,maxEnd;
    private final PrivacyType[] types;
    private final boolean complete;

    /** 후보 구간 색인(유형 포함) */
    public CoverageIndex(List<Candidate> spans,WorkLimit work){
        this(spans.size(),i->spans.get(i).start,i->spans.get(i).end,i->spans.get(i).type,work);
    }
    /** 후보 그룹 구간 색인(유형 없음, 겹침 질의용) */
    static CoverageIndex ofGroups(List<CandidateResolver.Group> groups,WorkLimit work){
        return new CoverageIndex(groups.size(),i->groups.get(i).start,i->groups.get(i).end,i->null,work);
    }
    private CoverageIndex(int n,java.util.function.IntUnaryOperator start,java.util.function.IntUnaryOperator end,
                          java.util.function.IntFunction<PrivacyType> type,WorkLimit work){
        int[] s=new int[n],e=new int[n];PrivacyType[] t=new PrivacyType[n];boolean ok=true;
        try{
            boolean sorted=true;
            for(int i=0;i<n;i++){work.spend(1);s[i]=start.applyAsInt(i);e[i]=end.applyAsInt(i);t[i]=type.apply(i);if(i>0&&s[i]<s[i-1])sorted=false;}
            if(!sorted){
                // 정렬되지 않은 입력만 n log n 비용으로 정렬한다.
                work.spend((long)n*(1+Integer.SIZE-Integer.numberOfLeadingZeros(Math.max(1,n))));
                Integer[] order=new Integer[n];for(int i=0;i<n;i++)order[i]=i;
                final int[] fs=s,fe=e;Arrays.sort(order,Comparator.<Integer>comparingInt(i->fs[i]).thenComparingInt(i->fe[i]));
                int[] s2=new int[n],e2=new int[n];PrivacyType[] t2=new PrivacyType[n];
                for(int i=0;i<n;i++){s2[i]=s[order[i]];e2[i]=e[order[i]];t2[i]=t[order[i]];}s=s2;e=e2;t=t2;
            }
        }catch(WorkLimit.Exhausted x){ok=false;}
        int[] m=new int[n];for(int i=0;i<n;i++)m[i]=i==0?e[i]:Math.max(m[i-1],e[i]);
        starts=s;ends=e;types=t;maxEnd=m;complete=ok;
    }
    /** 구성이 작업량 안에서 끝났는지 */
    public boolean complete(){return complete;}
    /** 같은 유형 구간 하나가 [a,b)를 완전히 포함하는지(불완전 색인·작업량 소진이면 false) */
    public boolean contains(PrivacyType type,int a,int b,WorkLimit work){
        if(!complete)return false;
        try{work.spend(1);
            for(int i=last(a,work);i>=0&&maxEnd[i]>a;i--){work.spend(1);if(ends[i]>=b&&starts[i]<=a&&(type==null||type.equals(types[i])))return true;}
            return false;
        }catch(WorkLimit.Exhausted x){return false;}
    }
    /** [a,b)와 겹치는 구간이 있는지(불완전 색인이면 겹침으로 간주해 보수적으로 true) */
    public boolean overlaps(int a,int b,WorkLimit work){
        if(!complete)return true;
        work.spend(1);int i=last(b-1,work);return i>=0&&maxEnd[i]>a;
    }
    /** 시작 위치가 p 이하인 마지막 구간 번호(없으면 -1), 이진 탐색 */
    private int last(int p,WorkLimit work){int lo=0,hi=starts.length-1,found=-1;while(lo<=hi){work.spend(1);int mid=(lo+hi)>>>1;if(starts[mid]<=p){found=mid;lo=mid+1;}else hi=mid-1;}return found;}
}
