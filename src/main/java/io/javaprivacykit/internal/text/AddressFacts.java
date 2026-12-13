package io.javaprivacykit.internal.text;

import io.javaprivacykit.classification.PrivacyType;
import java.util.*;

/** 국내 주소의 행정구역·도로/지번·상세 위치를 분리하는 중립 좌표 모델. 실제 주소 명부를 사용하지 않는다. */
public final class AddressFacts {
    private static final Set<String> REGION = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
        "서울","서울특별시","부산","부산광역시","대구","대구광역시","인천","인천광역시","광주","광주광역시",
        "대전","대전광역시","울산","울산광역시","세종","세종특별자치시","경기","경기도","강원","강원도","강원특별자치도",
        "충북","충청북도","충남","충청남도","전북","전라북도","전북특별자치도","전남","전라남도","경북","경상북도","경남","경상남도","제주","제주도","제주특별자치도")));
    /** 주소 구간: 시작·상세 위치 시작·끝 좌표와 유형 */
    public static final class Span {
        public final int start, detail, end; public final PrivacyType type;
        Span(int a,int d,int b,PrivacyType t){start=a;detail=d;end=b;type=t;}
    }
    private AddressFacts(){}
    /** @return a에서 시작하는 주소 구간(explicit이면 행정구역 없이도 허용, 아니면 null) */
    public static Span at(String s,int a,boolean explicit,WorkLimit w){
        if(a<0||a>=s.length()||!SyntaxChars.hangul(s.charAt(a))||a>0&&Character.isLetterOrDigit(s.charAt(a-1)))return null;
        int p=wordEnd(s,a,w);if(p==a)return null;
        boolean regional=REGION.contains(s.substring(a,p));if(!regional&&!explicit)return null;
        // 행정구역 다음 도로명/법정동과 건물·지번 숫자가 연결될 때만 후보로 확정한다.
        for(int words=0;words<7;words++){
            int start=words==0&&!regional?a:gap(s,p,w);if(start>=s.length()||start==p&&words>0)return null;
            int end=wordEnd(s,start,w);if(end==start)return null;
            String token=s.substring(start,end);int d=gap(s,end,w);
            boolean road=token.endsWith("로")||token.endsWith("길");
            boolean lot=token.endsWith("동")||token.endsWith("리")||token.endsWith("가");
            int numberStart=d;
            if(lot&&SyntaxChars.at(s,d)=='산'){d=gap(s,d+1,w);}
            int b=number(s,d,w);
            // 도로명 + "N번길 M"(샛길 번호 + 건물번호)은 건물번호까지 하나의 상세 주소다("샘플대로 256번길 12").
            if(road&&b>d&&s.startsWith("번길",b)){int x=gap(s,b+2,w),y=number(s,x,w);if(x>b+2&&y>x)b=y;}
            if((road||lot)&&d>end&&b>d){
                // 쉼표 다음 동·층·호는 상세주소에 포함하고 그 밖의 문장 및 업무 필드는 보존한다.
                int last=b;
                for(int detail=0;detail<6;detail++){
                    int x=gap(s,last,w);if(SyntaxChars.at(s,x)==',')x=gap(s,x+1,w);
                    if(x==last)break;
                    int y=number(s,x,w);if(y==x)break;
                    char c=SyntaxChars.at(s,y);
                    if(c=='동'||c=='층'||c=='호'){last=y+1;continue;}
                    if(allMasked(s,x,y)){last=y;continue;}
                    break;
                }
                return new Span(a,numberStart,last,road?PrivacyType.ADDRESS_ROAD:PrivacyType.ADDRESS_LOT);
            }
            if(!(token.endsWith("시")||token.endsWith("군")||token.endsWith("구")||token.endsWith("읍")||token.endsWith("면")||token.endsWith("동")||token.endsWith("리")))return null;
            p=end;
        }return null;
    }
    private static int wordEnd(String s,int p,WorkLimit w){int a=p;while(p<s.length()&&(SyntaxChars.hangul(s.charAt(p))||p>a&&SyntaxChars.digit(s.charAt(p)))&&p-a<40){w.spend(1);p++;}return p;}
    private static int gap(String s,int p,WorkLimit w){int a=p;while(p<s.length()&&(s.charAt(p)==' '||s.charAt(p)=='\t')&&p-a<16){w.spend(1);p++;}return p;}
    private static int number(String s,int p,WorkLimit w){int a=p;while(p<s.length()&&digitOrMask(s.charAt(p))&&p-a<12){w.spend(1);p++;}if(p==a||digitOrMask(SyntaxChars.at(s,p)))return a;if(SyntaxChars.at(s,p)=='-'&&digitOrMask(SyntaxChars.at(s,p+1))){int next=p+1;while(next<s.length()&&digitOrMask(s.charAt(next))&&next-p<13){w.spend(1);next++;}if(digitOrMask(SyntaxChars.at(s,next)))return a;p=next;}return p;}
    private static boolean digitOrMask(char c){return SyntaxChars.digit(c)||SyntaxChars.maskMark(c);}
    private static boolean allMasked(String s,int a,int b){for(int i=a;i<b;i++)if(!SyntaxChars.maskMark(s.charAt(i)))return false;return true;}
    /** @return 값 전체가 하나의 주소일 때의 원문 좌표 구간(아니면 null) */
    public static Span entire(String value,WorkLimit w){NormalizedText s=new NormalizedText(value,Math.max(1,value.length()),w);Span p=at(s.view(),0,true,w);if(p==null||p.end!=s.view().length())return null;return new Span(s.start(p.start),s.start(p.detail),s.end(p.end),p.type);}
}
