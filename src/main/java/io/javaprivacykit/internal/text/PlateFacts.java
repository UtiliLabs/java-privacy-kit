package io.javaprivacykit.internal.text;

/** 번호판의 제한된 공통 구문·좌표 모델. 정책, 점수 및 탐지 후보를 생성하지 않는다. */
public final class PlateFacts {
    private static final String OLD_USAGE = "가나다라마바사아자차카타파하";
    private static final String PRIVATE_USAGE = "가나다라마거너더러머버서어저고노도로모보소오조구누두루무부수우주";
    private static final java.util.Set<String> REGIONS = java.util.Collections.unmodifiableSet(new java.util.HashSet<String>(java.util.Arrays.asList("서울","부산","대구","인천","광주","대전","울산","세종","경기","강원","충북","충남","전북","전남","경북","경남","제주")));
    private static final String USAGE="가나다라마거너더러머버서어저고노도로모보소오조구누두루무부수우주바사아자배하허호";
    private PlateFacts() {}
    /** 번호판 구간: 시작·끝·일련번호 시작 좌표, 지역·이륜차 여부 */
    public static final class Span {
        public final int start, end, serial;
        public final boolean regional, motorcycle;
        Span(int start,int end,int serial,boolean regional,boolean motorcycle){
            this.start=start;this.end=end;this.serial=serial;this.regional=regional;this.motorcycle=motorcycle;
        }
    }
    /** 명시 보호값의 일련번호 시작을 원문 좌표로 반환한다. 전체 형식이 불명확하면 -1. */
    public static int serialStart(String original){
        NormalizedText view=new NormalizedText(original,Math.max(1,original.length()),new WorkLimit(Math.max(1024,original.length()*4L)));
        Span f=at(view.view(),0);
        return f!=null&&f.end==view.view().length()?view.start(f.serial):-1;
    }
    static boolean region(String s,int a){return a>=0&&a+2<=s.length()&&REGIONS.contains(s.substring(a,a+2));}
    /** @return a에서 시작하는 번호판 구간(없으면 null) */
    public static Span at(String s,int a){
        if(a<0||a>=s.length()||SyntaxChars.word(SyntaxChars.at(s,a-1))||SyntaxChars.hangul(SyntaxChars.at(s,a-1)))return null;
        boolean region=region(s,a);
        int i=region?gap(s,a+2):a;
        if(region&&SyntaxChars.hangul(SyntaxChars.at(s,i))){
            // Old motorcycle: province, district token, use symbol, four serial digits.
            int d=i;
            while(SyntaxChars.hangul(SyntaxChars.at(s,d))&&d-i<7)d++;
            if(SyntaxChars.hangul(SyntaxChars.at(s,d)))return null;
            int u=gap(s,d);
            // 시군구 토큰이 조사로 끝나면(사람이·회사가 등) 일반 문장이며 번호판 지역명이 아니다.
            if(d-i>=1&&d-i<=5&&u>d&&OLD_USAGE.indexOf(SyntaxChars.at(s,u))>=0&&"이가은는을를의에도".indexOf(SyntaxChars.at(s,d-1))<0){
                Span m=serial(s,a,gap(s,u+1),true,true);if(m!=null)return m;
            }
            if(d-i>=2&&d-i<=6&&OLD_USAGE.indexOf(SyntaxChars.at(s,d-1))>=0)
                return serial(s,a,gap(s,d),true,true);
            return null;
        }
        int b=i;
        while(SyntaxChars.digit(SyntaxChars.at(s,b))&&b-i<4)b++;
        if(b-i>=2&&b-i<=3){
            int u=gap(s,b);
            if(USAGE.indexOf(SyntaxChars.at(s,u))>=0)return serial(s,a,gap(s,u+1),region,false);
        }
        // Article 5(2), national motorcycle class digit and private use letter + digit.
        if(!region&&b-i==1&&s.charAt(i)!='0'){
            int u=gap(s,b);
            if(PRIVATE_USAGE.indexOf(SyntaxChars.at(s,u))>=0){
                int v=gap(s,u+1);char digit=SyntaxChars.at(s,v);
                if(digit>='1'&&digit<='9')return serial(s,a,gap(s,v+1),false,true);
            }
        }
        return null;
    }
    // No cross-record join; bounded horizontal whitespace and a single dash.
    private static int gap(String s,int p){
        int a=p;boolean dash=false;
        while(p-a<8){char ch=SyntaxChars.at(s,p);if(ch==' '||ch=='\t')p++;else if(ch=='-'&&!dash){dash=true;p++;}else break;}
        return p;
    }
    private static Span serial(String s,int a,int d,boolean regional,boolean motorcycle){
        int e=d+4;if(e>s.length())return null;
        for(int i=d;i<e;i++){char c=s.charAt(i);if(!SyntaxChars.digit(c)&&!SyntaxChars.maskMark(c)&&c!='×')return null;}
        char after=SyntaxChars.at(s,e);if(SyntaxChars.word(after)||SyntaxChars.hangul(after)||SyntaxChars.maskMark(after)||after=='×')return null;
        return new Span(a,e,d,regional,motorcycle);
    }
}
