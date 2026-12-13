package io.javaprivacykit.internal.text;

import io.javaprivacykit.classification.PrivacyType;
import java.util.*;

/** 전화번호의 국내 국번과 국제 접두어를 구분하는 형식 모델. 탐지와 기본 보호 포맷이 같은 경계를 사용한다. */
public final class PhoneFacts {
    private static final Set<String> AREA=Collections.unmodifiableSet(new HashSet<String>(Arrays.asList("031","032","033","041","042","043","044","051","052","053","054","055","061","062","063","064","070","080")));
    /** 전화번호 구간: 국번(prefix)·가운데 번호(middle) 길이, 숫자 수(end), 유형 */
    public static final class Span {public final int prefix,middle,end;public final PrivacyType type;Span(int p,int m,int e,PrivacyType t){prefix=p;middle=m;end=e;type=t;}}
    private PhoneFacts(){}
    /** @return 국내·국제 전화번호 구간(형식이 아니면 null) */
    public static Span parse(String value){
        StringBuilder d=new StringBuilder();List<Integer> offsets=new ArrayList<Integer>();
        boolean international=!value.isEmpty()&&NormalizedText.foldWidth(value.charAt(0))=='+';int i=international?1:0;
        for(;i<value.length();i++){char c=(char)NormalizedText.foldWidth(value.charAt(i));if(SyntaxChars.digit(c)||SyntaxChars.maskMark(c)){d.append(c);offsets.add(i);}else if(c!='-'&&c!=' '&&c!='.'&&c!='('&&c!=')')return null;}
        String digits=d.toString();int n=digits.length(),p;PrivacyType type;
        if(international){
            if(n<8||n>15||digits.charAt(0)=='0')return null;
            if(digits.startsWith("82")){String local="0"+digits.substring(2);p=domesticPrefix(local);if(p<0)return null;p+=1;}
            else {int separator=firstSeparator(value,1);if(separator<2||separator>4)return null;p=separator-1;}
            type=digits.startsWith("82")?(digits.startsWith("8210")||digits.startsWith("8211")||digits.startsWith("8216")||digits.startsWith("8217")||digits.startsWith("8218")||digits.startsWith("8219")?PrivacyType.PHONE_MOBILE:PrivacyType.PHONE_LANDLINE):PrivacyType.PHONE_INTL;
        }else{p=domesticPrefix(digits);if(p<0)return null;type=digits.startsWith("01")?PrivacyType.PHONE_MOBILE:PrivacyType.PHONE_LANDLINE;}
        int middle=n-p-4;
        // 구분자 없는 국제 번호("+821000004321")는 국가·국번 구조를 확정하지 않고 앞 세 자리와 마지막 네 자리만 남긴다.
        if(international&&value.indexOf(' ')<0&&value.indexOf('-')<0&&value.indexOf('.')<0&&value.indexOf('(')<0){p=3;middle=n-p-4;return middle>=1?new Span(p,middle,n,type):null;}
        // 국제 번호(국가+지역+국번+가입자): 구분자로 나뉜 마지막 4자리 앞 그룹(3~4자리)을 가운데 번호로 본다("+1-202-555-0199").
        if((middle<3||middle>4)&&international&&!digits.startsWith("82")){int[] g=groups(value);if(g!=null){middle=g[0];p=n-4-middle;}}
        if(middle<3||middle>4)return null;
        return new Span(p,middle,n,type);
    }
    private static int domesticPrefix(String d){if(d.startsWith("02"))return 2;if(d.length()<3)return -1;
        // 평생번호·안심번호(0502~0508)는 네 자리 식별번호다.
        if(d.startsWith("050")&&d.length()>3&&d.charAt(3)>='2'&&d.charAt(3)<='8')return 4;String p=d.substring(0,3);return AREA.contains(p)||Arrays.asList("010","011","016","017","018","019").contains(p)?3:-1;}
    /** 구분자(-·공백)로 나뉜 그룹 3개 이상이고 마지막이 4자리면 그 앞 그룹 길이(3~4)를 반환한다. */
    private static int[] groups(String value){
        // 정규식 없이 직접 그룹 길이를 센다(연속 구분자는 하나로 본다).
        java.util.List<Integer> lengths=new java.util.ArrayList<Integer>();int run=0;
        for(int i=1;i<value.length();i++){char c=value.charAt(i);
            if(c=='-'||c==' '){if(run>0)lengths.add(run);run=0;}
            else if(SyntaxChars.digit(c)||SyntaxChars.maskMark(c))run++;else return null;}
        if(run>0)lengths.add(run);
        if(lengths.size()<3)return null;int last=lengths.get(lengths.size()-1),mid=lengths.get(lengths.size()-2);
        return last==4&&mid>=3&&mid<=4?new int[]{mid}:null;}
    private static int firstSeparator(String s,int a){for(int i=a;i<s.length();i++)if(s.charAt(i)=='-'||s.charAt(i)==' ')return i;return -1;}
}
