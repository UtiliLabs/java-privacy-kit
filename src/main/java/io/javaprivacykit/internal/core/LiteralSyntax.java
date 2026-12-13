package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;


/** 고정된 리터럴과 바인딩 구문을 직접 확인하며 동적 정규식을 실행하지 않는다. */
final class LiteralSyntax {
    private LiteralSyntax() {}
    /** 날짜 형태(중립 구문 사실, 탐지·감사 공용): yyyy-mm-dd·yyyy.mm.dd·yyyy/mm/dd 또는 19xx·20xx로 시작하는 8자리 숫자 */
    public static boolean dateLike(String v){
        int n=v.length();boolean digits=true;for(int i=0;i<n;i++)digits&=SyntaxChars.digit(v.charAt(i));
        if(digits)return n==8&&(v.startsWith("19")||v.startsWith("20"));
        if(n<8||n>10)return false;
        for(int i=0;i<4;i++)if(!SyntaxChars.digit(v.charAt(i)))return false;
        char sep=v.charAt(4);if(sep!='-'&&sep!='.'&&sep!='/')return false;
        int second=v.indexOf(sep,5);if(second<6||second>7)return false;
        for(int i=5;i<n;i++)if(i!=second&&!SyntaxChars.digit(v.charAt(i)))return false;
        return n-second-1>=1&&n-second-1<=2;
    }
    static boolean digits(String v){if(v.isEmpty())return false;for(int i=0;i<v.length();i++)if(!SyntaxChars.digit(v.charAt(i)))return false;return true;}
    static boolean placeholder(String v){if(v.length()<4||!v.startsWith("${")||v.charAt(v.length()-1)!='}')return false;char c=v.charAt(2);if(!SyntaxChars.letter(c)&&c!='_')return false;for(int i=3;i<v.length()-1;i++){c=v.charAt(i);if(!SyntaxChars.alnum(c)&&c!='_'&&c!='.'&&c!='-')return false;}return true;}
    static boolean allSame(String v){for(int i=1;i<v.length();i++)if(v.charAt(i)!=v.charAt(0))return false;return !v.isEmpty();}
    static String digitsWithoutSeparators(String v){StringBuilder b=new StringBuilder(v.length());for(int i=0;i<v.length();i++){char c=v.charAt(i);if(c!='-'&&c!=' '&&c!='.')b.append(c);}return b.toString();}
}
