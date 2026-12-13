package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;


/** 민감정보 판정과 독립된 JSON 숫자 토큰 경계. 원문 좌표와 작업량 한도만 사용한다. */
public final class JsonSyntax {
    private JsonSyntax() {}
    /** 공통 JSON 숫자 문법: 부호·정수·소수·지수. 원문 변환이나 임의 정밀도 객체 생성 없이 좌표만 확인한다. */
    public static int numberEnd(String s,int a,int limit,WorkLimit budget){
        int i=a;
        if(i<limit&&s.charAt(i)=='-')i++;
        if(i>=limit||!SyntaxChars.digit(s.charAt(i)))return -1;
        if(s.charAt(i)=='0')i++;
        else while(i<limit&&SyntaxChars.digit(s.charAt(i))){if(!budget.charge(1))return -1;i++;}
        if(i<limit&&s.charAt(i)=='.'){
            int first=++i;while(i<limit&&SyntaxChars.digit(s.charAt(i))){if(!budget.charge(1))return -1;i++;}
            if(i==first)return -1;
        }
        if(i<limit&&(s.charAt(i)=='e'||s.charAt(i)=='E')){
            i++;if(i<limit&&(s.charAt(i)=='+'||s.charAt(i)=='-'))i++;
            int first=i;while(i<limit&&SyntaxChars.digit(s.charAt(i))){if(!budget.charge(1))return -1;i++;}
            if(i==first)return -1;
        }
        return budget.charge(4)?i:-1;
    }
}
