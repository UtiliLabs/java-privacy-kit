package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import java.util.Locale;
import java.util.Set;

/**
 * 구분자 없는 13자리 주민·외국인등록번호의 문맥 사실(탐지·독립 감사 공통 중립 규칙).
 * 13자리 숫자는 상품·거래·계좌 번호와 형식이 겹치므로 문맥 없이 식별번호로 확정하지 않는다.
 * 문맥: 주민·외국인등록번호 역할의 명시 키(rrn=, "rrn":), 같은 절 앞쪽의 주민번호 명사, 한글 이름 바로 뒤 괄호("이도윤(…)").
 * 문맥이 없으면 구형 검증 숫자가 맞는 값만 인정한다(업무 키 뒤 값 제외).
 */
final class IdentityContext {
    private IdentityContext(){}
    /** 값 앞 같은 절에서 찾는 주민·외국인등록번호 명사(소문자) */
    private static final String[] NOUNS={"주민","외국인등록","rrn","resident registration","ssn"};
    /** 명사를 찾는 최대 거리(문자) */
    private static final int WINDOW=32;

    /** [a,b)의 구분자 없는 13자리 값에 식별번호 문맥이 있는지 */
    static boolean unseparated(String s,int a,int b,WorkLimit work){
        // 1) 명시 키: key=value, key: value, "key":"value"
        String key=BusinessKeys.keyBefore(s,a,work);if(key==null)key=quotedKeyBefore(s,a,work);
        if(key!=null){Set<PrivacyType> roles=RoleDictionary.known(key);if(roles.contains(PrivacyType.RRN_KR)||roles.contains(PrivacyType.FOREIGN_REG_KR))return true;}
        // 2) 같은 절(행·문장·쉼표·세미콜론·파이프 경계 전) 앞쪽의 주민번호 명사
        int from=a;while(from>0&&a-from<WINDOW&&",;|\n\r".indexOf(s.charAt(from-1))<0&&!sentenceEnd(s,from-1)){work.spend(1);from--;}
        String before=s.substring(from,a).toLowerCase(Locale.ROOT);
        for(String noun:NOUNS)if(before.contains(noun))return true;
        // 3) 한글 이름(2~4자) 바로 뒤 괄호 안의 값("이도윤(9203151234567)")
        if(a>=3&&s.charAt(a-1)=='('&&SyntaxChars.at(s,b)==')'){int k=a-1;while(k>0&&a-1-k<5&&SyntaxChars.hangul(s.charAt(k-1))){work.spend(1);k--;}int len=a-1-k;if(len>=2&&len<=4)return true;}
        // 4) 문맥이 없으면 구형 검증 숫자가 맞는 값만 강한 증거로 본다(업무 키 뒤 값 제외). 검증 숫자는 필수 조건이 아닌 보조 증거다(TYPE-01).
        return legacyChecksum(s,a,b)&&!BusinessKeys.before(s,a,work);
    }
    /** 2020년 10월 이전 발급 번호의 검증 숫자(가중치 2~9,2~5, mod 11) 일치 여부 */
    private static boolean legacyChecksum(String s,int a,int b){
        if(b-a!=13)return false;int[] w={2,3,4,5,6,7,8,9,2,3,4,5};int sum=0;
        for(int i=0;i<12;i++){char c=s.charAt(a+i);if(!SyntaxChars.digit(c))return false;sum+=(c-'0')*w[i];}
        char last=s.charAt(a+12);return SyntaxChars.digit(last)&&(11-sum%11)%10==last-'0';
    }
    /** 값 바로 앞 JSON 인용 키("key":"value" 또는 "key": value). 없으면 null */
    private static String quotedKeyBefore(String s,int a,WorkLimit work){
        int i=a;if(i>0&&s.charAt(i-1)=='"')i--;
        while(i>0&&(s.charAt(i-1)==' '||s.charAt(i-1)=='\t')){work.spend(1);i--;}
        if(i==0||s.charAt(i-1)!=':')return null;i--;
        while(i>0&&(s.charAt(i-1)==' '||s.charAt(i-1)=='\t')){work.spend(1);i--;}
        if(i==0||s.charAt(i-1)!='"')return null;int end=--i;
        while(i>0&&end-i<64&&s.charAt(i-1)!='"'&&s.charAt(i-1)!='\n'){work.spend(1);i--;}
        return i>0&&s.charAt(i-1)=='"'&&end>i?s.substring(i,end):null;
    }
    /** p의 문자가 문장 끝 부호(. ! ? 뒤 공백)인지 */
    private static boolean sentenceEnd(String s,int p){char c=s.charAt(p);return (c=='.'||c=='!'||c=='?')&&p+1<s.length()&&(s.charAt(p+1)==' '||s.charAt(p+1)=='\t');}
}
