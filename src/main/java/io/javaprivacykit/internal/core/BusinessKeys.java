package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * 업무 식별 키(주문·거래·송장·상품·금액·버전 등) 바로 뒤 숫자 값인지 판정하는 중립 사실.
 * 탐지(FormatEvidence)와 독립 감사(RawCardAudit·RawIdentityAudit)가 같은 키 목록과 구분 규칙을 쓴다.
 * 필드 역할·보호 정책은 판정하지 않는다.
 */
final class BusinessKeys {
    private BusinessKeys(){}
    /** 정규화된 업무 키(영문 소문자·한글, 구분자 제거) */
    private static final Set<String> KEYS=Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
            "order","orderid","orderno","ordernumber","transactionid","txid","trackingnumber","trackingno",
            "invoice","invoiceno","invoicenumber","sku","productid","itemid","barcode",
            "build","buildno","buildnumber","buildid",
            "주문","주문번호","송장번호","운송장번호","거래번호","상품","상품번호","상품코드","바코드",
            "금액","결제금액","버전","빌드","빌드번호","예정일","배송예정일")));

    /**
     * 값 시작 a 바로 앞이 업무 키인지. 구분자: key=value, key: value, 또는 한글 키 뒤 공백("주문번호 4000…").
     * 키는 영문·숫자·한글·_·- 문자로 이루어지며 64자까지 본다.
     */
    static boolean before(String s,int a,WorkLimit work){
        String key=keyBefore(s,a,work);return key!=null&&KEYS.contains(RoleDictionary.normalize(key));
    }
    /**
     * 값 시작 a 바로 앞 키 원문(key=value, key: value, 한글 키 뒤 공백). 키가 없으면 null.
     * 독립 감사가 명시 필드의 다른 역할(계좌 등)을 확인할 때도 같은 규칙을 쓴다.
     */
    static String keyBefore(String s,int a,WorkLimit work){
        int i=a;while(i>0&&(s.charAt(i-1)==' '||s.charAt(i-1)=='\t')){work.spend(1);i--;}
        // 한글 키 바로 뒤 공백 구분("주문번호 4000…")은 =·: 없이도 키-값으로 본다.
        boolean spaced=i<a&&i>0&&SyntaxChars.hangul(s.charAt(i-1));
        if(i==0||(s.charAt(i-1)!='='&&s.charAt(i-1)!=':'&&!spaced))return null;
        if(!spaced){i--;while(i>0&&(s.charAt(i-1)==' '||s.charAt(i-1)=='\t')){work.spend(1);i--;}}
        int end=i;while(i>0&&end-i<64&&(Character.isLetterOrDigit(s.charAt(i-1))||s.charAt(i-1)=='_'||s.charAt(i-1)=='-')){work.spend(1);i--;}
        return end>i?s.substring(i,end):null;
    }
}
