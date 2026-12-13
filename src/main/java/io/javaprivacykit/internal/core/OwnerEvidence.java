package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.PhoneFacts;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.HashMap;
import java.util.Map;

/**
 * 개인 소유 관계의 식별자 근거. 이전 탐지 후보를 신뢰하지 않고 원문 값을 직접 검증한다.
 * 이메일·휴대전화·주민/외국인등록번호의 형식과 검증을 통과한 값만 개인 식별자로 인정한다.
 * 같은 시작 위치의 판정은 요청 안에서 한 번만 계산한다(반복 조회 작업량은 조회당 1).
 */
final class OwnerEvidence {
    private final String s;private final WorkLimit work;
    /** 시작 위치 → 검증된 식별자 끝(없으면 -1) */
    private final Map<Integer,Integer> identifiers=new HashMap<Integer,Integer>();
    OwnerEvidence(String text,WorkLimit work){this.s=text;this.work=work;}
    OwnerEvidence(SourceText text,WorkLimit work){this(text.view(),work);}

    /**
     * a에서 시작하고 limit 이내에서 끝나는 검증된 개인 식별자의 끝 위치. 없으면 -1.
     * personal=true는 개인 식별자(이메일·휴대전화·주민/외국인등록번호)만 허용한다.
     */
    int identifierAt(int a,int limit,boolean personal){
        work.spend(1);
        if(a<0||a>=s.length()||a>=limit)return -1;
        Integer cached=identifiers.get(a);
        int end=cached!=null?cached:scan(a);
        if(cached==null)identifiers.put(a,end);
        return end>a&&end<=limit&&personal?end:-1;
    }
    /** b에서 끝나고 minStart 이상에서 시작하는 검증된 개인 식별자가 있는지 */
    boolean endingAt(int b,int minStart){
        int a=b;
        // 식별자 문자 구간을 왼쪽으로 확장한 뒤 그 시작에서 검증한다(구분자 포함 최대 64자).
        while(a>0&&b-a<64&&identifierChar(s.charAt(a-1))){work.spend(1);a--;}
        for(int start=a;start<b;start++){
            if(start<minStart)continue;
            if(start>0&&identifierChar(s.charAt(start-1))&&start!=a)continue;
            if(identifierAt(start,b,true)==b)return true;
        }
        return false;
    }
    /** a에서 시작하는 식별자 토큰을 읽고 형식·검증을 확인한다. */
    private int scan(int a){
        if(a>0&&identifierChar(s.charAt(a-1)))return -1;
        int b=a;while(b<s.length()&&b-a<64&&identifierChar(s.charAt(b))){work.spend(1);b++;}
        // 문장 끝 마침표는 식별자에 포함하지 않는다.
        while(b>a&&(s.charAt(b-1)=='.'||s.charAt(b-1)=='-'))b--;
        if(b<=a)return -1;
        String value=s.substring(a,b);
        if(value.indexOf('@')>0){
            // 이메일: 형식 검증과 최상위 도메인(점 포함 도메인)을 요구한다.
            int at=value.indexOf('@');String domain=value.substring(at+1);
            return domain.indexOf('.')>0&&!domain.endsWith(".")&&Validators.forType(PrivacyType.EMAIL,value)==ValidatorResult.PASSED?b:-1;
        }
        if(!SyntaxChars.digit(value.charAt(0)))return -1;
        // 숫자 식별자: 휴대전화는 전체가 하나의 번호여야 하고, 등록번호는 검증기를 통과해야 한다.
        PhoneFacts.Span phone=PhoneFacts.parse(value);
        if(phone!=null&&phone.type.equals(PrivacyType.PHONE_MOBILE)&&phone.end==digits(value))return b;
        for(PrivacyType t:new PrivacyType[]{PrivacyType.RRN_KR,PrivacyType.FOREIGN_REG_KR})if(Validators.forType(t,value)==ValidatorResult.PASSED)return b;
        return -1;
    }
    private static int digits(String v){int n=0;for(int i=0;i<v.length();i++)if(SyntaxChars.digit(v.charAt(i)))n++;return n;}
    private static boolean identifierChar(char c){return SyntaxChars.alnum(c)||c=='@'||c=='.'||c=='_'||c=='-'||c=='+'||c=='%';}
}
