package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.PlateFacts;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;

/** 최초 형식 후보가 누락되어도 원문 숫자 위치에서 고유식별번호의 보호 의무를 별도로 확인한다. */
final class RawIdentityAudit {
    private RawIdentityAudit(){}
    static void collect(SourceText source,CandidateSink sink,WorkLimit work){
        String text=source.view();
        for(int a=0;a<text.length();a++){
            work.spend(1);
            if(!SyntaxChars.digit(text.charAt(a))||SyntaxChars.digit(SyntaxChars.at(text,a-1)))continue;
            int end=digits(text,a,6,work);if(end<0)continue;
            boolean separated=SyntaxChars.at(text,end)=='-'||SyntaxChars.at(text,end)==' ';if(separated)end++;
            int b=digits(text,end,7,work);
            if(b<0||SyntaxChars.digit(SyntaxChars.at(text,b)))continue;
            String value=text.substring(a,b);work.spend(value.length());
            // 업무 키(주문번호·상품·금액·버전 등) 바로 뒤 구분자 없는 13자리 숫자는 문맥상 업무 번호다(탐지와 같은 중립 규칙).
            // 구분자 없는 13자리는 식별번호 문맥(명시 키·주민번호 명사·이름 뒤 괄호)이 있을 때만 의무다(탐지와 같은 중립 규칙).
            if(!separated&&!IdentityContext.unseparated(text,a,b,work))continue;
            if(Validators.forType(PrivacyType.RRN_KR,value)==ValidatorResult.PASSED){IndependentAudit.addObligation(source,sink,a,b,PrivacyType.RRN_KR);a=b-1;}
            else if(Validators.forType(PrivacyType.FOREIGN_REG_KR,value)==ValidatorResult.PASSED){IndependentAudit.addObligation(source,sink,a,b,PrivacyType.FOREIGN_REG_KR);a=b-1;}
        }
    }
    /**
     * 숫자 외 고유식별 형식: IBAN(mod-97), 자동차 등록번호(공통 번호판 문법), 여권번호(역할어 뒤 한국 여권 형식).
     * 최초 형식 후보와 무관하게 원문 위치에서 다시 열거한다.
     */
    static void formats(SourceText source,CandidateSink sink,WorkLimit work){
        String text=source.view();String lower=text.toLowerCase(java.util.Locale.ROOT);if(lower.length()!=text.length())lower=text;
        for(int a=0;a<text.length();a++){
            work.spend(1);char c=text.charAt(a);
            if(SyntaxChars.upper(c)&&!SyntaxChars.alnum(SyntaxChars.at(text,a-1))&&SyntaxChars.upper(SyntaxChars.at(text,a+1))&&SyntaxChars.digit(SyntaxChars.at(text,a+2))){
                BuiltinFormats.Span iban=BuiltinFormats.at("IBAN",text,a,work);
                if(iban!=null&&iban.start==a&&Validators.forType(PrivacyType.IBAN,text.substring(a,iban.end))==ValidatorResult.PASSED){IndependentAudit.addObligation(source,sink,a,iban.end,PrivacyType.IBAN);a=iban.end-1;continue;}
            }
            PlateFacts.Span plate=PlateFacts.at(text,a);
            if(plate!=null){IndependentAudit.addObligation(source,sink,plate.start,plate.end,PrivacyType.VEHICLE_PLATE);a=Math.max(a,plate.end-1);continue;}
            int value=passportValue(text,lower,a,work);
            if(value>a){IndependentAudit.addObligation(source,sink,value,value+9,PrivacyType.PASSPORT);a=value+8;}
        }
    }
    /** 여권 역할어 뒤 값 시작(한국 여권: 영문 1자 + 숫자 8자 또는 영문 1자·숫자 3자·영문/숫자 1자·숫자 4자). 없으면 -1 */
    private static int passportValue(String s,String lower,int a,WorkLimit work){
        int p=-1;
        if(lower.startsWith("passport",a)&&!SyntaxChars.alnum(SyntaxChars.at(s,a-1))&&!SyntaxChars.alnum(SyntaxChars.at(s,a+8))){p=a+8;
            p=word(lower,p,work,"number","no.","no");p=word(lower,p,work,"is","was");}
        else if(s.startsWith("여권번호",a)){p=a+4;char particle=SyntaxChars.at(s,p);if(particle=='는'||particle=='은'||particle=='가'||particle=='이'||particle==':'||particle=='=')p++;}
        if(p<0)return -1;
        int v=p;while(v<s.length()&&(s.charAt(v)==' '||s.charAt(v)=='\t')){work.spend(1);v++;}
        if(v==p&&!s.startsWith("여권번호",a))return -1;
        if(v+9>s.length()||SyntaxChars.alnum(SyntaxChars.at(s,v+9)))return -1;
        work.spend(9);
        if(!SyntaxChars.letter(s.charAt(v)))return -1;
        for(int i=1;i<9;i++){char x=s.charAt(v+i);if(i==4?!SyntaxChars.alnum(x):!SyntaxChars.digit(x))return -1;}
        return v;
    }
    /** 공백 뒤 선택 단어를 건너뛴다(없으면 원래 위치). */
    private static int word(String lower,int p,WorkLimit work,String... words){
        int q=p;while(q<lower.length()&&lower.charAt(q)==' '){work.spend(1);q++;}
        for(String w:words)if(q>p&&lower.startsWith(w,q)&&!SyntaxChars.alnum(SyntaxChars.at(lower,q+w.length())))return q+w.length();
        return p;
    }
    private static int digits(String s,int a,int count,WorkLimit work){
        if(a<0||a>s.length()-count)return -1;
        for(int i=a;i<a+count;i++){work.spend(1);if(!SyntaxChars.digit(s.charAt(i)))return -1;}
        return a+count;
    }
}
