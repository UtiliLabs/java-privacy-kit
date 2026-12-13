package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;

/** 독립 숫자 인증값 검사. 값에서 역할로 역추적하며 최초 탐지의 관계 규칙 및 후보를 참조하지 않는다. */
final class RawNumericCredentialAudit {
    private RawNumericCredentialAudit() {}
    // Only explicit role nouns in the approved OTP relation scope. No generic "code" or numeric guesses.
    private static final class Role {
        final PrivacyType type;final int min,max;final String[] names;
        Role(PrivacyType type,int min,int max,String...names){this.type=type;this.min=min;this.max=max;this.names=names;}
    }
    private static final Role[] ROLES={
        new Role(PrivacyType.OTP,4,8,"verification code","one-time code","one-time password","authentication code","entered the otp","entered otp","provided the otp","received the otp","otp","인증번호","인증 코드","일회용 비밀번호"),
        new Role(PrivacyType.PIN,4,8,"card pin","personal identification number","pin code","pin number","pin","카드 비밀번호","카드 PIN","핀 번호","핀번호"),
        new Role(PrivacyType.CVV,3,4,"card security code","card cvv","card cvc","카드 보안코드","카드 보안 코드","카드 CVC","카드 CVV")
    };
    private static final String[] CONNECT={"is","was","equals","of","at","reached","stands at","amounts to"};
    private static final String[] CHANGE={"changed","increased","decreased","improved","dropped","rose","fell","revised","updated","reset","rotated"};
    private static final String[] NEGATIVE={"not","never","no","without","didn't","doesn't","wasn't"};
    private static boolean horizontal(char c){return c==' '||c=='\t';}
    private static int trim(String s,int at,int lo){while(at>lo&&horizontal(s.charAt(at-1)))at--;return at;}
    private static boolean ends(String s,int lo,int end,String term){
        int a=end-term.length();
        return a>=lo&&s.regionMatches(true,a,term,0,term.length())&&(SyntaxChars.hangul(term.charAt(0))||!SyntaxChars.word(SyntaxChars.at(s,a-1)));
    }
    private static Role role(String s,int start,int length,WorkLimit budget){
        int lo=Math.max(0,start-96);
        for(int i=start-1;i>=lo;i--){char ch=s.charAt(i);if(ch=='\n'||ch=='\r'||ch==';'||ch=='!'||ch=='?'){lo=i+1;break;}}
        if(!budget.charge(start-lo+1L))return null;
        int end=trim(s,start,lo);
        // If this is the successor value, walk back through the earlier bounded numeric value and direction.
        if(ends(s,lo,end,"to")||ends(s,lo,end,"에서")||ends(s,lo,end,"→")){
            int direction=ends(s,lo,end,"에서")?2:ends(s,lo,end,"→")?1:2;
            int previousEnd=trim(s,end-direction,lo),previousStart=previousEnd;
            while(previousStart>lo&&SyntaxChars.digit(s.charAt(previousStart-1)))previousStart--;
            if(previousStart<previousEnd&&previousEnd-previousStart<=8)end=trim(s,previousStart,lo);
        }
        if(ends(s,lo,end,"from")||ends(s,lo,end,"to")){
            int direction=ends(s,lo,end,"from")?4:2;
            int predicate=trim(s,end-direction,lo);
            for(String verb:CHANGE)if(ends(s,lo,predicate,verb)){end=trim(s,predicate-verb.length(),lo);break;}
        }
        for(String c:CONNECT)if(ends(s,lo,end,c)){end=trim(s,end-c.length(),lo);break;}
        if(end>lo&&"은는이가을를의:=".indexOf(s.charAt(end-1))>=0)end=trim(s,end-1,lo);
        for(Role role:ROLES)if(length>=role.min&&length<=role.max)for(String noun:role.names)if(ends(s,lo,end,noun)){
            int a=end-noun.length();
            // Explicit negation before a role suppresses the relation, not an unrelated numeric format.
            int left=trim(s,a,lo);
            for(String neg:NEGATIVE)if(ends(s,lo,left,neg))return null;
            return role;
        }
        return null;
    }
    static void collect(SourceText source,CandidateSink sink,WorkLimit budget){
        String text=source.view();
        for(int a=0;a<text.length();){
            budget.spend(1);if(!SyntaxChars.digit(text.charAt(a))){a++;continue;}
            int b=a+1;while(b<text.length()&&SyntaxChars.digit(text.charAt(b))){budget.spend(1);b++;}
            if(b-a>=3&&b-a<=8&&!SyntaxChars.alnum(SyntaxChars.at(text,a-1))&&!SyntaxChars.alnum(SyntaxChars.at(text,b))
                &&!(".,-".indexOf(SyntaxChars.at(text,a-1))>=0&&SyntaxChars.digit(SyntaxChars.at(text,a-2)))
                &&!(".,-".indexOf(SyntaxChars.at(text,b))>=0&&SyntaxChars.digit(SyntaxChars.at(text,b+1)))){
                Role r=role(text,a,b-a,budget);if(r!=null)IndependentAudit.addObligation(source,sink,a,b,r.type);
            }
            a=b;
        }
    }
}
