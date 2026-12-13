package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.function.IntPredicate;

/** 내장 형식의 코드 기반 제한 인식기. 의미 검증은 호출자가 수행한다. Bounded, code-based lexical recognition. */
final class BuiltinFormats {
    static final class Span {
        final int start, end;
        Span(int start,int end){this.start=start;this.end=end;}
    }
    private BuiltinFormats(){}
    static char c(String s,int i){return SyntaxChars.at(s,i);}
    /** 구분된 카드 번호 묶음 길이가 카드 표기인지(구분자 없음은 항상 참) */
    private static boolean cardGroups(int[] groups,int count,int last){
        if(count==0)return true;
        if(count==2&&groups[0]==4&&groups[1]==6&&(last==4||last==5))return true;
        for(int k=0;k<count;k++)if(groups[k]!=4)return false;
        // 4-4-4-4(16자리) 또는 4-4-4-4-1~3(17~19자리)
        return count==3?last==4:count==4&&last>=1&&last<=3;
    }
    static boolean digit(int c){return c>='0'&&c<='9';}
    static boolean alpha(int c){return c>='A'&&c<='Z'||c>='a'&&c<='z';}
    static boolean alnum(int c){return alpha(c)||digit(c);}
    static boolean hex(int c){return digit(c)||c>='A'&&c<='F'||c>='a'&&c<='f';}
    static boolean word(int c){return alnum(c)||c=='_';}
    static boolean email(int c){return alnum(c)||"._%+-".indexOf(c)>=0;}
    static boolean domain(int c){return alnum(c)||c=='.'||c=='-';}
    static boolean jwt(int c){return alnum(c)||c=='_'||c=='-';}
    static boolean path(int c){return alnum(c)||c=='_'||c=='.'||c=='-';}
    static boolean slash(int c){return c=='/'||c=='\\';}
    static boolean horizontal(int c){return c==' '||c=='\t';}
    static boolean uriValue(int c){return c!=0&&!Character.isWhitespace(c)&&c!='/'&&c!='@';}
    static int run(String s,int a,int max,IntPredicate predicate,WorkLimit work){
        if(a<0||a>s.length()||max<0)return a;
        int i=a;while(i<s.length()&&i-a<max){work.spend(1);if(!predicate.test(s.charAt(i)))break;i++;}return i;
    }
    private static int fixed(String s,int a,int n,IntPredicate p,WorkLimit w){return run(s,a,n,p,w)==a+n?a+n:-1;}
    private static int groups(String s,int a,int[] sizes,String separators,boolean required,WorkLimit w){
        int i=a;for(int k=0;k<sizes.length;k++){if(k>0){if(c(s,i)!=0&&separators.indexOf(c(s,i))>=0)i++;else if(required)return -1;}i=fixed(s,i,sizes[k],BuiltinFormats::digit,w);if(i<0)return -1;}return digit(c(s,i))?-1:i;
    }
    private static int digitsWithGaps(String s,int a,int min,int max,String separators,WorkLimit w){
        int i=a,n=0;while(n<max&&digit(c(s,i))){w.spend(1);i++;n++;if(n<max&&c(s,i)!=0&&separators.indexOf(c(s,i))>=0&&digit(c(s,i+1)))i++;}
        return n>=min&&!digit(c(s,i))?i:-1;
    }
    static Span at(String type,String s,int a,WorkLimit w){
        int b=-1,start=a;char prev=c(s,a-1);w.spend(1);
        switch(type){
            case "RRN_KR":case "FOREIGN_REG_KR":b=groups(s,a,new int[]{6,7},"- ",false,w);break;
            case "BUSINESS_REG_KR":b=groups(s,a,new int[]{3,2,5},"-",false,w);break;
            case "CORPORATE_REG_KR":b=groups(s,a,new int[]{6,7},"-",true,w);break;
            case "DRIVER_LICENSE":b=groups(s,a,new int[]{2,2,6,2},"-",true,w);break;
            case "CARD_PAN":{
                // 구분자가 있으면 카드 묶음(4-4-4-4[-1~3], 4-6-4/5)만 인정한다(인접 번호와 섞인 "1111 1111 1111 010 0000" 제외).
                int i=a,n=0,g=0,gc=0;int[] groups=new int[20];
                while(n<19&&digit(c(s,i))){w.spend(1);i++;n++;g++;
                    if(n>=13&&!digit(c(s,i))&&cardGroups(groups,gc,g)&&Validators.forType(io.javaprivacykit.classification.PrivacyType.CARD_PAN,s.substring(a,i))==io.javaprivacykit.validation.ValidatorResult.PASSED)b=i;
                    if(n<19&&(c(s,i)==' '||c(s,i)=='-')&&digit(c(s,i+1))){groups[gc++]=g;g=0;i++;}}
                break;
            }
            case "PHONE_MOBILE":case "PHONE_LANDLINE":{
                // 괄호 지역번호 유선 전화: "(031) 000-5678", "(02)1234-5678"
                if(type.equals("PHONE_LANDLINE")&&c(s,a)=='('){int i=a+1,d=run(s,i,3,BuiltinFormats::digit,w);if(d-i<2||c(s,i)!='0'||c(s,d)!=')')return null;int g=d+1;if(c(s,g)==' ')g++;
                    b=groups(s,g,new int[]{4,4},"- ",false,w);if(b<0)b=groups(s,g,new int[]{3,4},"- ",false,w);break;}
                int prefix;
                if(type.equals("PHONE_MOBILE")){if(!s.startsWith("01",a)||"016789".indexOf(c(s,a+2))<0)return null;prefix=3;}
                else if(s.startsWith("02",a))prefix=2;
                // 평생번호·안심번호(0502~0508)는 네 자리 식별번호다.
                else if(s.startsWith("050",a)&&c(s,a+3)>='2'&&c(s,a+3)<='8')prefix=4;
                else if(c(s,a)=='0'&&((c(s,a+1)>='3'&&c(s,a+1)<='6'&&c(s,a+2)>='1'&&c(s,a+2)<='5')||s.startsWith("070",a)||s.startsWith("080",a)))prefix=3;
                else return null;
                // 구분자: 하이픈·공백·점("010.0000.5678")
                b=groups(s,a,new int[]{prefix,4,4},"- .",false,w);if(b<0)b=groups(s,a,new int[]{prefix,3,4},"- .",false,w);break;
            }
            case "PHONE_INTL":if(c(s,a+1)<'1'||c(s,a+1)>'9')return null;b=digitsWithGaps(s,a+1,7,15," -",w);break;
            case "EMAIL":{
                int at=run(s,a,64,BuiltinFormats::email,w);if(at==a||c(s,at)!='@')return null;
                b=run(s,at+1,190,BuiltinFormats::domain,w);if(domain(c(s,b)))return null;
                // Sentence punctuation is not part of the address.
                while(b>at+1&&c(s,b-1)=='.')b--;
                int dot=b-1;while(dot>at&&c(s,dot)!='.'){w.spend(1);dot--;}if(dot<=at+1||b-dot<3||b-dot>64||run(s,dot+1,b-dot-1,BuiltinFormats::alpha,w)!=b)return null;break;
            }
            case "IPV4":{
                int i=a;for(int k=0;k<4;k++){int e=run(s,i,3,BuiltinFormats::digit,w);if(e==i||digit(c(s,e)))return null;i=e;if(k<3){if(c(s,i)!='.')return null;i++;}}if(c(s,i)=='.'&&digit(c(s,i+1)))return null;b=i;break;
            }
            // IPv6: 일부 그룹만 가려진 주소(2001:***:**::**)도 같은 형식으로 읽어 부분 노출을 다시 보호한다.
            case "IPV6":b=run(s,a,45,x->hex(x)||x==':'||x=='.'||x=='*',w);if(alnum(c(s,b))||c(s,b)==':'||b-a<2)return null;break;
            case "MAC":{
                int i=a;char sep=c(s,a+2);if(sep!=':'&&sep!='-')return null;
                for(int k=0;k<6;k++){i=fixed(s,i,2,BuiltinFormats::hex,w);if(i<0)return null;if(k<5){if(c(s,i)!=sep)return null;i++;}}if(hex(c(s,i)))return null;b=i;break;
            }
            case "IBAN":{
                if(!alpha(c(s,a+1))||!digit(c(s,a+2))||!digit(c(s,a+3)))return null;
                int i=a+4,n=4;while(n<34){w.spend(1);int next=i;if(c(s,next)==' '&&alnum(c(s,next+1)))next++;if(!alnum(c(s,next)))break;i=next+1;n++;}if(n<15||alnum(c(s,i)))return null;
                // Validate possible country-length endings without swallowing following words.
                for(int e=i;e>=a+15;e--){w.spend(1);if(!alnum(c(s,e-1))||alnum(c(s,e)))continue;if(Validators.forType(io.javaprivacykit.classification.PrivacyType.IBAN,s.substring(a,e))==io.javaprivacykit.validation.ValidatorResult.PASSED){b=e;break;}}break;
            }
            case "VIN":b=fixed(s,a,17,x->alnum(x)&&"IOQioq".indexOf(x)<0,w);if(b<0||alnum(c(s,b)))return null;break;
            case "JWT":{
                if(jwt(prev))return null;int i=a;for(int k=0;k<3;k++){int e=run(s,i,s.length()-i,BuiltinFormats::jwt,w);if(e-i<(k==0?5:1))return null;i=e;if(k<2){if(c(s,i)!='.')return null;i++;}}b=i;break;
            }
            case "JDBC_URL":{
                int i=a+5;if(!alpha(c(s,i)))return null;i=run(s,i,31,BuiltinFormats::alnum,w);if(c(s,i)!=':')return null;b=run(s,i+1,s.length()-i-1,x->!Character.isWhitespace(x)&&"\"'<>".indexOf(x)<0,w);if(s.startsWith("]]>",b-2))b-=2; // CDATA 닫힘은 URL에 포함되지 않는다.
                if(b==i+1)return null;break;
            }
            case "FILE_PATH":{
                // 드라이브 경로("C:\…"), 절대 경로("/…"), UNC 경로("\\서버\공유\…")
                int i=a;if(alpha(c(s,i))&&c(s,i+1)==':'&&slash(c(s,i+2)))i+=3;else if(c(s,i)=='/')i++;else if(c(s,i)=='\\'&&c(s,i+1)=='\\')i+=2;else return null;
                int components=0;while(components<21){int e=run(s,i,120,BuiltinFormats::path,w);if(e==i||path(c(s,e)))break;components++;if(components>=2)b=e;if(!slash(c(s,e)))break;i=e+1;}break;
            }
            case "BEARER_TOKEN":case "BASIC_AUTH":{
                if(word(prev))return null;boolean basic=type.equals("BASIC_AUTH");int i=a+(basic?5:6);start=run(s,i,s.length()-i,BuiltinFormats::horizontal,w);if(start==i)return null;
                b=run(s,start,s.length()-start,x->alnum(x)||(basic?"+/":"._~+/-").indexOf(x)>=0,w);if(b-start<(basic?4:1))return null;b=run(s,b,2,x->x=='=',w);break;
            }
            case "URI_USERINFO":{
                if(alpha(prev)||alnum(prev))return null;int i=run(s,a,31,x->alnum(x)||"+.-".indexOf(x)>=0,w);if(!s.startsWith("://",i))return null;start=i+3;i=run(s,start,256,x->uriValue(x)&&x!=':',w);if(i==start||c(s,i)!=':')return null;b=run(s,i+1,s.length()-i-1,BuiltinFormats::uriValue,w);if(b==i+1||c(s,b)!='@')return null;break;
            }
            default:return null;
        }
        return b>start?new Span(start,b):null;
    }
}
