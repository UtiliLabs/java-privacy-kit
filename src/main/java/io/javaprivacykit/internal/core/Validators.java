package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.DetectionPattern.Validator;
import io.javaprivacykit.validation.ValidatorResult;
import java.time.LocalDate;

import java.util.Locale;

/** 형식·날짜·체크섬의 순수 검증기. 네트워크 실효성 확인은 수행하지 않는다. */
public final class Validators {
    private Validators() { }
    /**
     * 형식 검증이 확정적인 유형(M64): 검증에 실패한 값은 문맥 사전 근거만으로 그 유형의 값으로 보지 않는다(카드 Luhn, 사업자·법인 체크섬,
     * IBAN mod-97, IP 주소 범위, MAC 16진 구간). 주민·외국인등록번호는 검증 규칙과 다른 실제 발급이 있어 제외한다. 내장 필드 키·관계·SQL
     * 구조처럼 역할이 명시된 값은 부적합 값이어도 보호 대상으로 유지한다(보수적 보호).
     */
    public static boolean definitive(PrivacyType type){
        switch(type.id()){case "CARD_PAN":case "BUSINESS_REG_KR":case "CORPORATE_REG_KR":case "IBAN":case "IPV4":case "IPV6":case "MAC":return true;default:return false;}
    }
    /** 확정 검증 유형의 원문 값이 검증에 실패하는지(앞뒤 공백 제외) */
    public static boolean invalid(PrivacyType type,String value){return definitive(type)&&forType(type,value.trim())==ValidatorResult.FAILED;}
    /** MAC 주소 외형: 2자리 16진 6구간(: 또는 - 일관), 4자리 16진 3구간(.), 또는 16진 12자 */
    private static boolean mac(String value){
        String v=value.trim();int n=v.length();
        if(n==12){for(int i=0;i<n;i++)if(!SyntaxChars.hex(v.charAt(i)))return false;return true;}
        if(n==17){char sep=v.charAt(2);if(sep!=':'&&sep!='-')return false;for(int i=0;i<n;i++){char c=v.charAt(i);if(i%3==2){if(c!=sep)return false;}else if(!SyntaxChars.hex(c))return false;}return true;}
        if(n==14){for(int i=0;i<n;i++){char c=v.charAt(i);if(i%5==4){if(c!='.')return false;}else if(!SyntaxChars.hex(c))return false;}return true;}
        return false;
    }
    public static ValidatorResult forType(PrivacyType type,String value){
        String id=type.id();
        switch(id){
            case "RRN_KR":return check(Validator.RRN,value);
            case "FOREIGN_REG_KR":return check(Validator.FOREIGNER_RRN,value);
            case "CARD_PAN":return check(Validator.LUHN,value);
            case "BUSINESS_REG_KR":return check(Validator.BRN,value);
            case "CORPORATE_REG_KR":return check(Validator.CRN,value);
            case "IBAN":return check(Validator.IBAN,value);
            case "DOB":return check(Validator.DATE,value);
            case "IPV4":return check(Validator.IPV4,value);
            case "IPV6":return check(Validator.IPV6,value);
            case "EMAIL":return check(Validator.EMAIL,value);
            case "VIN":return check(Validator.VIN,value);
            case "MAC":return mac(value)?ValidatorResult.PASSED:ValidatorResult.FAILED;
            default:return ValidatorResult.NOT_APPLICABLE;
        }
    }
    public static ValidatorResult check(Validator kind,String value){
        if(kind==Validator.NONE)return ValidatorResult.NOT_APPLICABLE;
        if(value.length()>512)return ValidatorResult.FAILED;
        String digits=LiteralSyntax.digitsWithoutSeparators(value); boolean ok;
        switch(kind){
            case LUHN:ok=(digits.length()>=13&&digits.length()<=19&&LiteralSyntax.digits(digits))&&luhn(digits);break;
            case RRN:ok=identity(digits,false);break;
            case FOREIGNER_RRN:ok=identity(digits,true);break;
            case BRN:ok=business(digits);break;
            case CRN:ok=corporate(digits);break;
            case IBAN:ok=iban(value);break;
            case DATE:ok=(digits.length()==8&&LiteralSyntax.digits(digits))&&date(digits);break;
            case IPV4:ok=ipv4(value);break;
            case IPV6:ok=ipv6(value);break;
            case EMAIL:ok=email(value);break;
            case VIN:ok=vin(value);break;
            default:ok=false;
        }
        return ok?ValidatorResult.PASSED:ValidatorResult.FAILED;
    }
    private static boolean date(String d){try{LocalDate.of(Integer.parseInt(d.substring(0,4)),Integer.parseInt(d.substring(4,6)),Integer.parseInt(d.substring(6,8)));return true;}catch(RuntimeException e){return false;}}
    private static boolean identity(String d,boolean foreign){
        if(!(d.length()==13&&LiteralSyntax.digits(d)))return false;
        int k=d.charAt(6)-'0',century;
        if(foreign){if(k<5||k>8)return false;century=k<=6?1900:2000;}
        else if(k==9||k==0)century=1800;else if(k>=1&&k<=4)century=k<=2?1900:2000;else return false;
        int year=century+Integer.parseInt(d.substring(0,2));return date(String.valueOf(year)+d.substring(2,6));
    }
    private static boolean luhn(String d){int sum=0;boolean twice=false;for(int i=d.length()-1;i>=0;i--){int n=d.charAt(i)-'0';if(twice){n*=2;if(n>9)n-=9;}sum+=n;twice=!twice;}return sum%10==0&&!LiteralSyntax.allSame(d);}
    private static boolean business(String d){if(!(d.length()==10&&LiteralSyntax.digits(d)))return false;int[] w={1,3,7,1,3,7,1,3,5};int sum=0;for(int i=0;i<w.length;i++)sum+=(d.charAt(i)-'0')*w[i];sum+=(d.charAt(8)-'0')*5/10;return (10-sum%10)%10==d.charAt(9)-'0';}
    private static boolean corporate(String d){if(!(d.length()==13&&LiteralSyntax.digits(d)))return false;int sum=0;for(int i=0;i<12;i++)sum+=(d.charAt(i)-'0')*(i%2==0?1:2);return (10-sum%10)%10==d.charAt(12)-'0';}
    private static boolean iban(String value){String s=value.replace(" ","").toUpperCase(Locale.ROOT);if(s.length()<15||s.length()>34||!SyntaxChars.upper(s.charAt(0))||!SyntaxChars.upper(s.charAt(1))||!SyntaxChars.digit(s.charAt(2))||!SyntaxChars.digit(s.charAt(3)))return false;int r=0;for(int i=0;i<s.length();i++){char c=s.charAt((i+4)%s.length());if(SyntaxChars.digit(c))r=(r*10+c-'0')%97;else if(SyntaxChars.upper(c))r=(r*100+c-'A'+10)%97;else return false;}return r==1;}
    private static boolean email(String v){int at=v.indexOf('@');if(at<1||at>64||v.length()>254||at!=v.lastIndexOf('@'))return false;boolean dot=true;for(int i=0;i<at;i++){char c=v.charAt(i);if(c=='.'){if(dot)return false;dot=true;}else{if(!SyntaxChars.alnum(c)&&"!#$%&'*+/=?^_`{|}~-".indexOf(c)<0)return false;dot=false;}}if(dot)return false;int start=at+1,labels=0;for(int i=start;i<=v.length();i++){if(i==v.length()||v.charAt(i)=='.'){if(i==start||i-start>63||!SyntaxChars.alnum(v.charAt(start))||!SyntaxChars.alnum(v.charAt(i-1)))return false;labels++;start=i+1;}else if(!SyntaxChars.alnum(v.charAt(i))&&v.charAt(i)!='-')return false;}return labels>=2;}
    static boolean ipv4(String value){int parts=0,number=0,count=0;for(int i=0;i<=value.length();i++){if(i==value.length()||value.charAt(i)=='.'){if(count==0||number>255)return false;parts++;number=0;count=0;}else{char c=value.charAt(i);if(!SyntaxChars.digit(c)||++count>3)return false;number=number*10+c-'0';}}return parts==4;}
    // IPv6는 네트워크 조회 없이 압축 그룹과 마지막 IPv4 그룹을 검증한다.
    static boolean ipv6(String v){if(v.length()<2||v.length()>45||v.indexOf(':')<0)return false;int gap=v.indexOf("::");if(gap>=0&&v.indexOf("::",gap+2)>=0)return false;if(gap<0&&(v.charAt(0)==':'||v.charAt(v.length()-1)==':'))return false;int a=groups(gap<0?v:v.substring(0,gap),gap<0);int b=gap<0?0:groups(v.substring(gap+2),true);return a>=0&&b>=0&&(gap<0?a==8:a+b<8);}
    private static int groups(String s,boolean allowV4){if(s.isEmpty())return 0;int count=0,start=0;for(int i=0;i<=s.length();i++)if(i==s.length()||s.charAt(i)==':'){if(i==start)return -1;String part=s.substring(start,i);if(part.indexOf('.')>=0){if(!allowV4||i!=s.length()||!ipv4(part))return -1;count+=2;}else{if(part.length()>4)return -1;for(int j=0;j<part.length();j++)if(!SyntaxChars.hex(part.charAt(j)))return -1;count++;}start=i+1;}return count;}
    private static boolean vin(String value){String s=value.toUpperCase(Locale.ROOT);if(s.length()!=17)return false;for(int i=0;i<17;i++){char c=s.charAt(i);if(!SyntaxChars.digit(c)&&(!SyntaxChars.upper(c)||c=='I'||c=='O'||c=='Q'))return false;}int[] w={8,7,6,5,4,3,2,10,0,9,8,7,6,5,4,3,2};int sum=0;String letters="ABCDEFGHJKLMNPRSTUVWXYZ", values="12345678123457923456789";for(int i=0;i<17;i++){char c=s.charAt(i);int n=Character.isDigit(c)?c-'0':values.charAt(letters.indexOf(c))-'0';sum+=n*w[i];}return s.charAt(8)==(sum%11==10?'X':(char)('0'+sum%11));}
}
