package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.DetectionMethod;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.classification.TypeInfo;
import io.javaprivacykit.validation.ValidatorResult;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * 형식 검증 유형(카탈로그 VALIDATED_PATTERN)의 원문 구간 검증. 탐지 후보를 참조하지 않고 값 자체의 형식·체크섬·구조를 확인한다.
 * 사전·직접 지정 값처럼 형식 탐지기를 거치지 않는 경로가 같은 검증 계약을 공유한다. 형식 검증은 실재·발급 여부 확인이 아니다.
 */
final class ValidatedValue {
    private ValidatedValue(){}
    /** 카탈로그 탐지 방식이 형식 검증인 유형인지 */
    static boolean required(PrivacyType type){TypeInfo info=TypeCatalog.builtIn().find(type);return info!=null&&info.detectionMethod()==DetectionMethod.VALIDATED_PATTERN;}
    /** 원문 [a,b)가 유형의 형식과 검증을 모두 만족하는지 */
    static boolean matches(String s,PrivacyType type,int a,int b,WorkLimit work){
        if(a<0||b>s.length()||b<=a)return false;
        String value=s.substring(a,b);work.spend(b-a);
        switch(type.id()){
            case "RRN_KR":case "FOREIGN_REG_KR":case "BUSINESS_REG_KR":case "CORPORATE_REG_KR":case "CARD_PAN":case "IBAN":case "IPV4":case "IPV6":case "MAC":case "JDBC_URL":
                return exact(type,value,work)&&Validators.forType(type,value)!=ValidatorResult.FAILED;
            case "JWT":return exact(type,value,work)&&jwt(value);
            case "BASIC_AUTH":return basic(value);
            case "SERVICE_TOKEN":return ServiceTokenFacts.end(value,0,work)==value.length();
            case "URI_USERINFO":return userinfo(s,a,b,work);
            case "SSH_PRIVATE_KEY":case "PEM_PRIVATE_KEY":case "CERTIFICATE":case "PUBLIC_CERTIFICATE":return pem(type,value,work);
            default:return false;
        }
    }
    /** 내장 형식 문법이 값 전체와 정확히 일치하는지 */
    private static boolean exact(PrivacyType type,String value,WorkLimit work){BuiltinFormats.Span m=BuiltinFormats.at(type.id(),value,0,work);return m!=null&&m.start==0&&m.end==value.length();}
    /** JWT: 헤더·내용이 Base64URL JSON 객체이고 서명 구간이 비어 있지 않다. */
    private static boolean jwt(String v){
        String[] p=v.split("\\.",-1);if(p.length!=3||p[2].isEmpty())return false;
        for(int i=0;i<2;i++){String json=decode(p[i],true);if(json==null||!json.trim().startsWith("{")||!json.trim().endsWith("}"))return false;}
        return true;
    }
    /** Basic 인증값: 정규 Base64이며 복호 결과가 "사용자:비밀" 형식이다. */
    private static boolean basic(String v){if(v.length()<4||v.length()%4!=0)return false;String d=decode(v,false);if(d==null)return false;int colon=d.indexOf(':');return colon>0&&colon<d.length()-1;}
    private static String decode(String v,boolean url){
        try{byte[] bytes=(url?java.util.Base64.getUrlDecoder():java.util.Base64.getDecoder()).decode(v);
            java.nio.charset.CharsetDecoder dec=StandardCharsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT).onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT);
            return dec.decode(java.nio.ByteBuffer.wrap(bytes)).toString();
        }catch(IllegalArgumentException|java.nio.charset.CharacterCodingException e){return null;}
    }
    /** URI 사용자 정보: 스킴 "://" 직후 구간이며 사용자와 비밀이 모두 있다(내장 URI 문법과 동일 구간). */
    private static boolean userinfo(String s,int a,int b,WorkLimit work){
        if(a<3||!s.startsWith("://",a-3))return false;
        int scheme=a-3;while(scheme>0&&(SyntaxChars.alnum(s.charAt(scheme-1))||"+.-".indexOf(s.charAt(scheme-1))>=0)){work.spend(1);scheme--;}
        if(scheme==a-3)return false;
        BuiltinFormats.Span m=BuiltinFormats.at("URI_USERINFO",s,scheme,work);return m!=null&&m.start==a&&m.end==b;
    }
    /** PEM: 값 전체가 공백으로만 이어진 PEM 블록들이며 유형별 구성(개인키·인증서 묶음·공개 인증서)을 만족한다. */
    private static boolean pem(PrivacyType type,String value,WorkLimit work){
        List<PemFacts.Block> blocks;
        try{blocks=new PemFacts().scan(new SourceText(value,value.length(),work),work);}catch(IllegalArgumentException e){return false;}
        if(blocks.isEmpty()||!PemFacts.whitespace(value,0,blocks.get(0).start,work)||!PemFacts.whitespace(value,blocks.get(blocks.size()-1).end,value.length(),work))return false;
        boolean key=false,ssh=false,cert=false,other=false;
        for(int i=0;i<blocks.size();i++){PemFacts.Block x=blocks.get(i);
            if(i>0&&!PemFacts.whitespace(value,blocks.get(i-1).end,x.start,work))return false;
            if(x.label.equals("OPENSSH PRIVATE KEY"))ssh=true;else if(x.privateKey())key=true;else if(x.certificate())cert=true;else other=true;}
        switch(type.id()){
            case "SSH_PRIVATE_KEY":return ssh&&blocks.size()==1;
            case "PEM_PRIVATE_KEY":return key&&blocks.size()==1;
            case "CERTIFICATE":return cert&&(key||ssh);
            default:return cert&&!key&&!ssh&&!other;
        }
    }
}
