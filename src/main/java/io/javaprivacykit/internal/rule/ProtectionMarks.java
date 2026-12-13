package io.javaprivacykit.internal.rule;

import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.ProtectionState;

/** 외형 분류만 수행하며 암호학적 보호의 진위를 확정하지 않는다. */
public final class ProtectionMarks {
    private ProtectionMarks() { }
    public static boolean mask(int cp){return cp=='*'||cp=='#'||cp==0x25CF||cp==0x2022;}
    /** 값 구조 구분자(가림 대상 내용이 아님): 공백·- . : / @ ( ) + _ */
    public static boolean separator(int cp){cp=io.javaprivacykit.internal.text.NormalizedText.foldWidth(cp);return Character.isWhitespace(cp)||cp=='-'||cp=='.'||cp==':'||cp=='/'||cp=='@'||cp=='('||cp==')'||cp=='+'||cp=='_'||cp=='|';}
    /** JWT 세 구간(base64url) 외형: 첫 구간이 "eyJ"(JSON "{" 인코딩)로 시작하고 각 구간이 base64url 문자만으로 되어 있다 */
    static boolean jwtLike(String v){
        if(!v.startsWith("eyJ")||v.length()<16||v.length()>8192)return false;
        int dots=0,run=0;
        for(int i=0;i<v.length();i++){char c=v.charAt(i);
            if(c=='.'){if(run==0&&dots<2)return false;dots++;run=0;continue;}
            if(!(c>='A'&&c<='Z'||c>='a'&&c<='z'||c>='0'&&c<='9'||c=='-'||c=='_'))return false;run++;}
        return dots==2;
    }
    /** 대상 자리 표식 판정에서 볼 최대 문자 수(구분자 전까지) */
    private static final int MARK_SCAN=64;
    /** 가림 표식 토큰을 끝내는 구분 문자(공백·인용·필드 구분) */
    private static boolean tokenEnd(char c){return Character.isWhitespace(c)||c=='"'||c=='\''||c==','||c==';'||c=='&'||c=='<'||c=='>'||c=='='||c==':'||c=='('||c==')'||c=='['||c==']'||c=='{'||c=='}';}
    /**
     * pos에서 보호 결과 표식이 시작하는지(강제 규칙 선택 발생 순번 판정, M07): 완전 제거 표식, 봉투 토큰 접두어, 또는 다음 구분자 전까지
     * 2자 이상 연속한 가림 문자. 표식 자리를 규칙의 대상 위치로 한정하는 것은 호출자 책임이다.
     */
    public static boolean markerAt(String s,int pos,WorkLimit limit){
        if(pos<0||pos>=s.length())return false;limit.spend(1);
        if(s.startsWith(MaskPlan.REDACTED,pos)||s.startsWith(MaskPlan.ENCODED_REDACTED,pos)||s.startsWith("JPK1:",pos)||s.startsWith("PSN:",pos))return true;
        int run=0;
        for(int i=pos;i<s.length()&&i-pos<MARK_SCAN;i++){limit.spend(1);char c=s.charAt(i);
            if(mask(c)){if(++run>=2)return true;continue;}
            run=0;if(tokenEnd(c))return false;}
        return false;
    }
    /** 앵커 바로 뒤 공백·인용·대입 기호(최대 8자)를 건너뛴 대상 위치. 표식이 앵커에 붙어 있을 때만 그 발생의 보호 결과로 본다. */
    public static int attached(String s,int from,WorkLimit limit){
        int i=from;while(i<s.length()&&i-from<8){limit.spend(1);char c=s.charAt(i);if(c==' '||c=='\t'||c=='"'||c=='\''||c==':'||c=='=')i++;else break;}
        return i;
    }
    /**
     * i에서 시작해 limit 전에 끝나는 보호 표식의 끝 위치(없으면 -1). 호출자가 허용한 표식 형태만 인정한다: 완전 제거 표식은 항상,
     * 봉투 토큰(JPK1:·PSN:)은 envelopes가 true일 때, 가림 문자 2자 이상 연속을 포함한 토큰은 maskedTokens가 true일 때.
     * 토큰 시작은 구분자 바로 뒤여야 한다. 어떤 처리 액션이 어떤 표식을 만들 수 있는지는 정책 계층(엔진 호출자)이 정한다(M90).
     *
     * @param envelopes 봉투 토큰을 인정할지(암호화·HMAC 액션)
     * @param maskedTokens 가림 문자 토큰을 인정할지(완전 제거 외 액션)
     */
    public static int markerEnd(String s,int i,int end,boolean envelopes,boolean maskedTokens,WorkLimit limit){
        if(i>=end)return -1;
        if(s.startsWith(MaskPlan.REDACTED,i))return i+MaskPlan.REDACTED.length()<=end?i+MaskPlan.REDACTED.length():-1;
        if(s.startsWith(MaskPlan.ENCODED_REDACTED,i))return i+MaskPlan.ENCODED_REDACTED.length()<=end?i+MaskPlan.ENCODED_REDACTED.length():-1;
        if(i>0&&!tokenEnd(s.charAt(i-1)))return -1;
        boolean envelope=envelopes&&(s.startsWith("JPK1:",i)||s.startsWith("PSN:",i));
        if(!envelope&&!maskedTokens)return -1;
        int j=envelope?i+(s.startsWith("JPK1:",i)?5:4):i,run=0;boolean masked=envelope;
        while(j<end&&j-i<4096){limit.spend(1);char c=s.charAt(j);
            if(envelope?(c==':'||!tokenEnd(c)):!tokenEnd(c)){if(!envelope&&mask(c)){if(++run>=2)masked=true;}else run=0;j++;}else break;}
        return masked&&j>i?j:-1;
    }
    public static ProtectionState classify(String value){
        if(value.isEmpty())return ProtectionState.UNKNOWN;
        if(value.equals("[REDACTED]"))return ProtectionState.FULLY_MASKED;
        int masked=0,raw=0;
        // Base64 끝 패딩("/****==")은 내용이 아닌 길이 표기다(가림 문자 뒤 최대 2자).
        int end=value.length();while(end>1&&value.length()-end<2&&value.charAt(end-1)=='=')end--;
        for(int i=0;i<end;){int cp=value.codePointAt(i);i+=Character.charCount(cp);if(mask(cp))masked++;else if(!separator(cp))raw++;}
        if(masked>0)return raw==0?ProtectionState.FULLY_MASKED:ProtectionState.PARTIALLY_MASKED;
        // 공개 분류(…_LIKE)는 형식 정의의 외형만 본다. 안전성 판정은 엄격 판정(isEnvelopeToken)을 따로 쓴다.
        if(KeyVault.matchesEnvelopeFormat(value)){
            if(value.startsWith("JPK1:"))return ProtectionState.ENCRYPTED_LIKE;
            // 키 기반 가명(PSN:)은 키 있는 해시(HMAC) 결과이므로 해시형으로 분류한다.
            if(value.startsWith("PSN:"))return ProtectionState.HASH_LIKE;
            return ProtectionState.HASH_LIKE;
        }
        // 토큰 외형(M09): JWT(헤더.페이로드.서명, 헤더가 base64url JSON "{") 형태. 실제 서명 유효성·비밀성은 판정하지 않는다.
        if(jwtLike(value))return ProtectionState.TOKEN_LIKE;
        return ProtectionState.RAW;
    }
}
