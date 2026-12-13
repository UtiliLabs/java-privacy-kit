package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.KeyVault;
import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.spi.CustomProtector;
import java.util.*;

/**
 * 보호 액션의 중앙 실행기. 키가 없거나 사용자 보호기에 오류가 있으면 안전 표식([REDACTED])으로 대체하고,
 * 그 사실을 {@link TransformNotes}로 결과의 경고·항목 사유·부분 완료에 전달한다(원문은 기록하지 않음).
 * 시뮬레이션은 비결정 암호문 대신 [JPK:ENCRYPTED] 표식을 쓴다.
 */
public final class ValueProtection implements CoreEngine.ValueTransform {
    /** 시뮬레이션의 암호화 결과 표식(실제 키로 암호문을 만들지 않는다) */
    public static final String ENCRYPTED_MARKER="[JPK:ENCRYPTED]";
    /** 요청 액션을 수행하지 못해 안전 제거([REDACTED])한 항목의 사유 코드(사용자 보호 실패·불안전 결과·변환 실패·불안전 치환) */
    public static final String SAFE_REDACT="SAFE_REDACT";
    private final KeyVault keys;private final Map<PrivacyType,CustomProtector> custom;private final Map<String,MaskPlan> formats;private final boolean simulate;
    /** HMAC 가명 도메인 접두어(업무 범위 ID, 없으면 null). 같은 값도 범위·유형마다 다른 가명이 된다(M50). */
    private final String domain;
    public ValueProtection(KeyVault keys,Map<PrivacyType,CustomProtector> custom,Map<PrivacyType,String> specifications){this(keys,custom,specifications,false);}
    public ValueProtection(KeyVault keys,Map<PrivacyType,CustomProtector> custom,Map<PrivacyType,String> specifications,boolean simulate){
        this(keys,custom,specifications,simulate,null);
    }
    /** 업무 범위 정책용: domain(범위 ID)을 HMAC 가명 도메인에 포함한다(M50). */
    public ValueProtection(KeyVault keys,Map<PrivacyType,CustomProtector> custom,Map<PrivacyType,String> specifications,boolean simulate,String domain){
        this.keys=keys;this.simulate=simulate;this.domain=domain;this.custom=Collections.unmodifiableMap(new HashMap<PrivacyType,CustomProtector>(custom));Map<String,MaskPlan> compiled=new HashMap<String,MaskPlan>();
        for(Map.Entry<PrivacyType,String> e:specifications.entrySet())compiled.put(key(e.getKey(),e.getValue()),MaskPlan.compile(e.getValue(),e.getKey()));formats=Collections.unmodifiableMap(compiled);
    }
    private static String key(PrivacyType type,String format){return type.id()+"\000"+format;}
    /** REPLACE 액션의 기대 결과: 대체 포맷이면 그 결과, 아니면 유형 라벨(감사·재검사가 실제 편집과 같은 계약을 쓴다). */
    static String replacement(PrivacyType type,String format,String raw,WorkLimit work){MaskPlan plan=MaskPlan.compile(format,type);return plan.replacing()?plan.apply(type,raw,work):"["+type.id()+"]";}
    public String apply(PrivacyType type,ProtectionAction action,String format,String value,WorkLimit work){return apply(type,action,format,value,work,null);}
    /**
     * 결정적 액션(MASK·REDACT·REPLACE)의 기대 보호 결과: 실제 편집({@link #apply})과 같은 액션 실행 계약이다. 그 밖의 액션은 null.
     * 검사·재검사가 "이미 정책 결과인 값"을 판정할 때 포맷 문자열만으로 판단하지 않도록 한다(예: 탐지 전용 포맷 + REDACT 강제 규칙).
     */
    static String expected(PrivacyType type,ProtectionAction action,String format,String value,WorkLimit work){
        MaskPlan plan=MaskPlan.compile(format,type);
        switch(action){
            case MASK:return plan.detectOnly()?MaskPlan.REDACTED:plan.apply(type,value,work);
            // 이미 설정 치환값·라벨인 값은 그대로가 정책 결과다(인증정보 치환값을 원문 노출로 오판하지 않음).
            case REDACT:return plan.replacementOf(value)?value:plan.redacting()?plan.apply(type,value,work):MaskPlan.REDACTED;
            case REPLACE:return plan.replacementOf(value)?value:plan.replacing()?plan.apply(type,value,work):"["+type.id()+"]";
            default:return null;
        }
    }
    @Override public String apply(PrivacyType type,ProtectionAction action,String format,String value,WorkLimit work,TransformNotes notes){
        work.spend(value.length()+1L);try{switch(action){
            case MASK:{MaskPlan plan=formats.get(key(type,format));if(plan==null)plan=MaskPlan.compile(format,type);return plan.detectOnly()?"[REDACTED]":applyPlan(type,value,plan,work,notes);}
            // 대체: 명시 대체 포맷(REPLACE:값·REDACT:라벨)이 있으면 그 값, 없으면 유형 라벨 [TYPE_ID]로 바꾼다(위치 마스크로 대체하지 않음).
            case REPLACE:{MaskPlan plan=formats.get(key(type,format));if(plan==null)plan=MaskPlan.compile(format,type);
                // 원문을 드러내는 고정 치환값은 적용하지 않고 안전 제거·부분 완료로 알린다(KR-08, PROT-05).
                return plan.replacing()?applyPlan(type,value,plan,work,notes):"["+type.id()+"]";}
            case REDACT:{MaskPlan plan=MaskPlan.compile(format,type);return plan.redacting()?applyPlan(type,value,plan,work,notes):"[REDACTED]";}
            // 키 없는 해시는 추측 가능한 값(전화·메일 등)에 사전 대입 위험이 있으므로 경고한다.
            case HASH:if(notes!=null)notes.warn("HASH_LOW_ENTROPY_RISK");return KeyVault.sha256(value);
            case HMAC:if(keys==null||!keys.hasHmacKey())return missingKey(notes,"HMAC_KEY_MISSING");return domain==null?keys.hmac(type,value):keys.pseudonym("SCOPE:"+domain+"\0"+type.id(),value);
            case ENCRYPT:if(keys==null||!keys.hasEncryptionKey())return missingKey(notes,"ENCRYPTION_KEY_MISSING");return simulate?ENCRYPTED_MARKER:keys.encrypt(value);
            case CUSTOM:{CustomProtector p=custom.get(type);if(p==null)return failed(notes,"CUSTOM_PROTECTOR_MISSING");String result;
                try{result=p.protect(type,value);}catch(WorkLimit.Exhausted e){throw e;}catch(RuntimeException e){return failed(notes,"CUSTOM_PROTECTOR_FAILED");}
                // 원문 그대로·과대 결과·제어 문자(로그 주입)는 안전하지 않은 결과다.
                if(result==null||result.equals(value)||result.length()>Math.max(1024L,value.length()*8L))return failed(notes,"CUSTOM_PROTECTOR_FAILED");
                // 원문(접두·접미어 추가·복제·대소문자·인코딩 변형 포함)이나 인증값 일부가 남는 결과는 보호 효과가 없으므로 안전 제거한다.
                if(customLeak(type,value,result,work))return failed(notes,"CUSTOM_PROTECTOR_UNSAFE");
                for(int i=0;i<result.length();i++)if(Character.isISOControl(result.charAt(i)))return failed(notes,"CUSTOM_PROTECTOR_FAILED");return result;}
            case BLOCK:throw new IllegalArgumentException("BLOCKED");
            default:return value;
        }}catch(WorkLimit.Exhausted e){throw e;}catch(RuntimeException e){return failed(notes,"PROTECTION_TRANSFORM_FAILED");}
    }
    /** 위치 가림의 지정 노출량은 유지하고, 치환 결과에 남은 원문·가역 표현은 안전 대체한다. */
    private static String applyPlan(PrivacyType type,String value,MaskPlan plan,WorkLimit work,TransformNotes notes){
        if(!plan.replacing()||MaskPlan.REDACTED.equals(value))return plan.apply(type,value,work);
        if(plan.unsafeReplacement(type,value,work))return failed(notes,"REPLACEMENT_UNSAFE");
        String result=plan.apply(type,value,work);
        String literal=value.trim();
        // 고정 치환값이 새로운 식별 형식을 우연히 만들면 기존 출력 감사가 보고한다. 원문과 같은 값 또는 값 전체의 인코딩은 즉시 대체한다.
        if(!MaskPlan.REDACTED.equals(result)&&!literal.isEmpty()&&!maskedOnly(literal)){
            // 고정 치환은 원문 전체의 동등 표기와 한 글자 토큰을 검사한다. 여러 글자의 부분 일치는
            // CUSTOM과 달리 사전 정의된 형식의 일부일 수 있어 새 식별자 잔존 검사에 맡긴다.
            String key=folded(literal);
            boolean single=literal.codePointCount(0,literal.length())==1;
            for(String view:views(result,work))if(view.equalsIgnoreCase(literal)||folded(view).equals(key)
                    ||single&&transformedToken(view,literal)||encodedTokenEquals(view,literal,work))
                return failed(notes,"REPLACEMENT_UNSAFE");
        }
        return result;
    }
    /**
     * 직접 지정 보호(mask(type, value[, format]))의 결과 안전 검사(M05): 보호 실행기와 같은 노출 기준(원문·디코딩 표기 포함, 인증값 일부)으로
     * 원문이 드러나면 완전 제거 표기를 돌려준다. 원문과 같은 결과도 노출이다(빈 값 제외). 단, 가림 문자가 있는 값에 위치 가림 포맷을
     * 다시 적용해 바뀌지 않으면 그 값은 이미 이 포맷의 노출 상한을 만족하는 보호 결과이므로 그대로 돌려준다(멱등, PROT-07).
     * 탐지 전용 포맷(DETECT_ONLY, 또는 유형 기본이 탐지 전용인 DEFAULT)을 명시하면 가리지 않는 것이 요청 의미이므로 결과를 그대로
     * 돌려준다. 필수 보호 유형에는 탐지 전용 포맷을 설정 단계에서 거부하므로 이 예외로 필수 유형 원문이 남지 않는다.
     * @param plan 적용한 포맷(치환 포맷에는 멱등 예외를 적용하지 않는다)
     */
    public static String guardDirect(PrivacyType type,String value,String result,MaskPlan plan){
        if(value.isEmpty()||result==null)return result;
        // 명시 탐지 전용 포맷: 비필수 유형만 컴파일되므로 원문 유지가 요청 계약이다(공급 정답 DETECT_ONLY 행).
        if(plan.detectOnly())return result;
        // 치환값(REDACT·REPLACE)은 원문과 같은 문자열일 수 있으므로 멱등 예외에서 제외한다(M05·M06).
        if(!plan.replacing()&&result.equals(value)&&value.codePoints().anyMatch(ProtectionMarks::mask))return result;
        WorkLimit work=new WorkLimit(Math.max(4096L,(value.length()+(long)result.length())*64L));
        // 바뀌지 않은 결과는 기호만으로 된 값이라도 보호되지 않은 것이다(이미 가림 문자·공백만 있는 값 제외, M06).
        try{return result.equals(value)&&!maskedOnly(value)||customLeak(type,value,result,work)?MaskPlan.REDACTED:result;}
        catch(WorkLimit.Exhausted e){return MaskPlan.REDACTED;}
    }
    /** 값이 가림 문자·공백만으로 되어 있는지(이미 보호된 값) */
    private static boolean maskedOnly(String value){for(int i=0;i<value.length();i++){char c=value.charAt(i);if(!ProtectionMarks.mask(c)&&!Character.isWhitespace(c))return false;}return true;}
    /** 전체 대소문자 변환은 한 글자가 여러 코드 포인트로 늘어나는 경우도 보존한다. */
    private static String folded(String value){
        // 호환 문자에서 대소문자 변환 대상이 새로 생길 수 있어 변환 전후에 정규화한다.
        String canonical=java.text.Normalizer.normalize(value,java.text.Normalizer.Form.NFKC);
        return java.text.Normalizer.normalize(canonical.toUpperCase(java.util.Locale.ROOT),java.text.Normalizer.Form.NFKC);
    }
    /** 짧은 원문 변형은 독립 토큰의 양쪽 경계를 검사한다. 기호가 있는 쪽은 기호 자체가 경계다. */
    private static boolean transformedToken(String view,String literal){
        if(literal.isEmpty())return false;
        String key=folded(literal), text=folded(view);
        // 기호까지 일치한 복합 원문은 앞뒤에 문자열이 바로 이어져도 원문 전체가 남은 것이다.
        if(literal.codePointCount(0,literal.length())>1&&key.codePoints().anyMatch(cp->!Character.isLetterOrDigit(cp)))
            return text.contains(key);
        boolean left=Character.isLetterOrDigit(key.codePointAt(0));
        boolean right=Character.isLetterOrDigit(key.codePointBefore(key.length()));
        for(int i=text.indexOf(key);i>=0;i=text.indexOf(key,i+1)){
            int end=i+key.length();
            if((!left||i==0||!Character.isLetterOrDigit(text.codePointBefore(i)))
                    &&(!right||end==text.length()||!Character.isLetterOrDigit(text.codePointAt(end))))return true;
        }
        return false;
    }
    static boolean customLeak(PrivacyType type,String value,String result,WorkLimit work){
        work.spend(value.length()+(long)result.length()*4+1);
        // 사용자 보호 함수가 값을 바꾸지 않고 돌려주면 기호만으로 된 짧은 인증값도 원문 그대로 남는다(M06).
        if(result.equals(value)&&!maskedOnly(value))return true;
        String literal=value.trim();
        if(literal.isEmpty()||maskedOnly(literal))return false;
        String core=alnum(literal);
        for(String view:views(result,work)){
            // 기호·한글·보조 문자에도 원문 검사를 적용한다. 한 글자의 대소문자 변형은 독립된 토큰일 때만 차단한다.
            if(view.contains(literal)||view.equalsIgnoreCase(literal)||transformedToken(view,literal)||core.length()>=2&&alnum(view).contains(core))return true;
            if(encodedTokenEquals(view,literal,work))return true;
            if(MandatoryProtection.authentication(type)&&partialCredential(value,view,work))return true;
        }
        return false;
    }

    /** 직접 표기와 디코딩 표기에 같은 인증정보 부분 잔존 기준을 적용한다. */
    private static boolean partialCredential(String value,String view,WorkLimit work){
        StringBuilder visible=new StringBuilder();for(int i=0;i<view.length();i++){char c=view.charAt(i);if(!ProtectionMarks.mask(c)&&!Character.isWhitespace(c))visible.append(c);}
        if(visible.length()>=1&&value.contains(visible))return true;
        for(int i=0;i+3<=view.length();i++){work.spend(1);String part=view.substring(i,i+3);if(alnum(part).length()==3&&value.contains(part))return true;}
        return false;
    }

    /** 짧은 Base64는 독립 토큰의 정규 표기가 원문 전체와 일치할 때만 인정한다. */
    private static boolean encodedTokenEquals(String view,String literal,WorkLimit work){
        byte[] utf8=literal.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        String std=java.util.Base64.getEncoder().withoutPadding().encodeToString(utf8);
        String url=java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(utf8);
        int padding=(4-std.length()%4)%4;
        for(int i=0;i<view.length();){
            int end=i;
            while(end<view.length()&&base64Char(view.charAt(end))){work.spend(1);end++;}
            int bare=end;while(bare>i&&view.charAt(bare-1)=='=')bare--;
            if(bare-i==std.length()&&(end==bare||end-bare==padding)
                    &&(view.startsWith(std,i)||view.startsWith(url,i)))return true;
            if(bare-i>=2){
                // Base64 안에 들어 있는 짧은 URL·문자 참조도 값 전체가 일치할 때 확인한다.
                String decoded=base64(view.substring(i,end));
                // 짧은 인코딩은 그 자체가 대소문자 변환된 독립 값인지 확인한다.
                if(decoded!=null&&end-i<8&&transformedToken(decoded,literal))return true;
                if(decoded!=null&&(decoded.indexOf('%')>=0||decoded.indexOf('&')>=0||decoded.indexOf('\\')>=0)){
                    for(int depth=0;depth<MAX_DECODE_DEPTH;depth++){
                        EncodedSpan inner=EncodedSpan.of(decoded,EncodedSpan.DECODED,work);
                        if(inner==null||decoded.equals(inner.logical()))break;
                        decoded=inner.logical();
                        if(decoded.equalsIgnoreCase(literal)||transformedToken(decoded,literal))return true;
                    }
                }
            }
            i=Math.max(i+1,end);
        }
        return false;
    }
    /** 가역 표기 디코딩 단계 한도(URL·XML 참조·escape 중첩) */
    private static final int MAX_DECODE_DEPTH=3;
    /**
     * 결과의 검사 표기: 원래 표기, 최대 {@link #MAX_DECODE_DEPTH}단계까지의 반복 디코딩(이중 URL 인코딩 등), 각 표기 안의 Base64·Base64URL 토큰
     * 디코딩(패딩 생략 허용). 단계와 토큰 길이는 제한하며 무제한 복호화 탐색은 하지 않는다.
     */
    private static List<String> views(String result,WorkLimit work){
        List<String> layers=new ArrayList<String>();
        layers.add(result);
        // 인코딩의 문자 자체가 호환 문자일 수 있다. 원 표기도 남기고 한도 안에서만 확장한다.
        String current=java.text.Normalizer.normalize(result,java.text.Normalizer.Form.NFKC);
        if(!current.equals(result)){work.spend(current.length());layers.add(current);}
        for(int d=0;d<MAX_DECODE_DEPTH;d++){EncodedSpan decoded=EncodedSpan.of(current,EncodedSpan.DECODED,work);if(decoded==null||decoded.logical().equals(current))break;current=decoded.logical();layers.add(current);}
        List<String> out=new ArrayList<String>(layers);
        for(String layer:layers){int i=0;while(i<layer.length()){work.spend(1);int j=i;while(j<layer.length()&&base64Char(layer.charAt(j)))j++;
            if(j-i>=8){String token=layer.substring(i,j);String decoded=base64(token);if(decoded!=null)out.add(decoded);}
            i=Math.max(j,i+1);}}
        return out;
    }
    /** Base64·Base64URL(패딩 생략 허용) 토큰의 UTF-8 디코딩. 형식이 아니면 null */
    private static String base64(String token){
        int last=token.length();while(last>0&&token.charAt(last-1)=='=')last--;
        if(token.length()-last>2)return null;
        String t=token.substring(0,last);if(t.length()%4==1||t.indexOf('=')>=0)return null;
        boolean url=t.indexOf('-')>=0||t.indexOf('_')>=0;if(url&&(t.indexOf('+')>=0||t.indexOf('/')>=0))return null;
        try{byte[] b=(url?java.util.Base64.getUrlDecoder():java.util.Base64.getDecoder()).decode(t+"==".substring(0,(4-t.length()%4)%4));
            String canonical=(url?java.util.Base64.getUrlEncoder():java.util.Base64.getEncoder()).withoutPadding().encodeToString(b);
            if(!t.equals(canonical)||token.length()!=t.length()&&token.length()-t.length()!=(4-t.length()%4)%4)return null;
            return java.nio.charset.StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(b)).toString();}
        catch(IllegalArgumentException|java.nio.charset.CharacterCodingException e){return null;}
    }
    private static boolean base64Char(char c){return c>='A'&&c<='Z'||c>='a'&&c<='z'||c>='0'&&c<='9'||c=='+'||c=='/'||c=='='||c=='-'||c=='_';}
    private static String alnum(String v){StringBuilder b=new StringBuilder(v.length());for(int i=0;i<v.length();){int cp=v.codePointAt(i);if(Character.isLetterOrDigit(cp))b.appendCodePoint(Character.toLowerCase(cp));i+=Character.charCount(cp);}return b.toString();}
    /** 요청 키가 없으면 원문 노출 없이 제거하고 키 누락 경고·사유·부분 완료를 남긴다. */
    private static String missingKey(TransformNotes notes,String warning){if(notes!=null){notes.warn(warning);notes.reason("KEY_MISSING_REDACT");notes.partial();}return "[REDACTED]";}
    /** 보호 변환 실패: 안전 제거하고 실패 경고·부분 완료를 남긴다. */
    private static String failed(TransformNotes notes,String warning){if(notes!=null){notes.warn(warning);notes.reason(SAFE_REDACT);notes.partial();}return "[REDACTED]";}
}
