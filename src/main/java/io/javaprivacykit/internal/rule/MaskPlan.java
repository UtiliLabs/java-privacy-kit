package io.javaprivacykit.internal.rule;

import io.javaprivacykit.internal.text.AddressFacts;
import io.javaprivacykit.internal.text.PhoneFacts;
import io.javaprivacykit.internal.text.PlateFacts;
import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.*;
import io.javaprivacykit.exception.*;
import java.nio.charset.*;
import java.nio.*;
import java.util.*;

/** 마스킹 지시어를 불변 실행 계획으로 해석한다. 미지원 문법은 명시 거절한다. */
public final class MaskPlan {
    private final String kind,replacement; private String specification; private RegexMask regex; private final int a,b,mark; private final boolean separators; private final Charset bytes;
    private MaskPlan(String k,int a,int b,int mark,boolean separators,Charset bytes,String replacement){this.kind=k;this.a=a;this.b=b;this.mark=mark;this.separators=separators;this.bytes=bytes;this.replacement=replacement;}
    public static final String REDACTED="[REDACTED]";
    /** HTTP 요청 대상(query) 안에서 URL 문법에 맞게 퍼센트 인코딩해 출력한 제거 표식 */
    public static final String ENCODED_REDACTED="%5BREDACTED%5D";
    public static MaskPlan parse(String specification,PrivacyType type){return compile(specification,type);}
    public String spec(){return specification;}
    /**
     * 공개 API용 단일 값 가림. 작업 한도 초과는 내부 예외 대신 안정 오류 코드(LIMIT_EXCEEDED)로 알린다(M62). 원문은 메시지에 넣지 않는다.
     */
    public String apply(String value,PrivacyType type){try{return apply(type,value,new WorkLimit(Math.max(100000L,value.length()*2048L)));}
        catch(WorkLimit.Exhausted e){throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED,"mask expression work limit exceeded for this value");}}
    public List<String> regexExplanation(boolean korean){return regex==null?Collections.<String>emptyList():regex.pattern.explain(korean);}
    /**
     * 검증·컴파일한 가림 계획 캐시(ARCH-05, M95). 같은 유형·표현식은 요청마다 다시 파싱·정규식 컴파일하지 않는다. 계획은 공개 후
     * 바뀌지 않는 불변 객체이고, 성공한 컴파일만 보관한다. 사용자 설정 표현식이 무한히 쌓이지 않도록 상한을 넘으면 비운다.
     */
    private static final java.util.concurrent.ConcurrentHashMap<String,MaskPlan> COMPILED=new java.util.concurrent.ConcurrentHashMap<String,MaskPlan>();
    private static final int MAX_COMPILED=4096;
    public static MaskPlan compile(String specification,PrivacyType type){
        String key=(type==null?"":type.id())+"\u0000"+(specification==null?"DEFAULT":specification);
        MaskPlan cached=COMPILED.get(key);if(cached!=null)return cached;
        MaskPlan plan=compileNew(specification,type);
        if(COMPILED.size()>=MAX_COMPILED)COMPILED.clear();
        COMPILED.put(key,plan);return plan;
    }
    private static MaskPlan compileNew(String specification,PrivacyType type){
        // 정규식 문법 거부는 원인 코드(예: BACKREFERENCE_UNSUPPORTED)와 안내를 함께 알린다.
        try{return parsePlan(specification,type);}catch(PrivacyKitException e){throw e;}catch(RulePattern.RegexRejected e){throw new PrivacyKitException(ErrorCode.INVALID_CONFIG,"Invalid REGEX mask: "+e.code()+" at "+e.position()+": "+e.hint());}catch(RuntimeException e){throw invalid();}
    }
    private static MaskPlan parsePlan(String specification,PrivacyType type){
        String spec=specification==null?"DEFAULT":specification.trim();
        if(spec.equalsIgnoreCase("DEFAULT")){TypeInfo info=type==null?null:TypeCatalog.builtIn().find(type);spec=info==null?"ALL":info.defaultFormat();}
        // 가림 문자·치환값·정규식 등 표현식 전체는 유효한 Unicode scalar만 허용한다. 짝 없는 surrogate는 출력 인코딩을 깨뜨린다(M57).
        if(!scalars(spec))throw invalid();
        if(spec.regionMatches(true,0,"REGEX:",0,6)){
            MaskPlan plan=new MaskPlan("REGEX",0,0,'*',false,null,null);plan.specification=spec;plan.regex=RegexMask.parse(spec,type);return plan;
        }
        String[] parts=spec.split(";",-1);String[] command=parts[0].split(":",2);String k=command[0].trim().toUpperCase(Locale.ROOT);
        String arg=command.length==2?command[1]:null;int a=0,b=0,mark='*';boolean separators=true;Charset bytes=null;String replacement=null;
        switch(k){
            case "ALL":case "NAME":case "PHONE_MIDDLE":case "EMAIL_LOCAL":case "ADDRESS_DETAIL":case "PLATE_SERIAL":case "DETECT_ONLY":if(arg!=null)throw invalid();break;
            case "KEEP_FIRST":case "KEEP_LAST":case "MASK_FIRST":case "MASK_LAST":a=number(arg);if(k.startsWith("MASK_")&&a==0)throw invalid();break;
            case "KEEP":case "RANGE":if(arg==null)throw invalid();String[] ns=arg.split(",",-1);if(ns.length!=2)throw invalid();a=number(ns[0]);b=number(ns[1]);if(k.equals("RANGE")&&(a<1||b<1))throw invalid();break;
            case "REDACT":replacement=arg==null?"[REDACTED]":arg.startsWith("[")&&arg.endsWith("]")?arg:"["+arg+"]";break;
            case "REPLACE":case "TEMPLATE":if(arg==null||arg.isEmpty())throw invalid();replacement=arg;break;
            default:throw invalid();
        }
        Set<String> seen=new HashSet<String>();
        for(int i=1;i<parts.length;i++){String[] pair=parts[i].split(":",2);if(pair.length!=2)throw invalid();String key=pair[0].trim().toUpperCase(Locale.ROOT),v=pair[1];if(!seen.add(key))throw invalid();
            if(key.equals("CHAR")){if(v.codePointCount(0,v.length())!=1)throw invalid();mark=v.codePointAt(0);if(Character.isISOControl(mark)||Character.isLetterOrDigit(mark)||Character.isWhitespace(mark))throw invalid();}
            else if(key.equals("SEPARATORS")){if(!v.equalsIgnoreCase("KEEP")&&!v.equalsIgnoreCase("MASK"))throw invalid();separators=v.equalsIgnoreCase("KEEP");}
            else if(key.equals("BYTES")){try{bytes=Charset.forName(v);}catch(RuntimeException e){throw invalid();}}
            else throw invalid();
        }
        if(replacement!=null){if(replacement.length()>1024)throw invalid();for(int i=0;i<replacement.length();i++)if(Character.isISOControl(replacement.charAt(i))||replacement.charAt(i)=='<'||replacement.charAt(i)=='>')throw invalid();}
        if((k.equals("REDACT")||k.equals("REPLACE")||k.equals("DETECT_ONLY"))&&!seen.isEmpty())throw invalid();
        TypeInfo typeInfo=type==null?null:TypeCatalog.builtIn().find(type);
        boolean fullOnly=typeInfo!=null&&typeInfo.mandatory()&&typeInfo.defaultFormat().equals("ALL");
        if(typeInfo!=null&&typeInfo.mandatory()&&k.equals("DETECT_ONLY"))throw invalid();
        if(typeInfo!=null&&typeInfo.legalCategory()==LegalCategory.AUTHENTICATION_INFO&&!k.equals("REDACT")&&!k.equals("REPLACE"))throw invalid();
        if(fullOnly&&!k.equals("ALL")&&!k.equals("REDACT")&&!k.equals("REPLACE"))throw invalid();
        // 고정 치환값·REDACT 라벨의 숫자는 원문 숫자와 겹쳐 노출이 된다(M05). 0만으로 된 자리 채움(예: REPLACE:0)은 원문과 무관한 관례 표기로
        // 허용하고, 카드·계좌 유형은 KEEP 상한과 같은 4자, 전체 보호 필수 유형은 0 이외 숫자를 허용하지 않는다.
        if(replacement!=null&&type!=null){long digits=replacement.codePoints().filter(cp->Character.isDigit(cp)&&Character.digit(cp,10)!=0).count();
            if(financial(type)&&digits>4||fullOnly&&digits>0)throw invalid();}
        if(financial(type)&&(k.equals("KEEP_FIRST")||k.equals("KEEP_LAST")||k.equals("KEEP"))&&a+b>4)throw invalid();
        if(k.equals("TEMPLATE"))validateTemplate(replacement);
        // 바이트 위치는 문자별 바이트 폭이 독립적으로 계산 가능한 인코딩에서만 허용한다.
        if(bytes!=null&&!byteCharset(bytes))throw invalid();
        MaskPlan plan=new MaskPlan(k,a,b,mark,separators,bytes,replacement);plan.specification=spec;return plan;
    }
    /** @return 짝 없는 high/low surrogate가 없으면 true */
    static boolean scalars(String s){for(int i=0;i<s.length();i++){char c=s.charAt(i);if(Character.isHighSurrogate(c)){if(i+1>=s.length()||!Character.isLowSurrogate(s.charAt(i+1)))return false;i++;}else if(Character.isLowSurrogate(c))return false;}return true;}
    private static int number(String s){try{int n=Integer.parseInt(s.trim());if(n<0||n>64)throw invalid();return n;}catch(RuntimeException e){throw invalid();}}
    private static PrivacyKitException invalid(){return new PrivacyKitException(ErrorCode.INVALID_CONFIG,"Invalid mask format; use ALL, KEEP_FIRST:n, KEEP_LAST:n, MASK_FIRST:n, MASK_LAST:n, KEEP:a,b, RANGE:start,length or a supported profile");}
    private static PrivacyKitException processing(){return new PrivacyKitException(ErrorCode.PROCESSING_FAILED,"Masking cannot preserve the requested encoding or length");}
    /** 전체 보호만 허용하는 필수 유형(필수 보호층이며 내장 기본 포맷이 ALL, M60) */
    public static boolean fullOnly(PrivacyType type){TypeInfo info=type==null?null:TypeCatalog.builtIn().find(type);return info!=null&&info.mandatory()&&info.defaultFormat().equals("ALL");}
    private static boolean financial(PrivacyType type){if(type==null)return false;String id=type.id();return id.equals("CARD_PAN")||id.equals("BANK_ACCOUNT")||id.equals("VIRTUAL_ACCOUNT")||id.equals("SECURITIES_ACCOUNT")||id.equals("IBAN");}
    private static boolean byteCharset(Charset c){String name=c.name().toUpperCase(Locale.ROOT);return name.equals("UTF-8")||name.equals("UTF-16")||name.equals("UTF-16BE")||name.equals("UTF-16LE")||name.equals("US-ASCII")||name.equals("ISO-8859-1")||name.equals("EUC-KR")||name.equals("X-WINDOWS-949")||name.equals("WINDOWS-949");}
    private static boolean templateLiteral(int cp){return ProtectionMarks.separator(cp)||cp==','||cp=='_'||cp=='/';}
    private static void validateTemplate(String t){boolean escaped=false,found=false;for(int cp:t.codePoints().toArray()){if(escaped){escaped=false;continue;}if(cp=='\\'){escaped=true;continue;}if(cp=='N'||cp=='X'||cp=='*')found=true;else if(!templateLiteral(cp))throw invalid();}if(escaped||!found)throw invalid();}
    public boolean detectOnly(){return kind.equals("DETECT_ONLY");}
    /**
     * 고정 치환값(REPLACE)이 원문을 드러내는지: 인증정보·필수 보호 유형은 치환값의 영숫자가 원문 영숫자 전체를 포함하면,
     * 카드·계좌 유형은 원문 숫자를 min(4, 자릿수/2)자보다 길게 연속으로 드러내면 안전하지 않다. 우연한 짧은 일부 일치는 허용한다.
     */
    public boolean unsafeReplacement(PrivacyType type,String value,WorkLimit work){
        // REDACT 라벨도 고정 치환값과 같은 노출 검사를 받는다(REDACT:값 형태, M06).
        if(!replacing()||type==null||replacement==null)return false;
        boolean financial=financial(type);
        // 인증정보는 기호만으로 된 값도 원문(앞뒤 공백 제외) 전체가 치환값에 있으면 노출이다(M06).
        if(MandatoryProtection.authentication(type)){String bare=value.trim();work.spend(bare.length()+(long)replacement.length());if(!bare.isEmpty()&&replacement.contains(bare))return true;}
        if(!financial&&!MandatoryProtection.authentication(type)&&!MandatoryProtection.appliesTo(type))return false;
        String raw=alnum(value),out=alnum(replacement);work.spend(raw.length()+(long)out.length());
        // 인증정보는 원문 전체가 치환값에 들어 있으면 길이와 관계없이 노출이다. 그 밖의 필수 유형은 3자 이상 원문 전체 포함만 본다.
        if(!raw.isEmpty()&&out.contains(raw)&&(raw.length()>=3||MandatoryProtection.authentication(type)))return true;
        if(!financial)return false;
        String digits=raw.replaceAll("[^0-9]","");int max=Math.min(4,digits.length()/2);
        for(int i=0;i+max<out.length();i++){work.spend(1);if(digits.contains(out.substring(i,i+max+1))&&out.substring(i,i+max+1).chars().allMatch(Character::isDigit))return true;}
        return false;
    }
    private static String alnum(String v){StringBuilder b=new StringBuilder(v.length());for(int i=0;i<v.length();){int cp=v.codePointAt(i);if(Character.isLetterOrDigit(cp))b.appendCodePoint(Character.toLowerCase(cp));i+=Character.charCount(cp);}return b.toString();}
    public boolean replacing(){return kind.equals("REDACT")||kind.equals("REPLACE");}
    /**
     * 값이 이 계획의 고정 치환 결과(REPLACE 값·REDACT 라벨) 자체인지. 검사·출력 감사는 이 값을 이미 정책 결과인 값으로 본다.
     * 원문이 치환값과 같은 경우의 노출 방지는 보호 편집(apply의 unsafeReplacement)에서 이미 [REDACTED]로 처리한다.
     */
    public boolean replacementOf(String value){return replacing()&&replacement!=null&&replacement.equals(value);}
    public boolean redacting(){return kind.equals("REDACT");}
    /** 실제 편집 결과(actual)가 이 포맷이 요구하는 모든 위치를 가렸는지 판정한다(변경 여부가 아닌 위치 증거, 원문·마스크 문자만 허용). */
    public boolean covers(PrivacyType type,String raw,String actual,WorkLimit work){return EditEffects.maskCovers(raw,actual,apply(type,raw,work),work);}
    private static final String CURRENCY="₩$£€¥";
    private static final java.util.Set<String> MONEY=new java.util.HashSet<String>(java.util.Arrays.asList("INCOME","SALARY","LOAN_AMOUNT","LOAN_BALANCE","BALANCE","DELINQUENCY","PAYMENT","DEPOSIT","WITHDRAWAL","REPAYMENT","REMITTANCE"));
    public String apply(PrivacyType type,String value,WorkLimit limit){
        limit.spend(value.length()+1L);
        if(value.isEmpty())return value;
        if(regex!=null)return regex.apply(value,type,limit);
        if(detectOnly())return value;
        // 고정 치환값이 원문(인증정보·카드/계좌·필수 보호 유형)을 드러내면 치환을 적용하지 않고 전체 제거한다(KR-08, PROT-05).
        if(replacing())return unsafeReplacement(type,value,limit)?REDACTED:replacement;
        int[] cps=value.codePoints().toArray();List<Integer> content=new ArrayList<Integer>();
        // 금액 유형의 통화 기호(₩$£€¥)와 천 단위 쉼표는 금액 내용이 아니라 표기이므로 가리지 않는다("$62500" → "$*****", "120,000원" → "***,***원").
        boolean money=type!=null&&MONEY.contains(type.id());
        // 좌표(GPS)의 위도·경도 구분 쉼표는 값 구조이므로 가리지 않는다.
        boolean gps=type!=null&&type.id().equals("GPS");
        // Base64 끝 패딩("==")은 내용이 아닌 길이 표기이므로 구분자 보존 모드에서 가리지 않는다.
        int pad=cps.length;while(pad>0&&cps.length-pad<2&&cps[pad-1]=='=')pad--;
        if(pad==cps.length||pad==0||!(Character.isLetterOrDigit(cps[pad-1])||cps[pad-1]=='+'||cps[pad-1]=='/'))pad=cps.length;
        for(int i=0;i<cps.length;i++)if(money&&(CURRENCY.indexOf(cps[i])>=0||cps[i]==',')||gps&&cps[i]==','||separators&&i>=pad)continue;else if(!separators||ProtectionMarks.mask(cps[i])||!ProtectionMarks.separator(cps[i])&&!(kind.equals("ADDRESS_DETAIL")&&cps[i]==','))content.add(i);
        int n=content.size();boolean[] keep=new boolean[n];
        int[] starts=new int[n+1];
        for(int i=0;i<n;i++)starts[i+1]=starts[i]+(bytes==null?1:unitLength(cps[content.get(i)]));
        int units=starts[n];
        switch(kind){
            case "KEEP_FIRST":for(int i=0;i<n;i++)keep[i]=starts[i+1]<=a;break;
            case "KEEP_LAST":for(int i=0;i<n;i++)keep[i]=starts[i]>=units-a;break;
            case "KEEP":for(int i=0;i<n;i++)keep[i]=starts[i+1]<=a||starts[i]>=units-b;break;
            case "MASK_FIRST":for(int i=0;i<n;i++)keep[i]=starts[i]>=a;break;
            case "MASK_LAST":for(int i=0;i<n;i++)keep[i]=starts[i+1]<=units-a;break;
            case "RANGE":for(int i=0;i<n;i++)keep[i]=starts[i+1]<=a-1||starts[i]>=a-1L+b;break;
            case "NAME":{
                if(type!=null&&type.equals(PrivacyType.NAME_INTL)){
                    for(int i=0;i<n;i++){int pos=content.get(i);if(pos==0||Character.isWhitespace(cps[pos-1]))keep[i]=true;}
                }else{if(n>1)keep[0]=true;if(n>2)keep[n-1]=true;}break;
            }
            case "PHONE_MIDDLE":{
                PhoneFacts.Span phone=PhoneFacts.parse(value);if(phone!=null&&phone.end==n){for(int i=0;i<phone.prefix;i++)keep[i]=true;for(int i=n-4;i<n;i++)keep[i]=true;}break;
            }
            case "EMAIL_LOCAL":{
                // 전각 골뱅이도 같은 논리 구분자이며 출력에는 원문 문자를 유지한다.
                String shape=value.replace('＠','@');
                int at=shape.indexOf('@');if(at>0&&at==shape.lastIndexOf('@')&&at<value.length()-1){int point=value.codePointCount(0,at);
                    for(int i=0;i<n;i++){int pos=content.get(i);if(pos>point||pos==0&&point>1)keep[i]=true;}
                }break;
            }
            case "PLATE_SERIAL":{
                int serial=PlateFacts.serialStart(value),offset=0,ordinal=0;
                // 구문이 불명확하면 마지막 숫자 추측 없이 전체 가림한다.
                if(serial>=0)for(int i=0;i<cps.length;i++){
                    if(ordinal<n&&content.get(ordinal)==i)keep[ordinal++]=offset<serial;
                    offset+=Character.charCount(cps[i]);
                }break;
            }
            case "ADDRESS_DETAIL":{
                AddressFacts.Span address=AddressFacts.entire(value,limit);
                // 모호한 주소의 경계는 추측하지 않고 전체 보호한다.
                if(address!=null){int offset=0,ordinal=0;for(int i=0;i<cps.length;i++){if(ordinal<n&&content.get(ordinal)==i)keep[ordinal++]=offset<address.detail;offset+=Character.charCount(cps[i]);}}break;
            }
            case "TEMPLATE":applyTemplate(keep,cps,content,replacement);break;
            default:break;
        }
        // 고위험 인증 및 국내 고유 식별번호에는 노출을 허용하지 않는다.
        TypeInfo info=type==null?null:TypeCatalog.builtIn().find(type);String id=type==null?"":type.id();
        boolean secret=info!=null&&info.legalCategory()==LegalCategory.AUTHENTICATION_INFO;
        if(secret||id.equals("RRN_KR")||id.equals("FOREIGN_REG_KR"))Arrays.fill(keep,false);
        boolean positional=kind.equals("KEEP")||kind.startsWith("KEEP_")||kind.startsWith("MASK_")||kind.equals("RANGE")||kind.equals("TEMPLATE");
        int max=positional?n/2:Math.max(0,n-1);
        if(financial(type))max=Math.min(4,n/2);
        int exposed=0;for(int i=0;i<n;i++)if(keep[i]&&!ProtectionMarks.mask(cps[content.get(i)]))exposed++;
        // 명시 위치는 가능한 한 보존하고, 초과 노출은 포맷 방향에 따라 안전하게 추가 차감한다.
        // KEEP 초과 노출: 앞뒤 2자리(KEEP:2,2) 또는 금융 유형의 양쪽 보존은 한도를 앞쪽 우선으로 나눠 다시 정하고(6자 "12***6"),
        // 그 밖의 KEEP은 기존 가림을 유지한 채 앞에서부터 추가로 가린다("AB" KEEP:3,3 → "*B").
        if(kind.equals("KEEP")&&a+b>0){
            if(exposed>max&&(a==2&&b==2||financial(type)&&a>0&&b>0)){int left=Math.min(a,(max+1)/2),right=Math.min(b,max-left);left=Math.min(a,max-right);
                for(int i=0;i<n;i++)if(i>=left&&i<n-right&&keep[i]&&!ProtectionMarks.mask(cps[content.get(i)])){keep[i]=false;exposed--;}}
            for(int i=0;i<n&&exposed>max;i++)if(keep[i]&&!ProtectionMarks.mask(cps[content.get(i)])){keep[i]=false;exposed--;}}
        else for(int i=0;i<n&&exposed>max;i++){int j=kind.equals("MASK_LAST")?n-1-i:i;if(keep[j]&&!ProtectionMarks.mask(cps[content.get(j)])){keep[j]=false;exposed--;}}
        StringBuilder out=new StringBuilder();int cursor=0;
        for(int i=0;i<cps.length;i++){
            boolean hide=cursor<n&&content.get(cursor)==i&&!keep[cursor];
            if(cursor<n&&content.get(cursor)==i)cursor++;
            if(!hide||ProtectionMarks.mask(cps[i]))out.appendCodePoint(cps[i]);
            else if(bytes==null)out.appendCodePoint(mark);
            else{String m=new String(Character.toChars(mark));int len=unitLength(cps[i]),unit=unitLength(mark);if(unit<=0||len%unit!=0)throw processing();for(int count=0;count<len/unit;count++)out.append(m);}
        }
        if(bytes!=null&&encodedLength(out.toString())!=encodedLength(value))throw processing();
        return out.toString();
    }
    private static void applyTemplate(boolean[] keep,int[] cps,List<Integer> content,String template){
        int[] t=template.codePoints().toArray();boolean[] visible=new boolean[cps.length];int p=0;
        // 템플릿 리터럴은 실제 구분자와 일치해야 하며, 이미 가린 숫자 자리도 재처리한다.
        for(int i=0;i<t.length;i++){
            if(p==cps.length)return;int c=t[i];boolean literal=false;
            if(c=='\\'){if(++i==t.length)return;c=t[i];literal=true;}
            if(!literal&&(c=='N'||c=='X'||c=='*')){if(c=='N'&&!Character.isDigit(cps[p])&&!ProtectionMarks.mask(cps[p]))return;visible[p]=c!='*';}
            else if(c!=cps[p])return;
            p++;
        }
        if(p!=cps.length)return;
        for(int i=0;i<keep.length;i++)keep[i]=visible[content.get(i)];
    }
    private int unitLength(int cp){if(bytes==null)return 1;if(bytes.name().equalsIgnoreCase("UTF-16"))return Character.charCount(cp)*2;return encodedLength(new String(Character.toChars(cp)));}
    private int encodedLength(String v){try{return bytes.newEncoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(v)).remaining();}catch(CharacterCodingException e){throw processing();}}
}
