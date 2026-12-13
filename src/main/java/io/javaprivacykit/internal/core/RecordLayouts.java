package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.ProtectionAction;
import io.javaprivacykit.validation.ValidatorResult;
import java.nio.*;
import java.nio.charset.*;
import java.util.*;

/** 고정폭 전문 선택 및 원본 좌표 변환. 모호하거나 잘린 레코드는 거부한다. */
public final class RecordLayouts {
    private final Map<String,Layout> layouts=new LinkedHashMap<String,Layout>();
    public static final class Match {
        public final String id;private final List<Candidate> candidates;
        Match(String id,List<Candidate> c){this.id=id;this.candidates=Collections.unmodifiableList(c);}
        public List<Candidate> candidates(){return candidates;}
    }
    /** 허용 padding(FORCE-05): '*', '#' 또는 ASCII 공백 1개. 모두 ASCII 호환 문자셋에서 1바이트이며 원문 문자가 아니다. */
    static final java.util.Set<String> PADDINGS=Collections.unmodifiableSet(new HashSet<String>(Arrays.asList("*","#"," ")));
    private static final class Field {
        final String id,format,padding;final int start,length;final PrivacyType type;final ProtectionAction action;
        Field(Map<String,Object> m){id=(String)m.get("id");start=number(m,"start",0)-1;length=number(m,"length",0);type=PrivacyType.of((String)m.get("type"));action=ProtectionAction.valueOf(string(m,"action","MASK"));format=string(m,"format","ALL;SEPARATORS:MASK");padding=string(m,"padding","*");if(start<0||length<1||!PADDINGS.contains(padding)||action!=ProtectionAction.MASK&&action!=ProtectionAction.REDACT)throw new IllegalArgumentException("LAYOUT_FIELD");
            // 숫자 치환은 비숫자 패딩을 붙이거나 식별번호를 임의 생성하지 않고 정확한 폭만 허용한다.
            String directive=format.trim();
            if(directive.regionMatches(true,0,"REPLACE:",0,8)){
                String replacement=directive.substring(8).trim();
                if(!replacement.isEmpty()&&replacement.chars().allMatch(ch->ch>='0'&&ch<='9')&&replacement.length()!=length)
                    throw new IllegalArgumentException("LAYOUT_NUMERIC_WIDTH");
            }
        }
    }
    private static final class Layout {
        final String id,prefix,code;final Charset charset;final boolean bytes;final int length,codeStart;final List<Field> fields=new ArrayList<Field>();
        @SuppressWarnings("unchecked") Layout(Map<String,Object> m){id=(String)m.get("id");charset=Charset.forName(string(m,"charset","UTF-8"));bytes="BYTE".equals(string(m,"offsetUnit","CODE_POINT"));length=number(m,"recordLength",0);Map<String,Object> sel=(Map<String,Object>)m.get("selector");if(sel==null)sel=Collections.emptyMap();prefix=string(sel,"prefix","");code=string(sel,"code","");codeStart=number(sel,"codeStart",1)-1;if(length<1||length>1048576||codeStart<0)throw new IllegalArgumentException("LAYOUT_LENGTH");
            // 바이트 단위 레이아웃은 ASCII 호환 문자셋만 허용한다(UTF-16·UTF-32는 선택자·바이트 좌표가 1:1이 아님).
            if(bytes&&"R".getBytes(charset).length!=1)throw new IllegalArgumentException("LAYOUT_CHARSET");List<Map<String,Object>> f=(List<Map<String,Object>>)m.get("fields");if(f!=null)for(Map<String,Object> v:f)if(!Boolean.FALSE.equals(v.get("enabled")))fields.add(new Field(v));fields.sort(Comparator.comparingInt(v->v.start));int end=0;for(Field v:fields){if(v.start<end||v.start>length-v.length)throw new IllegalArgumentException("LAYOUT_OVERLAP");end=v.start+v.length;}}
        Match select(String text){if(!text.startsWith(prefix))return null;int[] offsets=new int[length+1];Arrays.fill(offsets,-1);offsets[0]=0;int units=0;for(int p=0;p<text.length();){int next=p+Character.charCount(text.codePointAt(p));units+=bytes?encoded(text.substring(p,next),charset).length:1;if(units>length)return null;offsets[units]=next;p=next;}if(units!=length)return null;if(bytes&&encoded(text,charset).length!=length)throw new IllegalArgumentException("LAYOUT_STATEFUL_CHARSET");if(!code.isEmpty()&&(codeStart>=offsets.length||offsets[codeStart]<0||!text.startsWith(code,offsets[codeStart])))return null;List<Candidate> c=new ArrayList<Candidate>();for(Field f:fields){int a=offsets[f.start],b=offsets[f.start+f.length];if(a<0||b<=a)throw new IllegalArgumentException("LAYOUT_SPLIT_CHARACTER");c.add(new Candidate(a,b,f.type,id+"."+f.id,Candidate.Origin.LAYOUT,100,100,ValidatorResult.NOT_APPLICABLE,f.action,f.format,f.length,bytes?charset:null,f.padding));}return new Match(id,c);}
    }
    public RecordLayouts(List<Map<String,Object>> definitions){for(Map<String,Object> m:definitions)if(!Boolean.FALSE.equals(m.get("enabled"))){Layout l=new Layout(m);if(layouts.put(l.id,l)!=null)throw new IllegalArgumentException("LAYOUT_DUPLICATE");}}
    public boolean isEmpty(){return layouts.isEmpty();}
    public Match select(String text,String required){Match result=null;for(Layout l:layouts.values()){if(required!=null&&!required.equals(l.id))continue;Match m=l.select(text);if(m==null)continue;if(result!=null)throw new IllegalArgumentException("LAYOUT_AMBIGUOUS");result=m;}if(required!=null&&result==null)throw new IllegalArgumentException("LAYOUT_NOT_MATCHED");return result;}
    public String decode(byte[] value,String id){Layout l=layouts.get(id);if(l==null)throw new IllegalArgumentException("LAYOUT_UNKNOWN");try{return l.charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(value)).toString();}catch(CharacterCodingException e){throw new IllegalArgumentException("LAYOUT_ENCODING");}}
    static String fit(Candidate c,String result){if(c.recordWidth==0)return result;int n=width(result,c.recordCharset);if(n>c.recordWidth){result="";n=0;}StringBuilder b=new StringBuilder(result);int pad=width(c.padding,c.recordCharset);if(pad==0||(c.recordWidth-n)%pad!=0)throw new IllegalArgumentException("LAYOUT_PADDING_WIDTH");while(n<c.recordWidth){b.append(c.padding);n+=pad;}return b.toString();}
    /** 필드 원문이 가림 문자(*, #, ●, •)·padding·공백만으로 되어 이미 보호된 형태인지(재보호 시 원문을 그대로 둔다, M29) */
    static boolean alreadyProtected(Candidate c,String raw){if(raw.isEmpty())return false;for(int i=0;i<raw.length();i++){char ch=raw.charAt(i);if(!ProtectionMarks.mask(ch)&&ch!=' '&&ch!='\t'&&(c.padding==null||c.padding.indexOf(ch)<0))return false;}return true;}
    /** 필드 원문이 padding 문자와 공백만으로 된 빈 필드인지(보호할 내용 없음). 일반 문자가 하나라도 있으면 내용이다. */
    static boolean blank(Candidate c,String raw){for(int i=0;i<raw.length();i++){char ch=raw.charAt(i);if(ch!=' '&&ch!='\t'&&(c.padding==null||c.padding.indexOf(ch)<0))return false;}return true;}
    private static int width(String s,Charset cs){return cs==null?s.codePointCount(0,s.length()):encoded(s,cs).length;}
    private static byte[] encoded(String s,Charset cs){try{ByteBuffer b=cs.newEncoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(s));byte[] a=new byte[b.remaining()];b.get(a);return a;}catch(CharacterCodingException e){throw new IllegalArgumentException("LAYOUT_ENCODING");}}
    private static String string(Map<String,Object> m,String k,String d){Object v=m.get(k);return v==null?d:(String)v;}
    private static int number(Map<String,Object> m,String k,int d){Object v=m.get(k);return v==null?d:((Number)v).intValue();}
}
