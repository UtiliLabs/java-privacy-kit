package io.javaprivacykit.internal.rule;

import io.javaprivacykit.internal.text.RulePattern;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import java.util.*;

/** 정규식 그룹과 치환 지시를 신규 공통 VM으로 실행하고 원문 노출을 제한한다. */
final class RegexMask {
    final RulePattern pattern;
    private final int[] groups;
    private final List<Part> replacement;
    private final int marker;
    /** true면 groups는 보존할 그룹(KEEP_GROUPS)이고 일치 구간의 나머지를 가린다. */
    private final boolean keep;
    private static final class Part { final String text;final int group;Part(String s,int g){text=s;group=g;} }
    private RegexMask(RulePattern p,int[] g,List<Part> r,int marker,boolean keep){pattern=p;groups=g;replacement=r;this.marker=marker;this.keep=keep;}
    static RegexMask parse(String spec,PrivacyType type){
        // 정규식 내부의 escape/클래스에 포함된 세미콜론은 지시어로 분리하지 않는다.
        List<String> sections=new ArrayList<String>();int start=6;boolean escaped=false;int cls=0;
        for(int i=6;i<spec.length();i++){char c=spec.charAt(i);if(escaped){escaped=false;continue;}if(c=='\\'){escaped=true;continue;}if(c=='[')cls++;else if(c==']'&&cls>0)cls--;else if(c==';'&&cls==0&&directiveName(spec,i+1)){sections.add(spec.substring(start,i));start=i+1;}}
        sections.add(spec.substring(start));RulePattern pattern=RulePattern.compile(sections.get(0),0);int[] groups={0};List<Part> parts=null;int mark='*';Set<String> seen=new HashSet<String>();boolean keepGroups=false;
        for(int i=1;i<sections.size();i++){String section=sections.get(i);int colon=section.indexOf(':');if(colon<1)throw invalid();String key=section.substring(0,colon).toUpperCase(Locale.ROOT),value=section.substring(colon+1);if(!seen.add(key))throw invalid();
            switch(key){case "GROUPS":case "KEEP_GROUPS":{if(seen.contains("GROUPS")&&seen.contains("KEEP_GROUPS"))throw invalid();keepGroups=key.equals("KEEP_GROUPS");
                    List<Integer> ids=new ArrayList<Integer>();int from=0;for(int j=0;j<=value.length();j++)if(j==value.length()||value.charAt(j)==','){ids.add(index(pattern,value.substring(from,j).trim()));from=j+1;}
                    groups=new int[ids.size()];for(int j=0;j<groups.length;j++)groups[j]=ids.get(j);break;}
                case "REPLACE_WITH":parts=parseReplacement(pattern,value,type);break;
                case "CHAR":if(value.codePointCount(0,value.length())!=1)throw invalid();mark=value.codePointAt(0);if(Character.isLetterOrDigit(mark)||Character.isISOControl(mark)||Character.isWhitespace(mark))throw invalid();break;
                default:throw invalid();}
        }if(parts!=null&&(seen.contains("GROUPS")||seen.contains("KEEP_GROUPS")))throw invalid();
        // 인증정보는 위치 가림 정규식을 쓸 수 없다(REDACT·REPLACE만 허용, 고정 치환은 REPLACE_WITH로만).
        if(parts==null&&type!=null&&MandatoryProtection.authentication(type))throw invalid();
        // 보존 그룹은 치환 그룹과 동일하게 원문 노출이 금지된 유형에 등록할 수 없다.
        if(keepGroups&&noExposure(type))throw invalid();
        return new RegexMask(pattern,groups,parts,mark,keepGroups);
    }
    /** ";" 뒤 대문자 지시어 이름과 ":"(예: GROUPS:, KEEP_FIRST:)는 정규식이 아닌 지시어다. 미지원 지시어는 이후 거부된다. */
    private static boolean directiveName(String s,int at){int i=at;while(i<s.length()&&(s.charAt(i)>='A'&&s.charAt(i)<='Z'||s.charAt(i)=='_'))i++;if(i>at+1&&i<s.length()&&s.charAt(i)==':')return true;
        // 지원 지시어 이름은 대소문자를 구분하지 않는다(PROT-04). 정규식 본문·그룹 이름·치환값은 바꾸지 않는다.
        int j=at;while(j<s.length()&&(Character.isLetter(s.charAt(j))||s.charAt(j)=='_'))j++;
        return j<s.length()&&s.charAt(j)==':'&&KNOWN_DIRECTIVES.contains(s.substring(at,j).toUpperCase(Locale.ROOT));}
    /** 지원 지시어(대소문자 무시) */
    private static final Set<String> KNOWN_DIRECTIVES=new HashSet<String>(Arrays.asList("GROUPS","KEEP_GROUPS","REPLACE_WITH","CHAR"));
    private static int index(RulePattern p,String s){Integer group=p.groupNames().get(s);if(group==null)try{group=Integer.valueOf(s);}catch(NumberFormatException e){throw invalid();}if(group<0||group>p.groupCount())throw invalid();return group;}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("INVALID_REGEX_MASK");}
    private static List<Part> parseReplacement(RulePattern p,String value,PrivacyType type){
        RulePattern.Replacement parsed;
        try{parsed=RulePattern.Replacement.parse(value,p);}catch(RulePattern.RegexRejected e){throw invalid();}
        // 마스킹 정책: 고정 문자열에 제어문자 금지, 인증정보·주민/외국인등록번호는 원문 그룹을 노출할 수 없다.
        for(String text:parsed.literals())for(int i=0;i<text.length();i++)if(Character.isISOControl(text.charAt(i)))throw invalid();
        if(!parsed.referencedGroups().isEmpty()&&noExposure(type))throw invalid();
        // 원문 그룹을 참조하는 치환은 가림 문자를 하나 이상 포함해야 한다(가림 없는 "<$1>"는 원문 재노출).
        if(!parsed.referencedGroups().isEmpty()){boolean mask=false;for(String text:parsed.literals())for(int i=0;i<text.length();i++)mask|=ProtectionMarks.mask(text.charAt(i));if(!mask)throw invalid();}
        List<Part> parts=new ArrayList<Part>();for(Object o:parsed.parts())parts.add(o instanceof String?new Part((String)o,-1):new Part(null,(Integer)o));
        return Collections.unmodifiableList(parts);
    }
    String apply(String value,PrivacyType type,WorkLimit work){RulePattern.Cursor m=pattern.matcher(value,work);StringBuilder out=new StringBuilder();BitSet exposed=new BitSet(value.length());exposed.set(0,value.length());int pos=0;boolean matched=false;
        while(m.find()){work.spend(1);if(m.end()<=m.start())continue;matched=true;out.append(value,pos,m.start());
            if(replacement!=null){exposed.clear(m.start(),m.end());for(Part p:replacement){if(p.group<0)out.append(p.text);else if(m.start(p.group)>=0){out.append(value,m.start(p.group),m.end(p.group));exposed.set(m.start(p.group),m.end(p.group));}}}
            else{BitSet hide=new BitSet(value.length());
                // KEEP_GROUPS: 일치 구간 전체를 가린 뒤 보존 그룹만 되살린다. GROUPS: 지정 그룹만 가린다.
                if(keep){hide.set(m.start(),m.end());for(int g:groups)if(m.start(g)>=0)hide.clear(m.start(g),m.end(g));}
                else for(int g:groups)if(m.start(g)>=0)hide.set(m.start(g),m.end(g));for(int j=m.start();j<m.end();){int cp=value.codePointAt(j),n=Character.charCount(cp);if(hide.get(j)&&!(keep&&ProtectionMarks.separator(cp))){out.appendCodePoint(marker);exposed.clear(j,j+n);}else out.appendCodePoint(cp);j+=n;}}
            pos=m.end();work.spend(Math.max(1,out.length()));if(out.length()>Math.max(4096L,value.length()*8L))return full(value,type,work);
        }if(!matched)return full(value,type,work);out.append(value,pos,value.length());int total=0,visible=0;
        for(int j=0;j<value.length();){int cp=value.codePointAt(j);if(!ProtectionMarks.separator(cp)&&!ProtectionMarks.mask(cp)){total++;if(exposed.get(j))visible++;}j+=Character.charCount(cp);}
        int max=Math.max(0,total-1);String id=type==null?"":type.id();
        // 인증정보·주민/외국인등록번호와 전체 보호만 허용하는 필수 유형(기본 포맷 ALL)은 원문 문자를 하나도 남기지 않는다(M60).
        if(noExposure(type))max=0;
        else if(Arrays.asList("CARD_PAN","BANK_ACCOUNT","VIRTUAL_ACCOUNT","SECURITIES_ACCOUNT","IBAN").contains(id))max=Math.min(4,total/2);
        if(visible>max||out.toString().equals(value))return full(value,type,work);return out.toString();
    }
    // 등록과 실행 모두 동일한 전체 보호 정책을 사용한다.
    private static boolean noExposure(PrivacyType type){
        return type!=null&&(MandatoryProtection.authentication(type)||type.equals(PrivacyType.RRN_KR)
                ||type.equals(PrivacyType.FOREIGN_REG_KR)||MaskPlan.fullOnly(type));
    }
    private static String full(String value,PrivacyType type,WorkLimit work){return type!=null&&MandatoryProtection.authentication(type)?MaskPlan.REDACTED:MaskPlan.compile("ALL",type).apply(type,value,work);}
}
