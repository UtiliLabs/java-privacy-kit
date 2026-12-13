package io.javaprivacykit.internal.text;
import java.util.*;
/** 규칙별 제외는 공통 안전 정규식의 전체 일치로만 판정한다. */
public final class RegexExclusions {
    private RegexExclusions(){}
    public static List<RulePattern> compile(Collection<String> patterns){if(patterns.size()>64)throw new IllegalArgumentException("EXCLUSION_LIMIT");List<RulePattern> out=new ArrayList<RulePattern>();for(String p:patterns)out.add(RulePattern.compile(p,0));return Collections.unmodifiableList(out);}
    public static boolean matches(List<RulePattern> patterns,CharSequence value,WorkLimit work){for(RulePattern p:patterns)if(p.matcher(value.toString(),work).matches())return true;return false;}
}
