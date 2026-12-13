package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.*;
import java.util.function.IntPredicate;

/** 접두어 색인 서비스 토큰 형식 등록소. 가변 형식의 길이 범위는 로컬 인식 한도이며 공급자 보장이 아니다. Prefix-indexed service-token format registry. */
final class ServiceTokenFacts {
    private static final class Spec {
        final String prefix;final int min,max;final IntPredicate chars;
        /** 공개 공급자 사양 출처(등록소 유지보수·감사용 메타데이터, 탐지 판정에는 쓰지 않음) */
        @SuppressWarnings("unused") final String source;
        Spec(String p,int min,int max,IntPredicate chars,String source){prefix=p;this.min=min;this.max=max;this.chars=chars;this.source=source;}
    }
    private static final String GH="https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github";
    private static final String AWS="https://docs.aws.amazon.com/IAM/latest/UserGuide/securing_access-keys.html";
    private static final String GL="https://docs.gitlab.com/user/application_security/secret_detection/detected_secrets/";
    private static final String SL="https://docs.slack.dev/authentication/tokens/";
    private static final String PY="https://docs.pypi.org/api/secrets/";
    private static final String NPM="https://github.blog/news-insights/product-news/announcing-npms-new-access-token-format/";
    private static final Map<Character,List<Spec>> INDEX;
    static {
        List<Spec> specs=new ArrayList<Spec>();
        for(String p:new String[]{"AKIA","ASIA"})specs.add(new Spec(p,16,16,x->SyntaxChars.upper((char)x)||BuiltinFormats.digit(x),AWS));
        for(String p:new String[]{"ghp_","gho_","ghu_","ghr_"})specs.add(new Spec(p,36,36,BuiltinFormats::alnum,GH));
        specs.add(new Spec("ghs_",36,4096,x->BuiltinFormats.alnum(x)||"_.-".indexOf(x)>=0,GH));
        specs.add(new Spec("github_pat_",22,255,x->BuiltinFormats.alnum(x)||x=='_',GH));
        specs.add(new Spec("glpat-",20,255,x->BuiltinFormats.alnum(x)||x=='_'||x=='-',GL));
        for(String p:new String[]{"xoxb-","xoxp-","xapp-","xoxe.xapp-"})specs.add(new Spec(p,12,512,x->BuiltinFormats.alnum(x)||x=='-',SL));
        specs.add(new Spec("pypi-",32,4096,x->BuiltinFormats.alnum(x)||"_-=+/".indexOf(x)>=0,PY));
        // npm 액세스 토큰(M38): "npm_" + 영숫자 36자(공개 접두어 형식). 접두어 없는 구형 UUID 토큰은 명시 키 문맥(npmToken 등)으로만 보호한다.
        specs.add(new Spec("npm_",36,36,BuiltinFormats::alnum,NPM));
        Map<Character,List<Spec>> m=new HashMap<Character,List<Spec>>();for(Spec s:specs)m.computeIfAbsent(s.prefix.charAt(0),x->new ArrayList<Spec>()).add(s);
        for(List<Spec> values:m.values())values.sort(Comparator.comparingInt((Spec s)->-s.prefix.length()));INDEX=Collections.unmodifiableMap(m);
    }
    private ServiceTokenFacts(){}
    static int end(String text,int start,WorkLimit work){
        if(start<0||start>=text.length()||start>0&&SyntaxChars.word(text.charAt(start-1)))return -1;
        List<Spec> specs=INDEX.get(text.charAt(start));if(specs==null)return -1;
        for(Spec s:specs){work.spend(s.prefix.length());if(!text.startsWith(s.prefix,start))continue;
            int a=start+s.prefix.length(),b=BuiltinFormats.run(text,a,s.max,s.chars,work);
            // Trailing punctuation cannot form part of variable token values.
            while(b>a&&text.charAt(b-1)=='.')b--;
            if(b-a<s.min)continue;
            if(b<text.length()&&(SyntaxChars.word(text.charAt(b))||s.chars.test(text.charAt(b))&&text.charAt(b)!='.'))continue;
            return b;
        }return -1;
    }
}
