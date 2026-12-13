package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * 내부망 URL·호스트명의 중립 형식 사실.
 * 내부 URL: http(s) 스킴의 호스트가 사설 IPv4(10/8, 172.16/12, 192.168/16) 또는 내부 도메인 접미사인 URL.
 * 내부 호스트: 둘 이상의 레이블로 이루어지고 마지막 레이블이 내부 도메인 접미사인 호스트명("db01.prod.internal").
 * localhost·루프백·공인 주소·공개 도메인은 내부 자산 식별 정보로 보지 않는다.
 */
final class InternalHosts {
    private InternalHosts(){}
    /** 내부망 전용으로 쓰이는 최상위 레이블 */
    private static final Set<String> SUFFIXES=Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
            "internal","intranet","corp","lan","local","private","localdomain","home","priv")));

    /** a에서 시작하는 내부 URL의 끝(문장 끝 구두점 제외). 내부 URL이 아니면 -1 */
    static int urlEnd(String s,int a,WorkLimit work){
        if(a>0&&SyntaxChars.alnum(s.charAt(a-1)))return -1;
        int p;
        if(s.regionMatches(true,a,"https://",0,8))p=a+8;else if(s.regionMatches(true,a,"http://",0,7))p=a+7;else return -1;
        int h=p;while(p<s.length()&&p-h<253&&hostChar(s.charAt(p))){work.spend(1);p++;}
        if(p==h||!internalHost(s.substring(h,p)))return -1;
        // 포트·경로·질의·조각: 공백·인용·꺾쇠·닫는 괄호 전까지
        while(p<s.length()&&p-a<2048&&!Character.isWhitespace(s.charAt(p))&&"\"'<>)]}".indexOf(s.charAt(p))<0){work.spend(1);p++;}
        while(p>h&&".,;:!?".indexOf(s.charAt(p-1))>=0)p--;
        return p;
    }
    /** a에서 시작하는 내부 호스트명의 끝. 내부 호스트명이 아니면 -1 */
    static int hostEnd(String s,int a,WorkLimit work){
        if(a>=s.length()||!SyntaxChars.alnum(s.charAt(a)))return -1;
        // 다른 토큰의 일부(앞이 영숫자·점·하이픈·경로·스킴·사용자 정보)는 시작점이 아니다.
        if(a>0&&(hostChar(s.charAt(a-1))||"/@\\".indexOf(s.charAt(a-1))>=0))return -1;
        int p=a;while(p<s.length()&&p-a<253&&hostChar(s.charAt(p))){work.spend(1);p++;}
        int end=p;while(end>a&&(s.charAt(end-1)=='.'||s.charAt(end-1)=='-'))end--;
        String host=s.substring(a,end);
        if(host.indexOf('.')<0||IpLiteral.ipv4(host))return -1;
        return internalSuffix(host)?end:-1;
    }
    private static boolean hostChar(char c){return SyntaxChars.alnum(c)||c=='.'||c=='-';}
    /** 내부 호스트: 사설 IPv4 또는 내부 접미사 도메인 */
    private static boolean internalHost(String host){return privateIpv4(host)||internalSuffix(host);}
    private static boolean internalSuffix(String host){
        int dot=host.lastIndexOf('.');if(dot<=0||dot==host.length()-1)return false;
        // 첫 레이블은 영숫자로 시작해야 한다(".internal" 단독 제외).
        if(!SyntaxChars.alnum(host.charAt(0)))return false;
        return SUFFIXES.contains(host.substring(dot+1).toLowerCase(Locale.ROOT));
    }
    private static boolean privateIpv4(String host){
        if(!IpLiteral.ipv4(host))return false;
        String[] p=host.split("\\.");int a=Integer.parseInt(p[0]),b=Integer.parseInt(p[1]);
        return a==10||a==172&&b>=16&&b<=31||a==192&&b==168;
    }
    /** 점 네 구간 IPv4 리터럴 검사(0~255) */
    private static final class IpLiteral {
        static boolean ipv4(String v){
            String[] p=v.split("\\.",-1);if(p.length!=4)return false;
            for(String x:p){if(x.isEmpty()||x.length()>3)return false;for(int i=0;i<x.length();i++)if(!SyntaxChars.digit(x.charAt(i)))return false;if(Integer.parseInt(x)>255)return false;}
            return true;
        }
    }
}
