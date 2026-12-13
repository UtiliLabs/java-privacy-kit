package io.javaprivacykit.internal.core;
import io.javaprivacykit.internal.text.SyntaxChars;

import io.javaprivacykit.internal.text.WorkLimit;
import java.util.*;

/** PEM 구분 행을 해석하는 중립 모델. 인증서 공개 여부는 호출자가 결정한다. */
public final class PemFacts {
    public static final class Block {
        public final String label;
        public final int start,end;
        Block(String label,int start,int end){this.label=label;this.start=start;this.end=end;}
        public boolean privateKey(){return label.equals("PRIVATE KEY")||label.endsWith(" PRIVATE KEY");}
        public boolean certificate(){return label.equals("CERTIFICATE");}
    }
    public List<Block> scan(SourceText source,WorkLimit work){
        String s=source.view(); List<Block> blocks=new ArrayList<Block>();
        for(int from=0;from<s.length();){
            int at=find(s,"-----BEGIN ",from,work); if(at<0)break;
            int name=at+11,finish=name;
            while(finish<s.length()&&finish-name<=64){work.spend(1);char c=s.charAt(finish);if(!(c>='A'&&c<='Z'||c==' '||c>='0'&&c<='9'))break;finish++;}
            if(finish==name||!s.startsWith("-----",finish)){from=at+1;continue;}
            String label=s.substring(name,finish);String closer="-----END "+label+"-----";
            // 다음 시작 표식과 현재 종료 표식을 한 번에 찾는다. 체인 나머지 부분은 미리 훑지 않는다.
            int end=-1;
            for(int p=finish+5;p<s.length();p++){
                work.spend(1);
                if(s.charAt(p)!='-')continue;
                work.spend(11);
                if(s.startsWith("-----BEGIN ",p))break;
                work.spend(closer.length());
                if(s.startsWith(closer,p)){end=p;break;}
            }
            if(end<0){if(label.endsWith("PRIVATE KEY")||label.equals("CERTIFICATE"))throw new IllegalArgumentException("INPUT_STRUCTURE_UNCLOSED_PEM_BLOCK");from=finish+5;continue;}
            end+=closer.length();blocks.add(new Block(label,at,end));from=end;
        }
        return Collections.unmodifiableList(blocks);
    }
    public static int streamBoundary(CharSequence buffer,int cut){String s=buffer.toString();int group=-1,previous=-1;for(int p=0;p<s.length();){int a=s.indexOf("-----BEGIN ",p);if(a<0||a>=cut)break;if(previous<0||!s.substring(previous,a).trim().isEmpty())group=a;int labelEnd=s.indexOf("-----",a+11);if(labelEnd<0)return Math.min(cut,group);String label=s.substring(a+11,labelEnd);String endMarker="-----END "+label+"-----";int b=s.indexOf(endMarker,labelEnd+5);if(b<0)return Math.min(cut,group);b+=endMarker.length();if(b>cut)return Math.min(cut,group);previous=b;p=b;}if(group>=0&&previous>=0&&s.substring(previous,cut).trim().isEmpty())return group;return cut;}
    static int find(String value,String literal,int from,WorkLimit work){for(int i=from;i<=value.length()-literal.length();i++){work.spend(1);if(value.charAt(i)==literal.charAt(0)){work.spend(literal.length());if(value.startsWith(literal,i))return i;}}return -1;}
    // 인용 PEM의 라벨과 닫는 따옴표를 함께 확인한다. 패딩의 등호는 필드 구분자가 아니다.
    static int quotedEnd(String s,int start,int limit,char quote,WorkLimit work){
        int p=start;
        while(p<limit&&s.startsWith("-----BEGIN ",p)){
            int a=p+11,b=a;
            while(b<limit&&b-a<64&&(SyntaxChars.alnum(s.charAt(b))||s.charAt(b)==' ')){work.spend(1);b++;}
            if(b==a||b+5>limit||!s.startsWith("-----",b))return -1;
            String end="-----END "+s.substring(a,b)+"-----";
            p=b+5;
            while(p<limit&&!s.startsWith(end,p)){
                work.spend(1);
                char ch=s.charAt(p++);
                if(ch=='\\'&&p<limit&&(s.charAt(p)=='n'||s.charAt(p)=='r'))p++;
                else if(!SyntaxChars.alnum(ch)&&!Character.isWhitespace(ch)&&"+/=".indexOf(ch)<0)return -1;
            }
            p+=end.length();
            while(p<limit){
                work.spend(1);
                if(s.charAt(p)==quote)return p;
                if(Character.isWhitespace(s.charAt(p)))p++;
                else if(s.startsWith("\\n",p)||s.startsWith("\\r",p))p+=2;
                else break; // 뒤따르는 PEM 블록도 같은 인용 범위 안에서 검사한다.
            }
        }
        return -1;
    }
    /**
     * 값이 공개 인증서 PEM 블록(BEGIN/END CERTIFICATE)과 공백만으로 되어 있고 개인키·기타 비밀 블록이 없는지(M46).
     * 탐지와 독립 감사가 같은 중립 구조 사실로 쓴다.
     */
    static boolean publicOnly(String value){
        String v=value.replace("\\r","\r").replace("\\n","\n").trim();
        if(v.startsWith("\"")&&v.endsWith("\"")&&v.length()>=2)v=v.substring(1,v.length()-1).trim();
        if(!v.startsWith("-----BEGIN CERTIFICATE-----"))return false;
        int p=0;
        while(p<v.length()){
            if(!v.startsWith("-----BEGIN CERTIFICATE-----",p))return false;
            int e=v.indexOf("-----END CERTIFICATE-----",p+27);if(e<0)return false;
            String body=v.substring(p+27,e);
            for(int i=0;i<body.length();i++){char c=body.charAt(i);if(!(Character.isLetterOrDigit(c)&&c<128||c=='+'||c=='/'||c=='='||Character.isWhitespace(c)))return false;}
            // 이스케이프 개행은 앞에서 실제 공백으로 정규화했다.
            p=e+25;
            while(p<v.length()&&Character.isWhitespace(v.charAt(p)))p++;
        }
        return true;
    }
    /**
     * 구조화 값 중 공개 인증서뿐인 값들(M46). 같은 키의 연속 값 사이가 줄바꿈을 포함한 공백뿐이면(YAML literal block 본문 행)
     * 묶음 전체를 하나의 값으로 판정한다. 탐지(FieldEvidence)와 독립 감사(IndependentAudit)가 같은 사실로 인증서 필드 후보를 생략한다.
     */
    static Set<StructuredFields.Value> publicCertificates(String raw,List<StructuredFields.Value> values,WorkLimit work){
        Set<StructuredFields.Value> out=Collections.newSetFromMap(new IdentityHashMap<StructuredFields.Value,Boolean>());
        for(int i=0;i<values.size();){
            int j=i+1;StructuredFields.Value first=values.get(i);
            while(j<values.size()){work.spend(1);StructuredFields.Value prev=values.get(j-1),next=values.get(j);
                if(!next.key.equals(first.key)||next.start<prev.end||!lineGap(raw,prev.end,next.start,work))break;j++;}
            StructuredFields.Value last=values.get(j-1);
            // 공개 인증서 시작 표지로 시작하는 묶음만 전체 문자열을 확인한다(일반 값은 추가 복사 없음).
            work.spend(last.end-first.start);
            if(raw.startsWith("-----BEGIN CERTIFICATE-----",first.start)||raw.startsWith("\"-----BEGIN CERTIFICATE-----",first.start)){
                if(publicOnly(raw.substring(first.start,last.end)))for(int k=i;k<j;k++)out.add(values.get(k));}
            i=j;
        }
        return out;
    }
    /** [a,b)가 줄바꿈을 하나 이상 포함한 공백뿐인지(같은 block 본문의 행 사이) */
    private static boolean lineGap(String raw,int a,int b,WorkLimit work){boolean line=false;for(int i=a;i<b;i++){work.spend(1);char c=raw.charAt(i);if(c=='\n'||c=='\r')line=true;else if(c!=' '&&c!='\t')return false;}return line;}
    static boolean whitespace(String value,int start,int end,WorkLimit work){for(int i=start;i<end;i++){work.spend(1);if(!Character.isWhitespace(value.charAt(i)))return false;}return true;}
}
