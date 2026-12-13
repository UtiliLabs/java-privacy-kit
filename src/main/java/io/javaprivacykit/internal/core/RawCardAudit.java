package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.PhoneFacts;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.validation.ValidatorResult;
import java.util.ArrayList;
import java.util.List;

/**
 * 최초 카드 탐지와 독립된 원문 숫자 구간 열거. 명시 필드 의무는 별도로 처리한다.
 * <ul>
 *   <li>4자리 그룹 구분(공백·하이픈) 번호: 그룹 경계마다 끝 후보를 두고 가장 긴 Luhn 통과 구간을 의무로 본다
 *       (뒤따르는 별도 숫자 필드를 합치지 않는다).</li>
 *   <li>구분자 없는 연속 숫자: 13~19자리이면 그대로 검증하고, 더 긴 연속 숫자는 카드(13~19자리 Luhn)·휴대전화 조각으로
 *       빈틈 없이 분할되는 경우에만 카드 조각을 의무로 본다. 분할되지 않는 숫자(앞뒤 업무 숫자 포함)는 카드로 추정하지 않는다.</li>
 * </ul>
 */
final class RawCardAudit {
    private RawCardAudit() { }
    /** 연속 숫자 분할 상한(작업량 보호): 이보다 긴 숫자열은 분할 판정을 하지 않는다. */
    private static final int MAX_RUN=96;
    static void collect(SourceText input,CandidateSink sink,WorkLimit work){
        String s=input.view();
        for(int a=0;a<s.length();){
            work.spend(1);if(!SyntaxChars.digit(s.charAt(a))){a++;continue;}
            int b=a,group=0;boolean grouped=false;char delimiter=0;List<Integer> ends=new ArrayList<Integer>();
            while(b<s.length()){
                work.spend(1);char ch=s.charAt(b);
                if(SyntaxChars.digit(ch)){group++;b++;continue;}
                if((ch=='-'||ch==' ')&&group==4&&SyntaxChars.digit(SyntaxChars.at(s,b+1))&&(delimiter==0||delimiter==ch)){
                    // 완성된 4자리 그룹 경계는 카드 끝 후보다.
                    ends.add(b);delimiter=ch;grouped=true;group=0;b++;continue;
                }break;
            }
            ends.add(b);
            if(!SyntaxChars.alnum(SyntaxChars.at(s,a-1))&&!BusinessKeys.before(s,a,work)){
                if(grouped)grouped(input,sink,s,a,ends,work);
                else contiguous(input,sink,s,a,b,work);
            }
            a=Math.max(a+1,b);
        }
    }
    /** 그룹 구분 번호: 가장 긴 Luhn 통과 그룹 경계(13~19자리)를 의무로 추가한다. */
    private static void grouped(SourceText input,CandidateSink sink,String s,int a,List<Integer> ends,WorkLimit work){
        for(int k=ends.size()-1;k>=0;k--){
            int end=ends.get(k);if(SyntaxChars.alnum(SyntaxChars.at(s,end)))continue;
            String raw=s.substring(a,end);int digits=count(raw);work.spend(raw.length());
            if(digits<13||digits>19)continue;
            if(Validators.forType(PrivacyType.CARD_PAN,raw)==ValidatorResult.PASSED){add(input,sink,a,end);return;}
        }
    }
    /** 구분자 없는 숫자열: 단일 카드 또는 카드·휴대전화 조각의 완전 분할 */
    private static void contiguous(SourceText input,CandidateSink sink,String s,int a,int b,WorkLimit work){
        if(SyntaxChars.alnum(SyntaxChars.at(s,b)))return;
        int n=b-a;
        if(n>=13&&n<=19){work.spend(n);if(Validators.forType(PrivacyType.CARD_PAN,s.substring(a,b))==ValidatorResult.PASSED)add(input,sink,a,b);return;}
        if(n<=19||n>MAX_RUN)return;
        // reach[i]: 숫자열 앞부분 i자리가 카드·휴대전화 조각으로 빈틈 없이 분할되는지. pieces: 앞쪽에서 도달한 카드 조각.
        boolean[] reach=new boolean[n+1];reach[0]=true;List<int[]> pieces=new ArrayList<int[]>();
        for(int i=0;i<n;i++){
            if(!reach[i])continue;
            for(int len=10;len<=19&&i+len<=n;len++){work.spend(len);
                String piece=s.substring(a+i,a+i+len);
                boolean card=len>=13&&Validators.forType(PrivacyType.CARD_PAN,piece)==ValidatorResult.PASSED;
                PhoneFacts.Span phone=len<=11?PhoneFacts.parse(piece):null;
                boolean mobile=phone!=null&&phone.type.equals(PrivacyType.PHONE_MOBILE)&&phone.end==len;
                if(!card&&!mobile)continue;
                reach[i+len]=true;if(card)pieces.add(new int[]{i,i+len});
            }
        }
        if(!reach[n])return;
        // 완전 분할의 뒤쪽에서도 도달 가능한 카드 조각만 의무로 남긴다.
        boolean[] back=new boolean[n+1];back[n]=true;
        for(int i=n;i>=0;i--){if(!back[i]||!reach[i])continue;
            for(int len=10;len<=19&&i-len>=0;len++){work.spend(1);
                if(!reach[i-len])continue;String piece=s.substring(a+i-len,a+i);
                boolean card=len>=13&&Validators.forType(PrivacyType.CARD_PAN,piece)==ValidatorResult.PASSED;
                PhoneFacts.Span phone=len<=11?PhoneFacts.parse(piece):null;
                if(card||phone!=null&&phone.type.equals(PrivacyType.PHONE_MOBILE)&&phone.end==len)back[i-len]=true;}
        }
        for(int[] p:pieces)if(back[p[1]])add(input,sink,a+p[0],a+p[1]);
    }
    private static int count(String v){int d=0;for(int i=0;i<v.length();i++)if(SyntaxChars.digit(v.charAt(i)))d++;return d;}
    private static void add(SourceText input,CandidateSink sink,int a,int b){
        sink.add(new Candidate(input.start(a),input.end(b),PrivacyType.CARD_PAN,"CARD_PAN.luhn",Candidate.Origin.AUDIT,100,0,ValidatorResult.PASSED,null,null));
    }
}
