package io.javaprivacykit.internal.rule;

import io.javaprivacykit.internal.text.WorkLimit;


/** 편집 효과의 위치 증거: 대체 결과는 요구 위치를 모두 가리고 원문 문자나 가림 문자만 남겨야 한다. Pure positional evidence. */
final class EditEffects {
    private EditEffects() { }
    static boolean maskCovers(String raw,String actual,String required,WorkLimit work){
        int[] r=raw.codePoints().toArray(),a=actual.codePoints().toArray(),q=required.codePoints().toArray();
        work.spend((long)r.length+a.length+q.length);
        if(r.length!=a.length||r.length!=q.length)return false;
        for(int i=0;i<r.length;i++){
            if(a[i]!=r[i]&&a[i]!=q[i]&&!ProtectionMarks.mask(a[i]))return false;
            if(q[i]!=r[i]&&a[i]==r[i])return false;
        }return true;
    }
}
