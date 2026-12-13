package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** 문자 클래스·행·구문부호의 공통 위치 색인. 값의 민감도는 판정하지 않는다. */
public final class LexicalIndex {
    public enum Kind { NUMBER, WORD, SPACE, LINE_BREAK, SYMBOL }
    public static final class Token {
        public final int start, end; public final Kind kind;
        Token(int start, int end, Kind kind) { this.start=start; this.end=end; this.kind=kind; }
    }
    private final List<Token> tokens;
    public LexicalIndex(SourceText source, WorkLimit budget) {
        String s=source.view(); List<Token> list=new ArrayList<Token>();
        for(int i=0;i<s.length();) {
            budget.spend(1); int cp=s.codePointAt(i); Kind k=kind(cp); int j=i+Character.charCount(cp);
            if(k!=Kind.SYMBOL && k!=Kind.LINE_BREAK) {
                while(j<s.length() && kind(s.codePointAt(j))==k) { budget.spend(1); j+=Character.charCount(s.codePointAt(j)); }
            } else if(cp=='\r' && j<s.length() && s.charAt(j)=='\n') j++;
            if (list.size() >= 1_000_000) throw new WorkLimit.Exhausted();
            list.add(new Token(i,j,k)); i=j;
        }
        tokens=Collections.unmodifiableList(list);
    }
    private static Kind kind(int cp) {
        if(cp=='\n'||cp=='\r') return Kind.LINE_BREAK;
        if(Character.isWhitespace(cp)) return Kind.SPACE;
        if(Character.isDigit(cp)) return Kind.NUMBER;
        if(Character.isLetter(cp)||Character.getType(cp)==Character.NON_SPACING_MARK) return Kind.WORD;
        return Kind.SYMBOL;
    }
    public List<Token> tokens() { return tokens; }
}
