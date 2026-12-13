package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;

/**
 * 독립 감사 전용 자연어 계좌 역할 판정(S06): 계좌 명사("bank account", "account", "계좌", "계좌번호") 바로 뒤의 연결어(계사·번호 명사·
 * 콜론·조사)와 계좌번호 형식 값(숫자 8~16자리, 하이픈·공백 그룹, 괄호·인용 감쌈 허용)의 관계로 의무를 만든다.
 * 탐지의 관계 규칙·후보·판정 결과를 참조하지 않으며 어휘도 감사 전용으로 관리한다. 숫자 길이만으로 계좌를 확정하지 않고
 * 명시 역할 명사가 있을 때만 의무로 본다.
 */
final class AuditAccountRoles {
    private AuditAccountRoles() { }

    /** 영어 계좌 명사(소문자). 앞뒤가 영문자가 아니어야 한다. */
    private static final String[] EN_NOUNS = {"bank account", "account"};
    /** 한국어 계좌 명사. 뒤에 조사·연결어가 올 수 있다. */
    private static final String[] KO_NOUNS = {"계좌번호", "계좌"};
    /** 명사와 값 사이 연결어(감사 전용): 번호 명사·계사·전치사 */
    private static final String[] EN_LINKS = {"number", "no.", "no", "is", "was", "of", "equals"};
    private static final String[] KO_LINKS = {"번호는", "번호가", "번호", "는", "은", "가", "이", "의", "로", "으로"};

    static void collect(SourceText source, CandidateSink sink, WorkLimit work) {
        String s = source.view();
        int n = s.length();
        for (int i = 0; i < n; i++) {
            work.spend(1);
            char c = s.charAt(i);
            int nounEnd = -1;
            boolean english = false;
            if (c == 'a' || c == 'A' || c == 'b' || c == 'B') {
                for (String noun : EN_NOUNS) {
                    if (s.regionMatches(true, i, noun, 0, noun.length()) && !SyntaxChars.word(SyntaxChars.at(s, i - 1)) && SyntaxChars.at(s,i-1)!='_' && !Character.isLetterOrDigit(SyntaxChars.at(s, i + noun.length()))) { nounEnd = i + noun.length(); english = true; break; }
                }
            } else if (c == '계') {
                for (String noun : KO_NOUNS) if (s.startsWith(noun, i)) { nounEnd = i + noun.length(); break; }
            }
            if (nounEnd < 0) continue;
            int p = links(s, nounEnd, english, work);
            int[] value = value(s, p, work);
            if (value != null) IndependentAudit.addObligation(source, sink, value[0], value[1], PrivacyType.BANK_ACCOUNT);
            i = nounEnd - 1;
        }
    }

    /** 명사 뒤 연결어(공백·콜론·등호·연결 낱말, 최대 3개, 24자 창)를 건너뛴 위치 */
    private static int links(String s, int p, boolean english, WorkLimit work) {
        int limit = Math.min(s.length(), p + 24);
        for (int round = 0; round < 4 && p < limit; round++) {
            while (p < limit && (s.charAt(p) == ' ' || s.charAt(p) == '\t' || s.charAt(p) == ':' || s.charAt(p) == '=')) { work.spend(1); p++; }
            boolean moved = false;
            for (String w : english ? EN_LINKS : KO_LINKS) {
                if (s.regionMatches(true, p, w, 0, w.length()) && !Character.isLetterOrDigit(SyntaxChars.at(s, p + w.length())) || !english && s.startsWith(w, p)) { p += w.length(); moved = true; break; }
            }
            if (!moved) break;
        }
        while (p < s.length() && (s.charAt(p) == ' ' || s.charAt(p) == '\t' || s.charAt(p) == ':')) p++;
        return p;
    }

    /** p의 계좌번호 형식 값 [start,end): 숫자 그룹(1~10자리)을 하이픈·공백 하나로 1~5개 연결, 숫자 합 8~16, 감쌈 부호는 짝이 맞아야 한다. */
    private static int[] value(String s, int p, WorkLimit work) {
        if (p >= s.length()) return null;
        char open = s.charAt(p), close = open == '[' ? ']' : open == '(' ? ')' : QuoteBoundary.closing(open);
        int start = close != 0 ? p + 1 : p;
        if (!SyntaxChars.digit(SyntaxChars.at(s, start))) return null;
        int q = start, digits = 0, groups = 0, run = 0;
        while (q < s.length()) {
            work.spend(1);
            char c = s.charAt(q);
            if (SyntaxChars.digit(c)) { digits++; run++; if (run > 10) return null; q++; continue; }
            if ((c == '-' || c == ' ') && run > 0 && SyntaxChars.digit(SyntaxChars.at(s, q + 1))) { groups++; run = 0; q++; continue; }
            break;
        }
        groups++;
        if (digits < 8 || digits > 16 || groups > 5) return null;
        char right = SyntaxChars.at(s, q);
        if (Character.isLetterOrDigit(right) || close != 0 && right != close) return null;
        return new int[]{start, q};
    }
}
