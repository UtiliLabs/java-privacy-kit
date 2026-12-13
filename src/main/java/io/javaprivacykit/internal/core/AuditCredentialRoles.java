package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 독립 감사 전용 자연어 자격증명 값 판정(S06). 문장 안의 값 후보(공백·인용 단위 토큰)마다 왼쪽·오른쪽 토큰의 역할 명사, 술어,
 * 조사 관계를 직접 확인해 의무를 만든다. 탐지의 절 모델·후보·값 구간·판정 결과를 참조하지 않으며, 공유하는 것은 인용 경계·문자 속성·
 * SQL 구역 같은 중립 구문 사실뿐이다. 어휘 목록도 감사 전용으로 따로 관리한다.
 * <p>인용·숫자·기호가 없는 평문 값도 역할 관계가 명시되면 값으로 본다. 부정·조언·가정 문형, 상태·속성·범주·단위 표현은 값이 아니다.</p>
 */
final class AuditCredentialRoles {
    private AuditCredentialRoles() { }

    private static final Set<String> NOUNS = set("password", "passphrase", "passcode", "passwd");
    private static final String[] KO_NOUNS = {"비밀번호", "패스워드", "암호", "비번"};
    private static final Set<String> COPULA = set("is", "was", "were", "equals", "equaled", "holds", "held");
    /** 계사와 값 사이 부사(감사 전용) */
    private static final Set<String> AUDIT_ADVERBS = set("now", "currently", "still", "temporarily", "actually", "simply", "just", "really", "also", "presently");
    private static final Set<String> TRANSITION = set("rotated", "changed", "reset", "updated", "switched", "modified", "replaced",
            "migrated", "rotate", "change", "update", "switch", "replace");
    private static final Set<String> DESIGNATE = set("set", "sets", "change", "changed", "reset", "chose", "choose", "update", "updated", "assign", "assigned");
    private static final Set<String> ADOPT = set("used", "use", "uses", "using", "chose", "chosen", "picked", "selected", "set", "assigned", "adopted", "configured", "entered");
    /** 횟수·기간 명사(감사 전용): 앞 숫자는 값이 아니라 횟수다 */
    private static final Set<String> COUNTS = set("times", "time", "attempts", "attempt", "tries", "try", "failures", "failed", "retries", "days", "day",
            "hours", "hour", "minutes", "minute", "seconds", "ago", "more", "left", "remaining");
    private static final Set<String> ENTRY = set("entered", "typed", "provided", "supplied", "submitted", "input", "inputted");
    private static final Set<String> PARTICIPLE = set("assigned", "allocated", "set", "changed", "reset", "updated", "provided", "given", "chosen",
            "supplied", "issued", "generated", "created");
    private static final Set<String> NEGATION = set("not", "never", "no", "didn't", "wasn't", "hasn't", "haven't", "cannot", "won't", "isn't",
            "weren't", "doesn't", "don't", "avoid", "should", "must", "if");
    private static final Set<String> DETERMINER = set("the", "a", "an", "our", "their", "his", "her", "my", "your", "its", "this", "that",
            "temporary", "temp", "new", "old", "current", "initial", "default", "login", "account", "admin", "master", "one-time", "shared",
            "database", "service", "user");
    /** 명사구를 끝내는 기능어(뒤에 오면 자격증명 명사가 다른 명사를 수식하지 않음) */
    private static final Set<String> FUNCTION = set("for", "of", "on", "in", "at", "to", "with", "and", "but", "because", "when", "while",
            "since", "so", "then", "again", "today", "yesterday", "now", "until");
    /** 값이 아닌 상태·서술·지시·범주 낱말(감사 전용) */
    private static final Set<String> NON_VALUE = set("required", "optional", "enabled", "disabled", "unknown", "invalid", "missing", "expired",
            "incorrect", "correct", "wrong", "weak", "strong", "renewed", "changed", "updated", "reset", "rotated", "revoked", "issued", "created",
            "generated", "sent", "saved", "stored", "accepted", "rejected", "locked", "unlocked", "verified", "set", "too", "also", "not", "still",
            "being", "been", "successful", "successfully", "ok", "valid", "active", "inactive", "pending", "applied", "removed", "deleted", "a",
            "an", "the", "to", "from", "for", "of", "it", "this", "that", "them", "something", "anything", "nothing", "everything", "one", "same",
            "different", "value", "string", "word", "text", "name", "username", "email", "phone", "number", "birthday", "blank", "empty", "null",
            "none", "hidden", "masked", "redacted", "used", "configured", "selected", "encrypted", "hashed", "default", "ordinary", "continue");
    private static final Set<String> POLICY = set("policy", "policies", "requirement", "requirements", "rule", "rules", "complexity", "length",
            "strength", "field", "hint", "manager", "history", "expiry", "expiration", "prompt", "page", "form", "reset", "change", "update",
            "format", "criteria", "setting", "settings", "option", "screen", "dialog", "link", "email", "flow", "recovery", "storage", "channel");
    private static final Set<String> UNITS = set("characters", "character", "chars", "digits", "digit", "letters", "long", "minimum", "maximum", "bytes");
    private static final String[] KO_COPULA = {"이었습니다", "였습니다", "이었다", "입니다", "이에요", "예요", "이다", "였다"};
    private static final String[] KO_ASSIGN = {"지정", "설정", "변경", "사용", "등록", "재설정", "바꾸", "바꿨", "교체", "수정", "갱신"};
    private static final String[] KO_TRANSITION = {"변경", "바꾸", "바꿨", "바꾼", "교체", "재설정", "수정", "갱신"};
    private static final String[] KO_USE = {"사용", "입력", "설정", "지정", "등록"};
    /** 값이 아닌 한국어 범주·속성·단위 표현(감사 전용): 복합어의 앞·뒤에 오는 경우도 제외한다. */
    private static final String[] KO_NON_VALUE = {"정책", "대상", "필수", "변경", "만료", "설정", "필요", "규칙", "조건", "복잡도", "길이", "형식",
            "오류", "불일치", "일치", "초기화", "재설정", "잠금", "사용", "미사용", "없음", "공백", "마스킹", "암호화", "보호", "입력", "확인", "갱신",
            "분실", "유출", "생일", "이름", "아이디", "전화번호", "번호", "값", "문자열", "문자", "숫자", "영문", "특수문자", "조합", "이것", "그것",
            "동일", "기존", "임시", "초기", "이상", "이하", "미만", "초과", "이내", "자리", "글자", "정상", "유효", "무효", "안전", "위험"};
    private static final String[] KO_ADVICE = {"않", "마세요", "말고", "마십시오", "금지", "권장", "위험", "경우", "예시", "예를", "것은", "것이"};

    /** 토큰: 원문 뷰 [start,end), 인용 내부 [qa,qb)(없으면 -1), 소문자 낱말(끝 문장 부호 제외) */
    private static final class Tok {
        final int start, end, qa, qb; final String raw, word;
        Tok(int start, int end, int qa, int qb, String raw, String word) { this.start = start; this.end = end; this.qa = qa; this.qb = qb; this.raw = raw; this.word = word; }
        boolean quoted() { return qa >= 0; }
    }

    static void collect(SourceText source, CandidateSink sink, WorkLimit work) {
        String s = source.view();
        List<SqlRegions.Region> sql = source.sqlRegions(work);
        List<Tok> sentence = new ArrayList<Tok>();
        boolean asked = false;
        for (int i = 0; i < s.length();) {
            work.spend(1);
            char c = s.charAt(i);
            if (c == '\n' || c == '\r' || !sql.isEmpty() && SqlRegions.code(sql, i, work)) { asked = judge(source, s, sentence, asked, sink, work); i++; continue; }
            if (Character.isWhitespace(c)) { i++; continue; }
            Tok t = token(s, i, work);
            sentence.add(t);
            i = t.end;
            char last = s.charAt(t.end - 1);
            if ((last == '.' || last == '!' || last == '?' || last == ';') && (t.qb < 0 || t.qb < t.end - 1)) asked = judge(source, s, sentence, asked, sink, work);
        }
        judge(source, s, sentence, asked, sink, work);
    }

    private static Tok token(String s, int a, WorkLimit work) {
        int i = a, qa = -1, qb = -1;
        char close = QuoteBoundary.closing(s.charAt(a));
        if (close != 0) {
            int e = QuoteBoundary.end(s, a + 1, s.length(), close, work);
            if (e > a + 1 && QuoteBoundary.closed(s, e, s.length(), close)) { qa = a + 1; qb = e; i = e + 1; }
        }
        while (i < s.length() && !Character.isWhitespace(s.charAt(i))) { work.spend(1); i++; }
        String raw = s.substring(a, i);
        return new Tok(a, i, qa, qb, raw, (qa >= 0 ? s.substring(qa, qb) : trim(raw)).toLowerCase(Locale.ROOT));
    }

    /** 문장 하나의 모든 값 후보를 판정한다. @return 이 문장이 자격증명을 묻는 질문인지(다음 문장 응답 연결) */
    private static boolean judge(SourceText source, String s, List<Tok> t, boolean asked, CandidateSink sink, WorkLimit work) {
        if (t.isEmpty()) return false;
        try {
            boolean negated = false, advice = false, question = false;
            for (Tok x : t) {
                negated |= NEGATION.contains(x.word);
                for (String m : KO_ADVICE) advice |= x.raw.contains(m);
                question |= NOUNS.contains(x.word) && t.get(t.size() - 1).raw.endsWith("?");
            }
            int n = t.size();
            for (int v = 0; v < n; v++) {
                work.spend(1);
                Tok x = t.get(v);
                english(source, s, t, v, negated, sink);
                if (!negated && !advice) korean(source, s, t, v, sink, work);
                // 응답 문장: 직전 질문이 자격증명을 물었고 "It/That was X"이면 X(인용·기호 값)
                if (asked && v == 2 && (t.get(0).word.equals("it") || t.get(0).word.equals("that")) && COPULA.contains(t.get(1).word) && literal(x)) add(source, s, x, sink);
            }
            return question;
        } finally {
            t.clear();
        }
    }

    // ---- 영어: 값 후보 v를 중심으로 왼쪽·오른쪽 관계를 확인한다 ----
    private static void english(SourceText source, String s, List<Tok> t, int v, boolean negated, CandidateSink sink) {
        if (negated) return;
        Tok x = t.get(v);
        int n = t.size();
        // 전이 값: 명사 … [전이 동사] … from X to Y
        if (v >= 2 && word(t, v - 1).equals("from") && word(t, v + 1).equals("to") && nounBefore(t, v - 1) && transition(t, v)) add(source, s, x, sink);
        if (v >= 3 && word(t, v - 1).equals("to") && word(t, v - 3).equals("from") && nounBefore(t, v - 3) && transition(t, v)) add(source, s, x, sink);
        // 교체: replaced the password with X
        if (v >= 2 && word(t, v - 1).equals("with") && noun(t, v - 2) && transition(t, v) && literal(x)) add(source, s, x, sink);
        // 동격 인용 값: password "X"
        if (v >= 1 && noun(t, v - 1) && x.quoted()) add(source, s, x, sink);
        // 동격 기호 값(M48, 감사 독립 판정): password Qa7x9! — 숫자·특수 기호 값, 뒤가 횟수·단위 명사가 아님
        if (v >= 1 && noun(t, v - 1) && !x.quoted() && appositive(trim(x.raw)) && !UNITS.contains(word(t, v + 1)) && !COUNTS.contains(word(t, v + 1))) add(source, s, x, sink);
        // 계사 서술: 명사 [수식 ≤4] is/was [분사 [to]] X — 입력 동사 문형·길이 설명 제외
        int cop = v - 1;
        // 계사 뒤 시간·정도 부사("is now X", "was still X")는 값이 아니다. 부사를 건너 계사를 찾는다(M48, 감사 전용 목록).
        while (cop >= 2 && AUDIT_ADVERBS.contains(word(t, cop)) && !t.get(cop).quoted()) cop--;
        boolean participle = false, designated = false;
        if (cop >= 1 && word(t, cop).equals("to") && PARTICIPLE.contains(word(t, cop - 1))) { cop -= 2; participle = true; designated = true; }
        else if (cop >= 1 && PARTICIPLE.contains(word(t, cop)) && !COPULA.contains(word(t, cop))) { cop -= 1; participle = true; }
        // 부사 뒤 실제 값이 이어질 때 부사까지 비밀번호로 판단하지 않는다.
            boolean modifier = !x.quoted() && AUDIT_ADVERBS.contains(word(t, v)) && v+1<n
                    && (literal(t.get(v+1)) || plain(t.get(v+1)));
            if (!modifier && cop >= 1 && COPULA.contains(word(t, cop)) && !UNITS.contains(word(t, v + 1))) {
            for (int k = cop - 1; k >= 0 && k >= cop - 5; k--) {
                if (t.get(k).quoted()) break;
                if (noun(t, k)) {
                    boolean entry = false;
                    for (int e = Math.max(0, k - 4); e < k; e++) entry |= ENTRY.contains(word(t, e));
                    // 분사 + to 지정("was changed to violet.")의 평문 값은 문장 끝 값일 때만 값이다.
                    if (!entry && (participle ? literal(x) || designated && plain(x) && end(t, v) : literal(x) || plain(x))) add(source, s, x, sink);
                    break;
                }
            }
        }
        // 관계절 뒤 서술: password which/that … was "X"
        if (v >= 3 && COPULA.contains(word(t, v - 1)) && literal(x)) {
            for (int k = v - 3; k >= 0 && k >= v - 13; k--) if (noun(t, k) && (word(t, k + 1).equals("which") || word(t, k + 1).equals("that"))) { add(source, s, x, sink); break; }
        }
        // 지정: set [소유격·수식어] password to X — 목적 부정사와 구분해 인용·기호 값만
        // 평문 값은 서술문(명령·안내 문형 아님)의 문장 끝 값일 때만 값이다("The operator reset the password to forest.").
        if (v >= 2 && word(t, v - 1).equals("to") && noun(t, v - 2) && (literal(x) || plain(x) && end(t, v))) {
            for (int k = v - 3; k >= 0 && k >= v - 7; k--) if (DESIGNATE.contains(word(t, k))) { if (literal(x) || !imperative(t, k)) add(source, s, x, sink); break; }
        }
        // 입력: entered [수식어] password X(문자 그대로 입력한 값, 관사 제외)
        // 관사형 낱말은 뒤에 명사가 와야 관사다. 문장 끝 낱말("entered password a.")은 입력한 문자 그대로의 값이다.
        if (v >= 1 && noun(t, v - 1) && (!DETERMINER.contains(x.word) || v == n - 1) && !COPULA.contains(x.word)) {
            for (int k = v - 2; k >= 0 && k >= v - 5; k--) if (ENTRY.contains(word(t, k))) { add(source, s, x, sink); break; }
        }
        // 값 주어 서술: X is [관사·수식어] password(명사구 끝)
        if (v + 2 < n && COPULA.contains(word(t, v + 1)) && (literal(x) || plain(x))) {
            int k = nounAfter(t, v + 2);
            if (k > 0 && !POLICY.contains(word(t, k + 1)) && (literal(x) || phraseEnd(t, k))) add(source, s, x, sink);
        }
        // 채택 동사 + 명사 + 값(감사 측 독립 판정, M48): use passphrase X / entered password X — 인용·기호 값만
        if (v >= 2 && literal(x) && noun(t, v - 1) && (ADOPT.contains(word(t, v - 2)) || ENTRY.contains(word(t, v - 2)))) add(source, s, x, sink);
        // 채택: used/chose X as/for [관사·수식어] password(명사구 끝) — 평문 값 포함. "assigned 'X' to the password"는 인용·기호 값만
        boolean asFor = word(t, v + 1).equals("as") || word(t, v + 1).equals("for");
        // "to"는 지정 동사(assigned X to the password)에서만 평문 값을 허용한다(사용 동사 + to 부정사 구분).
        if (v >= 1 && v + 2 < n && ADOPT.contains(word(t, v - 1)) && (asFor && (literal(x) || plain(x)) || word(t, v + 1).equals("to") && (literal(x) || DESIGNATE_TO.contains(word(t, v - 1)) && plain(x)))) {
            int k = nounAfter(t, v + 2);
            if (k > 0 && !POLICY.contains(word(t, k + 1)) && (literal(x) || phraseEnd(t, k))) add(source, s, x, sink);
        }
    }

    // ---- 한국어: 값 후보 v의 조사와 앞뒤 명사·서술어 관계 ----
    private static void korean(SourceText source, String s, List<Tok> t, int v, CandidateSink sink, WorkLimit work) {
        Tok x = t.get(v);
        int n = t.size();
        String particle = particle(x);
        String before = v >= 1 ? koNoun(t.get(v - 1)) : null;
        // 주제 서술: 비밀번호는/가 X입니다(계사 붙음) 또는 X 입니다 — 명사 바로 뒤 마지막 낱말
        if (in(before, "는", "은", "가", "이") && !x.quoted()) {
            int stem = copulaStem(x.raw);
            if (stem > 0 && v == n - 1 && koValue(x.raw.substring(0, stem))) addSpan(source, s, x.start, x.start + stem, sink);
            if (v == n - 2 && copulaStart(t.get(v + 1).raw) && (koValue(trim(x.raw)) || literal(x))) add(source, s, x, sink);
        }
        if (in(before, "는", "은") && x.quoted() && v + 1 < n && copulaStart(t.get(v + 1).raw)) add(source, s, x, sink);
        // 동격 기호 값(M48, 감사 독립 판정): 조사 없는 자격증명 명사 바로 뒤 숫자·특수 기호 값("임시 비밀번호 Qa7x9 를 안내")
        if (v >= 1 && "".equals(koNoun(t.get(v - 1))) && !x.quoted() && appositive(stem(trim(x.raw), particle))) addParticle(source, s, x, particle, sink);
        // 값 명사 서술: 암호 값은 "X"입니다 — 자격증명 명사(조사 없음) + 값(은·는·이·가) + 인용·기호 값
        if (v >= 2 && "".equals(koNoun(t.get(v - 2))) && literal(x)) {
            String w = trim(t.get(v - 1).raw);
            if (w.equals("값은") || w.equals("값는") || w.equals("값이") || w.equals("값가")) add(source, s, x, sink);
        }
        // 목적어·서술형 지정: 비밀번호를/가 X로 설정·변경
        if (in(before, "를", "을", "가", "는", "이", "은") && (particle.equals("로") || particle.equals("으로")) && v + 1 < n
                && startsAny(t.get(v + 1).raw, KO_ASSIGN) && valueWithParticle(x, particle)) addParticle(source, s, x, particle, sink);
        // 전이: 비밀번호를 X에서 Y로 변경 — X와 Y 모두
        if (in(before, "를", "을", "가", "는", "이", "은") && particle.equals("에서") && v + 2 < n && (particle(t.get(v + 1)).equals("로") || particle(t.get(v + 1)).equals("으로"))
                && startsAny(t.get(v + 2).raw, KO_TRANSITION)) { addParticle(source, s, x, "에서", sink); addParticle(source, s, t.get(v + 1), particle(t.get(v + 1)), sink); }
        // 수단 서술: 비밀번호로 X을 사용·입력
        if (in(before, "로", "으로") && (particle.equals("을") || particle.equals("를")) && v + 1 < n
                && startsAny(t.get(v + 1).raw, KO_USE) && valueWithParticle(x, particle)) addParticle(source, s, x, particle, sink);
        // 역방향 지정: X을 [수식어] 비밀번호로 지정
        if ((particle.equals("을") || particle.equals("를")) && valueWithParticle(x, particle)) {
            for (int k = v + 1; k < n && k <= v + 3; k++) {
                String p = koNoun(t.get(k));
                if (p != null && (p.equals("로") || p.equals("으로"))) { if (k + 1 < n && startsAny(t.get(k + 1).raw, KO_ASSIGN)) addParticle(source, s, x, particle, sink); break; }
                if (!particle(t.get(k)).isEmpty()) break;
            }
        }
        // 수단 변경: X로 비밀번호를 바꾸었다
        if ((particle.equals("로") || particle.equals("으로")) && v + 2 < n && valueWithParticle(x, particle)) {
            String p = koNoun(t.get(v + 1));
            if (p != null && (p.equals("을") || p.equals("를")) && startsAny(t.get(v + 2).raw, KO_ASSIGN)) addParticle(source, s, x, particle, sink);
        }
        // 값 이름 서술: "X"이라는 [수식어] 암호입니다
        if (x.quoted() && (x.raw.endsWith("이라는") || x.raw.endsWith("라는"))) {
            for (int k = v + 1; k < n && k <= v + 5; k++) { String r = t.get(k).raw; boolean hit = false;
                for (String noun : KO_NOUNS) if (r.startsWith(noun) && (copulaStart(r.substring(noun.length())) || r.length() == noun.length() && k + 1 < n && copulaStart(t.get(k + 1).raw))) hit = true;
                if (hit) { add(source, s, x, sink); break; } }
        }
        // 명사 없는 인증 입력: X을 입력해 로그인·인증·접속 — 문자·숫자·기호가 섞인 6자 이상 값
        if ((particle.equals("을") || particle.equals("를")) && v + 1 < n && t.get(v + 1).raw.startsWith("입력") && authSentence(t)) {
            String value = stem(x.raw, particle);
            if (mixedSecret(value)) addParticle(source, s, x, particle, sink);
        }
    }

    /** 토큰이 한국어 자격증명 명사 + 조사이면 조사(없으면 빈 문자열), 아니면 null. 영어 명사에 붙은 조사도 인정한다. */
    private static String koNoun(Tok x) {
        if (x.quoted()) return null;
        String w = trim(x.raw);
        for (String noun : KO_NOUNS) if (w.startsWith(noun)) { String rest = w.substring(noun.length()); return particleOnly(rest) ? rest : null; }
        for (String noun : NOUNS) if (w.toLowerCase(Locale.ROOT).startsWith(noun)) { String rest = w.substring(noun.length()); return particleOnly(rest) ? rest : null; }
        return null;
    }
    /** 조사 p가 후보 목록 중 하나인지(null·빈 조사는 아님) */
    private static boolean in(String p, String... options) { if (p == null || p.isEmpty()) return false; for (String o : options) if (o.equals(p)) return true; return false; }
    private static boolean particleOnly(String rest) { return rest.isEmpty() || Arrays.asList("는", "은", "가", "이", "를", "을", "로", "으로").contains(rest); }
    /** 토큰 끝 조사(에서·으로·로·을·를·이·가·은·는), 인용 값은 닫는 부호 바로 뒤의 조사만 */
    private static String particle(Tok x) {
        String w = x.quoted() ? x.raw.substring(Math.min(x.raw.length(), x.qb - x.start + 1)) : x.raw;
        w = trimEnd(w);
        for (String p : new String[] {"에서", "으로", "로", "을", "를", "이", "가", "은", "는"}) if (w.endsWith(p) && (x.quoted() ? w.equals(p) : w.length() > p.length())) return p;
        return "";
    }
    private static String stem(String raw, String particle) { String w = trimEnd(raw); return w.endsWith(particle) ? w.substring(0, w.length() - particle.length()) : w; }
    /** 조사가 붙은 값 후보: 인용 값, 숫자·기호 값, 또는 평문 한국어·영어 값(범주·속성 제외) */
    private static boolean valueWithParticle(Tok x, String particle) { if (x.quoted()) return true; String v = stem(x.raw, particle); return symbolic(v) || koValue(v); }

    /** 평문 값: 글자로만 된 낱말이며 감사 전용 비값 목록(복합어 앞뒤 포함)·자격증명 명사가 아니다. */
    static boolean koValue(String value) {
        String v = value.trim();
        if (v.isEmpty() || v.length() > 64) return false;
        for (int i = 0; i < v.length(); i++) if (!Character.isLetter(v.charAt(i))) return false;
        String lower = v.toLowerCase(Locale.ROOT);
        if (NON_VALUE.contains(lower) || NOUNS.contains(lower)) return false;
        for (String noun : KO_NOUNS) if (v.contains(noun)) return false;
        for (String w : KO_NON_VALUE) if (v.equals(w) || v.length() > w.length() && (v.startsWith(w) || v.endsWith(w))) return false;
        return true;
    }
    private static boolean plain(Tok x) { return !x.quoted() && koValue(x.word) && !DETERMINER.contains(x.word) && !PARTICIPLE.contains(x.word); }
    /** 인용 값이거나 숫자·기호가 있는 값 */
    private static boolean literal(Tok x) { return x.quoted() || symbolic(trim(x.raw)); }
    private static boolean symbolic(String v) { for (int i = 0; i < v.length(); i++) { char c = v.charAt(i); if (SyntaxChars.digit(c) || !Character.isLetter(c) && c != '.' && c != ',') return true; } return false; }
    /** 동격 값 후보(감사 전용 판정): 4~128자, 한글 없음, 숫자 또는 특수 기호 포함, 날짜 형태 아님 */
    private static boolean appositive(String v) {
        if (v.length() < 4 || v.length() > 128 || v.startsWith("[")) return false;
        boolean digit = false, strong = false;
        for (int i = 0; i < v.length(); i++) { char c = v.charAt(i); if (SyntaxChars.hangul(c)) return false; if (SyntaxChars.digit(c)) digit = true; else if ("!@#$%^&*+=~?".indexOf(c) >= 0) strong = true; }
        if (!digit && !strong) return false;
        // 날짜(yyyy-mm-dd 등, 19xx·20xx 8자리)는 값이 아니다(중립 구문 사실).
        return !LiteralSyntax.dateLike(v);
    }
    private static boolean mixedSecret(String v) {
        if (v.length() < 6 || v.indexOf('@') >= 0 || v.indexOf('/') >= 0 || v.indexOf(':') >= 0) return false;
        boolean letter = false, digit = false, symbol = false;
        for (int i = 0; i < v.length(); i++) { char c = v.charAt(i); if (SyntaxChars.digit(c)) digit = true; else if (Character.isLetter(c)) letter = true; else if (c != '.' && c != ',' && c != '-') symbol = true; }
        return letter && digit && symbol;
    }
    private static boolean authSentence(List<Tok> t) { for (Tok x : t) for (String w : new String[] {"인증", "로그인", "접속", "비밀번호", "암호"}) if (x.raw.contains(w)) return true; return false; }

    private static String word(List<Tok> t, int i) { return i >= 0 && i < t.size() && !t.get(i).quoted() ? t.get(i).word : ""; }
    /** 자격증명 명사(정책·규칙 등을 수식하는 명사 제외) */
    /** 대상 전치사 to를 쓰는 지정 동사(감사 전용) */
    private static final Set<String> DESIGNATE_TO = set("assigned", "assign", "assigns", "set", "sets", "gave", "give", "gives", "applied", "apply");
    /** 평문 값 토큰(v)이 문장 끝 값인지: 마지막 토큰이거나 뒤가 수혜·시간 부사구다. */
    private static boolean end(List<Tok> t, int v) { return v + 1 >= t.size() || set("for", "on", "at", "today", "yesterday", "again", "earlier").contains(word(t, v + 1)); }
    /** 지정 동사(k)가 명령·안내 문형인지: 문장 첫 낱말이거나 please·to·조동사 뒤 */
    private static boolean imperative(List<Tok> t, int k) { return k == 0 || set("please", "to", "can", "may", "could", "will", "would", "should", "must", "then", "now").contains(word(t, k - 1)); }
    private static boolean noun(List<Tok> t, int i) { return NOUNS.contains(word(t, i)) && !POLICY.contains(word(t, i + 1)); }
    private static boolean nounBefore(List<Tok> t, int end) { for (int i = 0; i < end; i++) if (noun(t, i)) return true; return false; }
    private static boolean transition(List<Tok> t, int end) { for (int i = 0; i < end; i++) if (TRANSITION.contains(word(t, i))) return true; return false; }
    /** from 위치부터 관사·수식어(최대 3개) 뒤의 자격증명 명사 위치, 없으면 -1 */
    private static int nounAfter(List<Tok> t, int from) {
        for (int k = from; k < t.size() && k <= from + 3; k++) { if (NOUNS.contains(word(t, k))) return k; if (t.get(k).quoted() || !DETERMINER.contains(word(t, k))) return -1; }
        return -1;
    }
    private static boolean phraseEnd(List<Tok> t, int k) {
        String raw = t.get(k).raw;
        return k + 1 >= t.size() || ".!?;:,".indexOf(raw.charAt(raw.length() - 1)) >= 0 || FUNCTION.contains(word(t, k + 1));
    }
    private static boolean copulaStart(String raw) { for (String c : KO_COPULA) if (raw.startsWith(c)) return true; return false; }
    private static int copulaStem(String raw) { String w = trimEnd(raw); for (String c : KO_COPULA) if (w.endsWith(c) && w.length() > c.length()) return w.length() - c.length(); return -1; }
    private static boolean startsAny(String raw, String[] words) { for (String w : words) if (raw.startsWith(w)) return true; return false; }

    /** 앞뒤 문장 부호·괄호를 뺀 낱말 */
    private static String trim(String raw) {
        int a = 0, b = raw.length();
        while (a < b && !Character.isLetterOrDigit(raw.charAt(a)) && raw.charAt(a) != '[' && raw.charAt(a) != '$') a++;
        while (b > a && ".,;:!?)]}\"'”’".indexOf(raw.charAt(b - 1)) >= 0) b--;
        String w = raw.substring(a, b);
        return w.endsWith("'s") || w.endsWith("’s") ? w.substring(0, w.length() - 2) : w;
    }
    private static String trimEnd(String raw) { String w = raw; while (!w.isEmpty() && ".,;:!?".indexOf(w.charAt(w.length() - 1)) >= 0) w = w.substring(0, w.length() - 1); return w; }

    /** 토큰 값 구간(인용이면 내부, 아니면 끝 문장 부호 제외)을 의무로 추가한다. */
    private static void add(SourceText source, String s, Tok x, CandidateSink sink) {
        if (x.quoted()) { addSpan(source, s, x.qa, x.qb, sink); return; }
        int b = x.start + trimEnd(x.raw).length();
        addSpan(source, s, x.start, b, sink);
    }
    /** 조사가 붙은 토큰의 값 구간(조사 제외) */
    private static void addParticle(SourceText source, String s, Tok x, String particle, CandidateSink sink) {
        if (x.quoted()) { addSpan(source, s, x.qa, x.qb, sink); return; }
        addSpan(source, s, x.start, x.start + stem(x.raw, particle).length(), sink);
    }
    private static void addSpan(SourceText source, String s, int a, int b, CandidateSink sink) {
        if (b <= a || b - a > 512) return;
        String value = s.substring(a, b);
        if (LiteralSyntax.placeholder(value) || NON_VALUE.contains(value.toLowerCase(Locale.ROOT))) return;
        IndependentAudit.addObligation(source, sink, a, b, PrivacyType.PASSWORD);
    }
    private static Set<String> set(String... v) { return Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(v))); }
}
