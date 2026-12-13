package io.javaprivacykit.internal.core;

import io.javaprivacykit.classification.TypeCatalog;
import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.classification.TypeGroup;
import io.javaprivacykit.classification.TypeInfo;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 자연어 민감정보 관계 문장 모델(M73, KR-04). 같은 문장 안에 개인 주체(성명 형태·개인 역할 명사·인칭 대명사)와 민감 표현(질병·정신건강·
 * 종교·정당·노동조합 가입·혈액형)이 그 표현의 술어 단서와 함께 있을 때만 민감 표현 구간을 돌려준다. 일반 질병·종교 단어 단독, 개인 주체가
 * 없는 일반 설명("당뇨병은 만성 질환이다")은 값이 아니다. 가입·탈퇴·부정 서술도 개인의 민감정보이므로 부정 문형을 제외하지 않는다.
 * <p>자유 문장의 의미 추론을 보장하지 않는 제한된 어휘·문형 규칙이다(REQUIREMENTS 민감 업무: 자유문장 의미 추론 보장 금지).
 * 탐지(RelationEvidence)와 독립 감사(IndependentAudit)가 이 중립 문장 모델만 공유하며 서로의 후보·판정을 참조하지 않는다.
 * 좌표는 입력 뷰 기준이며 호출자가 원문 좌표로 사상한다. 모든 작업량은 요청 공통 예산으로 계상한다.</p>
 */
final class SensitiveClauses {
    private SensitiveClauses() { }

    /** 민감 표현 구간(뷰 좌표)과 유형 */
    static final class Span {
        final int start, end; final PrivacyType type;
        Span(int start, int end, PrivacyType type) { this.start = start; this.end = end; this.type = type; }
    }
    /** 어휘 항목: 유형과 같은 문장에 필요한 술어 단서 묶음 */
    private static final class Term {
        final PrivacyType type; final String[] cues;
        Term(PrivacyType type, String[] cues) { this.type = type; this.cues = cues; }
    }

    private static final String[] DISEASE_CUES = {"진단", "치료", "투병", "앓", "입원", "수술", "판정", "확진", "병력", "환자", "투약", "복용", "요양",
            "diagnosed", "treated", "treatment", "suffers", "suffering", "hospitalized", "has", "had", "have", "living"};
    private static final String[] MENTAL_CUES = {"진단", "치료", "상담", "통원", "입원", "복용", "앓", "투약", "판정", "환자",
            "diagnosed", "treated", "treatment", "suffers", "suffering", "therapy", "has", "had"};
    private static final String[] RELIGION_CUES = {"신자", "신도", "교인", "신앙", "믿", "다니", "개종", "세례", "is", "was", "became", "converted", "practicing", "devout"};
    private static final String[] PARTY_CUES = {"당원", "가입", "탈당", "입당", "활동", "소속", "member", "joined", "membership"};
    private static final String[] UNION_CUES = {"가입", "탈퇴", "조합원", "활동", "소속", "member", "joined", "membership"};
    private static final String[] INJURY_CUES = {"다쳤", "다친", "입었", "입은", "부상", "치료", "진단", "fractured", "suffered", "sustained", "injured"};
    private static final List<String> LABEL_LINKS = Arrays.asList("is", "was", "were", "equals", "isn't", "wasn't", "isn’t", "wasn’t", "아니다", "아닙니다", "아니었다", "이다", "입니다", "이었다", "였다");
    /** 정규화한 어간 → 어휘 항목(한국어는 조사 제거 어간, 영어는 소문자 낱말) */
    // 카탈로그의 한·영 항목명을 동일한 서술 관계로 처리한다.
    private static final List<String> CREDIT_TEXT=Arrays.asList("CREDIT_HISTORY","DEFAULT","TRANSACTION_HISTORY",
            "TAX_INFO","INSURANCE_POLICY","COLLATERAL","CREDIT_INQUIRY");
    private static final Map<String,PrivacyType> LABELS = labels();
    private static Map<String,PrivacyType> labels(){
        Map<String,PrivacyType> map=new HashMap<String,PrivacyType>();
        for(TypeInfo info:TypeCatalog.builtIn().all())if(info.group()==TypeGroup.SENSITIVE||CREDIT_TEXT.contains(info.type().id())){
            map.put(info.nameKo().replace(" ",""),info.type());
            map.put(info.nameEn().toLowerCase(Locale.ROOT).replace(" ",""),info.type());
        }
        // 가입·탈퇴는 행위, 소속은 상태를 나타내는 동일 항목이다.
        map.put("정당소속",PrivacyType.PARTY_MEMBERSHIP);
        map.put("노동조합소속",PrivacyType.UNION_MEMBERSHIP);
        map.put("노조소속",PrivacyType.UNION_MEMBERSHIP);
        map.put("세금정보",PrivacyType.TAX_INFO);
        map.put("납세정보",PrivacyType.TAX_INFO);
        return map;
    }
    private static final List<String> MODIFIERS=Arrays.asList("not","never","currently","presently","formerly","actually","reportedly","no","longer","a","an","the","현재","과거","아직");
    private static final Map<String, Term> TERMS = terms();
    private static Map<String, Term> terms() {
        Map<String, Term> m = new HashMap<String, Term>();
        put(m, PrivacyType.DISEASE, DISEASE_CUES, "당뇨병", "당뇨", "고혈압", "암", "위암", "폐암", "간암", "대장암", "유방암", "갑상선암", "췌장암", "백혈병",
                "결핵", "간염", "천식", "치매", "뇌졸중", "심근경색", "파킨슨병", "에이즈", "신부전", "관절염", "뇌전증", "diabetes", "hypertension",
                "cancer", "asthma", "tuberculosis", "hepatitis", "dementia", "leukemia", "hiv", "aids", "epilepsy");
        put(m, PrivacyType.MENTAL_HEALTH, MENTAL_CUES, "우울증", "공황장애", "조현병", "불안장애", "양극성장애", "조울증", "강박증", "외상후스트레스장애",
                "섭식장애", "depression", "schizophrenia", "bipolar", "ptsd", "adhd");
        put(m, PrivacyType.RELIGION, RELIGION_CUES, "불교", "기독교", "천주교", "개신교", "이슬람교", "이슬람", "원불교", "힌두교", "유대교", "buddhist",
                "christian", "catholic", "muslim", "hindu", "jewish", "protestant");
        put(m, PrivacyType.UNION_MEMBERSHIP, UNION_CUES, "노동조합", "노조", "union");
        put(m, PrivacyType.INJURY, INJURY_CUES, "골절", "골절상", "염좌", "타박상", "화상", "열상", "fracture", "sprain", "burn", "laceration", "injury");
        return Collections.unmodifiableMap(m);
    }
    private static void put(Map<String, Term> m, PrivacyType type, String[] cues, String... words) { Term t = new Term(type, cues); for (String w : words) m.put(w, t); }

    /** 개인 역할 명사·호칭(한국어 어간) */
    private static final List<String> PERSONAL_PRONOUNS = Arrays.asList("씨", "님", "나", "저", "당신");
    /** 개인 역할 명사·인칭 대명사(영어 소문자) */
    private static final List<String> PERSON_EN = Arrays.asList("he", "she", "patient", "customer", "employee", "member", "applicant", "mr", "ms", "mrs",
            "his", "her", "client", "worker", "i", "my", "you", "your");
    /** 한국어 조사·계사 어미(긴 것 우선) */
    private static final String[] ENDINGS = {"이었습니다", "였습니다", "입니다", "이었다", "이며", "이고", "이다", "였다", "으로", "에서", "에게", "께서",
            "은", "는", "이", "가", "을", "를", "의", "에", "도", "와", "과", "로"};

    /** 낱말: 원문 뷰 [start,end)와 정규화 어간 */
    private static final class Word {
        final int start, end; final String raw, stem;
        Word(int start, int end, String raw, String stem) { this.start = start; this.end = end; this.raw = raw; this.stem = stem; }
    }

    /** 입력 뷰의 민감 표현 구간을 문장 단위로 열거한다. */
    static List<Span> scan(String s, WorkLimit work) {
        List<Span> out = new ArrayList<Span>();
        List<Word> sentence = new ArrayList<Word>();
        for (int i = 0; i < s.length();) {
            work.spend(1);
            char c = s.charAt(i);
            if (c == '\n' || c == '\r' || c == ';') { judge(s, sentence, out, work); i++; continue; }
            if (Character.isWhitespace(c)) { i++; continue; }
            int e = i;
            while (e < s.length() && !Character.isWhitespace(s.charAt(e)) && s.charAt(e) != ';') { work.spend(1); e++; }
            sentence.add(word(s, i, e));
            char last = s.charAt(e - 1);
            if (last == '.' || last == '!' || last == '?') judge(s, sentence, out, work);
            i = e;
        }
        judge(s, sentence, out, work);
        return out;
    }
    private static Word word(String s, int a, int b) {
        int x = a, y = b;
        while (x < y && !Character.isLetterOrDigit(s.charAt(x))) x++;
        while (y > x && !Character.isLetterOrDigit(s.charAt(y - 1))) y--;
        String core = s.substring(x, y);
        // 마스킹 표식 다음에 남은 단독 조사는 민감 값이 아니다.
        if(x>a&&ProtectionMarks.mask(s.charAt(x-1))&&core.length()==1&&"은는이가을를의에도와과로".contains(core))
            return new Word(x,x,"","");
        String stem = core.toLowerCase(Locale.ROOT);
        if (!stem.isEmpty() && SyntaxChars.hangul(stem.charAt(stem.length() - 1))) {
            for (String ending : ENDINGS) if (stem.length() > ending.length() && stem.endsWith(ending)) { stem = stem.substring(0, stem.length() - ending.length()); break; }
        }
        return new Word(x, x + stem.length() <= y ? x + stem.length() : y, core, stem);
    }

    /** 한 문장: 개인 주체가 있으면 민감 표현과 술어 단서를 확인해 구간을 추가한다. */
    private static void judge(String s, List<Word> w, List<Span> out, WorkLimit work) {
        if (w.isEmpty()) return;
        try {
            if (!person(w, work)) return;
            for (int i = 0; i < w.size(); i++) {
                work.spend(1);
                Word x = w.get(i);
                if (x.stem.isEmpty()) continue;
                // 복합 항목명 안의 단어를 개인 값으로 중복 처리하지 않는다.
            if(i+1<w.size()&&x.stem.length()+w.get(i+1).stem.length()<=64
                    &&LABELS.containsKey(x.stem+w.get(i+1).stem))continue;
            Term t = TERMS.get(x.stem);
                if (t != null && (cue(w, i, t.cues, work)||asserted(w,i))) { add(out, x, t.type); continue; }
                if ((x.stem.endsWith("노조") || x.stem.endsWith("노동조합")) && cue(w, i, UNION_CUES, work)) {
                    add(out, x, PrivacyType.UNION_MEMBERSHIP); continue;
                }
                // 민감 항목을 직접 서술한 경우 값의 단어를 사전에 열거할 필요가 없다.
                // 복합 항목명은 조사 직전까지 합쳐 읽고, 값은 계사 직전까지만 보호한다.
                int first=i;
            PrivacyType label=attributedType(x.stem);
            String key=x.stem;
            for(int j=i-1;j>=0&&j>=i-3&&key.length()+w.get(j).raw.length()<=64;j--){
                key=w.get(j).raw.toLowerCase(Locale.ROOT)+key;
                PrivacyType compound=attributedType(key);
                if(compound!=null){first=j;label=compound;}
            }
            if (x.raw.length()>1 && i+1<w.size() && (x.raw.endsWith("을")||x.raw.endsWith("를")) && w.get(i+1).stem.startsWith("복용"))
                add(out,x,PrivacyType.MEDICATION);
            if(label!=null){
                int anchor=w.get(first).start;
                if(CREDIT_TEXT.contains(label.id())&&!ContextRelations.personalOwner(s,Math.max(w.get(0).start,anchor-ContextRelations.WINDOW),
                        anchor,new OwnerEvidence(s,work),work))continue;
                Span value=attributedValue(s,w,i,label,work);
                if(value!=null)out.add(value);
            }
            // 정당 가입: "가상정당 당원", "민주당에 가입" — 당으로 끝나는 고유 명사 + 정당 단서
                if (x.stem.length() >= 2 && x.stem.endsWith("당") && SyntaxChars.hangul(x.stem.charAt(0)) && !x.stem.equals("정당") && cue(w, i, PARTY_CUES, work)) { add(out, x, PrivacyType.PARTY_MEMBERSHIP); continue; }
                // 혈액형: "혈액형은 B형", "blood type is AB"
                if (x.stem.equals("혈액형") || x.stem.equals("blood") && i + 1 < w.size() && w.get(i + 1).stem.startsWith("type")) {
                    for (int k = i + 1; k < w.size() && k <= i + 4; k++) { Word v = w.get(k); if (bloodType(v.raw)) { add(out, v, PrivacyType.HEALTH_INFO); break; } }
                }
            }
        } finally {
            w.clear();
        }
    }

    private static PrivacyType attributedType(String label) {
        switch (label) {
            case "religiousaffiliation": case "종교": case "religion": case "신앙": return PrivacyType.RELIGION;
            case "신념": case "belief": return PrivacyType.BELIEF;
            case "사상": case "이념": case "ideology": return PrivacyType.IDEOLOGY;
            case "정치적견해": case "정치성향": return PrivacyType.POLITICAL_OPINION;
            case "건강정보": return PrivacyType.HEALTH_INFO;
            case "diagnosis": case "질병": case "병명": return PrivacyType.DISEASE;
            case "장애유형": case "장애": return PrivacyType.DISABILITY;
            case "정신건강": return PrivacyType.MENTAL_HEALTH;
            case "복용약": return PrivacyType.MEDICATION;
            case "처방": case "처방약": return PrivacyType.PRESCRIPTION;
            case "병력": case "의료이력": return PrivacyType.MEDICAL_HISTORY;
            case "성생활": return PrivacyType.SEX_LIFE;
            case "성적지향": return PrivacyType.SEXUAL_ORIENTATION;
            case "유전정보": return PrivacyType.GENETIC_INFO;
            case "범죄경력": case "전과": return PrivacyType.CRIMINAL_HISTORY;
            case "생체식별정보": case "생체정보": return PrivacyType.BIOMETRIC_ID;
            case "인종": case "race": return PrivacyType.RACE;
            case "민족": case "ethnicity": return PrivacyType.ETHNICITY;
            case "노조가입": return PrivacyType.UNION_MEMBERSHIP;
            case "부상": case "injury": return PrivacyType.INJURY;
            case "정당": case "소속정당": return PrivacyType.PARTY_MEMBERSHIP;
            default: return LABELS.get(label);
        }
    }

    /** 개인 항목명 뒤의 계사·조사에 묶인 복합 값을 분리한다. 설명만 나오는 문장은 제외한다. */
    private static Span attributedValue(String s,List<Word> words,int index,PrivacyType type,WorkLimit work) {
        if(index+1>=words.size())return null;
        Word label=words.get(index);
        // 부정도 개인에 대한 진술이다. 계사·부정어·관사 자체를 보호 좌표로 내보내지 않는다.
        int p=index+1;
        // 영문 후치 소유 관계는 역할 명사가 확인된 경우에만 건넌다.
        if(words.get(p).stem.equals("of")){
            p++;
            if(p<words.size()&&words.get(p).stem.equals("the"))p++;
            if(p>=words.size()||!PERSON_EN.contains(words.get(p).stem))return null;
            p++;
        }
        while(p<words.size()&&p-index<=5&&MODIFIERS.contains(words.get(p).stem))p++;
        if(p>=words.size())return null;
        boolean linked=LABEL_LINKS.contains(words.get(p).stem)||LABEL_LINKS.contains(words.get(p).raw);
        if(linked){
            p++;
            while(p<words.size()&&p-index<=7&&MODIFIERS.contains(words.get(p).stem))p++;
        }else if(!(label.raw.endsWith("은")||label.raw.endsWith("는")||label.raw.endsWith("이")||label.raw.endsWith("가")))return null;
        if(p>=words.size()||p-index>8)return null;
        // 앞부분만 가려진 출력에서도 남아 있는 서술 값을 독립적으로 열거한다.
        while(p<words.size()&&words.get(p).stem.isEmpty()){work.spend(1);p++;}
        if(p==words.size())return null;
        Word actual=words.get(p);
        if(MODIFIERS.contains(actual.stem)||Arrays.asList("known","unknown","disclosed","undisclosed","reported","provided","specified","available","recorded").contains(actual.stem))return null;
        int start=actual.start,end=start;
        char quote=QuoteBoundary.closing(SyntaxChars.at(s,start-1));
        for(int j=p;j<words.size();j++){
            work.spend(1);
            Word v=words.get(j);
            // 공백이 있는 필드 구분자도 값 밖에 남긴다.
            int after=v.start+v.raw.length();
            while(after<s.length()&&BuiltinFormats.horizontal(s.charAt(after))){work.spend(1);after++;}
            if(v.raw.indexOf('=')>=0||v.raw.indexOf(':')>=0||"=:".indexOf(SyntaxChars.at(s,after))>=0)break;
            if(v.stem.isEmpty())continue;
            if(j>p&&(LABEL_LINKS.contains(v.raw)||LABEL_LINKS.contains(v.stem))){linked=true;break;}
            if(j>p&&quote==0&&(Arrays.asList("but","while","whereas","because","with","from","for","since","who","which","at","on","in","그리고","그러나").contains(v.stem)
                    ||v.stem.equals("and")&&j+1<words.size()&&attributedType(words.get(j+1).stem)!=null))break;
            int rawEnd=v.start+v.raw.length();
            if(quote!=0){
                int pos=v.start;
                while(pos<rawEnd&&s.charAt(pos)!=quote){work.spend(1);pos++;}
                if(SyntaxChars.at(s,pos)==quote){
                    end=pos;
                    if(pos<rawEnd&&LABEL_LINKS.contains(s.substring(pos+1,rawEnd)))linked=true;
                    break;
                }
            }
            if(v.end<rawEnd&&LABEL_LINKS.contains(s.substring(v.end,rawEnd))){
                linked=true;end=v.end;break;
            }
            if(j+1<words.size()&&LABEL_LINKS.contains(words.get(j+1).raw)){
                linked=true;end=v.end;break;
            }
            end=rawEnd;
            if(quote==0&&",;|".indexOf(SyntaxChars.at(s,end))>=0)break;
        }
        return linked&&end>start?new Span(start,end,type):null;
    }
    /** 문장에 개인 주체(성명 형태·개인 역할 명사·호칭·인칭 대명사)가 있는지 */
    private static boolean person(List<Word> w, WorkLimit work) {
        for (Word x : w) {
            work.spend(1);
            String stem = x.stem;
            if (stem.isEmpty()) continue;
            // 영문 소유격의 역할 명사를 복원한다. 민감 용어 자체를 인명으로 재사용하지 않는다.
            if (stem.endsWith("'s") || stem.endsWith("’s")) stem = stem.substring(0, stem.length()-2);
            if (TERMS.containsKey(stem) || attributedType(stem)!=null) continue;
            if (PERSON_EN.contains(stem) || PERSONAL_PRONOUNS.contains(stem) || ContextRelations.PERSON_KO.contains(stem)) return true;
            // 성명 + 호칭(홍길동님·김민수씨) 또는 성명 형태 어간
            String base = stem.endsWith("님") || stem.endsWith("씨") ? stem.substring(0, stem.length() - 1) : stem;
            if (KoreanNames.bareName(base)) return true;
            for (String role : ContextRelations.PERSON_KO) if (role.length() >= 2 && stem.endsWith(role) && KoreanNames.bareName(stem.substring(0, stem.length() - role.length()))) return true;
        }
        return false;
    }
    /** 같은 문장의 다른 낱말(또는 같은 낱말의 뒤 붙임)에 술어 단서가 있는지 */
    // 사전 용어는 인접한 보유·진술·부인 술어의 목적어일 때도 개인에 귀속된다.
    private static boolean asserted(List<Word> words,int at){
        for(int p=at-1;p>=0&&at-p<=5;p--){
            String x=words.get(p).stem;
            if(MODIFIERS.contains(x))continue;
            return Arrays.asList("having","denies","denied","reports","reported","confirms","confirmed").contains(x);
        }
        return false;
    }
    private static boolean cue(List<Word> w, int at, String[] cues, WorkLimit work) {
        for (int k = 0; k < w.size(); k++) {
            work.spend(1);
            String raw = w.get(k).raw.toLowerCase(Locale.ROOT);
            for (String c : cues) {
                if (k == at) { if (raw.length() > w.get(k).stem.length() && raw.indexOf(c, w.get(k).stem.length()) >= 0) return true; continue; }
                // 보유 동사가 보조 동사로 쓰인 경우 다른 술어를 건너뛰어 용어와 연결하지 않는다.
                if(c.equals("has")||c.equals("have")||c.equals("had")){
                    if(!raw.equals(c)||k>=at||at-k>5)continue;
                    int p=k+1;
                    while(p<at&&MODIFIERS.contains(w.get(p).stem))p++;
                    if(p!=at)continue;
                }
                if (raw.startsWith(c) || SyntaxChars.hangul(c.charAt(0)) && raw.contains(c)) return true;
            }
        }
        return false;
    }
    /** 혈액형 값: A·B·O·AB(+형, Rh±) */
    private static boolean bloodType(String raw) {
        String v = raw.toUpperCase(Locale.ROOT);
        for (String t : new String[] {"AB", "A", "B", "O"}) if (v.startsWith(t)) { String rest = v.substring(t.length()); return rest.isEmpty() || rest.startsWith("형") || rest.equals("+") || rest.equals("-") || rest.startsWith("RH"); }
        return false;
    }
    private static void add(List<Span> out, Word x, PrivacyType type) {
        int b = x.start + x.stem.length();
        if (x.stem.isEmpty() || b > x.end) b = x.end;
        // 혈액형 값은 "B형"까지 포함한다.
        if (type.equals(PrivacyType.HEALTH_INFO)) b = x.end;
        if (b <= x.start) return;
        for (Span y : out) if (y.start == x.start && y.end == b) return;
        out.add(new Span(x.start, b, type));
    }
}
