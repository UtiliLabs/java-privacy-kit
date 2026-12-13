package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.policy.ProtectionAction;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * 편집 묶음 합성(S07·S09). 원문에서 겹치는 보호 선택 묶음 하나를 대체 문자열 하나로 만든다.
 * <ul>
 *   <li>인코딩 컨테이너: 구성원이 같은 인코딩 값 안에 있으면 그 단계로 한 번 디코딩하고, 각 구성원을 논리 좌표로 옮겨 논리값에서
 *       겹침별로 다시 묶어 합성한 뒤 한 번 재인코딩한다. 더 깊은 단계 구성원은 같은 방식으로 재귀 처리한다(단계 수는 인코딩 한도로 제한).</li>
 *   <li>같은 단계 합성: 같은 구간·의도는 한 번 변환, 묶음 전체를 덮는 REDACT는 그 안의 MASK·REDACT를 충족, 길이를 보존하는 MASK는
 *       위치별 합집합으로 합친다. 그 밖의 양립 불가 액션만 충돌 대체([REDACTED])다.</li>
 *   <li>디코딩·재인코딩이 불가능한 구간(문법 오류, 서로 다른 컨테이너 종류 혼합, 고정폭 레코드)만 안전 대체 계약을 적용한다.</li>
 * </ul>
 * 인코딩 컨테이너의 결과는 논리 좌표 편집 목록(편집 증거)을 함께 남겨 편집 증거 검증과 독립 감사가 논리값 기준으로 판정하게 한다.
 */
final class EditComposition {
    /** 합성 구성원: 선택, 현재 단계 텍스트 안의 구간 [a,b), 남은 인코딩 단계 */
    private static final class Member {
        final CandidateResolver.Selection s; final int a, b, depth;
        Member(CandidateResolver.Selection s, int a, int b, int depth) { this.s = s; this.a = a; this.b = b; this.depth = depth; }
    }

    /** 합성 결과: 대체 문자열, 인코딩 컨테이너 단계(0이면 같은 단계 대체), 논리 좌표 편집 증거, 신뢰 가능한 불투명 결과 여부 */
    static final class Piece {
        final String replacement; final int depth; final List<EditPlan.Edit> logical; final boolean opaque;
        Piece(String replacement, int depth, List<EditPlan.Edit> logical, boolean opaque) {
            this.replacement = replacement; this.depth = depth; this.logical = logical; this.opaque = opaque;
        }
    }

    private final CoreEngine.ValueTransform transform;
    private final WorkLimit work;
    private final TransformNotes notes;
    private final Set<Candidate> conflicts;

    EditComposition(CoreEngine.ValueTransform transform, WorkLimit work, TransformNotes notes, Set<Candidate> conflicts) {
        this.transform = transform; this.work = work; this.notes = notes; this.conflicts = conflicts;
    }

    /**
     * 원문 묶음 [start,end)를 합성한다.
     *
     * @param value 원문 묶음 문자열
     * @param start 묶음 원문 시작
     * @param selections 묶음 구성원(원문 좌표)
     * @return 합성 결과
     */
    Piece compose(String value, int start, List<CandidateResolver.Selection> selections) {
        List<Member> members = new ArrayList<Member>(selections.size());
        for (CandidateResolver.Selection s : selections) members.add(new Member(s, s.candidate.start - start, s.candidate.end - start, s.candidate.encodingDepth));
        return group(value, members);
    }

    /** 현재 단계 텍스트의 겹치는 구성원 묶음 하나: 공통 인코딩 컨테이너가 있으면 논리 좌표에서 합성하고, 없으면 같은 단계에서 합성한다. */
    private Piece group(String text, List<Member> members) {
        int container = container(members);
        if (container != 0) {
            EncodedSpan span = EncodedSpan.of(text, container, work);
            List<Member> inner = span == null ? null : logicalMembers(span, container, members);
            if (inner != null) {
                List<EditPlan.Edit> edits = level(span.logical(), inner);
                // Base64 payload의 논리값은 문서 하나다: 같은 단계 대체값은 그 문서 구조(JSON 문자열·요청 대상 등)에 맞게 escape하고 구조를 검증한다.
                if (container == EncodedSpan.BASE64) edits = documentEdits(span.logical(), edits);
                if (edits == null) return plain(text, members);
                String after = applied(span.logical(), edits);
                // 짝 없는 대리 문자는 재인코딩하지 않고 그대로 돌려 엔진의 출력 인코딩 실패로 처리한다(변환을 다시 실행하지 않음).
                if (EncodedSpan.malformed(after)) return new Piece(after, 0, null, false);
                String encoded = span.encode(after, work);
                if (encoded != null) {
                    boolean opaque = edits.size() == 1 && edits.get(0).start == 0 && edits.get(0).end == span.logical().length() && edits.get(0).trustedOpaque();
                    return new Piece(encoded, container, Collections.unmodifiableList(edits), opaque);
                }
            }
        }
        return plain(text, members);
    }

    /**
     * 구성원의 공통 인코딩 컨테이너 단계. 0이면 같은 단계 합성이다. JSON 단계가 있으면 가장 바깥(최소) JSON 단계, 단일 단계 혼합 디코딩만 있으면
     * 그 단계, 모두 Base64이면 Base64다. Base64와 다른 단계가 섞이거나 고정폭 레코드가 있으면 하나의 논리값으로 열 수 없으므로 0이다.
     */
    private static int container(List<Member> members) {
        int json = Integer.MAX_VALUE; boolean decoded = false, base64 = false, plain = false;
        for (Member m : members) {
            if (m.s.candidate.recordWidth > 0) return 0;
            if (m.depth > 0) json = Math.min(json, m.depth);
            else if (m.depth == EncodedSpan.DECODED) decoded = true;
            else if (m.depth == EncodedSpan.BASE64) base64 = true;
            else plain = true;
        }
        if (base64) return json == Integer.MAX_VALUE && !decoded && !plain ? EncodedSpan.BASE64 : 0;
        if (json != Integer.MAX_VALUE) return json;
        return decoded ? EncodedSpan.DECODED : 0;
    }

    /** 구성원을 컨테이너 논리 좌표로 옮긴다. 논리 구간을 정할 수 없는 구성원이 있으면 null(안전 대체). */
    private static List<Member> logicalMembers(EncodedSpan span, int container, List<Member> members) {
        List<Member> out = new ArrayList<Member>(members.size());
        int length = span.logical().length();
        for (Member m : members) {
            int a, b, depth;
            if (container == EncodedSpan.BASE64) { a = m.s.candidate.innerStart; b = m.s.candidate.innerEnd; depth = m.s.candidate.innerDepth; }
            else { a = span.logicalStart(m.a); b = span.logicalEnd(m.b); depth = EncodedSpan.relative(m.depth, container); }
            if (a < 0 || b <= a || b > length) return null;
            out.add(new Member(m.s, a, b, depth));
        }
        return out;
    }

    /** 한 단계 텍스트에서 구성원을 겹침별 묶음으로 나눠 각각 합성한 편집 목록(오름차순, 겹치지 않음) */
    private List<EditPlan.Edit> level(String text, List<Member> members) {
        List<Member> sorted = new ArrayList<Member>(members);
        work.spend(sorted.size() + 1L);
        sorted.sort(Comparator.comparingInt((Member m) -> m.a).thenComparingInt(m -> -m.b));
        List<EditPlan.Edit> edits = new ArrayList<EditPlan.Edit>();
        List<Member> current = new ArrayList<Member>();
        int gs = -1, ge = -1;
        for (Member m : sorted) {
            work.spend(1);
            if (!current.isEmpty() && m.a >= ge) { edits.add(edit(text, gs, ge, current)); current = new ArrayList<Member>(); }
            if (current.isEmpty()) { gs = m.a; ge = m.b; } else ge = Math.max(ge, m.b);
            current.add(m);
        }
        if (!current.isEmpty()) edits.add(edit(text, gs, ge, current));
        return edits;
    }

    /** 묶음 [gs,ge) 하나를 합성해 편집 증거(출처 유형·하위 논리 편집 포함)로 만든다. */
    private EditPlan.Edit edit(String text, int gs, int ge, List<Member> members) {
        List<Member> local = new ArrayList<Member>(members.size());
        Set<PrivacyType> types = new HashSet<PrivacyType>();
        for (Member m : members) { local.add(new Member(m.s, m.a - gs, m.b - gs, m.depth)); types.add(m.s.candidate.type); }
        Piece p = group(text.substring(gs, ge), local);
        return new EditPlan.Edit(gs, ge, p.replacement, p.depth, p.opaque).from(types).logical(p.logical);
    }

    /** payload 논리 문서의 같은 단계 대체값을 문서 구조 escape로 바꾸고 편집 후 구조(값 수·키)를 검증한다. 구조를 지킬 수 없으면 null. */
    private List<EditPlan.Edit> documentEdits(String logical, List<EditPlan.Edit> edits) {
        try {
            StructuredEdits structure = new StructuredEdits(new SourceText(logical, logical.length() + 1, work, io.javaprivacykit.protection.InputFormat.AUTO), work);
            List<EditPlan.Edit> out = new ArrayList<EditPlan.Edit>(edits.size());
            for (EditPlan.Edit e : edits) out.add(e.depth() != 0 ? e : e.replaced(structure.escape(e.start, e.end, e.replacement(), false, work)));
            structure.validate(applied(logical, out), work);
            return out;
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }

    /** 논리 편집 목록을 텍스트에 적용한 결과 */
    private String applied(String text, List<EditPlan.Edit> edits) {
        StringBuilder out = new StringBuilder(text.length() + 16);
        int pos = 0;
        for (EditPlan.Edit e : edits) { work.spend(e.end - pos + (long) e.replacement().length()); out.append(text, pos, e.start).append(e.replacement()); pos = e.end; }
        out.append(text, pos, text.length());
        return out.toString();
    }

    /** 같은 단계 합성(S07): 단일·동일 의도·묶음 전체 REDACT·MASK 합집합, 그 밖은 충돌 대체 */
    private Piece plain(String text, List<Member> members) {
        Member first = members.get(0);
        boolean allPlain = true, identical = true;
        for (Member m : members) {
            allPlain &= m.depth == 0;
            if (m.a != first.a || m.b != first.b || m.depth != first.depth || !m.s.candidate.type.equals(first.s.candidate.type)
                    || m.s.action != first.s.action || !Objects.equals(m.s.format, first.s.format)) identical = false;
        }
        if (identical && first.a == 0 && first.b == text.length()) {
            String out = transform(first, text);
            if (out != null) return new Piece(out, 0, null, opaque(first));
        }
        // 묶음 전체를 덮는 REDACT와 그 안의 MASK·REDACT 의무는 충돌이 아니라 정상 적용이다(전체 제거가 모든 숨김 의무를 충족).
        Member cover = covering(members, text.length());
        if (cover != null) return new Piece(transform(cover, text), 0, null, false);
        String merged = allPlain ? mergeMasks(text, members) : null;
        if (merged != null) return new Piece(merged, 0, null, false);
        for (Member m : members) conflicts.add(m.s.candidate);
        return new Piece(MaskPlan.REDACTED, 0, null, false);
    }

    /** 해시·HMAC·암호화 결과는 보호기 자신의 불투명 토큰일 때만 신뢰한다(사용자 변환 제외). */
    private boolean opaque(Member m) {
        return transform instanceof ValueProtection && (m.s.action == ProtectionAction.HASH || m.s.action == ProtectionAction.HMAC || m.s.action == ProtectionAction.ENCRYPT);
    }

    /**
     * 묶음 [0,length) 전체를 덮는 같은 단계 REDACT 선택(고정폭 없음)이 있고 나머지가 모두 MASK 또는 REDACT이면 그 선택을 반환한다.
     * 해시·암호화·치환·사용자 보호처럼 출력 계약이 다른 액션이 섞이면 null(충돌 대체 계약 적용).
     */
    private static Member covering(List<Member> members, int length) {
        Member cover = null;
        for (Member m : members) {
            if (m.s.action != ProtectionAction.MASK && m.s.action != ProtectionAction.REDACT) return null;
            if (m.s.candidate.recordWidth > 0) return null;
            if (m.s.action == ProtectionAction.REDACT && m.depth == 0 && m.a == 0 && m.b == length && cover == null) cover = m;
        }
        return cover;
    }

    /** 길이를 보존하는 MASK 결과의 위치별 합집합. 길이 변경·가림 문자 아닌 변경·위치 충돌이 있으면 null. */
    private String mergeMasks(String text, List<Member> members) {
        char[] merged = text.toCharArray();
        for (Member m : members) {
            work.spend(1);
            if (m.s.action != ProtectionAction.MASK || m.s.candidate.recordWidth > 0) return null;
            String before = text.substring(m.a, m.b), after = transform(m, before);
            if (after == null || after.length() != before.length()) return null;
            for (int j = 0; j < before.length(); j++) {
                work.spend(1);
                if (after.charAt(j) == before.charAt(j)) continue;
                if (!ProtectionMarks.mask(after.charAt(j))) return null;
                int pos = m.a + j;
                if (merged[pos] != before.charAt(j) && merged[pos] != after.charAt(j)) return null;
                merged[pos] = after.charAt(j);
            }
        }
        return new String(merged);
    }

    /** 구성원 하나의 변환. 남은 인코딩 단계가 있으면(같은 단계 합성의 예외 경로) 디코딩·변환·재인코딩하고, 열 수 없으면 null. */
    private String transform(Member m, String value) {
        CandidateResolver.Selection s = m.s;
        notes.current(s.candidate);
        if (m.depth == 0) return transform.apply(s.candidate.type, s.action, s.format, value, work, notes);
        EncodedSpan span = EncodedSpan.of(value, m.depth, work);
        if (span == null) return null;
        String logical = span.logical();
        int a = 0, b = logical.length();
        if (m.depth == EncodedSpan.BASE64) { a = s.candidate.innerStart; b = s.candidate.innerEnd; if (a < 0 || b > logical.length() || b <= a) return null; }
        // Base64 후보의 내부 단계는 같은 방식으로 한 번 더 디코딩·변환·재인코딩한다(단계 수는 후보 생성 한도로 제한).
        String inner = m.depth == EncodedSpan.BASE64 && s.candidate.innerDepth != 0 ? transform(new Member(s, 0, b - a, s.candidate.innerDepth), logical.substring(a, b))
                : transform.apply(s.candidate.type, s.action, s.format, logical.substring(a, b), work, notes);
        if (inner == null) return null;
        String after = logical.substring(0, a) + inner + logical.substring(b);
        if (EncodedSpan.malformed(after)) return after;
        return span.encode(after, work);
    }
}
