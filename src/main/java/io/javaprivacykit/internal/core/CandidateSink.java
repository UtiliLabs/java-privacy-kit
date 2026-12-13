package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** 모든 탐지기에 공통 좌표 검증 및 후보 상한을 적용한다. */
public final class CandidateSink {
    private final SourceText source;
    private final WorkLimit limit;
    private final int max;
    private final List<Candidate> values = new ArrayList<Candidate>();
    /** 후보 없이 알리는 구조 불완전 코드(예: 바이트 위치가 문자 중간인 강제 규칙, M65). 결과를 부분 완료로 만든다. */
    private final Set<String> incomplete = new LinkedHashSet<String>();
    public CandidateSink(SourceText source, WorkLimit limit, int max) {
        if (max < 1) throw new IllegalArgumentException("max candidates");
        this.source=source; this.limit=limit; this.max=max;
    }
    public void add(Candidate candidate) {
        limit.spend(1);
        if (values.size() >= max) throw new WorkLimit.Exhausted();
        if (!source.boundary(candidate.start) || !source.boundary(candidate.end)) throw new IllegalArgumentException("INVALID_CANDIDATE_COORDINATES");
        values.add(candidate);
    }
    /** 탐지기가 위치를 확정하지 못해 적용하지 않은 구간이 있음을 기록한다(원문은 바꾸지 않고 부분 완료로 알림). */
    void incomplete(String code) { limit.spend(1); incomplete.add(code); }
    /** 기록된 구조 불완전 코드(기록 순서) */
    Set<String> incompleteCodes() { return Collections.unmodifiableSet(new LinkedHashSet<String>(incomplete)); }
    int remainingCapacity(){return Math.max(1,max-values.size());}
    public List<Candidate> snapshot() { return Collections.unmodifiableList(new ArrayList<Candidate>(values)); }
}
