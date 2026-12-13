package io.javaprivacykit.internal.text;

/** 요청별 작업량 및 후보 개수 상한. 초과 시 정상 완료를 허용하지 않는다. */
public final class WorkLimit {
    public static final class Exhausted extends RuntimeException {
        private static final long serialVersionUID = 1L;
        public Exhausted() { super("ENGINE_WORK_LIMIT"); }
    }
    private long remaining; private boolean exhausted;
    public WorkLimit(long limit) { if (limit < 1) throw new IllegalArgumentException("limit"); remaining = limit; }
    public void spend(long amount) { if (amount < 0 || amount > remaining) { exhausted=true; throw new Exhausted(); } remaining -= amount; }
    /** 구문 모델의 작업량 차감. 초과 시 즉시 요청을 중단한다. */
    public boolean charge(long amount) { spend(amount); return true; }
    public void cutAt(int position, String reason) { throw new IllegalArgumentException(reason); }
    public boolean exceeded() { return exhausted; }
    public long remaining() { return remaining; }
}
