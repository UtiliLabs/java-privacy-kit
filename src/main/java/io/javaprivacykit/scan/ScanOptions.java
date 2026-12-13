package io.javaprivacykit.scan;

import java.nio.charset.Charset;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;

/** 파일 검사에서 사용할 문자셋, 재귀 범위, 경로 선택 조건을 담는 불변 옵션. */
public final class ScanOptions {

    private final Charset charset;
    private final boolean recursive;
    private final String include;
    private final String exclude;
    private final byte[] baselineKey;
    /** 증분 검사·재개 기록 파일(M16, null이면 사용하지 않음) */
    private final java.nio.file.Path checkpoint;

    private ScanOptions(Charset charset, boolean recursive, String include, String exclude, byte[] baselineKey) {
        this(charset, recursive, include, exclude, baselineKey, null);
    }

    private ScanOptions(Charset charset, boolean recursive, String include, String exclude, byte[] baselineKey,
                        java.nio.file.Path checkpoint) {
        this.checkpoint = checkpoint;
        this.charset = charset;
        this.recursive = recursive;
        this.include = include;
        this.exclude = exclude;
        this.baselineKey = baselineKey;
    }

    /**
     * BOM을 인식하는 UTF-8 기본 검사. 하위 디렉터리는 방문하지 않는다.
     *
     * @return BOM을 인식하는 UTF-8 기본 검사. 하위 디렉터리는 방문하지 않는다.
     */
    public static ScanOptions defaults() {
        return new ScanOptions(null, false, null, null, null);
    }

    /**
     * 지정한 문자셋을 우선 적용하는 새 옵션을 돌려준다.
     *
     * @return 지정한 문자셋을 우선 적용하는 새 옵션
     * @param charset 문자셋
     */
    public ScanOptions charset(Charset charset) {
        return new ScanOptions(charset, recursive, include, exclude, baselineKey, checkpoint);
    }

    /**
     * 제한된 깊이까지 하위 디렉터리를 방문하는 새 옵션을 돌려준다.
     *
     * @return 제한된 깊이까지 하위 디렉터리를 방문하는 새 옵션
     * @param recursive 하위 디렉터리 포함 여부
     */
    public ScanOptions recursive(boolean recursive) {
        return new ScanOptions(charset, recursive, include, exclude, baselineKey, checkpoint);
    }

    /**
     * 상대 경로와 전체 일치하는 안전 정규식을 적용한다. 디렉터리 구분자는 슬래시를 사용한다.
     *
     * @return 선택·제외 정규식을 지정한 새 옵션
     * @param include 선택 정규식
     * @param exclude 제외 정규식
     */
    public ScanOptions pathPatterns(String include, String exclude) {
        return new ScanOptions(charset, recursive, include, exclude, baselineKey, checkpoint);
    }

    /**
     * 기준선에 사용할 32바이트 HMAC 키를 사본으로 보관한다.
     *
     * @return 기준선 지문 생성을 활성화한 새 옵션
     * @param key 키
     */
    public ScanOptions baselineKey(byte[] key) {
        if (key == null || key.length != 32) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "baseline requires a 32-byte key");
        }
        return new ScanOptions(charset, recursive, include, exclude, key.clone(), checkpoint);
    }

    byte[] baselineKey() {
        return baselineKey == null ? null : baselineKey.clone();
    }

    /**
     * 명시 문자셋. 없으면 null.
     *
     * @return 명시 문자셋. 없으면 null
     */
    public Charset charset() {
        return charset;
    }

    /**
     * 하위 디렉터리 검사 여부를 알려 준다.
     *
     * @return 하위 디렉터리 검사 여부
     */
    public boolean recursive() {
        return recursive;
    }

    /**
     * 선택 정규식. 없으면 null.
     *
     * @return 선택 정규식. 없으면 null
     */
    public String include() {
        return include;
    }

    /**
     * 제외 정규식. 없으면 null.
     *
     * @return 제외 정규식. 없으면 null
     */
    public String exclude() {
        return exclude;
    }

    /**
     * 증분 검사·취소 후 재개 기록 파일을 지정한다(FILE-04/102). 기록에는 경로 원문 대신 경로의 SHA-256, 크기, 내용 SHA-256과
     * 제품·카탈로그 버전, 정책 revision, 검사 옵션 지문만 저장한다. 다음 검사에서 이 값이 모두 같고 이전에 발견 없이 완료한 파일만
     * 다시 탐지하지 않는다. 발견이 있었거나 불완전했던 파일, 내용·정책·옵션이 바뀐 파일은 항상 다시 검사한다. 검사 중 주기적으로
     * 원자적으로 저장하므로 취소된 검사를 같은 기록으로 다시 실행하면 완료한 파일을 건너뛰고 이어서 검사한다.
     *
     * @param file 기록 파일(없으면 새로 만든다)
     * @return 새 옵션
     */
    public ScanOptions checkpoint(java.nio.file.Path file) {
        if (file == null) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "checkpoint file is required");
        }
        return new ScanOptions(charset, recursive, include, exclude, baselineKey, file.toAbsolutePath().normalize());
    }

    /**
     * 증분·재개 기록 파일, 없으면 null을 돌려준다.
     *
     * @return 증분·재개 기록 파일, 없으면 null
     */
    public java.nio.file.Path checkpoint() {
        return checkpoint;
    }
}
