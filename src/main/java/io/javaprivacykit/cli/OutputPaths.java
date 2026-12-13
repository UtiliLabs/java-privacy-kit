package io.javaprivacykit.cli;

import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import io.javaprivacykit.internal.store.Home;
import io.javaprivacykit.internal.store.SafeFileOutput;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/** 사용자 출력 대상 검증과 원자적 공개를 공유한다(CLI-06, ADV-12A, FILE-01). */
final class OutputPaths {
    private final Path destination;
    private final Path home;
    private final Path[] inputs;
    private final boolean overwrite;

    private OutputPaths(Invocation inv, Path destination, boolean overwrite, Path... additionalInputs) {
        this.destination = destination.toAbsolutePath().normalize();
        this.overwrite = overwrite;
        // 조회 명령의 기본 출처를 바꾸거나 운영 홈을 초기화하지 않는다.
        Home configured = Home.resolve(inv.option("home"));
        home = configured == null ? null : configured.root();
        List<Path> files = new ArrayList<Path>();
        for (Path path : additionalInputs) {
            if (path != null) {
                files.add(path.toAbsolutePath().normalize());
            }
        }
        files.addAll(inputs(inv));
        inputs = files.toArray(new Path[0]);
    }

    /**
     * 이 호출이 읽는 파일 옵션 전체(입력·설정·기준선·키·HMAC 키·비밀번호·복구 코드·패턴·대상 목록 등). 옵션 이름 목록에 의존하지
     * 않고 의미 규칙(file, config, baseline, 이름이 -file로 끝나는 옵션)으로 모은다. 출력 옵션(output, write-baseline,
     * recovery-output)은 포함하지 않는다(C03).
     */
    static List<Path> inputs(Invocation inv) {
        List<Path> files = new ArrayList<Path>();
        for (java.util.Map.Entry<String, String> option : inv.options.entrySet()) {
            String name = option.getKey();
            if (option.getValue() != null && (name.equals("file") || name.equals("config") || name.equals("baseline")
                    || name.endsWith("-file"))) {
                try {
                    files.add(Paths.get(option.getValue()).toAbsolutePath().normalize());
                } catch (RuntimeException e) {
                    // 잘못된 경로는 각 명령의 입력 검증이 보고한다
                }
            }
        }
        for (String name : new String[] {"config", "overlay-file", "candidate-file"}) {
            if (inv.option(name) != null) { files.addAll(configuredKeys(Paths.get(inv.option(name)))); }
        }
        files.addAll(io.javaprivacykit.internal.store.ReadPaths.of(inv.apiSnapshot));
        return files;
    }

    /** 독립 YAML이 참조하는 키 파일(HMAC·암호화·복호화). 상대 경로는 YAML이 있는 디렉터리 기준이다. */
    private static List<Path> configuredKeys(Path yaml) {
        List<Path> keys = new ArrayList<Path>();
        try {
            Object tree = io.javaprivacykit.config.JpkConfig.defaults().withFiles(yaml).value("keys");
            Path base = yaml.toAbsolutePath().normalize().getParent();
            List<Object> entries = new ArrayList<Object>();
            if (tree instanceof java.util.Map) {
                java.util.Map<?, ?> map = (java.util.Map<?, ?>) tree;
                entries.add(map.get("hmac"));
                entries.add(map.get("encryption"));
                if (map.get("decryption") instanceof List) {
                    entries.addAll((List<?>) map.get("decryption"));
                }
            }
            for (Object entry : entries) {
                if (entry instanceof java.util.Map && ((java.util.Map<?, ?>) entry).get("file") instanceof String) {
                    Path file = Paths.get((String) ((java.util.Map<?, ?>) entry).get("file"));
                    keys.add((file.isAbsolute() || base == null ? file : base.resolve(file)).toAbsolutePath().normalize());
                }
            }
        } catch (RuntimeException e) {
            // 읽을 수 없는 설정은 해당 명령의 설정 검증이 보고한다
        }
        return keys;
    }

    /** 배치·API 출력에 넘길 보호 경로: 파일 입력 옵션 전체와 운영 홈(관리 설정·키·LKG·감사, C04) */
    static Path[] protectedFor(Invocation inv) {
        List<Path> paths = inputs(inv);
        Home configured = Home.resolve(inv.option("home"));
        if (configured != null) {
            paths.add(configured.root().toAbsolutePath().normalize());
        }
        return paths.toArray(new Path[0]);
    }

    /** 배치 출력 루트 사전 검증: 운영 홈·입력 파일·실행 JAR와 겹치면 아무것도 쓰기 전에 거부한다. */
    static void checkTree(Invocation inv, Path output) {
        try {
            SafeFileOutput.checkProtected(output.toAbsolutePath().normalize(), null, protectedFor(inv));
        } catch (IOException | PrivacyKitException e) {
            throw new CliException(ErrorCode.INVALID_ARGUMENT, ExitCode.USAGE, "err.unsafeOutput");
        }
    }

    static void check(Invocation inv, Path path, boolean overwrite) {
        new OutputPaths(inv, path, overwrite).verify();
    }

    /**
     * dry-run 출력 사전 검증(M22): 경로 계약에 더해 실제 쓰기가 임시 파일을 만들 디렉터리의 쓰기 권한까지 확인한다.
     * 권한이 없으면 실제 실행과 같은 IO_FAILED(종료 코드 3)로 실패하며 아무것도 쓰지 않는다.
     */
    static void checkDryRun(Invocation inv, Path path, boolean overwrite) {
        OutputPaths target = new OutputPaths(inv, path, overwrite);
        target.verify();
        try {
            SafeFileOutput.checkWritable(target.destination, false);
        } catch (IOException e) {
            throw new CliException(ErrorCode.IO_FAILED, ExitCode.PROCESSING, "err.writeFailed");
        }
    }

    static void write(Invocation inv, Path path, byte[] bytes, boolean overwrite, Path... additionalInputs) {
        OutputPaths target = new OutputPaths(inv, path, overwrite, additionalInputs);
        target.verify();
        try (SafeFileOutput staged = new SafeFileOutput(null, null, target.destination, overwrite, false,
                target.home, target.inputs)) {
            try (OutputStream output = staged.stream()) {
                output.write(bytes);
            }
            staged.publish();
        } catch (IOException | PrivacyKitException e) {
            throw new CliException(ErrorCode.IO_FAILED, ExitCode.PROCESSING, "err.writeFailed");
        }
    }

    private void verify() {
        try {
            SafeFileOutput.check(null, null, destination);
            try {
                SafeFileOutput.checkProtected(destination, home, inputs);
            } catch (PrivacyKitException e) {
                // 입력·키·설정·관리 저장소·실행 JAR와 겹치는 출력: 명확한 경로 오류(종료 코드 2), 아무것도 쓰지 않는다.
                throw new CliException(ErrorCode.INVALID_ARGUMENT, ExitCode.USAGE, "err.unsafeOutput");
            }
            if (!overwrite && Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
                throw CliException.usage("err.outputExists", JpkCli.safe(destination.getFileName().toString()));
            }
            if (destination.getParent() == null || !Files.isDirectory(destination.getParent(), LinkOption.NOFOLLOW_LINKS)) {
                throw new CliException(ErrorCode.IO_FAILED, ExitCode.PROCESSING, "err.writeFailed");
            }
        } catch (IOException e) {
            throw new CliException(ErrorCode.IO_FAILED, ExitCode.PROCESSING, "err.writeFailed");
        }
    }
}
