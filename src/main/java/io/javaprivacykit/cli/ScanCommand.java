package io.javaprivacykit.cli;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.internal.json.Json;
import io.javaprivacykit.internal.store.Home;
import io.javaprivacykit.metadata.Version;
import io.javaprivacykit.scan.FileScanner;
import io.javaprivacykit.scan.ScanOptions;
import io.javaprivacykit.scan.ScanResult;

import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 운영 설정의 공통 탐지 엔진을 사용하는 파일·배포물 검사 명령. */
final class ScanCommand {

    static final OptionSpec RECURSIVE = new OptionSpec("recursive", 'r', false, "opt.recursive");
    static final OptionSpec INCLUDE = new OptionSpec("include", (char) 0, true, "opt.scanInclude");
    static final OptionSpec EXCLUDE = new OptionSpec("exclude", (char) 0, true, "opt.scanExclude");
    private static final OptionSpec BASELINE = new OptionSpec("baseline", (char) 0, true, "opt.baseline");
    private static final OptionSpec BASELINE_KEY = new OptionSpec("baseline-key-file", (char) 0, true, "opt.baselineKey");
    private static final OptionSpec WRITE_BASELINE = new OptionSpec("write-baseline", (char) 0, true, "opt.writeBaseline");
    private static final OptionSpec REPORT_FORMAT = new OptionSpec("report-format", (char) 0, true, "opt.reportFormat");
    /** 증분 검사·취소 후 재개 기록 파일(M16) */
    private static final OptionSpec CHECKPOINT = new OptionSpec("checkpoint", (char) 0, true, "opt.checkpoint");

    private ScanCommand() {
    }

    static void register(CommandRegistry registry) {
        registry.register(new CommandSpec("scan", Collections.<String>emptyList(), Access.OPEN,
                Arrays.asList(new OptionSpec("file",'f',true,"opt.scanFile"),
                        new OptionSpec("output",'o',true,"opt.scanOutput"),
                        new OptionSpec("charset",(char)0,true,"opt.scanCharset"), RECURSIVE, INCLUDE, EXCLUDE,
                        BASELINE, BASELINE_KEY, WRITE_BASELINE, REPORT_FORMAT, CHECKPOINT),
                "cmd.scan.summary", "cmd.scan.usage", ScanCommand::run, true));
    }

    private static ExitCode run(Invocation inv) {
        // 검사 시작부터 결과 집계까지의 실제 경과 시간이다.
        long start=System.nanoTime();
        String source = inv.option("file");
        if (source == null && inv.args.size() == 1) {
            source = inv.args.get(0);
        } else if (source == null || !inv.args.isEmpty()) {
            throw CliException.usage("err.scanSource");
        }
        ScanOptions options = ScanOptions.defaults().recursive(inv.options.containsKey("recursive"))
                .pathPatterns(pattern(inv.option("include")), pattern(inv.option("exclude")));
        if (inv.option("charset") != null) {
            options = options.charset(DataCommands.charset(inv));
        }
        if (inv.option("checkpoint") != null) {
            options = options.checkpoint(Paths.get(inv.option("checkpoint")));
        }
        String keyPath = inv.option("baseline-key-file");
        if (keyPath != null) {
            byte[] key = Home.readKey(Paths.get(keyPath));
            try {
                options = options.baselineKey(key);
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        } else if (inv.option("baseline") != null || inv.option("write-baseline") != null) {
            throw CliException.usage("err.baselineKey");
        }
        String reportFormat = inv.option("report-format");
        if (reportFormat != null && (inv.option("output") == null
                || !Arrays.asList("json", "text", "csv", "html").contains(reportFormat))) {
            throw CliException.usage("err.reportFormat");
        }
        try (PrivacyKit kit = DataCommands.kit(inv, inv.snapshot().config.policy())) {
            ScanResult result = FileScanner.scan(kit, Paths.get(source), options);
            inv.completeness = result.completeness();
            List<String> fingerprints = new ArrayList<String>();
            for (ScanResult.Entry entry : result.entries()) {
                fingerprints.addAll(entry.fingerprints());
            }
            // 기준선은 유효 탐지 설정 지문이 같을 때만 비교한다(같은 규칙 ID·revision에서 내용이 바뀐 설정 구분, M16).
            String settings = io.javaprivacykit.internal.store.KitFingerprints.of(kit);
            int found = inv.option("baseline") == null ? result.count()
                    : newFindings(inv.option("baseline"), result.policyRevision(), settings, fingerprints);
            if (inv.option("write-baseline") != null) {
                if (result.completeness() != io.javaprivacykit.detection.Completeness.COMPLETE) {
                    throw new CliException(io.javaprivacykit.exception.ErrorCode.PROCESSING_FAILED, ExitCode.PROCESSING,
                            "err.baselineIncomplete");
                }
                Map<String, Object> baseline = baseline(result.policyRevision(), settings, fingerprints);
                OutputPaths.write(inv, Paths.get(inv.option("write-baseline")),
                        (Json.write(baseline) + "\n").getBytes(StandardCharsets.UTF_8), false, Paths.get(source));
            }
            ExitCode exit = DataCommands.partial(result.completeness())
                    .combine(found == 0 ? ExitCode.OK : ExitCode.FINDINGS);
            Map<String, Object> report = new LinkedHashMap<String, Object>();
            report.put("completeness", result.completeness());
            report.put("scanned", result.scanned());
            report.put("count", result.count());
            report.put("newCount", found);
            report.put("revision", result.policyRevision());
            List<Object> entries = new ArrayList<Object>();
            for (ScanResult.Entry entry : result.entries()) {
                Map<String, Object> item = new LinkedHashMap<String, Object>();
                item.put("path", entry.path());
                item.put("completeness", entry.completeness());
                item.put("reason", entry.reason());
                item.put("findings", DataCommands.findings(entry.findings(), false));
                if (!entry.fingerprints().isEmpty()) {
                    item.put("fingerprints", entry.fingerprints());
                }
                entries.add(item);
            }
            report.put("entries", entries);
            long elapsed=System.nanoTime()-start;
            report.put("elapsedMillis",DataCommands.millis(elapsed));
            if (inv.option("output") != null) {
                OutputPaths.write(inv, Paths.get(inv.option("output")), render(report, result, reportFormat)
                        .getBytes(StandardCharsets.UTF_8), false, Paths.get(source));
                report.remove("entries");
                report.put("written", true);
                report.put("reportPath",JpkCli.displayPath(inv.option("output")));
                report.put("reportCharset","UTF-8");
            }
            if (inv.json) {
                Commands.ok(inv, "scan", report, exit);
            } else {
                inv.out.println(DataCommands.elapsed(inv.msg,elapsed));
                if(report.containsKey("reportPath")) inv.out.println(inv.msg.get("scan.reportPath",report.get("reportPath")));
                inv.out.println(inv.msg.get("scan.summary", result.scanned(), result.count(), result.completeness()));
                if (inv.option("output") == null) {
                    for (ScanResult.Entry entry : result.entries()) {
                        inv.out.println(entry.path() + " " + entry.completeness() + " " + entry.findings().size());
                    }
                }
            }
            return exit;
        }
    }

    private static Map<String, Object> baseline(long revision, String settings, List<String> fingerprints) {
        Map<String, Object> data = new LinkedHashMap<String, Object>();
        data.put("format", "jpk.baseline/1");
        data.put("product", Version.current().product());
        data.put("catalog", Version.current().catalog());
        data.put("revision", revision);
        // 유효 탐지 설정 요약(SHA-256 16진수, 원문 설정 없음): 규칙 내용·정책이 바뀌면 기준선 비교를 거부한다(M16).
        data.put("settings", settings);
        data.put("fingerprints", fingerprints);
        return data;
    }

    private static int newFindings(String path, long revision, String settings, List<String> current) {
        try {
            String text = new String(Home.readSecret(Paths.get(path), 1024 * 1024), StandardCharsets.UTF_8);
            Object value = Json.parse(text);
            if (!(value instanceof Map)) {
                throw new IllegalArgumentException();
            }
            Map<?, ?> old = (Map<?, ?>) value;
            Map<String, Object> expected = baseline(revision, settings, Collections.<String>emptyList());
            for (String field : Arrays.asList("format", "product", "catalog", "revision", "settings")) {
                if (!expected.get(field).equals(old.get(field))) {
                    throw new IllegalArgumentException();
                }
            }
            List<?> ids = (List<?>) old.get("fingerprints");
            if (ids == null || ids.size() > 10_000) {
                throw new IllegalArgumentException();
            }
            Map<Object, Integer> remaining = new LinkedHashMap<Object, Integer>();
            for (Object id : ids) {
                if (!(id instanceof String) || !((String) id).matches("PSN:baseline:[A-Za-z0-9_-]{22}")) {
                    throw new IllegalArgumentException();
                }
                remaining.put(id, remaining.getOrDefault(id, 0) + 1);
            }
            // 같은 파일의 위치 이동은 무시하되 동일 값의 추가 발생 횟수는 신규로 센다.
            int fresh = 0;
            for (String id : current) {
                int n = remaining.getOrDefault(id, 0);
                if (n == 0) {
                    fresh++;
                } else {
                    remaining.put(id, n - 1);
                }
            }
            return fresh;
        } catch (IllegalArgumentException | ClassCastException e) {
            throw CliException.usage("err.baselineMismatch");
        }
    }

    private static String render(Map<String, Object> report, ScanResult result, String format) {
        if (format == null || "json".equals(format)) {
            return Json.write(report) + "\n";
        }
        boolean html = "html".equals(format);
        boolean csv = "csv".equals(format);
        StringBuilder out = new StringBuilder();
        if (html) {
            out.append("<!doctype html><html><head><meta charset=\"utf-8\"><title>JPK report</title></head>")
                    .append("<body><table><thead><tr><th>path</th><th>state</th><th>count</th></tr></thead><tbody>");
        } else if (csv) {
            out.append("path,state,count\r\n");
        }
        for (ScanResult.Entry entry : result.entries()) {
            String path = entry.path();
            if (html) {
                out.append("<tr><td>").append(path.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
                        .append("</td><td>").append(entry.completeness()).append("</td><td>")
                        .append(entry.findings().size()).append("</td></tr>");
            } else if (csv) {
                String leading = path.trim();
                if (!leading.isEmpty() && "=+-@".indexOf(leading.charAt(0)) >= 0) {
                    path = "'" + path; // 스프레드시트에서 경로가 수식이 되지 않게 한다.
                }
                out.append('"').append(path.replace("\"", "\"\"")).append("\",").append(entry.completeness())
                        .append(',').append(entry.findings().size()).append("\r\n");
            } else {
                out.append(path).append(' ').append(entry.completeness()).append(' ')
                        .append(entry.findings().size()).append('\n');
            }
        }
        return html ? out.append("</tbody></table></body></html>\n").toString() : out.toString();
    }

    /** 기본 glob의 *, **, ?를 안전 엔진 문법으로 바꾼다. regex: 접두어는 공통 정규식을 직접 사용한다. */
    static String pattern(String value) {
        if (value == null || value.startsWith("regex:")) {
            return value == null ? null : value.substring(6);
        }
        if (value.length() > 1024 || value.isEmpty()) {
            throw CliException.usage("err.scanFilter");
        }
        StringBuilder result = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '*') {
                if (i + 1 < value.length() && value.charAt(i + 1) == '*') {
                    i++;
                    if (i + 1 < value.length() && value.charAt(i + 1) == '/') {
                        result.append("(?:.*/)?");
                        i++;
                    } else {
                        result.append(".*");
                    }
                } else {
                    result.append("[^/]*");
                }
            } else if (c == '?') {
                result.append("[^/]");
            } else {
                if (".+()[]{}^$|\\/".indexOf(c) >= 0) {
                    if (c != '/') {
                        result.append('\\');
                    }
                }
                result.append(c);
            }
        }
        return result.toString();
    }
}
