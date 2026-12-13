package io.javaprivacykit.cli;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 관리·카탈로그 목록 조회의 공통 정렬·페이지/건수 제한(CLI-01, CLI-103, FQA-34/35). 각 목록 명령은 필터를 먼저 적용한 뒤
 * 이 공통 규칙으로 정렬·잘라 낸다. 정렬은 안정 정렬이라 같은 정렬 값은 원래(카탈로그·설정) 순서를 유지한다.
 * JSON 결과에는 필터 후 전체 건수(total)와 반환 건수(count), 사용한 page·limit를 함께 넣어 자동화가 다음 페이지를 판단할 수 있다.
 */
final class ListQuery {
    private ListQuery() {
    }

    /** --sort 필드 또는 -필드(내림차순) */
    static final OptionSpec SORT = new OptionSpec("sort", (char) 0, true, "opt.sort");
    /** --limit 반환 최대 건수(1~10000) */
    static final OptionSpec LIMIT = new OptionSpec("limit", (char) 0, true, "opt.limit");
    /** --page 1부터 시작하는 페이지 번호(크기는 --limit, 생략 시 50) */
    static final OptionSpec PAGE = new OptionSpec("page", (char) 0, true, "opt.page");
    /** 기본 페이지 크기(--page만 지정한 경우) */
    static final int DEFAULT_PAGE_SIZE = 50;
    static final int MAX_LIMIT = 10_000;

    /** 정렬·잘라 낸 결과 */
    static final class Result {
        final List<Map<String, Object>> items;
        final int total;
        final Integer page;
        final Integer limit;

        Result(List<Map<String, Object>> items, int total, Integer page, Integer limit) {
            this.items = items;
            this.total = total;
            this.page = page;
            this.limit = limit;
        }

        /** JSON 결과에 total·count·page·limit를 기록한다(count는 반환 건수로 기존 의미와 같다). */
        void describe(Map<String, Object> data) {
            data.put("total", total);
            data.put("count", items.size());
            if (page != null) {
                data.put("page", page);
            }
            if (limit != null) {
                data.put("limit", limit);
            }
        }

        /** 텍스트 출력에서 일부만 보일 때 표준 오류로 "전체 중 표시" 안내를 쓴다. */
        void note(Invocation inv) {
            if (!inv.quiet && items.size() < total) {
                inv.err.println(inv.msg.get("list.page", items.size(), total, page == null ? 1 : page));
            }
        }
    }

    /**
     * 정렬·페이지·제한을 적용한다.
     *
     * @param inv      호출(옵션 sort/limit/page)
     * @param items    필터를 적용한 항목(JSON 필드 맵, 원래 순서)
     * @param sortable 정렬 가능한 필드 이름
     * @return 결과
     */
    static Result apply(Invocation inv, List<Map<String, Object>> items, List<String> sortable) {
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>(items);
        String sort = inv.option("sort");
        if (sort != null) {
            String field = sort.trim();
            boolean desc = field.startsWith("-");
            if (desc) {
                field = field.substring(1);
            }
            if (!sortable.contains(field)) {
                throw CliException.usage("err.badSort", JpkCli.safe(field), Commands.join(sortable));
            }
            final String key = field;
            Comparator<Map<String, Object>> order = (a, b) -> compare(a.get(key), b.get(key));
            // 안정 정렬: 같은 값은 원래 순서 유지(내림차순도 같은 값끼리는 원래 순서)
            Collections.sort(rows, desc ? (a, b) -> order.compare(b, a) : order);
        }
        Integer limit = inv.option("limit") == null ? null : number(inv, "limit", 1, MAX_LIMIT);
        Integer page = inv.option("page") == null ? null : number(inv, "page", 1, Integer.MAX_VALUE);
        int total = rows.size();
        if (page != null && limit == null) {
            limit = DEFAULT_PAGE_SIZE;
        }
        if (limit != null) {
            long from = page == null ? 0 : (long) (page - 1) * limit;
            int start = (int) Math.min(total, from);
            int end = (int) Math.min(total, start + (long) limit);
            rows = new ArrayList<Map<String, Object>>(rows.subList(start, end));
        }
        return new Result(Collections.unmodifiableList(rows), total, page, limit);
    }

    /** null은 뒤로, 숫자·불리언은 값으로, 그 밖은 대소문자 무시 문자열로 비교한다. */
    private static int compare(Object a, Object b) {
        if (a == null || b == null) {
            return a == null ? (b == null ? 0 : 1) : -1;
        }
        if (a instanceof Number && b instanceof Number) {
            return Double.compare(((Number) a).doubleValue(), ((Number) b).doubleValue());
        }
        if (a instanceof Boolean && b instanceof Boolean) {
            return ((Boolean) a).compareTo((Boolean) b);
        }
        String x = String.valueOf(a).toLowerCase(Locale.ROOT), y = String.valueOf(b).toLowerCase(Locale.ROOT);
        return x.compareTo(y);
    }

    private static int number(Invocation inv, String name, int min, int max) {
        String v = inv.option(name);
        try {
            long n = Long.parseLong(v.trim());
            if (n < min || n > max) {
                throw new NumberFormatException();
            }
            return (int) n;
        } catch (NumberFormatException e) {
            throw CliException.usage("err.badNumber", "--" + name, min + ".." + max);
        }
    }

    /** 목록 명령에 붙이는 공통 옵션 */
    static List<OptionSpec> options() {
        return Arrays.asList(SORT, LIMIT, PAGE);
    }
}
