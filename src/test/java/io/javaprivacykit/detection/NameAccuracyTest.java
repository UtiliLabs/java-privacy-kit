package io.javaprivacykit.detection;

import io.javaprivacykit.Jpk;
import io.javaprivacykit.classification.PrivacyType;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 한국어 이름(NAME_KR) 자연문 정밀도·재현율 개발 회귀(Q05, TYPE-02, DET-06). 모든 이름은 합성 값이며 문장도 창작 문장이다
 * (KR-11). 독립 정답셋(QA-15)을 대신하지 않으며, 개발 중 알려진 오탐 유형(조사·어미·일반어+조사·주소 내 지명)과
 * 대표 양성 문맥(필드·호칭·직함·문맥어)을 고정한다.
 */
class NameAccuracyTest {

    /** 이름이 없어야 하는 문장(뉴스·업무·안내 문체) */
    private static final String[] NEGATIVE = {
        "담당자 연락처는 010-0000-1234이며 이메일은 sample@example.invalid이다.",
        "이번 분기 매출은 전년 대비 증가했다.",
        "정부는 전년 대비 경제 성장률이 증가했다고 밝혔다.",
        "최근 조사에 따르면 이용자 수가 늘었다.",
        "고객센터는 오전 9시부터 오후 6시까지 운영합니다.",
        "주소는 서울특별시 강남구 테헤란로 123입니다.",
        "이메일은 support@example.invalid이며 문의는 언제든 가능합니다.",
        "기존 정책을 유지하되 신규 신청은 다음 달부터 받는다.",
        "한편 국내 주가는 소폭 하락했다.",
        "이와 관련해 공급 일정은 변동될 수 있다.",
        "전국 평균 기온은 평년보다 높았다.",
        "정보 보호를 위해 비밀번호를 변경하세요.",
        "조회 결과가 없으면 다시 시도하세요.",
        "강원 지역에 많은 눈이 내렸다.",
        "임원 회의는 내일 오전으로 연기되었다.",
        "주문번호 A-1029의 배송이 시작되었습니다.",
        "신용 점수 산정 방식이 바뀌었다.",
        "서비스 이용 약관이 일부 개정되었습니다.",
        // R07: 일반어 + 접미 복합명사(멀리 있는 문맥어만 있음)
        "고객센터는 배송 지연에 대한 안내문을 작성했다.",
        "담당자는 안내문을 보냈다.",
        "고객센터는 신청서를 접수한 뒤 조회수가 많은 공지를 갱신했다.",
        "담당 부서는 주문서와 배송비 정산 내역을 고객에게 안내했다.",
        "고객 정보 확인 후 신상품 배송을 시작합니다.",
        "담당자 문서함 위치를 확인하세요.",
        "고객님의 소중한 의견을 반영하겠습니다.",
        "고객의 소중한 의견을 반영하겠습니다.",
        "고객님의 박진한 의견을 반영하겠습니다.",
    };

    /** 이름이 하나 있는 문장과 기대 이름(합성) */
    private static final String[][] POSITIVE = {
        {"고객 김민수 님의 주소는 서울특별시 강남구 테헤란로 123입니다.", "김민수"},
        {"담당자는 홍길동이다.", "홍길동"},
        {"성명: 이산", "이산"},
        {"담당자 김구", "김구"},
        {"오늘 회의에는 박영희 과장이 참석했다.", "박영희"},
        {"이사장 최영수가 개회사를 했다.", "최영수"},
        {"기자 정민우 jw@example.com", "정민우"},
        {"신청인 성명은 남궁민수입니다.", "남궁민수"},
        {"홍길순 고객님, 요청하신 내용을 처리했습니다.", "홍길순"},
        {"작성자: 윤서연", "윤서연"},
        {"김서은 고객님, 확인 부탁드립니다.", "김서은"},
        {"담당자 이정은 과장에게 문의 바랍니다.", "이정은"},
        {"신청자 김서은 님입니다.", "김서은"},
        {"신청자 김서은입니다.", "김서은"},
        // 일반어로 시작하는 형태의 이름도 바로 앞 문맥어·호칭이 있으면 계속 탐지하고 같은 문장의 일반명사는 제외(R07)
        {"담당자 신청우 님이 안내문을 보냈다.", "신청우"},
        {"고객센터 상담원 안내원 과장이 안내문을 작성했다.", "안내원"},
        {"김민수님의 소중한 의견을 반영하겠습니다.", "김민수"},
        {"고객님의 담당자 김다은님 확인 부탁드립니다.", "김다은"},
        {"고객님의 소중한님 확인 부탁드립니다.", "소중한"},
        {"고객님 김민수 확인 부탁드립니다.", "김민수"},
    };

    private static List<String> names(String text) {
        List<String> out = new ArrayList<String>();
        for (Finding f : Jpk.detect(text).findings()) {
            if (f.type() == PrivacyType.NAME_KR) {
                out.add(text.substring(f.start(), f.end()));
            }
        }
        return out;
    }

    @Test
    void naturalSentencesWithoutNamesHaveNoNameFindings() {
        List<String> falsePositives = new ArrayList<String>();
        for (String s : NEGATIVE) {
            for (String n : names(s)) {
                falsePositives.add(n + " <- " + s);
            }
        }
        assertTrue(falsePositives.isEmpty(), "NAME_KR false positives: " + falsePositives);
    }

    @Test
    void namesInContextAreDetectedWithExactSpans() {
        List<String> misses = new ArrayList<String>();
        for (String[] p : POSITIVE) {
            List<String> found = names(p[0]);
            if (!found.contains(p[1]) || found.size() != 1) {
                misses.add(p[1] + " -> " + found + " in " + p[0]);
            }
        }
        assertTrue(misses.isEmpty(), "NAME_KR misses or extra spans: " + misses);
        // 이름 마스킹은 이름 구간만 바꾸고 조사·주소 지명은 보존한다
        assertEquals("고객 김*수 님의 주소는 서울특별시 강남구 테헤란로 ***입니다.",
                Jpk.mask("고객 김민수 님의 주소는 서울특별시 강남구 테헤란로 123입니다."));
        assertEquals("오늘 회의에서 이사장 김*수와 박*희 과장이 참석했다.",
                Jpk.mask("오늘 회의에서 이사장 김철수와 박영희 과장이 참석했다."));
    }
}
