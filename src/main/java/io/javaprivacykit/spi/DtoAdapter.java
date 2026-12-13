package io.javaprivacykit.spi;

import java.util.Map;

/**
 *  개발자가 명시적으로 등록하는 DTO의 읽기 어댑터. JPK는 DTO의 필드나 getter를 직접 탐색하지 않는다. 
 *
 * @param <T> 대상 형식
 */
public interface DtoAdapter<T> {

    /**
     * DTO 하나에서 보호 대상 필드를 꺼낸다. 원본 DTO는 바꾸지 않는다.
     *
     * @param input 입력 DTO
     * @return 보호 가능한 Map, List, 배열, 문자열, 수 및 불리언으로 구성된 필드
     */
    Map<String, ?> fields(T input);
}
