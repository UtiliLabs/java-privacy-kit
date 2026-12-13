package io.javaprivacykit.internal.rule;

import io.javaprivacykit.internal.text.WorkLimit;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** 편집 효과 위치 증거(EditEffects) 계약: 대체 결과는 요구 위치와 규칙 위치를 모두 가려야 한다(M90 패키지 이동 후 같은 패키지에서 검증). */
class EditEffectsTest {
    @Test void independentMaskMustCoverBothRequiredAndRulePositions(){
        WorkLimit w=new WorkLimit(1000);String raw="4111111111111111";
        assertTrue(EditEffects.maskCovers(raw,"****************","41************11",w));
        assertFalse(EditEffects.maskCovers(raw,"41****1111111111","41************11",w));
        assertFalse(EditEffects.maskCovers(raw,"4122222222222211","41************11",w));
    }
}
