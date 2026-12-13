package io.javaprivacykit.internal.rule;

import io.javaprivacykit.internal.yaml.Yaml;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import java.util.*;
import java.io.*;

/**
 * 배포 프리셋 정책 정의(api-default.yml·cli-default.yml의 presetDefinitions). JpkConfig·Policy 초기화와 분리하여 한 번 읽고
 * 깊은 불변 구조로 보관한다. 공개 프리셋 열거형과의 ID 일치 검증은 프리셋을 소유한 정책 계층(Policy)이 맡으므로 이 클래스는
 * 정책 타입을 참조하지 않는 하위 계층 리소스 판독기다(M90).
 */
public final class BuiltinPresets {
    private BuiltinPresets(){}
    private static final class Holder {
        static final Map<String,Map<String,Object>> DATA=read("api-default.yml");
        // 두 배포 기본 파일의 프리셋 정의가 다르면 배포 결함이다.
        static { if(!DATA.equals(read("cli-default.yml")))throw invalid(); }
    }
    private static PrivacyKitException invalid(){return new PrivacyKitException(ErrorCode.INVALID_CONFIG,"invalid built-in preset definitions");}
    @SuppressWarnings("unchecked")
    private static Map<String,Map<String,Object>> read(String file){
        // 내장 프리셋 정의는 같은 JAR에서만 읽는다(M32 로딩 경계).
        try(InputStream in=io.javaprivacykit.internal.resource.OwnResources.open(BuiltinPresets.class,"/io/javaprivacykit/config/"+file)){
            if(in==null)throw invalid();ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] buf=new byte[4096];int n;
            while((n=in.read(buf))!=-1){if(out.size()+n>Yaml.MAX_BYTES)throw invalid();out.write(buf,0,n);}
            Map<String,Object> root=(Map<String,Object>)Yaml.parse(out.toByteArray()).root();
            Map<String,Map<String,Object>> indexed=index(root.get("presetDefinitions"));
            // 호출자가 복사 없이 읽을 수 있도록 중첩 맵·목록까지 변경 불가로 고정한다.
            Map<String,Map<String,Object>> frozen=new LinkedHashMap<>();
            for(Map.Entry<String,Map<String,Object>> e:indexed.entrySet())frozen.put(e.getKey(),(Map<String,Object>)freeze(e.getValue()));
            return Collections.unmodifiableMap(frozen);
        }catch(IOException e){throw invalid();}
    }
    /** id 기준 색인. 목록이 아니거나 항목에 문자열 id가 없거나 중복이면 배포 결함으로 거부한다. */
    @SuppressWarnings("unchecked")
    private static Map<String,Map<String,Object>> index(Object raw){
        if(!(raw instanceof List))throw invalid();Map<String,Map<String,Object>> m=new LinkedHashMap<>();
        for(Object o:(List<?>)raw){if(!(o instanceof Map))throw invalid();Map<String,Object> v=(Map<String,Object>)o;Object id=v.get("id");if(!(id instanceof String)||m.put((String)id,Collections.unmodifiableMap(v))!=null)throw invalid();}
        return Collections.unmodifiableMap(m);
    }
    /** 맵·목록을 재귀적으로 변경 불가 사본으로 바꾼다(스칼라는 그대로). */
    private static Object freeze(Object v){
        if(v instanceof Map){Map<Object,Object> m=new LinkedHashMap<>();for(Map.Entry<?,?> e:((Map<?,?>)v).entrySet())m.put(e.getKey(),freeze(e.getValue()));return Collections.unmodifiableMap(m);}
        if(v instanceof List){List<Object> l=new ArrayList<>();for(Object o:(List<?>)v)l.add(freeze(o));return Collections.unmodifiableList(l);}
        return v;
    }
    /** @return 내장 프리셋 정의 ID 집합(선언 순서, 변경 불가) */
    public static Set<String> ids(){return Holder.DATA.keySet();}
    /**
     * @param id 프리셋 ID
     * @return 깊은 불변 프리셋 정의(없으면 null)
     */
    public static Map<String,Object> get(String id){return Holder.DATA.get(id);}
    /** 설정 문서의 presetDefinitions가 배포 정본과 같은지 확인한다(다르면 INVALID_CONFIG). */
    public static void verify(Object definitions){if(!Holder.DATA.equals(index(definitions)))throw invalid();}
}
