package io.javaprivacykit;

import io.javaprivacykit.internal.rule.KeyVault;
import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.rule.MaskPlan;
import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.classification.*;
import io.javaprivacykit.config.JpkConfig;
import io.javaprivacykit.detection.*;
import io.javaprivacykit.exception.*;
import io.javaprivacykit.internal.config.KitSettings;
import io.javaprivacykit.internal.config.SuggestionAccess;
import io.javaprivacykit.internal.core.*;
import io.javaprivacykit.policy.*;
import io.javaprivacykit.protection.ProtectOptions;
import io.javaprivacykit.spi.*;
import io.javaprivacykit.validation.ValidatorResult;
import io.javaprivacykit.protection.InputFormat;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** 공개 API의 신규 코어 연결부. 설정은 불변 스냅샷으로 유지하고 모든 보호 실행은 CoreEngine으로 위임한다. */
public final class PrivacyKit implements AutoCloseable {
    private final CoreEngine engine;
    private final Set<PrivacyType> baseEnabled,explicitlyDisabled;
    private final DetectionMode mode;
    private final int maxInputChars,budgetPerChar;
    private final boolean automatic,ownsKeys;
    private final Policy policy;
    /** 업무 범위별 정책(등록 순서, 불변) */
    private final List<io.javaprivacykit.policy.PolicyScope> scopes;
    private final RecordLayouts layouts;
    private final boolean dictionarySettings;
    private final Map<String,DetectionPattern> patterns;
    private final Map<String,ForcedRule> rules;
    private final KeyVault crypto;
    private final Map<PrivacyType,CustomProtector> customs;
    private final ValueProtection defaultTransform;
    private final List<ProtectionListener> listeners;
    private final AtomicBoolean closed=new AtomicBoolean();
    private final ProtectOptions defaultProtect;
    private final JpkConfig source;
    private final List<java.util.function.Consumer<Builder>> suggestionOverrides;
    private PrivacyKit(Builder b){
        automatic=b.automatic;policy=b.policy;scopes=Collections.unmodifiableList(new ArrayList<io.javaprivacykit.policy.PolicyScope>(b.scopes));mode=b.modeSet||b.policy.preferredMode()==null?b.mode:b.policy.preferredMode();maxInputChars=b.maxInputChars;budgetPerChar=b.budgetPerChar;
        Set<PrivacyType> types=new LinkedHashSet<PrivacyType>(b.enabled);for(DetectionPattern d:b.patterns.values())types.add(d.type());for(ForcedRule r:b.rules.values())types.add(r.type());types.addAll(b.dictionaryTypes);
        baseEnabled=Collections.unmodifiableSet(types);explicitlyDisabled=Collections.unmodifiableSet(new LinkedHashSet<PrivacyType>(b.disabled));
        patterns=Collections.unmodifiableMap(new LinkedHashMap<String,DetectionPattern>(b.patterns));rules=Collections.unmodifiableMap(new LinkedHashMap<String,ForcedRule>(b.rules));layouts=b.layouts;dictionarySettings=!b.dictionaries.isEmpty();
        List<Detector> extension=new ArrayList<Detector>();extension.add(new ConfiguredEvidence(b.extraContext,b.fieldKeys,b.dictionaries,b.contextBefore,b.contextAfter));
        CoreEngine built=CoreAssembly.build(Collections.<String,PrivacyType>emptyMap(),patterns.values(),rules.values(),b.contextBefore,b.contextAfter,maxInputChars,100000,Math.max(64,budgetPerChar),Math.max(100000L,maxInputChars*512L),extension);
        // 결함 주입 내부 경계(시험 전용 빌더 설정): 1차 후보만 바꾸고 독립 감사·계획·편집 검증은 그대로 둔다.
        engine=b.firstPassFault==null?built:built.withFirstPassFault(b.firstPassFault);
        // 키 병합·충돌 검사는 KeyVault.forKeys 한 곳에서 처리한다(같은 ID의 다른 키는 INVALID_CONFIG).
        ownsKeys=b.simulationCrypto==null;crypto=ownsKeys?KeyVault.forKeys(b.hmacId,b.hmacKey,b.encryptionId,b.encKey,b.decryptKeys):b.simulationCrypto;
        // 사용자 보호 함수는 콜백 범위 안에서 실행한다: 같은 인스턴스 재진입·과도한 중첩은 제품 예외로 거부되어 안전 대체된다.
        Map<PrivacyType,CustomProtector> guarded=new HashMap<PrivacyType,CustomProtector>();
        for(Map.Entry<PrivacyType,CustomProtector> e:b.customs.entrySet()){CustomProtector user=e.getValue();guarded.put(e.getKey(),(t,v)->CallbackScope.run(this,()->user.protect(t,v)));}
        customs=Collections.unmodifiableMap(guarded);defaultTransform=new ValueProtection(crypto,customs,policy.formatSpecs());listeners=Collections.unmodifiableList(new ArrayList<ProtectionListener>(b.listeners));defaultProtect=b.protectOptions;
        source=b.source==null?JpkConfig.defaults():b.source;io.javaprivacykit.internal.store.ReadPaths.add(this,io.javaprivacykit.internal.store.ReadPaths.of(source));
        // 유효 탐지 설정 지문(M16): 같은 규칙 ID·revision에서 내용이 바뀐 설정을 증분 검사 기록·기준선이 구분하도록 내부 등록소에 남긴다.
        // 빌더 부분은 지금 불변 문자열로 고정하고, 설정 원본 YAML 직렬화와 요약은 처음 조회할 때 한 번만 계산한다.
        {String settings=fingerprint(b,baseEnabled);JpkConfig config=source;io.javaprivacykit.internal.store.KitFingerprints.putLazy(this,()->io.javaprivacykit.internal.store.KitFingerprints.digest("config\n"+config.toYaml()+"\n"+settings));}
        suggestionOverrides=b.suggestionOverrides==null?Collections.emptyList():Collections.unmodifiableList(new ArrayList<java.util.function.Consumer<Builder>>(b.suggestionOverrides));
    }
    /**
     * 유효 탐지 설정의 빌더 부분 정규 문자열(M16): 강제 규칙·패턴의 전체 정의, 정책 지문, 활성 유형, 문맥·필드 키·사전·레이아웃,
     * 탐지 모드·자동 탐지·한도를 키 순서로 직렬화한다. 설정 원본 YAML과 함께 SHA-256으로 요약되며 원문은 외부에 남기지 않는다.
     */
    private static String fingerprint(Builder b,Set<PrivacyType> enabled){
        StringBuilder t=new StringBuilder(4096);
        t.append("auto=").append(b.automatic).append(" mode=").append(b.mode).append(" modeSet=").append(b.modeSet).append(" context=").append(b.contextBefore).append(',').append(b.contextAfter)
                .append(" max=").append(b.maxInputChars).append(" budget=").append(b.budgetPerChar).append('\n');
        t.append("enabled=").append(ids(enabled)).append(" disabled=").append(ids(b.disabled)).append(" dictionaryTypes=").append(ids(b.dictionaryTypes)).append('\n');
        t.append("context=").append(new TreeMap<String,Set<String>>(b.extraContext)).append(" fields=").append(b.fieldKeySources).append('\n');
        t.append("dictionaries=").append(b.dictionaries).append(" layouts=").append(b.layoutDefinitions).append('\n');
        t.append("policy=").append(io.javaprivacykit.internal.store.KitFingerprints.of(b.policy)).append('\n');
        for(io.javaprivacykit.policy.PolicyScope scope:b.scopes)t.append("scope=").append(scope.id()).append(new TreeMap<String,String>(scope.match())).append(io.javaprivacykit.internal.store.KitFingerprints.of(scope.policy())).append('\n');
        for(ForcedRule r:new TreeMap<String,ForcedRule>(b.rules).values()){
            t.append("rule=").append(r.id()).append('|').append(r.name()).append('|').append(r.group()).append('|').append(r.type().id()).append('|').append(r.anchor()).append('|').append(r.pattern())
             .append('|').append(r.targetGroup()).append('|').append(r.unit()).append('|').append(r.charset()).append('|').append(r.scope()).append('|').append(r.caseInsensitive()).append('|').append(r.nth())
             .append('|').append(r.all()).append('|').append(r.maxMatches()).append('|').append(r.priority()).append('|').append(r.enabled()).append('|').append(r.expires()).append('|').append(r.action()).append('|').append(r.format());
            for(List<ForcedRule.Step> alternative:r.alternatives()){t.append("|or");for(ForcedRule.Step step:alternative)t.append('|').append(step.kind).append(',').append(step.min).append(',').append(step.max).append(',').append(step.charClass).append(',').append(step.literal);}
            t.append('\n');
        }
        for(DetectionPattern d:new TreeMap<String,DetectionPattern>(b.patterns).values())
            t.append("pattern=").append(d.id()).append('|').append(d.ruleId()).append('|').append(d.type().id()).append('|').append(d.pattern()).append('|').append(d.group()).append('|').append(d.validator())
             .append('|').append(d.contextKeywords()).append('|').append(d.negativeKeywords()).append('|').append(d.excludePatterns()).append('|').append(d.contextRequired()).append('|').append(d.score())
             .append('|').append(d.priority()).append('|').append(d.enabled()).append('|').append(d.action()).append('|').append(d.format()).append('\n');
        return t.toString();
    }
    private static List<String> ids(Collection<PrivacyType> types){List<String> out=new ArrayList<String>();for(PrivacyType x:types)out.add(x.id());Collections.sort(out);return out;}
    /**
     * 내장 기본 설정(api-default.yml)으로 보호 엔진을 만든다. 사용 후 close()로 키 자료를 지운다.
     * @return 새 보호 엔진
     * @throws io.javaprivacykit.exception.PrivacyKitException 내장 기본 설정을 읽을 수 없을 때(INVALID_CONFIG)
     */
    public static PrivacyKit create(){return builder(JpkConfig.defaults()).build();}
    /**
     * 내장 기본 설정에서 시작하는 엔진 빌더를 만든다.
     * @return 새 빌더
     */
    public static Builder builder(){return builder(JpkConfig.defaults());}
    /**
     * 설정 스냅샷에서 시작하는 엔진 빌더를 만든다. 설정은 바뀌지 않는다. {@code PrivacyKit.builder().config(config)}와 같다.
     * @param config 시작 설정(null 불가)
     * @return 새 빌더
     * @throws io.javaprivacykit.exception.PrivacyKitException config가 null일 때(INVALID_ARGUMENT), 설정을 적용할 수 없을 때(INVALID_CONFIG),
     *         설정의 키 파일을 읽을 수 없을 때(IO_FAILED)
     */
    public static Builder builder(JpkConfig config){requireArg(config!=null,"configuration required");return new Builder().config(config);}
    /**
     * YAML 설정 파일들을 순서대로 병합해 보호 엔진을 만든다.
     * @param files 설정 파일(앞에서 뒤 순서로 덮어씀)
     * @return 새 보호 엔진
     * @throws io.javaprivacykit.exception.PrivacyKitException 파일을 읽을 수 없을 때(IO_FAILED), 설정이 잘못되었을 때(INVALID_CONFIG)
     */
    public static PrivacyKit fromYaml(java.nio.file.Path... files){return builder(JpkConfig.load(files)).build();}
    private Set<PrivacyType> enabledFor(Policy p){Set<PrivacyType> types=new LinkedHashSet<PrivacyType>(baseEnabled);types.addAll(p.extraTypes());types.removeAll(explicitlyDisabled);return Collections.unmodifiableSet(types);}
    /** 입력 스냅샷. 호출자 CharSequence 구현의 실행 오류는 원문 메시지 없이 입력 오류로 바꾼다(배치에서는 그 항목만 거부, API-13). */
    private String snapshot(CharSequence input){return input==null?"":CallerText.text(this,input);}
    /** 내부 형식 요청(RequestText)은 그대로 두고 호출자 입력은 한 번만 읽은 사본으로 바꾼다(여러 단계가 같은 내용을 처리, M08). */
    private CharSequence stable(CharSequence input){return input==null||input instanceof RequestText||input instanceof String?input:CallerText.text(this,input);}
    /** 요청 정책 해석은 후보 해결 경계의 단일 구현(PolicyDecisions)을 사용한다. */
    private CandidateResolver.Decisions decisions(String text,Policy p,DetectionMode selected,boolean maskOnly){
        return new PolicyDecisions(text,p,enabledFor(p),selected,maskOnly,budgetPerChar);
    }
    /** 레코드 레이아웃 선택. 레이아웃 계약 위반(모호·불일치·문자 분할·인코딩)은 원문 없이 코드만 담은 입력 오류로 알린다. */
    private RecordLayouts.Match layout(String text,String required){if(layouts==null){requireArg(required==null,"layout is not configured");return null;}
        try{return layouts.select(text,required);}catch(IllegalArgumentException e){throw layoutError(e);}}
    private static PrivacyKitException layoutError(IllegalArgumentException e){String code=e.getMessage()!=null&&e.getMessage().startsWith("LAYOUT_")?e.getMessage():"LAYOUT_INVALID";return new PrivacyKitException(ErrorCode.INVALID_ARGUMENT,"record layout rejected: "+code);}
    /** domain: 선택된 업무 범위 ID(HMAC 가명 도메인 분리, M50). 업무 범위가 아니면 null. */
    private CoreEngine.Result evaluate(String text,InputFormat format,DetectionMode selected,boolean auto,boolean protect,Policy p,boolean maskOnly,RecordLayouts.Match layout,boolean simulate,String domain){
        CandidateResolver.Decisions decisions=decisions(text,p,selected==null?mode:selected,maskOnly);
        // 업무 범위가 선택되면 같은 정책 객체를 공유하더라도 범위마다 별도 변환기(범위 ID 도메인)를 쓴다.
        CoreEngine.ValueTransform transform=!simulate&&p==policy&&domain==null?defaultTransform:new ValueProtection(crypto,simulate?Collections.<PrivacyType,CustomProtector>emptyMap():customs,p.formatSpecs(),simulate,domain);
        return engine.evaluate(text,format,automatic&&auto,protect,decisions,transform,layout==null?Collections.<Candidate>emptyList():layout.candidates());
    }
    private static Finding finding(Candidate c,ProtectionAction action,String text,long revision){return CandidateResolver.finding(c,action,text,revision);}
    private static List<String> diagnostics(CoreEngine.Result r){if(r.policyBlocked&&!"POLICY_BLOCKED".equals(r.diagnostic))return Arrays.asList(r.diagnostic,"POLICY_BLOCKED");return r.diagnostic==null?Collections.<String>emptyList():Collections.singletonList(r.diagnostic);}
    /**
     * 기본 탐지 옵션으로 입력의 개인정보·비밀정보를 탐지한다. 원문은 결과에 담지 않고 위치·유형만 돌려준다.
     * @param input 검사할 입력
     * @return 탐지 결과(검사 완전성 포함)
     * @throws io.javaprivacykit.exception.PrivacyKitException 닫힌 엔진(CLOSED), 입력을 읽을 수 없을 때(INVALID_ARGUMENT)
     */
    public DetectionResult detect(CharSequence input){return detect(input,DetectOptions.defaults());}
    /** 요청 유효 보호 옵션: 호출별 옵션이 없으면 인스턴스 기본 보호 옵션(protect·detect·verify·simulate·추천 공통). */
    private ProtectOptions effective(ProtectOptions o){return o==null?defaultProtect:o;}
    /**
     * 요청 정책 해석 결과(M04). protect·verify·detect·simulate·규칙 시험이 같은 규칙으로 한 번 해석한 정책·업무 범위·모드·마스킹 전용
     * 여부를 함께 쓴다. 인스턴스 설정은 불변이므로 한 요청의 보호와 재검사, 같은 인스턴스·같은 옵션의 protect와 verify는 같은 정책
     * 스냅샷(같은 policyRevision)을 쓴다. 필수 보호층은 해석 결과와 무관하게 엔진이 항상 우선 적용한다.
     */
    private static final class Request{
        final ProtectOptions options;final Policy policy;final DetectionMode mode;final boolean maskOnly;
        /** 실제 선택된 업무 범위의 ID(HMAC 가명 도메인 분리, M50). 호출 정책을 직접 지정했거나 선택된 범위가 없으면 null이다. */
        final String domain;
        Request(ProtectOptions options,Policy policy,DetectionMode mode,boolean maskOnly,String domain){this.options=options;this.policy=policy;this.mode=mode;this.maskOnly=maskOnly;this.domain=domain;}
        /** 정책만 바꾼 요청(시뮬레이션 후보). 업무 범위 도메인은 그 범위의 정책을 그대로 쓸 때만 유지한다. */
        Request withPolicy(Policy candidate){return new Request(options,candidate,mode,maskOnly,candidate==policy?domain:null);}
    }
    /**
     * 유효 옵션의 요청 해석: 정책은 호출 정책 > 신뢰된 업무 범위 정책(POL-01/03) > 인스턴스 정책, 모드는 옵션 모드 > 인스턴스 모드.
     * 업무 범위는 한 번만 선택해 정책과 가명 도메인이 서로 다른 범위를 가리키지 않게 한다. 정책 객체 동일성으로 범위를 역추적하지
     * 않으므로 여러 범위가 같은 정책을 공유해도 업무(범위)마다 다른 가명을 만든다.
     */
    private Request request(ProtectOptions options){ProtectOptions o=effective(options);
        if(o.policy()!=null)return new Request(o,o.policy(),modeOf(o),o.maskOnly(),null);
        PolicyScope s=PolicyScope.select(scopes,o.context());
        return s==null?new Request(o,policy,modeOf(o),o.maskOnly(),null):new Request(o,s.policy(),modeOf(o),o.maskOnly(),s.id());}
    /** 탐지 옵션의 요청 해석: 업무 범위 정보만 인스턴스 기본 보호 옵션에 더해 실제 보호와 같은 정책으로 탐지한다(PROT-07, M15). */
    private Request request(DetectOptions o){return request(o.context()==null?defaultProtect:defaultProtect.context(o.context()));}
    /**
     * 등록한 업무 범위 정책(등록 순서, 변경 불가)을 돌려준다.
     *
     * @return 등록한 업무 범위 정책(등록 순서, 변경 불가)
     */
    public List<io.javaprivacykit.policy.PolicyScope> scopes(){return scopes;}
    /**
     * 이 인스턴스의 기본 호출 옵션(설정의 protect.failClosed·recheck 반영). 신뢰된 업무 범위 정보만 더해 호출할 때
     * {@code kit.protect(text, kit.defaultOptions().context(ctx))}처럼 쓴다.
     *
     * @return 기본 호출 옵션(불변)
     */
    public ProtectOptions defaultOptions(){return defaultProtect;}
    /** 유효 옵션의 탐지 모드: 옵션 모드가 없으면 인스턴스 모드 */
    private DetectionMode modeOf(ProtectOptions o){return o.mode()==null?mode:o.mode();}
    /**
     * 지정한 탐지 옵션(모드·유형 한정·자동 탐지·업무 범위)으로 입력을 탐지한다. 실제 보호와 같은 유효 정책을 쓴다.
     * @param input 검사할 입력
     * @param options 탐지 옵션(null이면 기본)
     * @return 탐지 결과(검사 완전성 포함)
     * @throws io.javaprivacykit.exception.PrivacyKitException 닫힌 엔진(CLOSED), 잘못된 입력(INVALID_ARGUMENT)
     */
    public DetectionResult detect(CharSequence input,DetectOptions options){ensureOpen();DetectOptions o=options==null?DetectOptions.defaults():options;long start=System.nanoTime();String text=snapshot(input);
        // 탐지는 실제 보호와 같은 유효 정책(기본 보호 옵션 포함)으로 해석한다(PROT-07).
        // 업무 범위 정보가 있으면 보호와 같은 범위 정책으로 탐지한다(국가별 탐지 제어 등, M15).
        Request rq=request(o);Policy p=rq.policy;
        CoreEngine.Result r=evaluate(text,RequestText.format(input),o.mode()!=null?o.mode():rq.mode,o.automatic(),false,p,rq.maskOnly,layout(text,null),false,null);List<Finding> findings=new ArrayList<Finding>();
        for(CandidateResolver.Group g:r.groups)for(CandidateResolver.Selection s:g.members)if(!s.reasons.contains(CandidateResolver.RULE_EXCLUDED)&&(o.only().isEmpty()||o.only().contains(s.candidate.type)))findings.add(finding(s.candidate,s.action,text,p.revision()));
        return new DetectionResult(findings,r.completeness,diagnostics(r),text.length(),System.nanoTime()-start,p.revision());}
    /**
     * 고정폭 전문에 맞는 레코드 레이아웃을 고른다.
     * @param record 전문 한 건
     * @return 선택된 레이아웃 ID, 맞는 레이아웃이 없으면 null
     * @throws io.javaprivacykit.exception.PrivacyKitException 레이아웃이 모호하거나 전문이 레이아웃 계약을 어길 때(INVALID_ARGUMENT)
     */
    public String selectLayout(CharSequence record){ensureOpen();RecordLayouts.Match m=layout(snapshot(record),null);return m==null?null:m.id;}
    /**
     * 고정폭 레이아웃·업무 사전처럼 입력 전체를 함께 봐야 하는 설정이 있는지 알려 준다(스트림 분할 판단용).
     * @return 레이아웃 또는 사전 설정이 있으면 true
     */
    public boolean hasRecordSettings(){return layouts!=null||dictionarySettings;}
    /**
     * 지정한 고정폭 레이아웃으로 전문 한 건을 보호한다. 필드 폭과 앞뒤 정상 영역을 유지한다.
     * @param record 전문 한 건(문자 좌표 레이아웃)
     * @param id 레이아웃 ID
     * @param options 호출 옵션(null이면 인스턴스 기본)
     * @return 보호 결과
     * @throws io.javaprivacykit.exception.PrivacyKitException 레이아웃이 없거나 전문이 맞지 않을 때(INVALID_ARGUMENT)
     */
    public ProtectionResult protectRecord(CharSequence record,String id,ProtectOptions options){ensureOpen();requireArg(record!=null&&id!=null,"layout and record required");Request rq=request(options);String text=snapshot(record);return protectWith(text,InputFormat.TEXT,rq,false,layout(text,id));}
    /**
     * 지정한 고정폭 레이아웃의 문자셋으로 바이트 전문을 엄격 해석해 보호한다.
     * @param record 전문 바이트
     * @param id 레이아웃 ID
     * @param options 호출 옵션(null이면 인스턴스 기본)
     * @return 보호 결과
     * @throws io.javaprivacykit.exception.PrivacyKitException 레이아웃이 없거나 바이트를 해석할 수 없을 때(INVALID_ARGUMENT)
     */
    public ProtectionResult protectRecordBytes(byte[] record,String id,ProtectOptions options){ensureOpen();requireArg(record!=null&&id!=null&&layouts!=null,"layout and record required");String decoded;try{decoded=layouts.decode(record,id);}catch(IllegalArgumentException e){throw layoutError(e);}return protectRecord(decoded,id,options);}
    /**
     * 인스턴스 기본 호출 옵션으로 입력의 개인정보·비밀정보를 보호한다. 보호 후 남은 값을 다시 검사하고, 검사할 수 없는 구간은 안전 표식으로 바꾼다.
     * @param input 보호할 입력
     * @return 보호 결과(보호된 문자열·항목·완전성·경고)
     * @throws io.javaprivacykit.exception.PrivacyKitException 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT)
     */
    public ProtectionResult protect(CharSequence input){return protect(input,defaultProtect);}
    /**
     * 호출 옵션(모드·정책·업무 범위·실패 처리·재검사)으로 입력을 보호한다. 옵션은 인스턴스 설정을 바꾸지 않는다.
     * @param input 보호할 입력
     * @param options 호출 옵션(null이면 인스턴스 기본)
     * @return 보호 결과
     * @throws io.javaprivacykit.exception.PrivacyKitException 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT)
     */
    public ProtectionResult protect(CharSequence input,ProtectOptions options){ensureOpen();return protectWith(input,request(options),false);}
    /**
     * 입력을 마스킹 전용(비가역 가림·REDACT·REPLACE)으로 보호한 문자열만 돌려준다. 정책의 HMAC·ENCRYPT·HASH·CUSTOM·BLOCK 액션은
     * 실행하지 않고 유형 포맷의 가림(대체 포맷이면 REDACT·REPLACE)으로 낮추며, NOTIFY 이벤트도 보내지 않는다. 필수 보호층은 그대로
     * 적용되고, 검사하지 못한 구간은 원문 대신 안전 표식이 된다. 정책 액션 전체가 필요하면 {@link #protect(CharSequence)}를 쓴다.
     * @param input 보호할 입력
     * @return 보호된 문자열
     * @throws io.javaprivacykit.exception.PrivacyKitException 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT)
     */
    public String mask(CharSequence input){return maskText(input,defaultProtect);}
    // 문자열만 돌려주는 API는 경고를 전달할 수 없으므로 미검사 구간을 원문 그대로 내보내지 않는다(failClosed 강제, M51).
    /**
     * 호출 옵션으로 마스킹 전용 보호를 하고 문자열만 돌려준다. 문자열만 돌려주므로 실패 시 안전 대체를 항상 적용한다.
     * 유형 지정 가림 {@link #mask(PrivacyType, CharSequence)}와 null 인자 overload가 모호하지 않도록 별도 이름을 쓴다(API-08, M91).
     *
     * @param input 보호할 입력
     * @param options 호출 옵션(null이면 인스턴스 기본, failClosed는 항상 적용)
     * @return 보호된 문자열
     * @throws io.javaprivacykit.exception.PrivacyKitException 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT)
     */
    public String maskText(CharSequence input,ProtectOptions options){ensureOpen();return protectWith(input,request(effective(options).failClosed(true).maskOnly(true)),false).text();}
    private ProtectionResult protectWith(CharSequence input,Request rq,boolean simulate){String text=snapshot(input);return protectWith(text,RequestText.format(input),rq,simulate,layout(text,null));}
    private ProtectionResult protectWith(String text,InputFormat format,Request rq,boolean simulate,RecordLayouts.Match layout){long start=System.nanoTime();ProtectOptions o=rq.options;Policy p=rq.policy;boolean maskOnly=rq.maskOnly;CoreEngine.Result r=evaluate(text,format,rq.mode,true,true,p,maskOnly,layout,simulate,rq.domain);
        List<ProtectionResult.Item> items=new ArrayList<ProtectionResult.Item>();List<Finding> residual=new ArrayList<Finding>();List<String> warnings=new ArrayList<String>(diagnostics(r));int notifications=0;boolean nondeterministic=false;
        for(CandidateResolver.Group g:r.groups)for(CandidateResolver.Selection s:g.members){Candidate c=s.candidate;Finding f=finding(c,s.action,text,p.revision());boolean changed=r.changed(c);List<String> reasons=new ArrayList<String>();
            // 규칙 제외 항목은 제외 사유만 보고한다. 그 밖에는 출처·결정 사유·충돌 REDACT·변환 결과 사유를 함께 보고한다.
            if(s.reasons.contains(CandidateResolver.RULE_EXCLUDED))reasons.add(CandidateResolver.RULE_EXCLUDED);
            else{reasons.add(c.origin.name());if(c.evidence.contains("USER_PATTERN"))reasons.add("USER_PATTERN");reasons.addAll(s.reasons);if(r.conflicted(c))reasons.add("CONFLICT_REDACT");for(String x:r.notes().reasons(c))if(!reasons.contains(x))reasons.add(x);}
            // 최종 적용 액션: 키 누락·사용자 보호 실패·변환 실패·충돌로 안전 대체([REDACTED])된 항목은 REDACT다. 요청 액션은 requestedAction()으로 보존한다.
            boolean substituted=CandidateResolver.modifies(s.action)&&s.action!=ProtectionAction.REDACT&&(r.conflicted(c)||reasons.contains("KEY_MISSING_REDACT")||reasons.contains(ValueProtection.SAFE_REDACT));
            ProtectionAction applied=substituted?ProtectionAction.REDACT:s.action;
            items.add(new ProtectionResult.Item(f,applied,s.action,substituted?null:s.format,Collections.unmodifiableList(reasons),changed));nondeterministic|=changed&&applied==ProtectionAction.ENCRYPT;
            if(!simulate&&!maskOnly&&s.action==ProtectionAction.NOTIFY){notifications++;ProtectionEvent event=new ProtectionEvent(c.type,c.ruleId,s.action,c.start,c.end-c.start,p.revision());
                // 리스너는 콜백 범위 안에서 실행한다: 같은 인스턴스 재진입은 거부되고 리스너 오류는 경고로만 남는다.
                for(ProtectionListener listener:listeners)try{CallbackScope.run(this,()->listener.onEvent(event));}catch(RuntimeException ex){warnings.add("LISTENER_FAILED");}}}
        for(String w:r.notes().warnings())if(!warnings.contains(w))warnings.add(w);
        String output=r.output();Completeness completeness=r.completeness;boolean blocked=r.blocked;
        // 원문 감사 실패의 좌표는 출력 잔여 좌표로 노출하지 않는다. 일반 재검사는 출력 스냅샷에 대해 수행한다.
        if("WORK_LIMIT".equals(r.diagnostic)||CoreEngine.INPUT_LIMIT.equals(r.diagnostic)){
            boolean passthrough=!o.failClosed()&&text.length()>maxInputChars;
            // 요청 공통 작업량 또는 입력 한도 초과: 미검사 원문을 성공으로 내보내지 않으며 원인을 경고로 알린다.
            warnings.add(CoreEngine.INPUT_LIMIT.equals(r.diagnostic)?CoreEngine.INPUT_LIMIT:"WORK_BUDGET_EXCEEDED");
            warnings.add(passthrough?"UNSCANNED_PASSTHROUGH":"UNSCANNED_REPLACED");
            if(passthrough)output=text;
            blocked=false;
        }else if(o.recheck()&&completeness==Completeness.COMPLETE&&!blocked&&!MaskPlan.REDACTED.equals(output)){
            // 선택 재검사는 공개 verify와 같은 잔존 검사를 같은 요청 해석으로 수행하고, 같은 요청의 남은 공통 예산을 사용한다(새 예산 생성 금지).
            CoreEngine.Result check=verifyWith(output,format,rq,r.remainingWork());
            for(Candidate c:check.residual)residual.add(finding(c,ProtectionAction.REDACT,output,p.revision()));
            if(!check.residual.isEmpty()||check.completeness!=Completeness.COMPLETE&&check.completeness!=Completeness.EMPTY){completeness=Completeness.PARTIAL;warnings.add(residual.isEmpty()?"RESIDUAL_RECHECK_FAILED":"RESIDUAL_DETECTED");warnings.addAll(diagnostics(check));
                // 잔여가 모두 설정된 대체값 자체에서 생긴 경우(원문 노출 아님)는 보고만 하고, 원문 잔여·재검사 실패는 실패 차단한다.
                // 대체 결과 안에 있다는 사실만으로는 보호 증거가 아니다. 잔여 값이 대체 전 원문 구간에 있던 값(원문·사용자 보호 결과의 원문 복제)이면 원문 노출이다.
                boolean introduced=!residual.isEmpty();for(Finding f:residual){int[] src=r.replacedSource(f.start(),f.end());introduced&=src!=null&&!sourceValue(text.substring(src[0],src[1]),output.substring(f.start(),f.end()));}
                if(o.failClosed()&&!introduced){output="[JPK:PROTECTION_INCOMPLETE]";blocked=true;}}
        }
        return new ProtectionResult(output,items,blocked,completeness,warnings,residual,notifications,nondeterministic,p.revision(),System.nanoTime()-start,r.removed());}
    /** 출력 잔여 값(영숫자 기준)이 대체 전 원문 구간에 있던 값인지: 설정 대체값이 우연히 탐지 형식인 경우와 원문 잔존을 구분한다. */
    private static boolean sourceValue(String source,String residual){String a=alnum(source),b=alnum(residual);return b.isEmpty()?source.contains(residual):a.contains(b);}
    private static String alnum(String v){StringBuilder b=new StringBuilder(v.length());for(int i=0;i<v.length();){int cp=v.codePointAt(i);if(Character.isLetterOrDigit(cp))b.appendCodePoint(Character.toLowerCase(cp));i+=Character.charCount(cp);}return b.toString();}
    /**
     * 값 하나를 지정 유형의 현재 정책 포맷으로 가린다. 결과에 원문이 남으면 완전 제거 표기를 돌려준다.
     * @param type 개인정보 유형
     * @param value 가릴 값
     * @return 가린 값
     * @throws io.javaprivacykit.exception.PrivacyKitException type 또는 value가 null일 때(INVALID_ARGUMENT)
     */
    public String mask(PrivacyType type,CharSequence value){ensureOpen();requireArg(type!=null&&value!=null,"type and value required");MaskPlan f=MaskPlan.compile(policy.effectiveFormat(type),type);if(f.detectOnly())f=MaskPlan.compile("ALL",type);String v=CallerText.text(this,value);return policy.effectiveAction(type,null)==ProtectionAction.REDACT&&!f.replacing()&&v.length()>0?MaskPlan.REDACTED:ValueProtection.guardDirect(type,v,f.apply(v,type),f);}
    /**
     * 값 하나를 지정 포맷으로 가린다. 유형별 노출 상한을 넘거나 원문이 남는 결과는 완전 제거 표기가 된다.
     * 탐지 전용 포맷(DETECT_ONLY, 또는 유형 기본이 탐지 전용인 유형의 DEFAULT)은 가리지 않고 값을 그대로 돌려준다.
     * 필수 보호 유형에는 탐지 전용 포맷을 지정할 수 없다(INVALID_CONFIG).
     * @param type 개인정보 유형
     * @param value 가릴 값
     * @param format 마스킹 포맷(예: KEEP_LAST:4)
     * @return 가린 값
     * @throws io.javaprivacykit.exception.PrivacyKitException 인자가 null일 때(INVALID_ARGUMENT), 포맷이 잘못되었거나 유형에 허용되지 않을 때(INVALID_CONFIG)
     */
    public String mask(PrivacyType type,CharSequence value,String format){ensureOpen();requireArg(type!=null&&value!=null,"type and value required");String v=CallerText.text(this,value);MaskPlan f=MaskPlan.compile(format,type);return ValueProtection.guardDirect(type,v,f.apply(v,type),f);}
    /**
     * 값이 유형의 형식·검증 규칙(체크섬·날짜 등)을 만족하는지 검사한다. 자동 탐지 활성 상태와 무관하다.
     * @param type 개인정보 유형
     * @param value 검사할 값
     * @return 검증 결과
     * @throws io.javaprivacykit.exception.PrivacyKitException 인자가 null일 때(INVALID_ARGUMENT), 작업·크기 한도로 검증을
     *         끝내지 못했을 때(LIMIT_EXCEEDED, 유효성 실패와 구분)
     */
    public ValidationResult validate(PrivacyType type,CharSequence value){long start=System.nanoTime();ensureOpen();requireArg(type!=null&&value!=null,"type and value required");String text=snapshot(value).trim();
        // 인스턴스 입력 한도를 넘는 값은 어느 검증 경로(순수 검증기·탐지 규칙)로도 끝까지 검사하지 않으므로 처리 한도 초과다(M61).
        if(text.length()>maxInputChars)throw new PrivacyKitException(ErrorCode.LIMIT_EXCEEDED,"value exceeds the input limit and could not be fully validated");
        // 공백 제거 후 검사할 값이 없으면 형식 불일치와 처리 한도 초과를 구분한다.
        if(text.isEmpty())return new ValidationResult(type,false,ValidatorResult.NOT_APPLICABLE,Collections.<String>emptyList(),Completeness.EMPTY,policy.revision(),start);
        ValidatorResult v=Validators.forType(type,text);if(v!=ValidatorResult.NOT_APPLICABLE)return new ValidationResult(type,v==ValidatorResult.PASSED,v,Collections.singletonList("VALIDATOR"),Completeness.COMPLETE,policy.revision(),start);
        // 직접 지정 형식 검증은 자동 탐지 스위치·유형 활성 설정과 분리한다: 요청 유형의 내장 형식 규칙만 활성화해 평가한다(API-02/09).
        CandidateResolver.Decisions only=new PolicyDecisions(text,policy,Collections.singleton(type),DetectionMode.PROTECTION,false,budgetPerChar);
        CoreEngine.Result r=engine.evaluate(text,InputFormat.TEXT,true,false,only,defaultTransform,Collections.<Candidate>emptyList());
        // 일부 후보가 있어도 미검사 구간이 있으면 검증 성공으로 반환하지 않는다.
        if(r.completeness!=Completeness.COMPLETE){
            boolean limited="WORK_LIMIT".equals(r.diagnostic)||CoreEngine.INPUT_LIMIT.equals(r.diagnostic)||"FORCED_MATCH_LIMIT".equals(r.diagnostic);
            throw new PrivacyKitException(limited?ErrorCode.LIMIT_EXCEEDED:ErrorCode.PROCESSING_FAILED,"value validation incomplete");
        }
        for(CandidateResolver.Group g:r.groups)for(CandidateResolver.Selection s:g.members){Candidate c=s.candidate;if(c.type.equals(type)&&c.start==0&&c.end==text.length()&&!s.reasons.contains(CandidateResolver.RULE_EXCLUDED)){Finding f=finding(c,s.action,text,policy.revision());return new ValidationResult(type,f.validator()!=ValidatorResult.FAILED,f.validator(),f.evidence(),Completeness.COMPLETE,policy.revision(),start);}}
        return new ValidationResult(type,false,v,Collections.<String>emptyList(),Completeness.COMPLETE,policy.revision(),start);}
    /**
     * 유형 정책 기준 보호 상태(PROT-01, M09). 외형 분류에 더해 유형의 현재 정책 포맷보다 많이 드러난 부분 가림은
     * {@link ProtectionState#INSUFFICIENT}, 원문이지만 유형 형식 검증을 통과하지 못한 값은 {@link ProtectionState#SUSPECTED}다.
     * 외형만으로 실제 암호화·비가역성·보안 강도를 판정하지 않는다.
     *
     * @param type  기준 유형
     * @param value 값
     * @return 보호 상태
     * @throws PrivacyKitException 인자가 null({@link ErrorCode#INVALID_ARGUMENT})
     */
    public ProtectionState classify(PrivacyType type,CharSequence value){ensureOpen();requireArg(type!=null&&value!=null,"type and value required");
        String v=CallerText.text(this,value);ProtectionState s=ProtectionMarks.classify(v);
        if(s==ProtectionState.PARTIALLY_MASKED){MaskPlan f=MaskPlan.compile(policy.effectiveFormat(type),type);
            // 정책이 전체 제거·치환을 요구하는 유형(인증정보, REDACT·REPLACE 포맷, 전체 보호 필수 유형)은 일부만 가린 값이 정책 미달이다(M09).
            if(f.replacing()||MandatoryProtection.authentication(type)||MaskPlan.fullOnly(type))return ProtectionState.INSUFFICIENT;
            // 정책 포맷을 다시 적용했을 때 더 가려지는 원문 글자가 있으면 정책 대비 노출이 많다.
            if(!f.detectOnly()&&!f.replacing()){String again=f.apply(v,type);if(again.length()==v.length())for(int i=0;i<v.length();i++)if(again.charAt(i)!=v.charAt(i)&&!ProtectionMarks.mask(v.charAt(i)))return ProtectionState.INSUFFICIENT;}}
        if(s==ProtectionState.RAW&&!validate(type,v).valid())return ProtectionState.SUSPECTED;
        return s;}
    /**
     * 값의 외형 보호 상태(원문·부분/전체 가림·해시/암호문/토큰 형태)를 분류한다. 실제 암호화 여부는 판정하지 않는다.
     * @param value 분류할 값
     * @return 보호 상태
     * @throws io.javaprivacykit.exception.PrivacyKitException value가 null일 때(INVALID_ARGUMENT)
     */
    public ProtectionState classify(CharSequence value){ensureOpen();requireArg(value!=null,"value required");return ProtectionMarks.classify(CallerText.text(this,value));}
    /**
     * 인스턴스 기본 호출 옵션으로 입력에 보호되지 않은 개인정보·비밀정보가 남았는지 독립 검사한다.
     * {@code protect(input)}와 같은 정책·모드·마스킹 전용 여부를 쓴다.
     * @param input 검사할 입력(보호 결과 등)
     * @return 검사 결과(ok=false면 잔존 항목 포함)
     * @throws io.javaprivacykit.exception.PrivacyKitException 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT)
     */
    public VerifyResult verify(CharSequence input){return verify(input,defaultProtect);}
    /**
     * 호출 옵션(업무 범위·호출 정책·모드·마스킹 전용)으로 입력에 보호되지 않은 개인정보·비밀정보가 남았는지 독립 검사한다.
     * 같은 옵션의 {@link #protect(CharSequence, ProtectOptions)}와 같은 정책 해석(호출 정책 &gt; 업무 범위 정책 &gt; 인스턴스 정책)과
     * 필수 보호층을 적용하므로, 업무 범위별 정책으로 보호한 결과를 같은 범위 기준으로 검사할 수 있다. 결과의
     * {@link VerifyResult#policyRevision()}로 보호 결과와 같은 정책 스냅샷인지 확인한다.
     * <p>보호 결과나 그 완전성 상태를 재사용하지 않고 입력을 처음부터 다시 탐지한다. 값 변환, 사용자 보호기, 리스너 알림 등
     * 부작용이 없다. 실패 처리·재검사 옵션은 검사에 영향을 주지 않는다.
     * @param input 검사할 입력(보호 결과 등)
     * @param options 호출 옵션(null이면 인스턴스 기본)
     * @return 검사 결과(ok=false면 잔존 항목 포함)
     * @throws io.javaprivacykit.exception.PrivacyKitException 닫힌 엔진(CLOSED), 읽을 수 없는 입력(INVALID_ARGUMENT)
     */
    public VerifyResult verify(CharSequence input,ProtectOptions options){ensureOpen();long start=System.nanoTime();Request rq=request(options);String text=snapshot(input);
        CoreEngine.Result r=verifyWith(text,RequestText.format(input),rq,null);long revision=rq.policy.revision();
        List<Finding> unprotected=new ArrayList<Finding>();for(Candidate c:r.residual)unprotected.add(finding(c,ProtectionAction.REDACT,text,revision));
        return new VerifyResult(unprotected,Math.max(0,r.groups.size()-unprotected.size()),r.completeness,revision,System.nanoTime()-start);}
    /**
     * 잔존 검사(PROT-103, M04). 공개 verify와 보호 후 재검사가 같은 요청 해석으로 입력을 처음부터 다시 탐지한다. 보호 단계의 후보·결정·
     * 완전성을 받지 않으므로(독립 검사) 보호가 COMPLETE여도 원문 잔존·불충분 보호·잘못된 보호를 그대로 찾는다. 값 변환·사용자 보호기·
     * 리스너를 실행하지 않는다. shared가 있으면 같은 요청의 남은 공통 예산을 이어 쓰고, 없으면 독립 검사 예산을 만든다.
     */
    private CoreEngine.Result verifyWith(String text,InputFormat format,Request rq,io.javaprivacykit.internal.text.WorkLimit shared){RecordLayouts.Match match=layout(text,null);
        return engine.verify(text,format,automatic,decisions(text,rq.policy,rq.mode,rq.maskOnly),match==null?Collections.<Candidate>emptyList():match.candidates(),shared);}
    /**
     * 설정한 암호화 키로 값을 AES-GCM 봉투(JPK1:)로 암호화한다.
     * @param value 암호화할 값
     * @return 암호문 봉투
     * @throws io.javaprivacykit.exception.PrivacyKitException 키가 없을 때(INVALID_CONFIG), value가 null일 때(INVALID_ARGUMENT)
     */
    public String encrypt(CharSequence value){ensureOpen();requireArg(value!=null,"value required");return crypto.encrypt(CallerText.text(this,value));}
    /**
     * 설정한 HMAC 키로 유형별 결정적 가명(PSN:)을 만든다. 같은 키·유형·값이면 같은 가명이다.
     * @param type 개인정보 유형(가명 도메인)
     * @param value 가명 처리할 값
     * @return 가명
     * @throws io.javaprivacykit.exception.PrivacyKitException HMAC 키가 없을 때(INVALID_CONFIG), 인자가 null일 때(INVALID_ARGUMENT)
     */
    public String hmac(PrivacyType type,CharSequence value){ensureOpen();requireArg(type!=null&&value!=null,"type and value required");return crypto.hmac(type,CallerText.text(this,value));}
    /**
     * 암호문 봉투를 설정한 키로 복호화한다.
     * @param envelope 암호문 봉투(JPK1:)
     * @return 원래 값
     * @throws io.javaprivacykit.exception.PrivacyKitException 키가 없거나 봉투가 손상되었을 때(INVALID_CONFIG·INTEGRITY_FAILED)
     */
    public String decrypt(String envelope){ensureOpen();return crypto.decrypt(envelope);}
    // ------------------------------------------------------------ 시뮬레이션

    /**
     * 현재 정책 기준 예상 탐지·보호 결과(SIM-01). 설정·원본·Agent·외부 시스템에 부작용이 없다.
     *
     * @param text 입력
     * @return 결과
     */
    public SimulationResult simulate(CharSequence text) {
        return simulate(text, null);
    }

    /**
     * 현재 정책과 변경 예정 정책의 결과를 비교한다(SIM-03, EXT-06).
     *
     * @param text      입력
     * @param candidate 변경 예정 정책(null이면 비교 없음)
     * @return 결과
     */
    public SimulationResult simulate(CharSequence text, Policy candidate) {
        ensureOpen();
        long t0 = System.nanoTime();
        text = stable(text);
        DetectionResult det = detect(text);
        // 현재 결과는 실제 protect와 같은 유효 옵션(기본 보호 옵션의 정책·모드·마스킹 전용)을 쓴다. 명시 후보 정책은 그 정책만 바꾼다.
        // 정책 해석은 protect·verify와 같은 요청 해석(M04)을 한 번만 수행하고, 후보는 그 해석의 정책만 바꾼다.
        Request rq = request(defaultProtect);
        ProtectionResult cur = protectWith(text, rq, true);
        ProtectionResult cand = candidate == null ? null : protectWith(text, rq.withPolicy(candidate), true);
        return simulationResult(det, cur, cand, t0);
    }

    /**
     * 별도로 구성한 후보 인스턴스(탐지 규칙 포함)와 이 인스턴스의 예상 보호 결과를 비교한다. 두 인스턴스 모두 바뀌지 않고, 리스너
     * 알림 등 부작용이 없다.
     *
     * @param text 입력
     * @param candidate 비교할 후보 인스턴스(호출자 소유, 닫지 않음)
     * @return 현재·후보 예상 결과와 유형별 차이
     * @throws io.javaprivacykit.exception.PrivacyKitException candidate가 null일 때(INVALID_ARGUMENT), 어느 한쪽이 닫혔을 때(CLOSED)
     */
    public SimulationResult simulateWith(CharSequence text, PrivacyKit candidate) {
        ensureOpen();
        if (candidate == null) { throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, "candidate kit is required"); }
        candidate.ensureOpen();
        long t0 = System.nanoTime();
        text = stable(text);
        DetectionResult det = detect(text);
        // 각 인스턴스는 자기 기본 옵션을 같은 요청 해석 규칙(M04)으로 해석한다.
        ProtectionResult cur = protectWith(text, request(defaultProtect), true);
        ProtectionResult cand = candidate.protectWith(text, candidate.request(candidate.defaultProtect), true);
        return simulationResult(det, cur, cand, t0);
    }

    private static SimulationResult simulationResult(DetectionResult det, ProtectionResult cur,
                                                     ProtectionResult cand, long t0) {
        List<SimulationResult.Change> changes = new ArrayList<SimulationResult.Change>();
        if (cand != null) {
            Map<String, int[]> counts = new LinkedHashMap<String, int[]>();
            Map<String, ProtectionAction[]> acts = new LinkedHashMap<String, ProtectionAction[]>();
            Map<String, ProtectionResult.Item> before = simulationItems(cur);
            Map<String, ProtectionResult.Item> after = simulationItems(cand);
            Set<String> coordinates = new LinkedHashSet<String>(before.keySet());
            coordinates.addAll(after.keySet());
            java.util.BitSet positionChanges = cur.protectedPositions();
            positionChanges.xor(cand.protectedPositions());
            for (String position : coordinates) {
                ProtectionResult.Item a = before.get(position);
                ProtectionResult.Item b = after.get(position);
                Finding finding = a == null ? b.finding() : a.finding();
                ProtectionAction first = a == null ? ProtectionAction.ALLOW : a.action();
                ProtectionAction second = b == null ? ProtectionAction.ALLOW : b.action();
                int changed = positionChanges.nextSetBit(finding.start());
                if (a == null || b == null || first != second || !java.util.Objects.equals(a.format(), b.format())
                        || changed >= 0 && changed < finding.end()) {
                    String k = finding.type().id() + "|" + first + "|" + second;
                    int[] c = counts.get(k);
                    if (c == null) {
                        counts.put(k, new int[] {1});
                        acts.put(k, new ProtectionAction[] {first, second});
                    } else {
                        c[0]++;
                    }
                }
            }
            for (Map.Entry<String, int[]> e : counts.entrySet()) {
                ProtectionAction[] pa = acts.get(e.getKey());
                changes.add(new SimulationResult.Change(PrivacyType.of(e.getKey().substring(0, e.getKey().indexOf('|'))),
                        pa[0], pa[1], e.getValue()[0]));
            }
        }
        List<String> conflicts = new ArrayList<String>();
        simulationConflicts(cur, conflicts, "current: ");
        if (cand != null) { simulationConflicts(cand, conflicts, "candidate: "); }
        return new SimulationResult(det, cur, cand, changes, conflicts, System.nanoTime() - t0);
    }

    private static void simulationConflicts(ProtectionResult result, List<String> conflicts, String prefix) {
        List<ProtectionResult.Item> items = result.items();
        for (int i = 0; i < items.size(); i++) {
            for (int j = i + 1; j < items.size(); j++) {
                Finding a = items.get(i).finding();
                Finding b = items.get(j).finding();
                if (b.start() >= a.end()) {
                    break; // 해결 단계에서 원문 위치 순서로 정렬된다.
                }
                if (b.start() < a.end() && a.start() < b.end() && items.get(i).action() != items.get(j).action()) {
                    conflicts.add(prefix + a.type() + "(" + items.get(i).action() + ") overlaps " + b.type() + "("
                            + items.get(j).action() + ") at " + Math.max(a.start(), b.start()));
                }
            }
        }
    }

    private static Map<String, ProtectionResult.Item> simulationItems(ProtectionResult result) {
        Map<String, ProtectionResult.Item> out = new LinkedHashMap<String, ProtectionResult.Item>();
        for (ProtectionResult.Item item : result.items()) {
            Finding finding = item.finding();
            out.put(finding.start() + ":" + finding.end() + ":" + finding.type().id() + ":" + finding.ruleId(), item);
        }
        return out;
    }

    /**
     * 양성 시험 사례가 이 규칙 자신의 일치로 보호됐는지(M97, DET-12). 다른 규칙이나 자동 탐지가 같은 출력을 만들어도
     * 이 규칙의 후보가 없으면 개별 규칙 시험은 실패다. 같은 구간에서 경쟁한 후보도 결과 항목에 남으므로 함께 확인한다.
     */
    private static boolean matchedBy(ProtectionResult result, ForcedRule rule) {
        String id = "FORCE:" + rule.id();
        for (ProtectionResult.Item item : result.items()) {
            if (id.equals(item.finding().ruleId())) {
                return true;
            }
        }
        return false;
    }

    /**
     * 등록된 강제 규칙의 합성 테스트 케이스를 실행한다(FORCE-105, DET-12). 실패한 규칙 ID 목록을 돌려준다.
     * 양성 사례(입력과 기대 출력이 다름)는 기대 출력과 일치하고 그 규칙 자신이 일치해야 통과한다(M97).
     *
     * @return 실패한 "규칙ID#케이스번호" 목록(모두 통과하면 빈 목록)
     */
    public List<String> testRules() {
        ensureOpen();
        List<String> failed = new ArrayList<String>();
        for (ForcedRule r : rules.values()) {
            int n = 0;
            for (String[] tc : r.testCases()) {
                n++;
                // 부분·실패·안전 대체 결과는 기대 출력과 문자열이 같아도 통과가 아니다(완전한 보호만 통과, FORCE-105).
                ProtectionResult got = protectWith(tc[0], request(defaultProtect.recheck(false)), true);
                if (got.completeness() != Completeness.COMPLETE && got.completeness() != Completeness.EMPTY || !got.text().equals(tc[1])
                        || !tc[0].equals(tc[1]) && !matchedBy(got, r)) {
                    failed.add(r.id() + "#" + n);
                }
            }
        }
        return failed;
    }

    /**
     *  독립 배치 탐지. 순서와 각 입력의 UTF-16 좌표/검사 상태를 보존한다. 
     *
     * @param inputs 입력 목록
     * @return 목록(변경 불가)
     */
    public List<DetectionResult> detectBatch(List<? extends CharSequence> inputs) {
        return detectBatch(inputs, null);
    }

    /**
     *  배치의 모든 항목에 동일한 호출별 옵션을 적용한다. 외부 리스트 null은 오류, 항목 null은 빈 입력이다. 
     *
     * @param inputs 입력 목록
     * @param options 옵션
     * @return 목록(변경 불가)
     */
    public List<DetectionResult> detectBatch(List<? extends CharSequence> inputs, DetectOptions options) {
        ensureOpen();
        requireArg(inputs != null, "batch inputs required");
        List<DetectionResult> results = new ArrayList<DetectionResult>();
        // 호출자 목록·항목은 한 번만 읽는다. 목록 반복 오류와 항목 문자열 오류는 원문 메시지 없이 처리한다(M08).
        // 기본 요청 문자 예산 안에서 입력과 누적 결과를 각각 제한한다.
        long output = Math.max(maxInputChars, 16 * 1024 * 1024);
        for (CharSequence input : batchSnapshot(inputs, output)) {
            if (Thread.currentThread().isInterrupted()) throw CallerText.batchLimit();
            // 항목 내용의 예상 가능한 거부(레코드 레이아웃 등)는 그 항목의 실패 결과로 남기고 다음 항목을 계속 처리한다(순서 보존).
            try { results.add(detect(input, options)); }
            catch (PrivacyKitException e) { if (!itemRejected(e)) throw e; results.add(new DetectionResult(Collections.<Finding>emptyList(), Completeness.FAILED, rejection(e), input instanceof String ? input.length() : 0, 0L, request(options == null ? DetectOptions.defaults() : options).policy.revision())); /* 정상 항목과 같은 유효 정책 revision(M52) */ }
            if ((output -= results.get(results.size()-1).findings().size()*BATCH_FINDING_COST) < 0) throw CallerText.batchLimit();
        }
        return Collections.unmodifiableList(results);
    }

    /**
     *  독립 배치 보호. 항목별 보호 결과를 그대로 반환하며 원본 목록과 값은 수정하지 않는다. 
     *
     * @param inputs 입력 목록
     * @return 목록(변경 불가)
     */
    public List<ProtectionResult> protectBatch(List<? extends CharSequence> inputs) {
        return protectBatch(inputs, null);
    }

    /**
     *  동일 정책/옵션을 사용하되 항목별 원문 경계 및 작업량 한도를 독립 적용한다. 
     *
     * @param inputs 입력 목록
     * @param options 옵션
     * @return 목록(변경 불가)
     */
    public List<ProtectionResult> protectBatch(List<? extends CharSequence> inputs, ProtectOptions options) {
        ensureOpen();
        requireArg(inputs != null, "batch inputs required");
        List<ProtectionResult> results = new ArrayList<ProtectionResult>();
        // 기본 요청 문자 예산 안에서 입력과 누적 결과를 각각 제한한다.
        long output = Math.max(maxInputChars, 16 * 1024 * 1024);
        for (CharSequence input : batchSnapshot(inputs, output)) {
            if (Thread.currentThread().isInterrupted()) throw CallerText.batchLimit();
            // 거부된 항목은 원문 없이 안전 대체([REDACTED])·FAILED 결과로 남기고 다음 항목을 계속 처리한다.
            try { results.add(protect(input, options)); }
            catch (PrivacyKitException e) { if (!itemRejected(e)) throw e; results.add(new ProtectionResult(MaskPlan.REDACTED, Collections.<ProtectionResult.Item>emptyList(), true, Completeness.FAILED, rejection(e), Collections.<Finding>emptyList(), 0, false, request(options).policy.revision(), 0L)); /* 정상 항목과 같은 유효 정책 revision(M52) */ }
            ProtectionResult last = results.get(results.size()-1);
            if ((output -= last.text().length()+(last.items().size()+last.residual().size())*BATCH_FINDING_COST) < 0) throw CallerText.batchLimit();
        }
        return Collections.unmodifiableList(results);
    }

    /**
     * 배치 항목 사본: 읽을 수 없는 호출자 문자열은 그 항목만 거부하도록 표식 객체로 남긴다(다음 처리에서 같은 INVALID_ARGUMENT가 된다).
     */
    private List<CharSequence> batchSnapshot(List<? extends CharSequence> inputs, long maxChars) {
        return CallbackScope.run(this, () -> CallerText.items(inputs, maxChars, item -> {
            if (item == null || item instanceof RequestText) return item;
            try { return CallerText.text(item); }
            catch (PrivacyKitException e) { return UNREADABLE_ITEM; }
        }));
    }
    // 기본 문자 예산에서 요청당 최대 후보 10만 건을 수용하는 결과당 작업량 환산치다.
    private static final long BATCH_FINDING_COST = 16L * 1024 * 1024 / 100000;
    /** 읽을 수 없는 배치 항목 표식(toString이 항상 실패해 원문 없는 입력 오류가 된다) */
    private static final CharSequence UNREADABLE_ITEM = new CharSequence() {
        @Override public int length() { return 0; }
        @Override public char charAt(int index) { throw new IndexOutOfBoundsException(); }
        @Override public CharSequence subSequence(int start, int end) { throw new IndexOutOfBoundsException(); }
        @Override public String toString() { throw new IllegalStateException(); }
    };
    /** 배치 항목 내용 거부(INVALID_ARGUMENT: 레코드 레이아웃 등)인지. 종료된 인스턴스·잘못된 외부 목록 등 요청 전체 오류는 아니다. */
    private static boolean itemRejected(PrivacyKitException e) { return e.code() == ErrorCode.INVALID_ARGUMENT; }

    /** 항목 거부 진단: ITEM_REJECTED와 원인 코드(레이아웃 코드 또는 INVALID_ARGUMENT). 원문은 포함하지 않는다. */
    private static List<String> rejection(PrivacyKitException e) {
        String m = e.getMessage() == null ? "" : e.getMessage();
        int at = m.lastIndexOf("LAYOUT_");
        return Collections.unmodifiableList(Arrays.asList("ITEM_REJECTED", at >= 0 ? m.substring(at).trim() : ErrorCode.INVALID_ARGUMENT.name()));
    }

    /**
     *  원문, 키, 운영 저장소를 포함하지 않는 독립 인스턴스 상태 스냅샷. close 후에도 조회 가능하다. 
     *
     * @return RuntimeStatus 결과
     */
    public RuntimeStatus status() {
        return new RuntimeStatus(closed.get(), automatic, mode, policy.revision(),
                enabledFor(policy).size(), patterns.size(), rules.size(), maxInputChars, budgetPerChar);
    }

    // ------------------------------------------------------------ 조회·수명주기

    /**
     * 이 인스턴스의 탐지 대상 유형(변경 불가)을 돌려준다.
     *
     * @return 이 인스턴스의 탐지 대상 유형(변경 불가)
     */
    public Set<PrivacyType> enabledTypes() {
        return enabledFor(policy);
    }

    /**
     * 탐지 모드를 돌려준다.
     *
     * @return 탐지 모드
     */
    public DetectionMode mode() {
        return mode;
    }

    /**
     * 적용 정책을 돌려준다.
     *
     * @return 적용 정책
     */
    public Policy policy() {
        return policy;
    }

    /**
     * 등록된 사용자 자동 탐지 패턴(변경 불가)을 돌려준다.
     *
     * @return 등록된 사용자 자동 탐지 패턴(변경 불가)
     */
    public Map<String, DetectionPattern> patterns() {
        return patterns;
    }

    /**
     * 등록된 강제 규칙(변경 불가)을 돌려준다.
     *
     * @return 등록된 강제 규칙(변경 불가)
     */
    public Map<String, ForcedRule> rules() {
        return rules;
    }

    /** 닫는다. 이후 호출은 {@link ErrorCode#CLOSED}로 실패한다. 여러 번 호출해도 안전하다. */
    @Override
    public void close() {
        if(closed.compareAndSet(false,true)&&ownsKeys)crypto.close();
    }

    // ------------------------------------------------------------ 규칙 추천 기준(ADV, M90)

    /*
     * 규칙 추천은 상위 패키지 RuleAdvisor.suggest(kit, request)가 수행한다. 추천은 이 인스턴스의 설정 스냅샷(source)과 코드 지정
     * 재적용 목록, 기존 키를 써야 하므로 공개 API를 늘리지 않고 내부 접근점(SuggestionAccess)으로만 넘긴다. 접근점은 클래스 초기화 때
     * 한 번 등록되며, 추천 계층이 인스턴스를 가지고 있으면 이미 초기화된 상태다.
     */
    static {
        SuggestionAccess.install(PrivacyKit.class, new SuggestionAccess.Port<PrivacyKit, JpkConfig>() {
            @Override
            public JpkConfig source(PrivacyKit kit) {
                kit.ensureOpen();
                return kit.source;
            }

            @Override
            public PrivacyKit candidate(PrivacyKit kit, JpkConfig config) {
                kit.ensureOpen();
                // 후보 설정을 새 빌더에 적용하되 키 파일은 다시 열지 않고(keys: null) 이 인스턴스의 키를 재사용한다.
                Builder candidate = new Builder();
                KitSettings.apply(config.override("keys: null\n"), new ConfigTarget(candidate));
                // Builder로 직접 지정한 옵션(코드 지정)을 같은 순서로 다시 적용해 후보가 이 인스턴스와 같은 조건에서 검증되게 한다.
                for (java.util.function.Consumer<Builder> override : kit.suggestionOverrides) {
                    override.accept(candidate);
                }
                candidate.simulationCrypto = kit.crypto;
                return candidate.build();
            }

            @Override
            public boolean standalone(PrivacyKit kit) {
                return kit.suggestionOverrides.isEmpty();
            }
        });
    }

    private void ensureOpen() {
        if (closed.get()) {
            throw new PrivacyKitException(ErrorCode.CLOSED, "PrivacyKit is closed");
        }
        // 이 인스턴스의 사용자 콜백 안에서 같은 인스턴스로 다시 들어오는 호출·과도한 콜백 중첩은 거부한다(무한 재귀 방지).
        CallbackScope.checkEntry(this);
    }

    /** 유형 배열 인자 검증: null 배열·null 항목은 입력 오류다. */
    private static void requireTypes(PrivacyType[] types){requireArg(types!=null,"types array required");for(PrivacyType t:types)requireArg(t!=null,"type must not be null");}
    private static void requireArg(boolean ok, String why) {
        if (!ok) {
            throw new PrivacyKitException(ErrorCode.INVALID_ARGUMENT, why);
        }
    }

    @Override
    public String toString() {
        return "PrivacyKit[" + mode + ", types=" + enabledFor(policy).size() + ", rules=" + rules.size()
                + ", " + policy + (closed.get() ? ", closed" : "") + "]";
    }

    /** 설정 빌더(스레드 안전하지 않음, build 후 결과는 불변). */
    public static final class Builder {

        /** 빌더를 시작한 설정 스냅샷(규칙 추천 기준) */
        private JpkConfig source;
        private List<java.util.function.Consumer<Builder>> suggestionOverrides;
        private KeyVault simulationCrypto;
        /** 1차 탐지 후보 결함 주입(패키지 전용, 공개 API 아님) */
        private java.util.function.UnaryOperator<java.util.List<io.javaprivacykit.internal.core.Candidate>> firstPassFault;
        /** 결함 주입 시험용: 1차 후보 목록을 바꾼다(누락·오유형·오좌표). 독립 감사와 보호 계획은 실제 경로를 쓴다. */
        Builder firstPassFault(java.util.function.UnaryOperator<java.util.List<io.javaprivacykit.internal.core.Candidate>> fault){this.firstPassFault=fault;return this;}

        // 설정이 정하는 항목의 초기값은 resetConfigured() 한 곳에서 정한다(생성·config 적용 공통).
        private DetectionMode mode;
        /** 모드를 명시했는지(명시하지 않으면 프리셋 권장 모드 적용) */
        private boolean modeSet;
        private final Set<PrivacyType> enabled = new LinkedHashSet<PrivacyType>();
        private final Set<PrivacyType> disabled = new LinkedHashSet<PrivacyType>();
        private final Map<String, Set<String>> extraContext = new HashMap<String, Set<String>>();
        /** 사용자 필드 키 정규식({SafeRegex, 유형 ID}) */
        private final List<Object[]> fieldKeys = new ArrayList<Object[]>();
        private boolean automatic;
        private int contextBefore;
        private int contextAfter;
        private int maxInputChars;
        private int budgetPerChar = 64;
        private Policy policy;
        private final List<io.javaprivacykit.policy.PolicyScope> scopes = new ArrayList<io.javaprivacykit.policy.PolicyScope>();
        private final Map<String, ForcedRule> rules = new LinkedHashMap<String, ForcedRule>();
        private final Map<String, DetectionPattern> patterns = new LinkedHashMap<String, DetectionPattern>();
        private final Set<PrivacyType> dictionaryTypes = new LinkedHashSet<PrivacyType>();
        private List<Map<String,Object>> dictionaries;
        private RecordLayouts layouts;
        /** 유효 설정 지문(M16)용 원본: 사용자 필드 키 정규식과 레이아웃 정의 */
        private final List<String> fieldKeySources = new ArrayList<String>();
        private List<Map<String, Object>> layoutDefinitions;
        private String hmacId; private byte[] hmacKey;
        private String encryptionId; private byte[] encKey;
        private final Map<String, byte[]> decryptKeys = new HashMap<String, byte[]>();
        private final Map<PrivacyType, CustomProtector> customs = new HashMap<PrivacyType, CustomProtector>();
        private final List<ProtectionListener> listeners = new ArrayList<ProtectionListener>();
        private ProtectOptions protectOptions;

        private Builder() {
            resetConfigured();
        }

        /**
         * 설정이 정하는 항목(탐지 모드·자동 탐지·문맥 거리·최대 입력·유형 활성/비활성·문맥 키워드·필드 키·정책·업무 범위·보호 옵션·
         * 패턴·강제 규칙·사전·레이아웃)을 초기 상태로 되돌린다. 리스너·사용자 정의 보호기·키·결함 주입 설정은 그대로 둔다.
         */
        private void resetConfigured() {
            mode = DetectionMode.BALANCED;
            modeSet = false;
            enabled.clear();
            for (TypeInfo i : TypeCatalog.builtIn().all()) {
                if (i.enabledByDefault()) {
                    enabled.add(i.type());
                }
            }
            disabled.clear();
            extraContext.clear();
            fieldKeys.clear();
            fieldKeySources.clear();
            automatic = true;
            contextBefore = 24;
            contextAfter = 8;
            maxInputChars = 16 * 1024 * 1024;
            policy = Policy.defaults();
            scopes.clear();
            rules.clear();
            patterns.clear();
            dictionaryTypes.clear();
            dictionaries = Collections.emptyList();
            layouts = null;
            layoutDefinitions = Collections.emptyList();
            protectOptions = ProtectOptions.defaults();
        }

        /**
         * 설정 스냅샷을 이 빌더에 적용하고 규칙 추천의 기준 설정으로 지정한다({@code PrivacyKit.builder().config(cfg).build()}는
         * {@code PrivacyKit.builder(cfg).build()}와 같다).
         *
         * <p>설정이 정하는 항목(탐지 모드·자동 탐지·문맥 거리·최대 입력·유형 활성/비활성·문맥 키워드·필드 키·정책·업무 범위·보호 옵션·
         * 패턴·강제 규칙·사전·레이아웃)은 앞서 지정한 값을 버리고 이 설정 값으로 바뀐다. 리스너·사용자 정의 보호기와 설정에 키 파일이
         * 없을 때 코드로 지정한 키는 유지한다. 코드로 덧붙일 설정은 이 메서드 뒤에 지정한다(나중 지정이 우선). 설정의 키 파일은 이때
         * 읽는다. 예외가 나면 이 빌더를 버리고 새로 만든다.</p>
         *
         * @param config 적용할 설정(null 불가)
         * @return 이 빌더
         * @throws PrivacyKitException config가 null일 때(INVALID_ARGUMENT), 설정을 적용할 수 없을 때(INVALID_CONFIG),
         *         키 파일을 읽을 수 없을 때(IO_FAILED)
         */
        public Builder config(JpkConfig config) {
            requireArg(config != null, "configuration required");
            List<java.util.function.Consumer<Builder>> earlier = suggestionOverrides;
            // 설정 적용 자체는 코드 지정이 아니므로 추천 재적용 목록에 기록하지 않는다(source가 없으면 기록 중지).
            source = null;
            suggestionOverrides = null;
            resetConfigured();
            KitSettings.apply(config, new ConfigTarget(this));
            source = config;
            // 앞선 코드 지정 가운데 설정이 정하지 않는 항목(사용자 정의 보호기)만 추천 후보 재적용 대상으로 남긴다.
            if (earlier != null) {
                for (java.util.function.Consumer<Builder> op : earlier) {
                    if (op instanceof CustomOverride) {
                        remember(op);
                    }
                }
            }
            return this;
        }

        /**
         *  탐지 모드(기본 BALANCED) 
         *
         * @param m 탐지 모드
         * @return 이 빌더
         */
        public Builder mode(DetectionMode m) {
            requireArg(m != null, "mode required");
            this.mode = m;
            this.modeSet = true;
            remember(b -> b.mode(m));
            return this;
        }

        /**
         *  유형을 탐지 대상에 추가한다(옵트인 유형 활성화 등). 
         *
         * @param types 유형 목록
         * @return 이 빌더
         */
        public Builder enable(PrivacyType... types) {
            requireTypes(types);
            Collections.addAll(enabled, types);
            disabled.removeAll(java.util.Arrays.asList(types));
            if (source != null) {
                PrivacyType[] copy = types.clone();
                remember(b -> b.enable(copy));
            }
            return this;
        }

        /**
         * 유형을 탐지 대상에서 뺀다. 필수 보호층 유형은 뺄 수 없다(KR-09).
         *
         * @throws PrivacyKitException 필수 보호층 유형({@link ErrorCode#INVALID_CONFIG})
         * @param types 유형 목록
         * @return 이 빌더
         */
        public Builder disable(PrivacyType... types) {
            requireTypes(types);
            for (PrivacyType t : types) {
                KitSettings.disable(t); // 필수 보호층 유형은 끌 수 없다(설정 검증과 같은 규칙)
                enabled.remove(t);
                disabled.add(t);
            }
            if (source != null) {
                PrivacyType[] copy = types.clone();
                remember(b -> b.disable(copy));
            }
            return this;
        }

        /**
         *  그룹 전체를 탐지 대상에 추가한다. 
         *
         * @param group 그룹
         * @return 이 빌더
         */
        public Builder enableGroup(TypeGroup group) {
            for (TypeInfo i : TypeCatalog.builtIn().byGroup(group)) {
                enable(i.type());
            }
            return this;
        }

        /**
         *  그룹의 비필수 유형을 뺀다(필수 보호층 유형은 유지). 
         *
         * @param group 그룹
         * @return 이 빌더
         */
        public Builder disableGroup(TypeGroup group) {
            for (TypeInfo i : TypeCatalog.builtIn().byGroup(group)) {
                if (!i.mandatory()) {
                    disable(i.type());
                }
            }
            return this;
        }

        /**
         *  자동 탐지 실행 여부(false여도 강제 규칙은 독립 동작, DET-07) 
         *
         * @param on 사용 여부
         * @return 이 빌더
         */
        public Builder automaticDetection(boolean on) {
            this.automatic = on;
            remember(b -> b.automaticDetection(on));
            return this;
        }

        /**
         *  사전 설정을 불변 설정에서 가져와 빌드 전에 한 번 컴파일한다. 
         *
         * @param source 원본
         * @return 이 빌더
         */
        public Builder dictionaries(JpkConfig source) {
            requireArg(source != null, "dictionary configuration required");
            dictionaryDefinitions(source.entries(JpkConfig.Section.DICTIONARIES));
            remember(b -> b.dictionaries(source));
            return this;
        }

        /**
         *  전문 레이아웃 설정을 불변 설정에서 가져와 빌드 전에 한 번 검증한다. 
         *
         * @param source 원본
         * @return 이 빌더
         */
        public Builder layouts(JpkConfig source) {
            requireArg(source != null, "layout configuration required");
            layoutDefinitions(source.entries(JpkConfig.Section.LAYOUTS));
            remember(b -> b.layouts(source));
            return this;
        }

        /** 사용자 사전 정의를 교체하고 활성 정의의 유형을 탐지 대상으로 기록한다(설정 적용·공개 메서드 공통). */
        private void dictionaryDefinitions(List<Map<String, Object>> definitions) {
            Set<PrivacyType> types = KitSettings.dictionaryTypes(definitions); // 유형 ID 검증을 먼저 끝내고 교체한다
            dictionaryTypes.clear();
            dictionaryTypes.addAll(types);
            dictionaries = definitions;
        }

        /** 전문 레이아웃 정의를 교체하고 빌드 전에 한 번 검증한다(설정 적용·공개 메서드 공통). */
        private void layoutDefinitions(List<Map<String, Object>> definitions) {
            layouts = KitSettings.layouts(definitions);
            layoutDefinitions = definitions; // 유효 설정 지문용 정의(M16)
        }

        /**
         *  문맥 키워드 근접 거리(EXT-05, 후보 앞·뒤 문자 수 0~256) 
         *
         * @param before 수
         * @param after 수
         * @return 이 빌더
         */
        public Builder contextDistance(int before, int after) {
            KitSettings.contextDistance(before, after);
            this.contextBefore = before;
            this.contextAfter = after;
            remember(b -> b.contextDistance(before, after));
            return this;
        }

        /**
         *  사용자 정의 문맥 키워드(EXT-05). 후보 근처에 있으면 해당 유형 근거로 쓴다. 
         *
         * @param keyword 문자열
         * @param type 개인정보 유형
         * @return 이 빌더
         */
        public Builder contextKeyword(String keyword, PrivacyType type) {
            KitSettings.contextKeyword(keyword, type);
            Set<String> s = extraContext.get(keyword);
            if (s == null) {
                s = new HashSet<String>();
                extraContext.put(keyword, s);
            }
            s.add(type.id());
            remember(b -> b.contextKeyword(keyword, type));
            return this;
        }

        /**
         * 사용자 필드 키 정규식(RX-01): JSON 키·key=value 키·XML 요소명·컬럼명이 정규식과 전체 일치하면 그 값을 해당 유형으로
         * 탐지한다(내장 키 사전에 없는 키만). 예: {@code fieldKey("(?i)cust_?no|member_?id", PrivacyType.CUSTOMER_ID)}
         *
         * @throws PrivacyKitException 안전하지 않은 정규식({@link ErrorCode#INVALID_CONFIG})
         * @param keyRegex 문자열
         * @param type 개인정보 유형
         * @return 이 빌더
         */
        public Builder fieldKey(String keyRegex, PrivacyType type) {
            fieldKeys.add(new Object[] {KitSettings.fieldKey(keyRegex, type, fieldKeys.size()), type.id()});
            fieldKeySources.add(keyRegex + "\t" + type.id()); // 유효 설정 지문용 원본 정규식(M16)
            enabled.add(type);
            remember(b -> b.fieldKey(keyRegex, type));
            return this;
        }

        /**
         *  입력 최대 문자 수(초과분은 검사하지 않고 PARTIAL, 보호 시 기본 안전 대체) 
         *
         * @param chars 수
         * @return 이 빌더
         */
        public Builder maxInputChars(int chars) {
            KitSettings.maxInputChars(chars);
            this.maxInputChars = chars;
            remember(b -> b.maxInputChars(chars));
            return this;
        }

        /**
         * 업무 범위별 정책을 등록한다(POL-01/03). 호출 시 {@link ProtectOptions#context}의 신뢰된 범위 정보가 일치하면 이 정책을 쓴다.
         *
         * @param s 범위 정책
         * @return 이 빌더
         * @throws PrivacyKitException null 또는 같은 ID 중복({@link ErrorCode#INVALID_ARGUMENT})
         */
        public Builder scope(io.javaprivacykit.policy.PolicyScope s) {
            requireArg(s != null, "scope required");
            KitSettings.unique(s, scopeIds().contains(s.id()), "duplicate scope id");
            scopes.add(s);
            remember(b -> b.scope(s));
            return this;
        }

        /**
         *  보호 정책(기본: 내장 기본 정책) 
         *
         * @param p 정책
         * @return 이 빌더
         */
        public Builder policy(Policy p) {
            requireArg(p != null, "policy required");
            this.policy = p;
            remember(b -> b.policy(p));
            return this;
        }

        /**
         *  강제 규칙 추가(같은 ID는 거부) 
         *
         * @param r r 값
         * @return 이 빌더
         */
        public Builder rule(ForcedRule r) {
            KitSettings.unique(r, r == null || rules.containsKey(r.id()), "rule required and id must be unique");
            rules.put(r.id(), r);
            remember(b -> b.rule(r));
            return this;
        }

        /**
         * 사용자 자동 탐지 패턴 추가(RX-03, 같은 ID 거부, 최대 256개). 자동 탐지 OFF이면 실행하지 않는다.
         *
         * @param p p 값
         * @return 이 빌더
         */
        public Builder pattern(DetectionPattern p) {
            KitSettings.unique(p, p == null || patterns.containsKey(p.id()), "pattern required and id must be unique");
            KitSettings.patternCount(patterns.size());
            patterns.put(p.id(), p);
            remember(b -> b.pattern(p));
            return this;
        }

        /**
         *  HMAC 가명 키(32바이트, 키 ID 1~32자). 키 바이트는 복사 보관한다. 
         *
         * @param keyId 키 ID
         * @param key 키
         * @return 이 빌더
         */
        public Builder hmacKey(String keyId, byte[] key) {
            KeyVault.validateKey(keyId,key); this.hmacId=keyId; this.hmacKey=key.clone();
            return this;
        }

        /**
         *  암호화 키(AES-256, 32바이트). 같은 키로 복호화도 할 수 있다. 
         *
         * @param keyId 키 ID
         * @param key 키
         * @return 이 빌더
         */
        public Builder encryptionKey(String keyId, byte[] key) {
            KeyVault.validateKey(keyId,key); this.encryptionId=keyId; this.encKey=key.clone();
            return this;
        }

        /**
         *  복호화 전용 키(키 교체 후 이전 키로 만든 봉투 복호화용) 
         *
         * @param keyId 키 ID
         * @param key 키
         * @return 이 빌더
         */
        public Builder decryptionKey(String keyId, byte[] key) {
            KeyVault.validateKey(keyId,key); decryptKeys.put(keyId,key.clone());
            return this;
        }

        /**
         *  CUSTOM 액션 처리기(신뢰된 개발자 코드만, 설정에서 클래스 로딩 없음) 
         *
         * @param type 개인정보 유형
         * @param p p 값
         * @return 이 빌더
         */
        public Builder customProtector(PrivacyType type, CustomProtector p) {
            requireArg(type != null && p != null, "type and protector required");
            customs.put(type, p);
            remember(new CustomOverride(type, p));
            return this;
        }

        /**
         *  인스턴스 기본 보호 옵션(호출별 옵션을 주지 않은 protect·mask에 적용, 기본: 안전 대체·재검사) 
         *
         * @param o o 값
         * @return 이 빌더
         */
        public Builder protectOptions(ProtectOptions o) {
            requireArg(o != null, "options required");
            this.protectOptions = o;
            remember(b -> b.protectOptions(o));
            return this;
        }

        /**
         *  NOTIFY 이벤트 리스너(원문 없는 로컬 이벤트) 
         *
         * @param l l 값
         * @return 이 빌더
         */
        public Builder listener(ProtectionListener l) {
            requireArg(l != null, "listener required");
            listeners.add(l);
            return this;
        }

        private void remember(java.util.function.Consumer<Builder> operation) {
            if (source != null) {
                if (suggestionOverrides == null) {
                    suggestionOverrides = new ArrayList<java.util.function.Consumer<Builder>>();
                }
                suggestionOverrides.add(operation);
            }
        }

        /** 등록된 업무 범위 ID 집합 */
        private Set<String> scopeIds() {
            Set<String> ids = new HashSet<String>();
            for (io.javaprivacykit.policy.PolicyScope e : scopes) {
                ids.add(e.id());
            }
            return ids;
        }

        /**
         * 새 인스턴스를 돌려준다.
         *
         * @return 새 인스턴스
         */
        public PrivacyKit build() {
            // 내부 컴파일러의 거부 사유에 입력 원문이 포함될 수 있으므로 공개 오류로 변환한다.
            try { return new PrivacyKit(this); }
            catch (IllegalArgumentException rejected) {
                throw new PrivacyKitException(ErrorCode.INVALID_CONFIG, "kit configuration rejected");
            }
        }

        /** 사용자 정의 보호기 코드 지정(설정이 정하지 않는 항목). 설정을 다시 적용해도 추천 후보 재적용 대상으로 남긴다. */
        private static final class CustomOverride implements java.util.function.Consumer<Builder> {
            private final PrivacyType type;
            private final CustomProtector protector;

            CustomOverride(PrivacyType type, CustomProtector protector) {
                this.type = type;
                this.protector = protector;
            }

            @Override
            public void accept(Builder b) {
                b.customProtector(type, protector);
            }
        }
    }

    /**
     * 설정 스냅샷(JpkConfig)이 엔진 빌더에 적용되는 대상(M90). 설정 패키지는 공개 퍼사드를 참조하지 않고 내부 계약
     * {@link KitSettings.Target}으로만 값을 넘기며, 각 값은 같은 이름의 공개 빌더 메서드를 거쳐 같은 검증을 받는다.
     */
    private static final class ConfigTarget implements KitSettings.Target {
        private final Builder b;

        ConfigTarget(Builder b) {
            this.b = b;
        }

        @Override public void mode(DetectionMode mode) { b.mode(mode); }
        @Override public void automaticDetection(boolean on) { b.automaticDetection(on); }
        @Override public void contextDistance(int before, int after) { b.contextDistance(before, after); }
        @Override public void maxInputChars(int chars) { b.maxInputChars(chars); }
        @Override public void enable(PrivacyType type) { b.enable(type); }
        @Override public void disable(PrivacyType type) { b.disable(type); }
        @Override public void contextKeyword(String keyword, PrivacyType type) { b.contextKeyword(keyword, type); }
        @Override public void fieldKey(String keyRegex, PrivacyType type) { b.fieldKey(keyRegex, type); }
        @Override public void policy(Policy policy) { b.policy(policy); }
        @Override public void scope(io.javaprivacykit.policy.PolicyScope scope) { b.scope(scope); }
        @Override public void protectOptions(ProtectOptions options) { b.protectOptions(options); }
        @Override public void pattern(DetectionPattern pattern) { b.pattern(pattern); }
        @Override public void rule(ForcedRule rule) { b.rule(rule); }
        @Override public void dictionaries(List<Map<String, Object>> definitions) { b.dictionaryDefinitions(definitions); }
        @Override public void layouts(List<Map<String, Object>> definitions) { b.layoutDefinitions(definitions); }
        @Override public void hmacKey(String keyId, byte[] key) { b.hmacKey(keyId, key); }
        @Override public void encryptionKey(String keyId, byte[] key) { b.encryptionKey(keyId, key); }
        @Override public void decryptionKey(String keyId, byte[] key) { b.decryptionKey(keyId, key); }
    }
}
