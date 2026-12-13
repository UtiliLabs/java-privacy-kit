package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.MandatoryProtection;
import io.javaprivacykit.internal.rule.ProtectionMarks;
import io.javaprivacykit.internal.text.PhoneFacts;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.protection.InputFormat;
import io.javaprivacykit.validation.ValidatorResult;

/** 명시 구조에서 역할을 판정해 원문 좌표 후보로 변환한다. */
public final class FieldEvidence implements Detector {
    private final FieldStructure syntax; private final RoleDictionary roles;
    public FieldEvidence(FieldStructure syntax,RoleDictionary roles){this.syntax=syntax;this.roles=roles;}
    public void collect(SourceText input,LexicalIndex index,CandidateSink sink,WorkLimit limit){
        if(StructuredFields.format(input)!=InputFormat.TEXT){
            java.util.Set<Long> seen=new java.util.HashSet<Long>();
            InputFormat format=StructuredFields.format(input);
            // CSV·TSV 머리글 칸도 데이터다: 칸 안의 로그형 key=value("password=…")는 칸 범위 안에서만 필드로 읽는다.
            if(format==InputFormat.CSV||format==InputFormat.TSV){DelimitedStructure.Table table=DelimitedStructure.read(input.original(),format==InputFormat.CSV?',':'\t',limit);
                if(table.complete&&!table.rows.isEmpty())for(DelimitedStructure.Cell c:table.rows.get(0).cells)if(c.valueEnd-c.valueStart>2)nested(input.original(),c.valueStart,c.valueEnd,c.quoted,sink,limit);}
            java.util.List<StructuredFields.Value> values=StructuredFields.read(input,limit);
            // 공개 인증서뿐인 값(YAML block 본문 행 묶음 포함)은 인증서 필드 후보를 내지 않는다(PEM 탐지기의 탐지 전용 결과 유지, M46).
            java.util.Set<StructuredFields.Value> publicCertificates=PemFacts.publicCertificates(input.original(),values,limit);
            for(StructuredFields.Value v:values){
                // 머리글·키의 퍼센트 인코딩(pass%77ord)도 역할 판정 전에 푼다(값은 원문 그대로).
                String key=HttpRequestFacts.decodeKey(v.key);
                if(publicCertificates.contains(v)&&roles.lookup(key).contains(PrivacyType.CERTIFICATE))continue;
                // 따옴표 없는 null은 JSON·YAML에서만 null 값이다(Properties·CSV·XML에서는 문자 그대로의 값).
                emit(input.original(),key,v.start,v.end,v.quoted||format!=InputFormat.JSON&&format!=InputFormat.YAML,sink,limit,true);
                // 구조화 값 안의 로그형 필드("password=…" 문자열 셀)도 같은 값 범위 안에서만 필드 근거로 읽는다.
                // CSV·TSV 인용 셀은 "" 이스케이프를 풀어 논리 값에서 경계를 정하고 원문 좌표로 되돌린다.
                if(v.end-v.start>2&&seen.add(((long)v.start<<32)|v.end))nested(input.original(),v.start,v.end,v.quoted&&(format==InputFormat.CSV||format==InputFormat.TSV),sink,limit);}
            return;
        }
        java.util.List<SqlRegions.Region> sql=input.sqlRegions(limit);
        String s=input.view();
        // 자격증명 값 경계의 행 끝·인용 상태는 요청 단위 증분 행 커서로 재사용한다(FQA-05).
        LineScan lines=new LineScan(s);
        // 텍스트 안의 JSON·XML 조각: 말단 값마다 자신·조상 키 역할 후보(독립 감사와 같은 중립 구조 모델).
        java.util.List<int[]> fragments=new java.util.ArrayList<int[]>();
        java.util.Set<Long> scalarSeen=new java.util.HashSet<Long>();
        for(EmbeddedStructures.Value v:EmbeddedStructures.scan(s,limit,key->!roles.lookup(key).isEmpty(),fragments,false)){
            emit(input.original(),v.key,input.start(v.start),input.end(v.end),true,sink,limit);
            // 조각 스칼라 값 안의 로그형 key=value(XML 요소 본문의 "password=…")도 값 범위 안에서만 필드로 읽는다(독립 감사와 같은 범위).
            if(v.end-v.start>2&&scalarSeen.add(((long)v.start<<32)|v.end))nested(input.original(),input.start(v.start),input.end(v.end),false,sink,limit);
        }
        String validated=null;
        for(FieldStructure.Field f:syntax.scan(input,limit,sql)){
            // 조각 내부의 키·값은 위 구조 모델이 이미 처리했다(중첩 객체 전체를 값으로 보지 않음).
            if(IndependentAudit.inside(fragments,f.keyStart,limit))continue;
            String key=HttpRequestFacts.decodeKey(s.substring(f.keyStart,f.keyEnd));
            // 여러 단어 키("duplication information=", "주민 등록 번호="): 앞 단어를 붙인 가장 긴 역할 키를 쓴다.
            int compound=FieldStructure.compoundStart(s,f.keyStart,f.keyEnd,k->!roles.lookup(k).isEmpty(),limit);
            if(compound<f.keyStart)key=s.substring(compound,f.keyEnd);
            // 검증 오류 기록("field=customer name, rejectedValue=김가온"): 거부 값의 역할은 앞의 field 값이 정한다.
            String normalized=RoleDictionary.normalize(key);
            if(normalized.equals("field")){validated=s.substring(f.valueStart,f.valueEnd).trim();continue;}
            if(normalized.equals("rejectedvalue")&&validated!=null){key=validated;validated=null;}
            int valueStart=f.valueStart,valueEnd=f.valueEnd;
            // Spring 바인딩 오류("on field 'customerName': rejected value [김가온]")는 대괄호 안이 값이다.
            int[] rejected=ValueBoundary.rejectedValue(s,valueStart,valueEnd<s.length()?valueEnd+1:valueEnd);if(rejected!=null){valueStart=rejected[0];valueEnd=rejected[1];}
            // 값 뒤에 여러 단어 역할 키("… 휴대 전화 번호=")가 이어지면 그 앞에서 값이 끝난다.
            for(int q=valueStart;q<valueEnd&&!f.quoted;q++)if(s.charAt(q)==' '&&FieldStructure.compoundKeyAhead(s,q,k->!roles.lookup(k).isEmpty(),limit)){valueEnd=q;break;}
            if(RoleDictionary.systemName(s,f.keyStart,RoleDictionary.normalize(key)))continue;
            // 자격증명 필드는 독립 감사와 같은 자격증명 값 경계로 다시 정한다(괄호·공백 포함 값, 끝 구두점·다음 필드 제외, 닫히지 않은 인용은 행 끝까지).
            if(credentialKey(key)&&!HttpRequestFacts.insideRequestTarget(s,f.valueStart,limit)){
                // 인증 헤더의 auth-param 목록(Digest username=…, response=…)은 스킴을 포함한 전체가 자격증명이다.
                int params=roles.lookup(key).contains(PrivacyType.AUTH_HEADER)&&!f.quoted?ValueBoundary.authParamsEnd(s,f.valueStart,limit):-1;
                if(params>0){emitCredential(input.original(),key,input.start(f.valueStart),input.end(params),sink,limit,true,false);continue;}
                int[] v=ValueBoundary.credential(lines,f.quoted?f.valueStart-1:f.valueStart,lines.enclosingQuote(f.keyStart,limit),limit);
                if(v!=null)emitCredential(input.original(),key,input.start(v[0]),input.end(v[1]),sink,limit,false,v.length>2);continue;}
            // 닫히지 않은 필드 값(미종결 JSON·인용 조각)은 값 끝을 확정할 수 없으므로 내부 오류가 아니라 구조 불완전(PARTIAL)이다(M49).
            if(!f.closed)throw new IllegalArgumentException("INPUT_STRUCTURE_INCOMPLETE_UNCLOSED_FIELD");
            // 형식 검사는 정규화 좌표에서 끝내고, 편집할 때만 원문의 끝 좌표로 복원한다.
            final int base=valueStart;
            emit(input.original(),key,input.start(base),input.end(valueEnd),f.quoted,sink,limit,false,
                    s.substring(base,valueEnd),n->input.start(base+n),n->input.end(base+n));
        }
    }
    /** 구조화 스칼라 값 [a,b) 안의 key=value 필드를 값 범위 밖으로 넘지 않게 탐지한다(원문 좌표로 사상). */
    private void nested(String original,int a,int b,boolean doubledQuotes,CandidateSink sink,WorkLimit limit){
        String raw=original.substring(a,b);if(raw.indexOf('=')<0&&raw.indexOf(':')<0)return;
        // 논리 값과 논리→원문 좌표 표: CSV·TSV 인용 셀의 "" 는 문자 " 하나다.
        StringBuilder logical=new StringBuilder(raw.length());int[] map=new int[raw.length()+1];
        for(int i=0;i<raw.length();){limit.spend(1);map[logical.length()]=i;
            if(doubledQuotes&&raw.charAt(i)=='"'&&i+1<raw.length()&&raw.charAt(i+1)=='"'){logical.append('"');i+=2;}else{logical.append(raw.charAt(i));i++;}}
        map[logical.length()]=raw.length();
        String value=logical.toString();
        // 이스케이프된 JSON 문자열·중첩 객체 값은 인코딩/구조 경로(EncodedEvidence·내장 조각)가 원문 좌표로 처리한다.
        if(value.indexOf("\\\"")>=0||value.startsWith("{")||value.startsWith("["))return;
        SourceText inner=new SourceText(value,value.length(),limit);String s=inner.view();LineScan lines=new LineScan(s);
        for(FieldStructure.Field f:syntax.scan(inner,limit)){
            String key=HttpRequestFacts.decodeKey(s.substring(f.keyStart,f.keyEnd));
            if(credentialKey(key)){int[] v=ValueBoundary.credential(lines,f.quoted?f.valueStart-1:f.valueStart,(char)0,limit);if(v!=null)emitCredential(original,key,a+map[inner.start(v[0])],a+map[inner.end(v[1])],sink,limit,false,v.length>2);continue;}
            if(f.closed)emit(original,key,a+map[inner.start(f.valueStart)],a+map[inner.end(f.valueEnd)],f.quoted,sink,limit,false,
                    s.substring(f.valueStart,f.valueEnd),n->a+map[inner.start(f.valueStart+n)],n->a+map[inner.end(f.valueStart+n)]);
        }
    }
    /** 키 역할이 인증정보(쿠키 목록 제외)인지 */
    private boolean credentialKey(String key){for(PrivacyType t:roles.lookup(key))if(MandatoryProtection.authentication(t)&&!t.equals(PrivacyType.COOKIE))return true;return false;}
    /** 로그 텍스트의 자격증명 값: 기록된 문자 값이므로 null·false도 값이다(자리표시자만 제외). */
    /** unclosed: 닫히지 않은 인용 값(값 끝 불확정)이면 후보에 UNCLOSED_EVIDENCE를 붙여 엔진이 부분 완료로 알리게 한다(M35). */
    private void emitCredential(String source,String key,int a,int b,CandidateSink sink,WorkLimit limit,boolean whole,boolean unclosed){
        String value=source.substring(a,b);if(value.trim().isEmpty()||LiteralSyntax.placeholder(value.trim()))return;
        for(PrivacyType type:roles.lookup(key)){limit.spend(1);if(!MandatoryProtection.authentication(type))continue;
            // 공개 인증서뿐인 인증서 필드는 개인키 묶음으로 보호하지 않는다(PEM 탐지기가 공개 인증서를 탐지 전용으로 낸다, M46).
            if(type.equals(PrivacyType.CERTIFICATE)&&PemFacts.publicOnly(value))continue;
            // whole: 스킴까지 자격증명인 auth-param 목록. 그 밖의 인증 헤더는 스킴(Bearer 등)을 보존한다.
            int start=type.equals(PrivacyType.AUTH_HEADER)&&!whole?IndependentAudit.schemeEnd(source,a,b):a;
            Candidate c=new Candidate(start,b,type,type.id()+".field",Candidate.Origin.FIELD,90,0,ValidatorResult.NOT_APPLICABLE,null,null);
            sink.add(unclosed?c.evidence(ValueBoundary.UNCLOSED_EVIDENCE):c);}
    }
    /** 숫자만으로 된 값이 11자리 휴대전화 번호 2개 이상으로 정확히 나뉘면 번호별 후보를 추가하고 true를 돌려준다. */
    private static boolean phoneRun(int at,String digits,CandidateSink sink,WorkLimit limit,java.util.function.IntUnaryOperator begin,java.util.function.IntUnaryOperator end){
        int n=digits.length();if(n<22||n%11!=0||PhoneFacts.parse(digits)!=null)return false;
        // 보호 결과 재검사: 가림 문자(*)는 같은 자리의 숫자로 보고 번호 형태를 판정한다(검사와 보호가 같은 경계를 쓰도록).
        StringBuilder shape=new StringBuilder(n);
        for(int i=0;i<n;i++){char c=digits.charAt(i);if(SyntaxChars.digit(c))shape.append(c);else if(ProtectionMarks.mask(c))shape.append('0');else return false;}
        for(int i=0;i<n;i+=11){limit.spend(11);PhoneFacts.Span p=PhoneFacts.parse(shape.substring(i,i+11));if(p==null||!p.type.equals(PrivacyType.PHONE_MOBILE))return false;}
        for(int i=0;i<n;i+=11)sink.add(new Candidate(begin.applyAsInt(at+i),end.applyAsInt(at+i+11),PrivacyType.PHONE_MOBILE,"PHONE_MOBILE.field",Candidate.Origin.FIELD,90,0,ValidatorResult.NOT_APPLICABLE,null,null));
        return true;
    }
    /**
     * 자유 로그에서 필드와 같은 위치로 시작하는 완전한 형식만 접미 문구와 분리한다.
     * 공백을 포함하는 전화번호를 먼저 끝까지 읽으며, 불확실하면 원래 필드 경계를 유지한다.
     */
    private static int formattedEnd(PrivacyType declared,String value,WorkLimit work){
        boolean phone=false;
        String format=declared.id();
        switch(format){
            case "PHONE": case "PHONE_MOBILE": case "PHONE_LANDLINE": case "PHONE_INTL":
                phone=true;
                format=value.startsWith("+")?"PHONE_INTL":value.startsWith("01")?"PHONE_MOBILE":"PHONE_LANDLINE";
                break;
            case "IP": format=value.indexOf(':')>=0?"IPV6":"IPV4";break;
            case "EMAIL": case "IPV4": case "IPV6": case "MAC": break;
            default: return value.length();
        }
        // 재검사에서도 부분 가림 위치를 한 자리로 읽되, 실제 검증·보호 여부는 원문에서 판정한다.
        // 전화·IP·MAC의 최대 문법 길이 안에서만 모양을 복원해 긴 접미부를 복사하지 않는다.
        String shape=value;
        if(!"EMAIL".equals(format)){
            int window=Math.min(value.length(),48);
            StringBuilder masked=null;
            for(int i=0;i<window;i++){
                work.spend(1);
                if(!ProtectionMarks.mask(value.charAt(i)))continue;
                if(masked==null)masked=new StringBuilder(value.substring(0,window));
                masked.setCharAt(i,'1');
            }
            if(masked!=null)shape=masked.toString();
        }
        BuiltinFormats.Span span=BuiltinFormats.at(format,shape,0,work);
        if(span==null||span.start!=0||span.end>=value.length()||!Character.isWhitespace(value.charAt(span.end)))
            return value.length();
        String prefix=value.substring(0,span.end);
        if(phone){
            PhoneFacts.Span parsed=PhoneFacts.parse(prefix);
            if(parsed==null||declared.equals(PrivacyType.PHONE_INTL)&&!value.startsWith("+"))return value.length();
            // 공백 뒤 숫자는 이어지는 번호의 일부일 수 있으므로 문구로 단정하지 않는다.
            int p=span.end;
            while(p<value.length()&&Character.isWhitespace(value.charAt(p))){work.spend(1);p++;}
            if(p<value.length()&&Character.isDigit(value.charAt(p)))return value.length();
        }else if(Validators.forType(PrivacyType.of(format),shape.substring(0,span.end))!=ValidatorResult.PASSED)return value.length();
        return span.end;
    }

    private void emit(String source,String key,int a,int b,boolean quoted,CandidateSink sink,WorkLimit limit){
        emit(source,key,a,b,quoted,sink,limit,false);
    }
    private void emit(String source,String key,int a,int b,boolean quoted,CandidateSink sink,WorkLimit limit,boolean scalar){
        emit(source,key,a,b,quoted,sink,limit,scalar,source.substring(a,b),n->a+n,n->a+n);
    }
    private void emit(String source,String key,int a,int b,boolean quoted,CandidateSink sink,WorkLimit limit,boolean scalar,
                      String value,java.util.function.IntUnaryOperator originalStart,java.util.function.IntUnaryOperator originalEnd){
        String logical=value.trim();
        if(logical.isEmpty()||LiteralSyntax.placeholder(logical)||(!quoted&&logical.equalsIgnoreCase("null")))return;
        java.util.Set<PrivacyType> types=roles.lookup(key);java.util.Set<PrivacyType> seen=new java.util.HashSet<PrivacyType>();
        for(PrivacyType declared:types){
            // 가상 역할(이름·주소·전화·IP)과 전화 필드는 값 형식으로 실제 유형을 정한다("전화번호: 02-123-4567" → 유선, "ip=::" → IPv6).
            // 포함 후보 경쟁 전에 경계를 확정한다. 인용·구조화 값과 다른 역할의 범위는 그대로 둔다.
            int width=scalar||quoted?value.length():formattedEnd(declared,value,limit);
            String field=width==value.length()?logical:value.substring(0,width);
            limit.spend(1);PrivacyType type=RoleDictionary.resolve(declared,field,limit);if(type==null||!seen.add(type))continue;
            // 구조화·내장 조각 필드도 공개 인증서뿐인 인증서 값은 개인키 묶음으로 보호하지 않는다(PEM 탐지기의 탐지 전용 결과 유지, M46).
            if(type.equals(PrivacyType.CERTIFICATE)&&PemFacts.publicOnly(logical))continue;
            // 전화 필드의 구분자 없는 연속 번호(M81): 값 전체가 하나의 번호로 해석되지 않고 11자리 휴대전화 번호들로 정확히 나뉘면 번호마다 후보를 낸다.
            if(type.equals(PrivacyType.PHONE_MOBILE)&&phoneRun(value.indexOf(logical),logical,sink,limit,originalStart,originalEnd))continue;
            // 인증 헤더 값은 스킴(Bearer·Basic 등)을 보존하고 그 뒤 자격증명만 후보로 한다(독립 감사와 같은 경계).
            int start=type.equals(PrivacyType.AUTH_HEADER)?IndependentAudit.schemeEnd(source,a,b):a,fieldEnd=width==value.length()?b:originalEnd.applyAsInt(width),end=fieldEnd;
            // 점수·금액 필드는 숫자 값만 후보다("신용점수: 785점 확인" → 785). 숫자로 시작하지 않으면 값 전체를 쓴다.
            // 구조화 스칼라는 단위까지 하나의 값이며 자유 문장만 숫자에서 끊는다.
            if(!scalar&&ValueBoundary.NUMERIC_FIELDS.contains(type.id())){int n=ValueBoundary.numericEnd(value,0,value.length());if(n>0)end=originalEnd.applyAsInt(n);}
            sink.add(new Candidate(start,end,type,type.id()+".field",Candidate.Origin.FIELD,90,0,Validators.forType(type,start==a&&end==fieldEnd?field:source.substring(start,end).trim()),null,null));
        }
    }
}
