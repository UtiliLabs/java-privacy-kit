package io.javaprivacykit.internal.rule;
import java.util.*;
import io.javaprivacykit.classification.*;
/**
 * 내장 규칙 식별자 메타데이터(규칙 ID·유형·탐지 방식·검증기·탐지기). 실행 경로와 분리되어 있으며 공개 규칙 카탈로그(RuleCatalog)와
 * 정책의 규칙 ID 검증(Policy)이 같은 원본을 쓰도록 하위 계층에 둔다(M90).
 */
public final class RuleMetadata {
 private RuleMetadata(){}
 /** 내장 규칙 1건(불변). */
 public static final class Rule {
  private final String id,validator,detector;private final PrivacyType type;private final DetectionMethod method;
  Rule(String[] r){id=r[0];type=PrivacyType.of(r[1]);method=DetectionMethod.valueOf(r[2]);validator=r[3];detector=r[4];}
  /** @return 규칙 ID */
  public String id(){return id;}
  /** @return 보호 유형 */
  public PrivacyType type(){return type;}
  /** @return 탐지 방식 */
  public DetectionMethod method(){return method;}
  /** @return 검증기 이름(없으면 빈 문자열) */
  public String validator(){return validator;}
  /** @return 탐지기 이름 */
  public String detector(){return detector;}
  /** @return 필수 보호층 유형 규칙이면 true(비활성화·교체 불가) */
  public boolean mandatory(){return MandatoryProtection.appliesTo(type);}
 }
 /** 규칙 목록·ID 색인은 유형 카탈로그를 처음 쓸 때 한 번 만든다. */
 private static final class Holder {
  static final List<Rule> RULES;static final Map<String,Rule> BY_ID;
  static{List<Rule> l=new ArrayList<Rule>();Map<String,Rule> m=new LinkedHashMap<String,Rule>();for(String[] r:rows()){Rule x=new Rule(r);l.add(x);m.put(x.id,x);}RULES=Collections.unmodifiableList(l);BY_ID=Collections.unmodifiableMap(m);}
 }
 /** @return 전체 내장 규칙(선언 순서, 변경 불가) */
 public static List<Rule> rules(){return Holder.RULES;}
 /** @return ID로 찾은 내장 규칙(없으면 null) */
 public static Rule find(String id){return id==null?null:Holder.BY_ID.get(id);}
 private static List<String[]> rows(){Map<String,String[]> rows=new LinkedHashMap<String,String[]>();
String[][] fixed = {
            {"RRN_KR.pattern", "RRN_KR", "VALIDATED_PATTERN", "rrn-date", "NUMBER"},
            {"FOREIGN_REG_KR.pattern", "FOREIGN_REG_KR", "VALIDATED_PATTERN", "rrn-date", "NUMBER"},
            {"CORPORATE_REG_KR.checksum", "CORPORATE_REG_KR", "VALIDATED_PATTERN", "crn", "NUMBER"},
            {"BUSINESS_REG_KR.checksum", "BUSINESS_REG_KR", "VALIDATED_PATTERN", "brn", "NUMBER"},
            {"PHONE_MOBILE.pattern", "PHONE_MOBILE", "PATTERN", "", "NUMBER"},
            {"PHONE_LANDLINE.pattern", "PHONE_LANDLINE", "PATTERN", "", "NUMBER"},
            {"PHONE_INTL.e164", "PHONE_INTL", "PATTERN", "", "NUMBER"},
            {"CARD_PAN.luhn", "CARD_PAN", "VALIDATED_PATTERN", "luhn", "NUMBER"},
            {"DRIVER_LICENSE.pattern", "DRIVER_LICENSE", "PATTERN", "", "NUMBER"},
            {"BANK_ACCOUNT.context", "BANK_ACCOUNT", "PATTERN_CONTEXT", "", "NUMBER"},
            {"POSTAL_CODE.context", "POSTAL_CODE", "PATTERN_CONTEXT", "", "NUMBER"},
            {"IPV4.pattern", "IPV4", "PATTERN", "ipv4", "NUMBER"},
            {"EMAIL.pattern", "EMAIL", "PATTERN", "email", "TOKEN"},
            {"SERVICE_TOKEN.prefix", "SERVICE_TOKEN", "STRUCTURE", "", "TOKEN"},
            {"JWT.structure", "JWT", "STRUCTURE", "jwt-header", "TOKEN"},
            {"PEM_PRIVATE_KEY.pem", "PEM_PRIVATE_KEY", "STRUCTURE", "", "TOKEN"},
            {"SSH_PRIVATE_KEY.pem", "SSH_PRIVATE_KEY", "STRUCTURE", "", "TOKEN"},
            {"PUBLIC_CERTIFICATE.pem", "PUBLIC_CERTIFICATE", "STRUCTURE", "", "TOKEN"},
            {"URI_USERINFO.structure", "URI_USERINFO", "STRUCTURE", "", "TOKEN"},
            {"JDBC_URL.prefix", "JDBC_URL", "PATTERN", "", "TOKEN"},
            {"BEARER_TOKEN.scheme", "BEARER_TOKEN", "STRUCTURE", "", "TOKEN"},
            {"BASIC_AUTH.scheme", "BASIC_AUTH", "STRUCTURE", "basic-credential", "TOKEN"},
            {"AUTH_HEADER.structure", "AUTH_HEADER", "STRUCTURE", "", "TOKEN"},
            {"VIN.pattern", "VIN", "VALIDATED_PATTERN", "vin", "TOKEN"},
            {"IBAN.mod97", "IBAN", "VALIDATED_PATTERN", "iban", "TOKEN"},
            {"SWIFT_BIC.context", "SWIFT_BIC", "PATTERN_CONTEXT", "", "TOKEN"},
            {"PASSPORT.pattern", "PASSPORT", "PATTERN_CONTEXT", "", "TOKEN"},
            {"CI.base64", "CI", "PATTERN_CONTEXT", "", "TOKEN"},
            {"DI.base64", "DI", "PATTERN_CONTEXT", "", "TOKEN"},
            {"MAC.pattern", "MAC", "PATTERN", "", "TOKEN"},
            {"IPV6.pattern", "IPV6", "PATTERN", "ipv6", "TOKEN"},
            {"INTERNAL_URL.host", "INTERNAL_URL", "PATTERN_CONTEXT", "", "SYSTEM"},
            {"INTERNAL_HOST.suffix", "INTERNAL_HOST", "PATTERN_CONTEXT", "", "SYSTEM"},
            {"CONNECTION_STRING.pairs", "CONNECTION_STRING", "STRUCTURE", "", "SYSTEM"},
            {"FILE_PATH.pattern", "FILE_PATH", "PATTERN", "", "SYSTEM"},
            {"CERTIFICATE.bundle", "CERTIFICATE", "STRUCTURE", "", "SYSTEM"},
            {"NAME_KR.context", "NAME_KR", "DICTIONARY_CONTEXT", "", "KOREAN"},
            {"ADDRESS_ROAD.pattern", "ADDRESS_ROAD", "DICTIONARY_CONTEXT", "", "KOREAN"},
            {"ADDRESS_LOT.pattern", "ADDRESS_LOT", "DICTIONARY_CONTEXT", "", "KOREAN"},
            {"VEHICLE_PLATE.general", "VEHICLE_PLATE", "PATTERN", "", "KOREAN"},
            {"DOB.context", "DOB", "PATTERN_CONTEXT", "date", "KOREAN"},
            {"GPS.pair", "GPS", "PATTERN", "", "KOREAN"},
        };
for(String[] r:fixed)rows.put(r[0],r);
 for(TypeInfo t:TypeCatalog.builtIn().all()){String id=t.type().id();if(t.detectionMethod()!=DetectionMethod.EXPLICIT){put(rows,id+".field",id,"CONTEXT","FIELD");put(rows,id+".relation",id,"PATTERN_CONTEXT","FIELD");put(rows,"SQL."+id,id,"STRUCTURE","FIELD");}}
 put(rows,"COOKIE.field","COOKIE","STRUCTURE","FIELD");
 return Collections.unmodifiableList(new ArrayList<String[]>(rows.values()));}
 private static void put(Map<String,String[]> m,String id,String type,String method,String detector){if(!m.containsKey(id))m.put(id,new String[]{id,type,method,"",detector});}
 public static String formatId(String type){switch(type){case "BUSINESS_REG_KR":case "CORPORATE_REG_KR":return type+".checksum";case "CARD_PAN":return type+".luhn";case "PHONE_INTL":return type+".e164";case "JWT":case "URI_USERINFO":return type+".structure";case "JDBC_URL":return type+".prefix";case "IBAN":return type+".mod97";case "BEARER_TOKEN":case "BASIC_AUTH":return type+".scheme";case "VEHICLE_PLATE":return type+".general";default:return type+".pattern";}}
}
