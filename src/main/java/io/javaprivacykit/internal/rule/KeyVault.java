package io.javaprivacykit.internal.rule;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.exception.ErrorCode;
import io.javaprivacykit.exception.PrivacyKitException;
import java.nio.*;
import java.nio.charset.*;
import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.util.*;

/** 신규 코어의 키 저장소. 공개된 JPK1/PSN/SHA256 형식을 유지하고 키와 평문을 진단에서 제외한다. */
public final class KeyVault implements AutoCloseable {
    private static final long MAX_USES=1L<<32;
    private final Map<String,byte[]> encryption=new HashMap<String,byte[]>(), hmac=new HashMap<String,byte[]>();
    private final String activeEncryption,activeHmac;
    private final SecureRandom random=new SecureRandom();
    private byte[] salt,sessionKey,noncePrefix;
    private long sequence;
    private boolean closed;

    public KeyVault(Map<String,byte[]> encryptionKeys,String activeEncryption,Map<String,byte[]> hmacKeys,String activeHmac){
        this.activeEncryption=activeEncryption;this.activeHmac=activeHmac;
        try {copy(encryptionKeys,encryption);copy(hmacKeys,hmac);
            if(activeEncryption!=null&&!encryption.containsKey(activeEncryption)||activeHmac!=null&&!hmac.containsKey(activeHmac))throw error(ErrorCode.INVALID_CONFIG,"ACTIVE_KEY_MISSING");
        } catch(RuntimeException e){close();throw e;}
    }
    /**
     * 설정·빌더의 키 묶음을 하나의 저장소로 만든다. 활성 암호화 키와 복호화 전용 키는 같은 ID를 공유할 수 있으나 키 값이 다르면
     * 어느 봉투를 어떤 키로 열지 모호하므로 INVALID_CONFIG로 거부한다(키 교체 계약). null 인자는 해당 키 없음이다.
     */
    public static KeyVault forKeys(String hmacId,byte[] hmacKey,String encryptionId,byte[] encryptionKey,Map<String,byte[]> decryptionKeys){
        Map<String,byte[]> enc=new HashMap<String,byte[]>();
        if(decryptionKeys!=null)for(Map.Entry<String,byte[]> e:decryptionKeys.entrySet()){validateKey(e.getKey(),e.getValue());enc.put(e.getKey(),e.getValue());}
        if(encryptionKey!=null){validateKey(encryptionId,encryptionKey);byte[] previous=enc.put(encryptionId,encryptionKey);
            if(previous!=null&&!Arrays.equals(previous,encryptionKey))throw error(ErrorCode.INVALID_CONFIG,"conflicting encryption key IDs");}
        Map<String,byte[]> mac=Collections.<String,byte[]>emptyMap();
        if(hmacKey!=null){validateKey(hmacId,hmacKey);mac=Collections.singletonMap(hmacId,hmacKey);}
        return new KeyVault(enc,encryptionKey==null?null:encryptionId,mac,hmacKey==null?null:hmacId);
    }
    public static void validateKey(String id,byte[] key){
        if(id==null||id.length()<1||id.length()>32||key==null||key.length!=32)throw error(ErrorCode.INVALID_ARGUMENT,"INVALID_KEY");
        for(int i=0;i<id.length();i++){char c=id.charAt(i);if(!SyntaxChars.alnum(c)&&c!='.'&&c!='_'&&c!='-')throw error(ErrorCode.INVALID_ARGUMENT,"INVALID_KEY_ID");}
    }
    private static void copy(Map<String,byte[]> source,Map<String,byte[]> target){for(Map.Entry<String,byte[]> e:source.entrySet()){validateKey(e.getKey(),e.getValue());target.put(e.getKey(),e.getValue().clone());}}
    private static PrivacyKitException error(ErrorCode code,String message){return new PrivacyKitException(code,message);}
    private static byte[] utf8(String value){
        try{ByteBuffer b=StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(value));byte[] a=new byte[b.remaining()];b.get(a);return a;}
        catch(CharacterCodingException e){throw error(ErrorCode.ENCODING_ERROR,"INVALID_UTF16");}
    }
    /** 봉투 하위키 유도: HKDF-SHA256(salt, master, "JPK1-ENC|키ID")의 32바이트. 기존 봉투의 키 유도 계약과 일치한다. */
    private static byte[] derive(byte[] master,byte[] salt,String id)throws GeneralSecurityException{
        return hkdf(salt,master,("JPK1-ENC|"+id).getBytes(StandardCharsets.UTF_8),32);
    }
    /**
     * RFC 5869 HKDF-SHA256(extract 후 expand). length는 1~8160바이트(255블록)이며 중간 PRK·블록은 사용 후 지운다.
     * 봉투 하위키 유도의 공통 구현이다.
     */
    public static byte[] hkdf(byte[] salt,byte[] ikm,byte[] info,int length)throws GeneralSecurityException{
        if(ikm==null||length<1||length>255*32)throw new IllegalArgumentException("HKDF_LENGTH");
        Mac m=Mac.getInstance("HmacSHA256");m.init(new SecretKeySpec(salt==null||salt.length==0?new byte[32]:salt,"HmacSHA256"));byte[] prk=m.doFinal(ikm);
        byte[] out=new byte[length],block=new byte[0];
        try{m.init(new SecretKeySpec(prk,"HmacSHA256"));
            for(int pos=0,counter=1;pos<length;counter++){m.update(block);if(info!=null)m.update(info);m.update((byte)counter);Arrays.fill(block,(byte)0);block=m.doFinal();
                int n=Math.min(block.length,length-pos);System.arraycopy(block,0,out,pos,n);pos+=n;}
            return out;
        }finally{Arrays.fill(prk,(byte)0);Arrays.fill(block,(byte)0);}
    }
    private void rotate(byte[] master)throws GeneralSecurityException{
        byte[] nextSalt=new byte[16],nextPrefix=new byte[8];random.nextBytes(nextSalt);random.nextBytes(nextPrefix);
        byte[] nextKey=derive(master,nextSalt,activeEncryption);
        if(sessionKey!=null)Arrays.fill(sessionKey,(byte)0);
        sessionKey=nextKey;salt=nextSalt;noncePrefix=nextPrefix;sequence=0;
    }
    public synchronized boolean hasEncryptionKey(){return !closed&&activeEncryption!=null;}
    public synchronized boolean hasHmacKey(){return !closed&&activeHmac!=null;}
    public synchronized String encrypt(String value){
        ensureOpen();byte[] master=encryption.get(activeEncryption);if(master==null)throw error(ErrorCode.INVALID_CONFIG,"ENCRYPTION_KEY_MISSING");
        byte[] plain=utf8(value);
        try{
            if(sessionKey==null||sequence>=MAX_USES)rotate(master);
            // 같은 하위키에서 nonce 재사용을 막는다. 사용한 번호는 실패 시에도 되돌리지 않는다.
            byte[] nonce=ByteBuffer.allocate(12).put(noncePrefix).putInt((int)sequence++).array();
            String header="JPK1:"+activeEncryption+":"+encode(salt);
            Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(sessionKey,"AES"),new GCMParameterSpec(128,nonce));
            c.updateAAD(header.getBytes(StandardCharsets.US_ASCII));return header+":"+encode(nonce)+":"+encode(c.doFinal(plain));
        }catch(GeneralSecurityException e){throw error(ErrorCode.UNSUPPORTED_RUNTIME,"ENCRYPTION_FAILED");}finally{Arrays.fill(plain,(byte)0);}
    }
    public synchronized String decrypt(String envelope){
        ensureOpen();String[] p=envelope==null?new String[0]:envelope.split(":",-1);
        if(p.length!=5||!p[0].equals("JPK1"))throw error(ErrorCode.INVALID_ARGUMENT,"INVALID_ENVELOPE");
        byte[] master=encryption.get(p[1]);if(master==null)throw error(ErrorCode.INVALID_CONFIG,"DECRYPTION_KEY_MISSING");
        byte[] key=null,plain=null;
        try{
            byte[] s=decode(p[2]),nonce=decode(p[3]),cipher=decode(p[4]);
            if(s.length!=16||nonce.length!=12||cipher.length<16)throw error(ErrorCode.INVALID_ARGUMENT,"INVALID_ENVELOPE");
            key=derive(master,s,p[1]);Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,nonce));
            c.updateAAD(("JPK1:"+p[1]+":"+p[2]).getBytes(StandardCharsets.US_ASCII));plain=c.doFinal(cipher);
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(plain)).toString();
        }catch(AEADBadTagException e){throw error(ErrorCode.INTEGRITY_FAILED,"ENVELOPE_AUTHENTICATION_FAILED");}
        catch(IllegalArgumentException e){throw error(ErrorCode.INVALID_ARGUMENT,"INVALID_ENVELOPE");}
        catch(CharacterCodingException e){throw error(ErrorCode.ENCODING_ERROR,"INVALID_UTF8");}
        catch(GeneralSecurityException e){throw error(ErrorCode.UNSUPPORTED_RUNTIME,"DECRYPTION_FAILED");}
        finally{if(key!=null)Arrays.fill(key,(byte)0);if(plain!=null)Arrays.fill(plain,(byte)0);}
    }
    public String hmac(PrivacyType type,String value){return pseudonym(type.id(),value);}
    public synchronized String pseudonym(String domain,String value){
        ensureOpen();byte[] key=hmac.get(activeHmac);if(key==null)throw error(ErrorCode.INVALID_CONFIG,"HMAC_KEY_MISSING");
        byte[] plain=utf8(value);
        try{Mac m=Mac.getInstance("HmacSHA256");m.init(new SecretKeySpec(key,"HmacSHA256"));m.update(("JPK-PSEUDO-v1\0"+domain+"\0").getBytes(StandardCharsets.UTF_8));return "PSN:"+activeHmac+":"+encode(m.doFinal(plain)).substring(0,22);}
        catch(GeneralSecurityException e){throw error(ErrorCode.UNSUPPORTED_RUNTIME,"HMAC_FAILED");}finally{Arrays.fill(plain,(byte)0);}
    }
    public static String sha256(String value){
        byte[] plain=utf8(value);try{byte[] d=MessageDigest.getInstance("SHA-256").digest(plain);StringBuilder out=new StringBuilder("SHA256:");for(byte b:d){out.append(Character.forDigit((b>>>4)&15,16)).append(Character.forDigit(b&15,16));}return out.toString();}
        catch(GeneralSecurityException e){throw error(ErrorCode.UNSUPPORTED_RUNTIME,"HASH_FAILED");}finally{Arrays.fill(plain,(byte)0);}
    }
    private static String encode(byte[] b){return Base64.getUrlEncoder().withoutPadding().encodeToString(b);}
    private static byte[] decode(String s){byte[] b=Base64.getUrlDecoder().decode(s);if(!encode(b).equals(s))throw new IllegalArgumentException("NONCANONICAL_BASE64");return b;}
    /**
     * 공개 보호 토큰 형식 정의의 외형 판정(문자 단위, 정규식 없음): JPK1:키ID:b64:b64:b64, PSN:키ID:b64, SHA256:소문자 hex 64자.
     * 키ID는 [A-Za-z0-9._-] 1~64자, b64는 [A-Za-z0-9_-] 1자 이상이다. 보호 상태의 외형 분류(…_LIKE)에만 쓰며 진위·안전 판정에는
     * 길이·정규 Base64까지 확인하는 {@link #isEnvelopeToken(String)}를 쓴다.
     */
    public static boolean matchesEnvelopeFormat(String value){
        if(value==null)return false;
        if(value.startsWith("SHA256:")){if(value.length()!=71)return false;for(int i=7;i<71;i++){char c=value.charAt(i);if(!(c>='0'&&c<='9'||c>='a'&&c<='f'))return false;}return true;}
        String[] p=value.split(":",-1);
        boolean jpk=p.length==5&&p[0].equals("JPK1"),psn=p.length==3&&p[0].equals("PSN");
        if(!jpk&&!psn||!formatId(p[1]))return false;
        for(int i=2;i<p.length;i++)if(!formatB64(p[i]))return false;
        return true;
    }
    private static boolean formatId(String id){if(id.isEmpty()||id.length()>64)return false;for(int i=0;i<id.length();i++){char c=id.charAt(i);if(!(c>='A'&&c<='Z'||c>='a'&&c<='z'||c>='0'&&c<='9'||c=='.'||c=='_'||c=='-'))return false;}return true;}
    private static boolean formatB64(String s){if(s.isEmpty())return false;for(int i=0;i<s.length();i++){char c=s.charAt(i);if(!(c>='A'&&c<='Z'||c>='a'&&c<='z'||c>='0'&&c<='9'||c=='_'||c=='-'))return false;}return true;}
    public static boolean isEnvelopeToken(String value){
        if(value.startsWith("SHA256:")){if(value.length()!=71)return false;for(int i=7;i<71;i++)if(!SyntaxChars.hex(value.charAt(i))||Character.isUpperCase(value.charAt(i)))return false;return true;}
        String[] p=value.split(":",-1);if(p.length!=3&&p.length!=5)return false;
        if(p[1].isEmpty()||p[1].length()>64)return false;for(int i=0;i<p[1].length();i++){char c=p[1].charAt(i);if(!SyntaxChars.alnum(c)&&c!='.'&&c!='_'&&c!='-')return false;}
        try{if(p.length==5&&p[0].equals("JPK1"))return decode(p[2]).length==16&&decode(p[3]).length==12&&decode(p[4]).length>=16;
            // PSN은 전체 132비트 절단 표현(마지막 문자가 정규 Base64 패딩 비트를 가질 필요 없음)이다.
            if(p.length==3&&p[0].equals("PSN")&&p[2].length()==22){for(int i=0;i<22;i++){char c=p[2].charAt(i);if(!SyntaxChars.alnum(c)&&c!='_'&&c!='-')return false;}return true;}
        }catch(IllegalArgumentException e){return false;}return false;
    }
    private void ensureOpen(){if(closed)throw error(ErrorCode.CLOSED,"KEY_VAULT_CLOSED");}
    public synchronized void close(){for(byte[] k:encryption.values())Arrays.fill(k,(byte)0);for(byte[] k:hmac.values())Arrays.fill(k,(byte)0);encryption.clear();hmac.clear();if(sessionKey!=null)Arrays.fill(sessionKey,(byte)0);sessionKey=null;closed=true;}
}
