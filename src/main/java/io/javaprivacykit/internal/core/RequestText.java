package io.javaprivacykit.internal.core;
import io.javaprivacykit.protection.InputFormat;
import java.util.Objects;
/** 외부 구조화 입력의 포맷과 불변 원문을 신규 코어로 전달한다. */
public final class RequestText implements CharSequence {
    private final String text;private final InputFormat format;
    private RequestText(String text,InputFormat format){this.text=text;this.format=Objects.requireNonNull(format);}
    public static CharSequence of(String text,InputFormat format){return new RequestText(text,format);}
    public static InputFormat format(CharSequence input){return input instanceof RequestText?((RequestText)input).format:InputFormat.AUTO;}
    public int length(){return text.length();}public char charAt(int i){return text.charAt(i);}public CharSequence subSequence(int a,int b){return text.subSequence(a,b);}public String toString(){return text;}
}
