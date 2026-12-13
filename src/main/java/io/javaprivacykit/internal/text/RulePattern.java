package io.javaprivacykit.internal.text;

import java.util.*;
import java.util.function.IntPredicate;
import java.util.regex.Pattern; // 플래그 상수만 사용하며 Java 정규식 실행은 하지 않는다.

/** 사용자 정규식의 신규 제한 Thompson/Pike 실행기. 불변 프로그램, 우선순위 순서, 요청별 작업량을 공유한다. */
public final class RulePattern {
    public static final int MAX_PATTERN=4096;
    private static final int MAX_CLASS_DEPTH=32,MAX_REPEAT=1000,MAX_PROGRAM=20000,MAX_LOOK=255,INF=Integer.MAX_VALUE;
    private static final int CHAR=1,SPLIT=2,SAVE=3,ASSERT=4,LOOK=5,ACCEPT=6,REPEAT_START=7,REPEAT_END=8;
    public static final class RegexRejected extends IllegalArgumentException {
        // 기존 Java 8 직렬화 식별자를 유지해 예외 클래스 변경 시 호환성을 보존한다.
        private static final long serialVersionUID = 9086842607395758723L;
        private final int position;private final String code;
        RegexRejected(String code,int position){super(code+" at "+position);this.code=code;this.position=position;}
        public int position(){return position;}public String code(){return code;}
        /** 거부 사유별 대체 표현 안내(RX-01). 패턴 원문은 포함하지 않는다. */
        public String hint(){switch(code){
            case "BACKREFERENCE_UNSUPPORTED":return "Backreferences are not supported; capture the value with a group and compare it outside the pattern.";
            case "ATOMIC_UNSUPPORTED":return "Atomic groups are not supported; use a non-capturing group (?:...).";
            case "POSSESSIVE_UNSUPPORTED":return "Possessive quantifiers are not supported; use greedy (*, +) or lazy (*?, +?) repetition.";
            case "LOOKAROUND_UNBOUNDED":return "Lookaround must have a bounded length; replace * or + with {0,n} or {1,n}.";
            case "LOOKAROUND_TOO_LONG":return "Lookaround may match at most 255 code points; shorten the bounded repetition.";
            case "CAPTURE_IN_LOOKAROUND":return "Capture groups are not allowed inside lookaround; use (?:...).";
            case "ESCAPE_UNSUPPORTED":return "This escape is not supported; use a character class or a \\p{...} property.";
            case "FLAG_UNSUPPORTED":return "Supported inline flags are i, m, s, x, u and d.";
            case "REPEAT_LIMIT":return "Repetition counts are limited to 1000.";
            case "BRACE_NOT_QUANTIFIER":return "Write a literal brace as \\{ or use a complete quantifier such as {2} or {1,3}.";
            case "NEGATED_CLASS_OPERATION":return "Negated classes cannot contain intersections or nested classes; list the excluded characters directly, e.g. [^ab].";
            case "PROPERTY_UNKNOWN":return "Unknown Unicode property; use names such as L, Nd, IsHangul, InHangul_Syllables or a POSIX class.";
            case "UNBALANCED_PAREN":return "Parentheses are not balanced; escape literal parentheses as \\( or \\).";
            case "DANGLING_QUANTIFIER":return "A quantifier must follow an atom; escape a literal *, + or ? with a backslash.";
            case "REPEAT_ASSERTION":return "Anchors and lookarounds cannot be repeated.";
            case "CLASS_EMPTY":return "Character classes cannot be empty; escape a literal ] as \\].";
            case "GROUP_NAME_INVALID":return "Group names must start with a letter and contain only letters and digits.";
            case "GROUP_NAME_DUPLICATE":return "Each group name may be used only once.";
            case "NESTED_QUANTIFIER":return "A quantifier cannot directly follow another; wrap the inner repetition in (?:...).";
            case "PATTERN_TOO_LONG":return "Patterns are limited to 4096 characters.";
            case "PATTERN_EMPTY":return "Enter a non-empty pattern.";
            case "PROGRAM_TOO_LARGE":return "The compiled pattern is too large; reduce nested repetition counts.";
            case "REPLACEMENT_INVALID":return "Use $n or ${name} for existing groups, \\$ for a literal dollar and \\\\ for a backslash.";
            default:return "Use bounded repetition/lookaround, character classes or non-capturing alternatives; backreferences and possessive repetition are unsupported.";}}
    }
    public static final class BudgetExceeded extends RuntimeException { private static final long serialVersionUID=1L; }
    private static final class Inst {
        final int op,id; Inst next,other;IntPredicate predicate;int slot;Check check;RulePattern sub;boolean negative,behind;int min,max;
        /** 무한 반복 분기의 반복 종료 지점(빈 회차 종료 의미에 사용, 그 밖의 명령은 null) */
        Inst exit;
        Inst(int op,int id){this.op=op;this.id=id;}
    }
    private interface Check {boolean at(String s,int pos);}
    private static final class Program {
        int size;Inst instruction(int op){if(size>=MAX_PROGRAM)throw new RegexRejected("PROGRAM_TOO_LARGE",0);return new Inst(op,size++);}
    }
    private abstract static class Node {
        final int min,max;Node(int min,int max){this.min=min;this.max=max;}
        abstract Inst compile(Program p,Inst next);
        abstract void sample(Random r,StringBuilder b,int cap,int mode,WorkLimit w);
    }
    private static final class Atom extends Node {
        final IntPredicate predicate;final int representative;
        /** 단일 문자 원자(문자 범위의 끝점이 될 수 있음). 클래스 escape·속성·중첩 클래스는 false(RX-01, M74) */
        boolean single;
        Atom(IntPredicate predicate,int representative){super(1,1);this.predicate=predicate;this.representative=representative;}
        Inst compile(Program p,Inst next){Inst i=p.instruction(CHAR);i.predicate=predicate;i.next=next;return i;}
        void sample(Random r,StringBuilder b,int cap,int mode,WorkLimit w){
            if(b.length()>=cap)return;w.spend(1);int cp=representative;
            if(mode!=1||!predicate.test(cp)){for(int k=0;k<160;k++){w.spend(1);int c=k<100?32+r.nextInt(95):r.nextInt(0x110000);if(Character.isValidCodePoint(c)&&!(c>=0xd800&&c<=0xdfff)&&predicate.test(c)){cp=c;break;}}}
            if(!predicate.test(cp)){for(int c=0;c<=0x10ffff;c++){w.spend(1);if(!(c>=0xd800&&c<=0xdfff)&&predicate.test(c)){cp=c;break;}}}
            if(predicate.test(cp)&&b.length()+Character.charCount(cp)<=cap)b.appendCodePoint(cp);
        }
    }
    private static int sum(int a,int b){return a==INF||b==INF||a>INF-b?INF:a+b;}
    private static int product(int a,int b){return a==0||b==0?0:a==INF||b==INF||a>INF/b?INF:a*b;}
    private static int sequenceLength(List<Node> ns,boolean max){int n=0;for(Node x:ns)n=sum(n,max?x.max:x.min);return n;}
    private static int choiceLength(List<Node> ns,boolean max){int n=max?0:INF;for(Node x:ns)n=max?Math.max(n,x.max):Math.min(n,x.min);return n;}
    private static class Sequence extends Node {
        final List<Node> nodes;Sequence(List<Node> ns){super(sequenceLength(ns,false),sequenceLength(ns,true));nodes=ns;}
        Inst compile(Program p,Inst next){for(int i=nodes.size()-1;i>=0;i--)next=nodes.get(i).compile(p,next);return next;}
        void sample(Random r,StringBuilder b,int cap,int mode,WorkLimit w){for(Node n:nodes){w.spend(1);n.sample(r,b,cap,mode,w);}}
    }
    /** \Q...\E 인용 문자열(수량자 결합 위치 구분 표식) */
    private static final class Quoted extends Sequence {Quoted(List<Node> ns){super(ns);}}
    private static final class Choice extends Node {
        final List<Node> nodes;Choice(List<Node> ns){super(choiceLength(ns,false),choiceLength(ns,true));nodes=ns;}
        Inst compile(Program p,Inst next){Inst branch=nodes.get(nodes.size()-1).compile(p,next);for(int i=nodes.size()-2;i>=0;i--){Inst split=p.instruction(SPLIT);split.next=nodes.get(i).compile(p,next);split.other=branch;branch=split;}return branch;}
        void sample(Random r,StringBuilder b,int cap,int mode,WorkLimit w){Node n=nodes.get(r.nextInt(nodes.size()));if(mode==1)for(Node x:nodes)if(x.min<n.min)n=x;n.sample(r,b,cap,mode,w);}
    }
    private static final class Repeat extends Node {
        final Node child;final int low,high;final boolean greedy;
        Repeat(Node n,int low,int high,boolean greedy){super(product(n.min,low),product(n.max,high));child=n;this.low=low;this.high=high;this.greedy=greedy;}
        Inst compile(Program p,Inst next){
            Inst cur=next;
            // 무한 반복: 한 회차가 빈 문자열과 일치해 같은 위치에서 반복 분기로 돌아오면 반복을 끝내고 exit로 진행한다
            // (java.util.regex와 같은 빈 회차 종료 의미, 실행 JDK와 무관하게 일정).
            if(high==INF){
                Inst split=p.instruction(SPLIT),item=iteration(p,split,cur);
                if(greedy){split.next=item;split.other=cur;}else{split.next=cur;split.other=item;}cur=split;
            }
            // 선택 반복 x{0,k}는 중첩 형태 (x(x(…)?)?)?로 만든다: 각 분기의 건너뛰기는 반복 끝(tail)으로 바로 가서
            // ε 폐쇄가 남은 반복 수만큼 연쇄되지 않는다(같은 언어·같은 탐욕/게으름 우선순위).
            else{Inst tail=cur;for(int i=low;i<high;i++){Inst split=p.instruction(SPLIT);Inst item=iteration(p,cur,tail);if(greedy){split.next=item;split.other=tail;}else{split.next=tail;split.other=item;}cur=split;}}
            // 필수 회차도 입력을 소비하지 않으면 다음 회차로 진행하지 않는다. 나머지 분기는 정상 우선순위로 남는다.
            for(int i=0;i<low;i++)cur=iteration(p,cur,next);return cur;
        }
        /** 빈 회차는 캡처를 기록한 후 반복 종료 위치에서 이어서 검사한다. */
        private Inst iteration(Program p,Inst more,Inst exit){
            if(child.min>0)return child.compile(p,more);
            Inst end=p.instruction(REPEAT_END);end.next=more;end.exit=exit;
            Inst start=p.instruction(REPEAT_START);start.next=child.compile(p,end);return start;
        }
        void sample(Random r,StringBuilder b,int cap,int mode,WorkLimit w){// 표본 길이: 1=최소 경계, 2=최대 경계(무한 반복은 +8), 0=무작위
            int n=mode==1?low:mode==2?(high==INF?low+8:high):low+r.nextInt(1+Math.min(8,high==INF?8:high-low));for(int i=0;i<n&&b.length()<cap;i++){w.spend(1);child.sample(r,b,cap,mode,w);}}
    }
    private static final class Capture extends Node {
        final int group;final Node child;Capture(int group,Node child){super(child.min,child.max);this.group=group;this.child=child;}
        Inst compile(Program p,Inst next){Inst e=p.instruction(SAVE);e.slot=group*2+1;e.next=next;Inst s=p.instruction(SAVE);s.slot=group*2;s.next=child.compile(p,e);return s;}
        void sample(Random r,StringBuilder b,int cap,int mode,WorkLimit w){child.sample(r,b,cap,mode,w);}
    }
    private static final class Assertion extends Node {
        final Check check;Assertion(Check c){super(0,0);check=c;}
        Inst compile(Program p,Inst next){Inst i=p.instruction(ASSERT);i.check=check;i.next=next;return i;}
        void sample(Random r,StringBuilder b,int cap,int mode,WorkLimit w){}
    }
    private static final class Look extends Node {
        final Node child;final boolean negative,behind;
        Look(Node child,boolean negative,boolean behind){super(0,0);this.child=child;this.negative=negative;this.behind=behind;}
        Inst compile(Program p,Inst next){Inst i=p.instruction(LOOK);i.sub=new RulePattern(child,0,Collections.<String,Integer>emptyMap(),p);i.negative=negative;i.behind=behind;i.min=child.min;i.max=child.max;i.next=next;return i;}
        void sample(Random r,StringBuilder b,int cap,int mode,WorkLimit w){}
    }
    private static final class Parser {
        final String s;int at,flags,groups,depth,lookDepth,classDepth;final Map<String,Integer> names=new LinkedHashMap<String,Integer>();
        Parser(String s,int flags){this.s=s;this.flags=flags;}
        RegexRejected bad(String code){return new RegexRejected(code,at);}
        boolean flag(int f){return (flags&f)!=0;}
        void skip(){if(!flag(Pattern.COMMENTS))return;while(at<s.length()){char c=s.charAt(at);if(Character.isWhitespace(c))at++;else if(c=='#'){while(at<s.length()&&s.charAt(at)!='\n'&&s.charAt(at)!='\r')at++;}else break;}}
        boolean take(char c){skip();if(at<s.length()&&s.charAt(at)==c){at++;return true;}return false;}
        void expect(char c){if(!take(c))throw bad(c==')'?"UNBALANCED_PAREN":c=='}'?"BRACE_NOT_QUANTIFIER":c=='>'?"GROUP_NAME_INVALID":"EXPECTED_"+c);}
        Node expression(){List<Node> choices=new ArrayList<Node>();choices.add(sequence());while(take('|'))choices.add(sequence());return choices.size()==1?choices.get(0):new Choice(choices);}
        Node sequence(){List<Node> nodes=new ArrayList<Node>();skip();while(at<s.length()&&s.charAt(at)!=')'&&s.charAt(at)!='|'){Node n=atom();
                // \Q...\E 인용 뒤 수량자는 Java와 같이 인용의 마지막 문자에만 적용한다.
                if(n instanceof Quoted&&!((Quoted)n).nodes.isEmpty()){List<Node> q=((Quoted)n).nodes;for(int i=0;i<q.size()-1;i++)nodes.add(q.get(i));n=q.get(q.size()-1);}
                nodes.add(quantify(n));skip();}return new Sequence(nodes);}
        Node quantify(Node n){skip();if(at>=s.length())return n;char c=s.charAt(at);int low,high;
            if(c!='*'&&c!='+'&&c!='?'&&c!='{')return n;
            // 위치 단언·lookaround는 0폭이라 반복 의미가 없다(Java와 달리 명시 거부).
            if(n instanceof Assertion||n instanceof Look)throw bad("REPEAT_ASSERTION");
            if(c=='*'||c=='+'||c=='?'){at++;low=c=='+'?1:0;high=c=='?'?1:INF;}
            else{at++;if(at>=s.length()||!SyntaxChars.digit(s.charAt(at))){at--;throw bad("BRACE_NOT_QUANTIFIER");}low=number();if(take(',')){high=at<s.length()&&s.charAt(at)=='}'?INF:number();}else high=low;expect('}');if(low>MAX_REPEAT||high!=INF&&high>MAX_REPEAT||low>high)throw bad("REPEAT_LIMIT");}
            boolean greedy=!take('?');if(take('+'))throw bad("POSSESSIVE_UNSUPPORTED");
            skip();if(at<s.length()&&"*+?{".indexOf(s.charAt(at))>=0)throw bad("NESTED_QUANTIFIER");
            return new Repeat(n,low,high,greedy);}
        int number(){int start=at,n=0;while(at<s.length()&&SyntaxChars.digit(s.charAt(at))){n=n*10+s.charAt(at++)-'0';if(n>MAX_REPEAT)throw bad("REPEAT_LIMIT");}if(at==start)throw bad("BRACE_NOT_QUANTIFIER");return n;}
        Node atom(){skip();if(at>=s.length())throw bad("ATOM_REQUIRED");int cp=s.codePointAt(at);at+=Character.charCount(cp);
            switch(cp){
                case '(' :return group();case '[':return clazz();case '\\':return escape(false);
                case '.':{final boolean all=flag(Pattern.DOTALL),unix=flag(Pattern.UNIX_LINES);return new Atom(x->all||!line(x,unix),'a');}
                // 다중행 ^는 입력 끝에서 일치하지 않는다(빈 입력·마지막 줄바꿈 뒤 포함, java.util.regex와 같은 의미).
                case '^':{final boolean multi=flag(Pattern.MULTILINE),unix=flag(Pattern.UNIX_LINES);return new Assertion((v,p)->multi?p<v.length()&&(p==0||line(v.codePointBefore(p),unix)&&!(v.charAt(p)=='\n'&&v.charAt(p-1)=='\r'&&!unix)):p==0);}
                case '$':{final boolean multi=flag(Pattern.MULTILINE),unix=flag(Pattern.UNIX_LINES);return new Assertion((v,p)->p==v.length()||multi&&p<v.length()&&line(v.codePointAt(p),unix)&&!(p>0&&v.charAt(p)=='\n'&&v.charAt(p-1)=='\r'&&!unix)||finalLine(v,p,unix));}
                case '*':case '+':case '?':case '{':throw bad("DANGLING_QUANTIFIER");default:return literal(cp);
            }
        }
        Node group(){if(++depth>32)throw bad("GROUP_DEPTH");int saved=flags,group=0;boolean look=false,negative=false,behind=false;
            if(take('?')){
                if(take(':')){}else if(take('>')){at--;throw bad("ATOMIC_UNSUPPORTED");}else if(take('=')){look=true;}else if(take('!')){look=true;negative=true;}
                else if(take('<')){if(take('=')){look=true;behind=true;}else if(take('!')){look=true;behind=true;negative=true;}else{int begin=at;while(at<s.length()&&SyntaxChars.alnum(s.charAt(at)))at++;if(begin==at||!SyntaxChars.letter(s.charAt(begin)))throw bad("GROUP_NAME_INVALID");String name=s.substring(begin,at);expect('>');group=nextGroup();if(names.put(name,group)!=null)throw bad("GROUP_NAME_DUPLICATE");}}
                else{boolean remove=false,any=false;while(at<s.length()){char c=s.charAt(at);if(c=='-'){remove=true;at++;continue;}int f=flagValue(c);if(f==0){if(Character.isLetter(c))throw bad("FLAG_UNSUPPORTED");break;}any=true;at++;if(remove)flags&=~f;else flags|=f;}if(!any)throw bad("UNSUPPORTED_GROUP");if(take(')')){depth--;return new Sequence(Collections.<Node>emptyList());}expect(':');}
            }else group=nextGroup();
            if(look)lookDepth++;Node child=expression();expect(')');if(look)lookDepth--;flags=saved;depth--;
            if(look){if(child.max==INF)throw bad("LOOKAROUND_UNBOUNDED");if(child.max>MAX_LOOK)throw bad("LOOKAROUND_TOO_LONG");return new Look(child,negative,behind);}return group==0?child:new Capture(group,child);
        }
        int nextGroup(){if(lookDepth>0)throw bad("CAPTURE_IN_LOOKAROUND");if(++groups>128)throw bad("GROUP_LIMIT");return groups;}
        int flagValue(char c){switch(c){case 'i':return Pattern.CASE_INSENSITIVE;case 'm':return Pattern.MULTILINE;case 's':return Pattern.DOTALL;case 'x':return Pattern.COMMENTS;case 'u':return Pattern.UNICODE_CASE;case 'd':return Pattern.UNIX_LINES;default:return 0;}}
        /** 대소문자 무시 플래그와 무관한 정확 일치 문자(\R의 \r\n 구성용) */
        Atom literalExact(int cp){Atom a=new Atom(x->x==cp,cp);a.single=true;return a;}
        Atom literal(int cp){final boolean ignore=flag(Pattern.CASE_INSENSITIVE),unicode=flag(Pattern.UNICODE_CASE);Atom a=new Atom(x->x==cp||ignore&&fold(x,unicode)==fold(cp,unicode),cp);a.single=true;return a;}
        int hex(int n){if(at+n>s.length())throw bad("HEX_ESCAPE");int v=0;for(int i=0;i<n;i++){int d=Character.digit(s.charAt(at++),16);if(d<0)throw bad("HEX_ESCAPE");v=v*16+d;}return v;}
        Node escape(boolean inClass){if(at>=s.length())throw bad("TRAILING_ESCAPE");char c=s.charAt(at++);switch(c){
            case 'd':return new Atom(x->x>='0'&&x<='9','0');case 'D':return new Atom(x->!(x>='0'&&x<='9'),'a');
            case 'w':return new Atom(RulePattern::word,'a');case 'W':return new Atom(x->!word(x),'!');
            case 's':return new Atom(RulePattern::space,' ');case 'S':return new Atom(x->!space(x),'a');
            case 't':return literal('\t');case 'n':return literal('\n');case 'r':return literal('\r');case 'f':return literal('\f');case 'a':return literal(7);case 'e':return literal(27);
            case 'A':if(!inClass)return new Assertion((v,p)->p==0);break;case 'z':if(!inClass)return new Assertion((v,p)->p==v.length());break;
            case 'Z':if(!inClass){final boolean unix=flag(Pattern.UNIX_LINES);return new Assertion((v,p)->p==v.length()||finalLine(v,p,unix));}break;
            case 'b':if(!inClass)return new Assertion((v,p)->boundary(v,p));return literal(8);
            case 'B':if(!inClass)return new Assertion((v,p)->!boundary(v,p));break;
            case 'u':{int value=hex(4);if(Character.isHighSurrogate((char)value)&&s.startsWith("\\u",at)){at+=2;int lo=hex(4);if(!Character.isLowSurrogate((char)lo))throw bad("UNICODE_ESCAPE");value=Character.toCodePoint((char)value,(char)lo);}return literal(value);}
            case 'x':{if(at<s.length()&&s.charAt(at)=='{'){at++;int start=at,v=0;while(at<s.length()&&s.charAt(at)!='}'){int d=Character.digit(s.charAt(at++),16);if(d<0||at-start>6)throw bad("HEX_ESCAPE");v=v*16+d;}if(at==start||at>=s.length()||!Character.isValidCodePoint(v))throw bad("HEX_ESCAPE");at++;return literal(v);}return literal(hex(2));}
            case '0':{int n=0,count=0;while(at<s.length()&&count<3&&s.charAt(at)>='0'&&s.charAt(at)<='7'){n=n*8+s.charAt(at++)-'0';count++;}if(count==0||n>255)throw bad("OCTAL_ESCAPE");return literal(n);}
            case 'c':if(at<s.length())return literal(s.charAt(at++)^64);break;
            case 'p':case 'P':{if(!take('{'))throw bad("PROPERTY_UNKNOWN");int start=at;while(at<s.length()&&s.charAt(at)!='}')at++;if(at==s.length())throw bad("PROPERTY_UNKNOWN");String name=s.substring(start,at++);IntPredicate p=property(name,flag(Pattern.CASE_INSENSITIVE));if(p==null)throw bad("PROPERTY_UNKNOWN");return new Atom(c=='P'?p.negate():p,'a');}
            // \R: 유니코드 줄바꿈 시퀀스(\r\n 우선, 그다음 단일 줄바꿈 문자). Java 문서의 동치 표현과 같다.
            case 'R':{if(inClass)break;List<Node> crlf=Arrays.<Node>asList(literalExact('\r'),literalExact('\n'));Node single=new Atom(x->x==0x0A||x==0x0B||x==0x0C||x==0x0D||x==0x85||x==0x2028||x==0x2029,'\n');return new Choice(Arrays.<Node>asList(new Sequence(crlf),single));}
            case 'k':if(!inClass&&at<s.length()&&s.charAt(at)=='<'){at-=2;throw bad("BACKREFERENCE_UNSUPPORTED");}break;
            case '1':case '2':case '3':case '4':case '5':case '6':case '7':case '8':case '9':if(!inClass){at-=2;throw bad("BACKREFERENCE_UNSUPPORTED");}break;
            case 'Q':{if(inClass)break;List<Node> nodes=new ArrayList<Node>();while(at<s.length()&&!s.startsWith("\\E",at)){int v=s.codePointAt(at);at+=Character.charCount(v);nodes.add(literal(v));}if(at<s.length())at+=2;return new Quoted(nodes);}
            default:if(!Character.isLetterOrDigit(c))return literal(c);break;
        }at-=2;throw bad("ESCAPE_UNSUPPORTED");}
        Atom classAtom(){if(at>=s.length())throw bad("CLASS_UNCLOSED");int c=s.codePointAt(at);at+=Character.charCount(c);if(c=='\\'){Node n=escape(true);if(!(n instanceof Atom))throw bad("CLASS_ESCAPE");return (Atom)n;}if(c=='['){
            // 중첩 클래스 깊이를 제한해 긴 [[[...]]] 패턴이 파서 스택을 넘치지 않고 안정 오류가 되게 한다(M76).
            if(++classDepth>MAX_CLASS_DEPTH)throw bad("CLASS_DEPTH");Atom nested=clazz();classDepth--;return nested;}return literal(c);}
        Atom clazz(){boolean negate=at<s.length()&&s.charAt(at)=='^';if(negate)at++;List<IntPredicate> union=new ArrayList<IntPredicate>();IntPredicate intersection=null;boolean first=true;int sample='a';
            if(at<s.length()&&s.charAt(at)==']')throw bad("CLASS_EMPTY");
            while(at<s.length()){
                // 주석 모드(x)에서는 클래스 안의 공백과 # 주석도 무시한다(java.util.regex와 같은 의미: (?x)[a b]는 a·b만 일치).
                skip();if(at>=s.length())break;
                // 부정 클래스 안의 교집합·중첩 클래스는 Java와 해석이 달라지기 쉬워 명시 거부한다.
                if(negate&&(s.startsWith("&&",at)||s.charAt(at)=='['))throw bad("NEGATED_CLASS_OPERATION");
                if(s.charAt(at)==']'&&!first){at++;IntPredicate p=combine(union);if(intersection!=null)p=intersection.and(p);return new Atom(negate?p.negate():p,sample);}
                if(!first&&s.startsWith("&&",at)){at+=2;IntPredicate p=combine(union);intersection=intersection==null?p:intersection.and(p);union.clear();first=true;continue;}
                Atom a=classAtom();sample=a.representative;IntPredicate pred=a.predicate;skip();
                // Java와 같은 범위 의미(M74): 왼쪽이 클래스 escape·속성·중첩 클래스면 '-'는 리터럴이고([\d-a]는 숫자·'-'·'a'),
                // 오른쪽 끝점이 단일 문자가 아니면([a-\w]) 잘못된 범위로 거부한다.
                if(!a.single&&at+1<s.length()&&s.charAt(at)=='-'&&s.charAt(at+1)!=']'){union.add(pred);at++;union.add(literal('-').predicate);first=false;continue;}
                if(at+1<s.length()&&s.charAt(at)=='-'&&s.charAt(at+1)!=']'){at++;skip();Atom b=classAtom();if(!b.single)throw bad("CLASS_RANGE");int lo=a.representative,hi=b.representative;if(lo>hi)throw bad("CLASS_RANGE");final boolean ignore=flag(Pattern.CASE_INSENSITIVE),unicode=flag(Pattern.UNICODE_CASE);pred=x->x>=lo&&x<=hi||ignore&&(fold(x,unicode)>=fold(lo,unicode)&&fold(x,unicode)<=fold(hi,unicode));}
                union.add(pred);first=false;
            }throw bad("CLASS_UNCLOSED");}
        IntPredicate combine(List<IntPredicate> predicates){final List<IntPredicate> copy=new ArrayList<IntPredicate>(predicates);return x->{for(IntPredicate p:copy)if(p.test(x))return true;return false;};}
    }
    private static boolean word(int x){return x>='a'&&x<='z'||x>='A'&&x<='Z'||x>='0'&&x<='9'||x=='_';}
    private static boolean space(int x){return x==' '||x=='\t'||x=='\n'||x=='\r'||x=='\f'||x==11;}
    private static int fold(int x,boolean unicode){return unicode?Character.toLowerCase(Character.toUpperCase(x)):x>='A'&&x<='Z'?x+32:x;}
    private static boolean boundary(String s,int p){return (p>0&&word(s.codePointBefore(p)))!=(p<s.length()&&word(s.codePointAt(p)));}
    private static boolean line(int x,boolean unix){return x=='\n'||!unix&&(x=='\r'||x==0x85||x==0x2028||x==0x2029);}
    private static boolean finalLine(String s,int p,boolean unix){return p<s.length()&&(p==s.length()-1&&line(s.charAt(p),unix)&&!(p>0&&s.charAt(p)=='\n'&&s.charAt(p-1)=='\r'&&!unix)||!unix&&p==s.length()-2&&s.charAt(p)=='\r'&&s.charAt(p+1)=='\n');}
    /**
     * \p{이름} 해석(RX-01, M75). 최신 Java GA(21)의 java.util.regex와 같은 이름 규칙을 실행 JDK와 무관하게 적용한다.
     * 일반 범주(Lu, L, LC, LD, L1 등)·POSIX(ASCII 의미)·java* 이름은 대소문자를 구분한다. Is 접두어 뒤에는 Unicode 이진 속성
     * (대소문자 무시) → 범주·POSIX·java* 이름 → 스크립트 순으로 찾는다. In 접두어는 블록이다. sc/script, blk/block,
     * gc/general_category 키는 대소문자를 무시한다. 실행 JDK에 공통 API가 없는 속성(Emoji 계열)은 지원하지 않는다고 거부한다.
     *
     * @param ci 대소문자 무시 플래그(대소문자 속성은 대문자·소문자·제목 문자 전체로 넓어진다)
     * @return 판정식, 알 수 없는 이름이면 null
     */
    private static IntPredicate property(String raw,boolean ci){
        int eq=raw.indexOf('=');
        if(eq>=0){String key=raw.substring(0,eq).toLowerCase(Locale.ROOT),value=raw.substring(eq+1);
            switch(key){case "sc":case "script":return script(value);case "blk":case "block":return block(value);
                case "gc":case "general_category":return named(value,ci);default:return null;}}
        if(raw.startsWith("In"))return block(raw.substring(2));
        if(raw.startsWith("Is")){String n=raw.substring(2);IntPredicate p=binary(n.toUpperCase(Locale.ROOT),ci);if(p==null)p=named(n,ci);return p!=null?p:script(n);}
        return named(raw,ci);
    }
    /** 일반 범주 약어(Character.getType 값 순서, 17은 미사용) */
    private static final String[] CATEGORY_NAMES={"Cn","Lu","Ll","Lt","Lm","Lo","Mn","Me","Mc","Nd","Nl","No","Zs","Zl","Zp","Cc","Cf","","Co","Cs","Pd","Ps","Pe","Pc","Po","Sm","Sc","Sk","So","Pi","Pf"};
    /** 범주 이름 → Character.getType 비트 집합 */
    private static final Map<String,Integer> CATEGORIES=categories();
    private static Map<String,Integer> categories(){Map<String,Integer> m=new HashMap<String,Integer>();
        for(int t=0;t<CATEGORY_NAMES.length;t++)if(!CATEGORY_NAMES[t].isEmpty())m.put(CATEGORY_NAMES[t],1<<t);
        int letters=0,marks=0,numbers=0,separators=0,others=0,punctuation=0,symbols=0;
        for(int t=0;t<CATEGORY_NAMES.length;t++){String n=CATEGORY_NAMES[t];if(n.isEmpty())continue;switch(n.charAt(0)){case 'L':letters|=1<<t;break;case 'M':marks|=1<<t;break;case 'N':numbers|=1<<t;break;case 'Z':separators|=1<<t;break;case 'C':others|=1<<t;break;case 'P':punctuation|=1<<t;break;default:symbols|=1<<t;}}
        m.put("L",letters);m.put("M",marks);m.put("N",numbers);m.put("Z",separators);m.put("C",others);m.put("P",punctuation);m.put("S",symbols);
        m.put("LC",1<<Character.UPPERCASE_LETTER|1<<Character.LOWERCASE_LETTER|1<<Character.TITLECASE_LETTER);
        m.put("LD",letters|1<<Character.DECIMAL_DIGIT_NUMBER);return Collections.unmodifiableMap(m);}
    private static IntPredicate types(int mask){return x->(mask>>Character.getType(x)&1)!=0;}
    /** 대소문자 무시에서 대소문자 속성이 넓어지는 범위(Unicode 대문자·소문자·제목 문자) */
    private static boolean cased(int x){return Character.isLowerCase(x)||Character.isUpperCase(x)||Character.isTitleCase(x);}
    private static boolean asciiLetter(int x){return x>='a'&&x<='z'||x>='A'&&x<='Z';}
    /** 범주·POSIX·java* 이름(대소문자 구분) */
    private static IntPredicate named(String n,boolean ci){
        Integer mask=CATEGORIES.get(n);
        if(mask!=null){boolean casedCategory=n.equals("Lu")||n.equals("Ll")||n.equals("Lt");return types(ci&&casedCategory?CATEGORIES.get("LC"):mask);}
        switch(n){
            case "L1":return x->x<256;case "all":return x->true;case "ASCII":return x->x<128;
            case "Alnum":return x->asciiLetter(x)||x>='0'&&x<='9';case "Alpha":return RulePattern::asciiLetter;
            case "Blank":return x->x==' '||x=='\t';case "Cntrl":return x->x<32||x==127;case "Digit":return x->x>='0'&&x<='9';
            case "Graph":return x->x>=33&&x<=126;case "Print":return x->x>=32&&x<=126;
            case "Punct":return x->x>=33&&x<=126&&!asciiLetter(x)&&!(x>='0'&&x<='9');
            case "Space":return RulePattern::space;case "XDigit":return x->x<128&&SyntaxChars.hex((char)x);
            case "Lower":return ci?RulePattern::asciiLetter:x->x>='a'&&x<='z';case "Upper":return ci?RulePattern::asciiLetter:x->x>='A'&&x<='Z';
            case "javaLowerCase":return ci?RulePattern::cased:Character::isLowerCase;case "javaUpperCase":return ci?RulePattern::cased:Character::isUpperCase;
            case "javaTitleCase":return ci?RulePattern::cased:Character::isTitleCase;
            case "javaAlphabetic":return Character::isAlphabetic;case "javaIdeographic":return Character::isIdeographic;
            case "javaDigit":return Character::isDigit;case "javaDefined":return Character::isDefined;case "javaLetter":return Character::isLetter;
            case "javaLetterOrDigit":return Character::isLetterOrDigit;case "javaJavaIdentifierStart":return Character::isJavaIdentifierStart;
            case "javaJavaIdentifierPart":return Character::isJavaIdentifierPart;case "javaUnicodeIdentifierStart":return Character::isUnicodeIdentifierStart;
            case "javaUnicodeIdentifierPart":return Character::isUnicodeIdentifierPart;case "javaIdentifierIgnorable":return Character::isIdentifierIgnorable;
            case "javaSpaceChar":return Character::isSpaceChar;case "javaWhitespace":return Character::isWhitespace;
            case "javaISOControl":return Character::isISOControl;case "javaMirrored":return Character::isMirrored;
            default:return null;}
    }
    private static final int SEPARATORS=1<<Character.SPACE_SEPARATOR|1<<Character.LINE_SEPARATOR|1<<Character.PARAGRAPH_SEPARATOR;
    private static boolean whiteSpace(int x){return (SEPARATORS>>Character.getType(x)&1)!=0||x>=9&&x<=13||x==0x85;}
    private static boolean graph(int x){return ((SEPARATORS|1<<Character.CONTROL|1<<Character.SURROGATE|1<<Character.UNASSIGNED)>>Character.getType(x)&1)==0;}
    private static boolean blank(int x){return Character.getType(x)==Character.SPACE_SEPARATOR||x==9;}
    private static boolean hexDigit(int x){return Character.isDigit(x)||x>=0x41&&x<=0x46||x>=0x61&&x<=0x66||x>=0xFF21&&x<=0xFF26||x>=0xFF41&&x<=0xFF46;}
    /** Is 접두어 뒤 Unicode 이진 속성과 Unicode 의미의 POSIX 이름(대문자로 정규화한 이름) */
    private static IntPredicate binary(String n,boolean ci){
        switch(n){
            case "ALPHABETIC":case "ALPHA":return Character::isAlphabetic;
            case "ASSIGNED":return x->Character.getType(x)!=Character.UNASSIGNED;
            case "CONTROL":case "CNTRL":return x->Character.getType(x)==Character.CONTROL;
            case "HEXDIGIT":case "HEX_DIGIT":case "XDIGIT":return RulePattern::hexDigit;
            case "IDEOGRAPHIC":return Character::isIdeographic;
            case "JOINCONTROL":case "JOIN_CONTROL":return x->x==0x200C||x==0x200D;
            case "LETTER":return Character::isLetter;
            case "LOWERCASE":case "LOWER":return ci?RulePattern::cased:Character::isLowerCase;
            case "UPPERCASE":case "UPPER":return ci?RulePattern::cased:Character::isUpperCase;
            case "TITLECASE":return ci?RulePattern::cased:Character::isTitleCase;
            case "NONCHARACTERCODEPOINT":case "NONCHARACTER_CODE_POINT":return x->(x&0xFFFE)==0xFFFE||x>=0xFDD0&&x<=0xFDEF;
            case "PUNCTUATION":case "PUNCT":return types(CATEGORIES.get("P"));
            case "WHITESPACE":case "WHITE_SPACE":case "SPACE":return RulePattern::whiteSpace;
            case "WORD":return x->Character.isAlphabetic(x)||((1<<Character.NON_SPACING_MARK|1<<Character.ENCLOSING_MARK|1<<Character.COMBINING_SPACING_MARK
                    |1<<Character.DECIMAL_DIGIT_NUMBER|1<<Character.CONNECTOR_PUNCTUATION)>>Character.getType(x)&1)!=0||x==0x200C||x==0x200D;
            case "DIGIT":return Character::isDigit;
            case "ALNUM":return x->Character.isAlphabetic(x)||Character.isDigit(x);
            case "BLANK":return RulePattern::blank;
            case "GRAPH":return RulePattern::graph;
            case "PRINT":return x->(graph(x)||blank(x))&&Character.getType(x)!=Character.CONTROL;
            default:return null;}
    }
    private static IntPredicate script(String v){try{Character.UnicodeScript s=Character.UnicodeScript.forName(v);return x->Character.UnicodeScript.of(x)==s;}catch(IllegalArgumentException e){return null;}}
    private static IntPredicate block(String v){try{Character.UnicodeBlock b=Character.UnicodeBlock.forName(v);return x->Character.UnicodeBlock.of(x)==b;}catch(IllegalArgumentException e){return null;}}
    private final Node root;private final Inst entry;private final int groups;private final Map<String,Integer> names;
    private RulePattern(Node root,int groups,Map<String,Integer> names,Program p){this.root=root;this.groups=groups;this.names=Collections.unmodifiableMap(new LinkedHashMap<String,Integer>(names));Inst accept=p.instruction(ACCEPT);Inst end=p.instruction(SAVE);end.slot=1;end.next=accept;Inst start=p.instruction(SAVE);start.slot=0;start.next=root.compile(p,end);entry=start;}
    public static RulePattern compile(String source,boolean insensitive){return compile(source,insensitive?Pattern.CASE_INSENSITIVE|Pattern.UNICODE_CASE:0);}
    public static RulePattern compile(String source,int flags){if(source==null||source.isEmpty())throw new RegexRejected("PATTERN_EMPTY",0);if(source.length()>MAX_PATTERN)throw new RegexRejected("PATTERN_TOO_LONG",MAX_PATTERN);Parser p=new Parser(source,flags);Node n=p.expression();p.skip();if(p.at!=source.length())throw p.bad(source.charAt(p.at)==')'?"UNBALANCED_PAREN":"UNEXPECTED_TOKEN");return new RulePattern(n,p.groups,p.names,new Program());}
    /**
     * Java Matcher 치환 문법과 같은 치환 지시: $n(그룹 번호가 존재하는 범위에서 가장 긴 숫자), ${이름}, \\x(다음 문자 그대로).
     * 존재하지 않는 그룹·이름, 끝의 $·\\, $ 뒤 숫자·{ 아님은 REPLACEMENT_INVALID로 거부한다. 강제 규칙·정규식 마스킹이 공통으로 쓴다.
     */
    public static final class Replacement {
        public static final int MAX_LENGTH=4096;
        private final List<Object> parts;private final Set<Integer> referenced;
        private Replacement(List<Object> parts,Set<Integer> referenced){this.parts=parts;this.referenced=referenced;}
        public static Replacement parse(String spec,RulePattern pattern){
            if(spec==null||spec.length()>MAX_LENGTH)throw new RegexRejected("REPLACEMENT_INVALID",0);
            List<Object> parts=new ArrayList<Object>();Set<Integer> refs=new LinkedHashSet<Integer>();StringBuilder text=new StringBuilder();
            for(int i=0;i<spec.length();){char ch=spec.charAt(i++);
                if(ch=='\\'){if(i==spec.length())throw new RegexRejected("REPLACEMENT_INVALID",i-1);text.append(spec.charAt(i++));continue;}
                if(ch!='$'){text.append(ch);continue;}
                int group;
                if(i<spec.length()&&spec.charAt(i)=='{'){int e=spec.indexOf('}',i+1);if(e<0)throw new RegexRejected("REPLACEMENT_INVALID",i);Integer g=pattern.groupNames().get(spec.substring(i+1,e));if(g==null)throw new RegexRejected("REPLACEMENT_INVALID",i);group=g;i=e+1;}
                else{if(i>=spec.length()||!SyntaxChars.digit(spec.charAt(i)))throw new RegexRejected("REPLACEMENT_INVALID",i-1);group=spec.charAt(i++)-'0';if(group>pattern.groupCount())throw new RegexRejected("REPLACEMENT_INVALID",i-2);
                    while(i<spec.length()&&SyntaxChars.digit(spec.charAt(i))&&group*10+spec.charAt(i)-'0'<=pattern.groupCount())group=group*10+spec.charAt(i++)-'0';}
                if(text.length()>0){parts.add(text.toString());text.setLength(0);}parts.add(Integer.valueOf(group));refs.add(group);
            }
            if(text.length()>0)parts.add(text.toString());
            return new Replacement(Collections.unmodifiableList(parts),Collections.unmodifiableSet(refs));
        }
        /** 참조한 그룹 번호(중복 제거, 등장 순서) */
        public Set<Integer> referencedGroups(){return referenced;}
        /** 고정 문자열 조각(그룹 참조 제외) */
        public List<String> literals(){List<String> out=new ArrayList<String>();for(Object o:parts)if(o instanceof String)out.add((String)o);return out;}
        /** 조각 순서(String=고정 문자열, Integer=그룹 번호) */
        public List<Object> parts(){return parts;}
        /** 일치 하나의 치환 결과. 일치하지 않은 그룹은 빈 문자열이며 결과가 limit 문자를 넘으면 null이다. */
        public String expand(String text,Match match,int limit){StringBuilder out=new StringBuilder();
            for(Object o:parts){if(o instanceof String)out.append((String)o);else{int g=(Integer)o;if(match.start(g)>=0)out.append(text,match.start(g),match.end(g));}if(out.length()>limit)return null;}
            return out.toString();}
    }
    /** 반드시 소비되는 연속 리터럴만 추출한다. 선택·선택적 반복·주장·문자 클래스는 건너뛴다. */
    public String requiredLiteral(){
        StringBuilder best=new StringBuilder();
        literalRun(root,best);
        return best.toString();
    }
    private static void literalRun(Node node,StringBuilder best){
        if(node instanceof Capture)literalRun(((Capture)node).child,best);
        else if(node instanceof Repeat&&((Repeat)node).low>0)literalRun(((Repeat)node).child,best);
        else if(node instanceof Sequence){
            StringBuilder run=new StringBuilder();
            for(Node part:((Sequence)node).nodes){
                if(part instanceof Atom&&((Atom)part).single){
                    run.appendCodePoint(((Atom)part).representative);
                }else{
                    retainLongest(run,best);
                    run.setLength(0);
                    literalRun(part,best);
                }
            }
            retainLongest(run,best);
        }
    }
    private static void retainLongest(StringBuilder run,StringBuilder best){
        if(run.length()>best.length()){best.setLength(0);best.append(run);}
    }
    public int groupCount(){return groups;}public Map<String,Integer> groupNames(){return names;}
    /** 현재 진행 중인 nullable 반복. 시작 위치는 안쪽으로 갈수록 같거나 뒤에 있다. */
    private static final class Iteration {
        final int start;
        final Iteration outer;
        Iteration(int start,Iteration outer){this.start=start;this.outer=outer;}
    }
    private static final class ThreadState {
        final Inst instruction;final int[] captures;final Iteration iteration;
        ThreadState(Inst i,int[] c,Iteration iteration){instruction=i;captures=c;this.iteration=iteration;}
    }
    public static final class Match {
        private final int[] captures;private final Map<String,Integer> names;Match(int[] c,Map<String,Integer> names){captures=c;this.names=names;}
        public int start(){return start(0);}public int end(){return end(0);}public int start(int group){return captures[group*2];}public int end(int group){return captures[group*2+1];}
        public int start(String group){return start(index(group));}public int end(String group){return end(index(group));}private int index(String name){Integer i=names.get(name);if(i==null)throw new IllegalArgumentException("UNKNOWN_GROUP");return i;}
    }
    // 명령뿐 아니라 입력을 아직 소비하지 않은 반복 깊이까지 같을 때만 낮은 우선순위 경로를 버린다.
    private void closure(String s,int pos,ThreadState start,List<ThreadState> ready,List<BitSet> states,WorkLimit work){ArrayDeque<ThreadState> stack=new ArrayDeque<ThreadState>();stack.push(start);while(!stack.isEmpty()){
        ThreadState t=stack.pop();Inst i=t.instruction;work.spend(1);
        int emptyDepth=0;
        for(Iteration j=t.iteration;j!=null&&j.start==pos;j=j.outer){work.spend(1);emptyDepth++;}
        while(states.size()<=emptyDepth)states.add(new BitSet());
        BitSet seen=states.get(emptyDepth);
        if(seen.get(i.id))continue;
        seen.set(i.id);
        switch(i.op){case CHAR:case ACCEPT:ready.add(t);break;case SPLIT:stack.push(new ThreadState(i.other,t.captures,t.iteration));stack.push(new ThreadState(i.next,t.captures,t.iteration));break;
            case SAVE:{work.spend(t.captures.length);int[] c=t.captures.clone();c[i.slot]=pos;stack.push(new ThreadState(i.next,c,t.iteration));break;}
            case REPEAT_START:stack.push(new ThreadState(i.next,t.captures,new Iteration(pos,t.iteration)));break;
            case REPEAT_END:stack.push(new ThreadState(t.iteration.start==pos?i.exit:i.next,t.captures,t.iteration.outer));break;
            case ASSERT:if(i.check.at(s,pos))stack.push(new ThreadState(i.next,t.captures,t.iteration));break;
            case LOOK:{boolean ok=false;if(!i.behind)ok=i.sub.run(s,pos,false,true,-1,work)!=null;else{int at=pos;for(int n=0;n<=i.max;n++){work.spend(1);if(n>=i.min&&i.sub.run(s,at,true,true,pos,work)!=null){ok=true;break;}if(at==0)break;at=s.offsetByCodePoints(at,-1);}}if(ok!=i.negative)stack.push(new ThreadState(i.next,t.captures,t.iteration));break;}
            default:throw new IllegalStateException("REGEX_OPCODE");}
    }}
    private static boolean splitPair(String s,int at){
        return at>0&&at<s.length()&&Character.isSurrogatePair(s.charAt(at-1),s.charAt(at));
    }
    private Match run(String s,int from,boolean entire,boolean anchored,int requiredEnd,WorkLimit work){if(from<0||from>s.length())return null;int end=requiredEnd<0?s.length():requiredEnd;
        // 검색 시작점·후방 탐색 종료점이 서로게이트 쌍을 자르면 매치를 만들지 않는다.
        if(end>s.length()||from>end||splitPair(s,from)||splitPair(s,end))return null;List<ThreadState> pending=new ArrayList<ThreadState>();Match best=null;int[] empty=new int[(groups+1)*2];Arrays.fill(empty,-1);
        for(int pos=from;pos<=end;){work.spend(1);List<ThreadState> ready=new ArrayList<ThreadState>();List<BitSet> states=new ArrayList<BitSet>(1);for(ThreadState t:pending)closure(s,pos,t,ready,states,work);if(best==null&&(!anchored||pos==from))closure(s,pos,new ThreadState(entry,empty,null),ready,states,work);
            List<ThreadState> next=new ArrayList<ThreadState>();int cp=pos<end?s.codePointAt(pos):-1;
            for(ThreadState t:ready){work.spend(1);Inst i=t.instruction;if(i.op==ACCEPT){if(!entire||pos==end){best=new Match(t.captures,names);break;}continue;}if(cp>=0&&pos+Character.charCount(cp)<=end&&i.predicate.test(cp))next.add(new ThreadState(i.next,t.captures,t.iteration));}
            if(next.isEmpty()&&(best!=null||anchored))return best;if(pos==end)return best;pending=next;pos+=Character.charCount(cp);
        }return best;}
    public Match search(CharSequence text,int from,long budget){try{return run(text.toString(),from,false,false,-1,new WorkLimit(Math.max(1,budget)));}catch(WorkLimit.Exhausted e){throw new BudgetExceeded();}}
    public boolean matchesAll(CharSequence text,long budget){return matchesAll(text,budget,new WorkLimit(Math.max(1,budget)));}
    public boolean matchesAll(CharSequence text,long budget,WorkLimit shared){try{long cap=Math.min(budget,shared.remaining());WorkLimit local=new WorkLimit(Math.max(1,cap));try{return run(text.toString(),0,true,true,-1,local)!=null;}finally{shared.spend(Math.max(1,cap-local.remaining()));}}catch(WorkLimit.Exhausted e){throw new BudgetExceeded();}}
    public Match at(String value,int start,WorkLimit limit){return run(value,start,false,true,-1,limit);}
    /** 원문 [start,end) 범위 안에서 start에 고정된 우선순위 일치. 관계 값·연결 문법이 절 경계를 넘지 않게 한다. */
    public Match prefix(String value,int start,int end,WorkLimit limit){return end<start||end>value.length()?null:run(value,start,false,true,end,limit);}
    /** 원문 [start,end) 전체가 일치하는지(관계 연결 문법의 전체 간격 검증). */
    public boolean full(String value,int start,int end,WorkLimit limit){return end>=start&&end<=value.length()&&run(value,start,true,true,end,limit)!=null;}
    public Cursor matcher(String value,WorkLimit limit){return new Cursor(value,limit);}
    public final class Cursor {
        final String text;final WorkLimit work;int from;Match match;
        Cursor(String text,WorkLimit work){this.text=text;this.work=work;}
        public boolean find(){if(from>text.length())return false;match=run(text,from,false,false,-1,work);if(match==null){from=text.length()+1;return false;}from=match.end()>match.start()?match.end():match.end()<text.length()?match.end()+Character.charCount(text.codePointAt(match.end())):text.length()+1;return true;}
        public boolean matches(){match=run(text,0,true,true,-1,work);return match!=null;}
        public int start(){return match.start();}public int end(){return match.end();}public int start(int g){return match.start(g);}public int end(int g){return match.end(g);}public int start(String g){return match.start(g);}public int end(String g){return match.end(g);}
    }
    public List<String> explain(boolean korean){List<String> out=new ArrayList<String>();out.add(korean?"우선순위 Pike VM, 역추적 없음":"Prioritized Pike VM, no backtracking");out.add((korean?"캡처 그룹: ":"Capture groups: ")+groups);out.add((korean?"최소/최대 코드포인트 길이: ":"Min/max code points: ")+root.min+"/"+(root.max==INF?"unbounded":root.max));explainNode(root,korean,out);return Collections.unmodifiableList(out);}
    private static void explainNode(Node node,boolean ko,List<String> out){
        if(node instanceof Capture){Capture c=(Capture)node;out.add((ko?"캡처 그룹 ":"Capture group ")+c.group+": "+c.min+".."+(c.max==INF?"unbounded":c.max));explainNode(c.child,ko,out);}
        else if(node instanceof Repeat){Repeat r=(Repeat)node;out.add((ko?"반복 ":"Repeat ")+r.low+".."+(r.high==INF?"unbounded":r.high));explainNode(r.child,ko,out);}
        else if(node instanceof Sequence)for(Node child:((Sequence)node).nodes)explainNode(child,ko,out);
        else if(node instanceof Choice)for(Node child:((Choice)node).nodes)explainNode(child,ko,out);
        else if(node instanceof Look)explainNode(((Look)node).child,ko,out);
    }
    public String syntheticCandidate(Random random,int maxLength,boolean boundary,boolean upper,WorkLimit budget){if(maxLength<0||root.min>maxLength)return null;try{StringBuilder b=new StringBuilder();root.sample(random,b,maxLength,boundary?(upper?2:1):0,budget);return b.toString();}catch(WorkLimit.Exhausted e){return null;}}
}
