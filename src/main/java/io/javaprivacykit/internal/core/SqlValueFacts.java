package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.List;

/** SQL 값의 구조 사실: INSERT 컬럼-튜플, 할당 및 술어의 표현식을 같은 토큰/값 경계로 해석한다.
 * SQL을 실행하지 않으며 이름 없는 컬럼 및 런타임 바인딩 값을 추론하지 않는다. */
final class SqlValueFacts {
    private SqlValueFacts(){}
    static final class Value {
        final String key; final int a,b; final boolean quoted, unresolved;
        Value(String key,int a,int b,boolean quoted){this(key,a,b,quoted,false);}
        Value(String key,int a,int b,boolean quoted,boolean unresolved){this.key=key;this.a=a;this.b=b;this.quoted=quoted;this.unresolved=unresolved;}
    }
    private static final int WORD=1, STRING=2, IDENT=3, NUMBER=4, BIND=5, SYMBOL=6;
    static final class Token {
        final int a,b,kind,delimiter;
        Token(int a,int b,int kind){this(a,b,kind,kind==STRING?1:0);}
        Token(int a,int b,int kind,int delimiter){this.a=a;this.b=b;this.kind=kind;this.delimiter=delimiter;}
    }
    static int quoteEnd(String s,int a,int limit,WorkLimit budget){
        char q=s.charAt(a)=='['?']':s.charAt(a);
        for(int i=a+1;i<limit;i++){
            if(!budget.charge(1))return -1;
            if(s.charAt(i)==q){if(i+1<limit&&s.charAt(i+1)==q){i++;continue;}return i;}
        }return -1;
    }
    /** PostgreSQL dollar quoting: $1 and ${...} are not string delimiters. */
    static int dollarDelimiter(String s,int a,int limit,WorkLimit budget){
        if(SyntaxChars.at(s,a)!='$'||a+1>=limit)return 0;
        int i=a+1;char c=s.charAt(i);
        if(c=='$')return 2;
        if(c!='_'&&!Character.isLetter(c))return 0;
        while(i<limit&&(s.charAt(i)=='_'||Character.isLetterOrDigit(s.charAt(i)))){if(!budget.charge(1))return 0;i++;}
        return i<limit&&s.charAt(i)=='$'?i-a+1:0;
    }
    static int dollarEnd(String s,int a,int limit,int width,WorkLimit budget){
        for(int i=a+width;i<=limit-width;i++){
            if(!budget.charge(1))return -1;
            if(s.charAt(i)=='$'){
                if(!budget.charge(width))return -1;
                if(s.regionMatches(a,s,i,width))return i+width;
            }
        }
        return -1;
    }
    private static boolean eq(String s,Token t,String w){return t.b-t.a==w.length()&&s.regionMatches(true,t.a,w,0,w.length());}
    static List<Token> lex(String s,int a,int b,WorkLimit budget){
        List<Token> out=new ArrayList<Token>();
        for(int i=a;i<b;){
            if(!budget.charge(1))return null;char c=s.charAt(i);int start=i++;
            if(SyntaxChars.space(c))continue;
            if(c=='/'&&SyntaxChars.at(s,i)=='*'){
                // 블록 주석 끝은 값 구간 [i,b) 안에서만 찾는다(검사 위치 계상).
                int e=SyntaxChars.find(s,"*/",i+1,b,budget);if(e<0)return null;i=e+2;continue;
            }
            if(c=='-'&&SyntaxChars.at(s,i)=='-'){while(i<b&&s.charAt(i)!='\r'&&s.charAt(i)!='\n'){if(!budget.charge(1))return null;i++;}continue;}
            // ARRAY 바로 뒤의 '['는 배열 생성자 기호다(대괄호 식별자가 아님, M39).
            if(c=='['&&!out.isEmpty()&&eq(s,out.get(out.size()-1),"ARRAY")){out.add(new Token(start,i,SYMBOL));continue;}
            if(c=='\''||c=='"'||c=='`'||c=='['){int e=quoteEnd(s,start,b,budget);if(e<0)return null;i=e+1;out.add(new Token(start,i,c=='\''?STRING:IDENT));continue;}
            if(c=='$'){int width=dollarDelimiter(s,start,b,budget);if(width>0){int e=dollarEnd(s,start,b,width,budget);if(e<0){budget.cutAt(start,"SQL_DOLLAR_QUOTE_INCOMPLETE");return null;}i=e;out.add(new Token(start,i,STRING,width));continue;}}
            if(c=='?'||c=='$'&&SyntaxChars.digit(SyntaxChars.at(s,i))||(c==':'||c=='@')&&SyntaxChars.keyChar(SyntaxChars.at(s,i))){
                while(i<b&&SyntaxChars.keyChar(s.charAt(i))){if(!budget.charge(1))return null;i++;}out.add(new Token(start,i,BIND));continue;
            }
            if((c=='#'||c=='$')&&SyntaxChars.at(s,i)=='{'){
                int d=1;i++;while(i<b&&d>0){if(!budget.charge(1))return null;char x=s.charAt(i++);if(x=='{')d++;else if(x=='}')d--;}
                if(d!=0)return null;out.add(new Token(start,i,BIND));continue;
            }
            if(SyntaxChars.digit(c)||(c=='+'||c=='-')&&SyntaxChars.digit(SyntaxChars.at(s,i))){
                while(i<b&&(SyntaxChars.digit(s.charAt(i))||".eE+-".indexOf(s.charAt(i))>=0)){if(!budget.charge(1))return null;i++;}out.add(new Token(start,i,NUMBER));continue;
            }
            if(SyntaxChars.keyChar(c)){while(i<b&&SyntaxChars.keyChar(s.charAt(i))){if(!budget.charge(1))return null;i++;}out.add(new Token(start,i,WORD));continue;}
            if((c==':'&&SyntaxChars.at(s,i)==':')||(c=='|'&&SyntaxChars.at(s,i)=='|')
                    ||(c=='<'||c=='>'||c=='!'||c=='=')&&SyntaxChars.at(s,i)=='='||c=='<'&&SyntaxChars.at(s,i)=='>')i++;
            out.add(new Token(start,i,SYMBOL));
        }return out;
    }
    private static int matching(String s,List<Token> t,int i,WorkLimit budget){int depth=0;for(int j=i;j<t.size();j++){
        if(!budget.charge(1))return -1;Token x=t.get(j);if(eq(s,x,"(")){if(++depth>64)return -1;}else if(eq(s,x,")")&&--depth==0)return j;
    }return -1;}
    /** INSERT가 확인된 구역만 전달받는다. 일반 SELECT/UPDATE를 재토큰화하지 않는다. */
    static void collect(String s,int a,WorkLimit budget,List<Value> out,List<Token> tokens){
        List<Token> t=tokens;if(t==null){budget.cutAt(a,"SQL_TOKENIZATION_INCOMPLETE");return;}
        int p=0,depth=0;
        for(;p<t.size();p++){if(!budget.charge(1))return;Token x=t.get(p);if(eq(s,x,"("))depth++;else if(eq(s,x,")"))depth--;else if(depth==0&&x.kind==WORD&&eq(s,x,"INSERT"))break;}
        if(p+2>=t.size()||!eq(s,t.get(++p),"INTO"))return;
        // Table identifier (possibly qualified), then a mandatory column list.
        while(++p<t.size()&&!eq(s,t.get(p),"(")){if(!budget.charge(1))return;Token x=t.get(p);if(x.kind!=WORD&&x.kind!=IDENT&&!eq(s,x,"."))return;}
        if(p>=t.size())return;
        int end=matching(s,t,p,budget);if(end<0)return;
        List<String> keys=new ArrayList<String>();boolean key=true;
        for(int j=p+1;j<end;j++){
            if(!budget.charge(1))return;Token x=t.get(j);
            if(key){if(x.kind!=WORD&&x.kind!=IDENT)return;keys.add(s.substring(x.a+(x.kind==IDENT?1:0),x.b-(x.kind==IDENT?1:0)));}
            else if(!eq(s,x,","))return;key=!key;
        }
        if(key||keys.isEmpty())return;
        if(end+1>=t.size()){budget.cutAt(t.get(p).a,"SQL_INSERT_INCOMPLETE_SOURCE");return;}
        if(eq(s,t.get(end+1),"SELECT")){
            selectValues(s,t,end+1,t.size(),keys,budget,out,0,0);return;
        }
        if(!eq(s,t.get(end+1),"VALUES")){
            for(String field:keys)unresolved(s,t,end+1,t.size(),field,budget,out);
            return;
        }
        p=end+2;
        if(p>=t.size()||!eq(s,t.get(p),"(")){budget.cutAt(t.get(end+1).a,"SQL_INSERT_INCOMPLETE_TUPLE");return;}
        while(p<t.size()&&eq(s,t.get(p),"(")){
            end=matching(s,t,p,budget);if(end<0){budget.cutAt(t.get(p).a,"SQL_INSERT_INCOMPLETE_TUPLE");return;}
            List<Value> row=new ArrayList<Value>();int col=0,start=p+1;depth=0;
            for(int j=start;j<=end;j++){
                if(!budget.charge(1))return;Token x=t.get(j);
                if(j==end||depth==0&&eq(s,x,",")){
                    if(col>=keys.size()||start==j){budget.cutAt(t.get(p).a,"SQL_INSERT_COLUMN_COUNT");return;}
                    literals(s,t,start,j,keys.get(col++),budget,row,0);start=j+1;
                }else if(eq(s,x,"(")||eq(s,x,"["))depth++;else if(eq(s,x,")")||eq(s,x,"]"))depth--;/* 배열 생성자 안 쉼표는 열 구분이 아니다(M39) */
            }
            if(col!=keys.size()){budget.cutAt(t.get(p).a,"SQL_INSERT_COLUMN_COUNT");return;}
            out.addAll(row);p=end+1;
            // 인식된 INSERT의 여분 닫힘은 탐지 결과에도 미완료를 전달한다.
            if(p<t.size()&&eq(s,t.get(p),")")){budget.cutAt(t.get(p).a,"SQL_INSERT_UNMATCHED_CLOSE");return;}
            if(p<t.size()&&eq(s,t.get(p),",")){p++;if(p==t.size()||!eq(s,t.get(p),"(")){budget.cutAt(t.get(p-1).a,"SQL_INSERT_INCOMPLETE_TUPLE");return;}}else break;
        }
    }
    /** Explicit INSERT columns and SELECT projection slots have the same positional contract as VALUES. */
    private static void selectValues(String s,List<Token> t,int select,int limit,List<String> keys,WorkLimit budget,List<Value> out,int branch,int nesting){
        if(branch>=64||nesting>=64){budget.cutAt(t.get(select).a,"SQL_INSERT_SELECT_BRANCH_LIMIT");return;}
        int a=select+1;
        if(a<limit&&one(s,t.get(a),"DISTINCT","ALL"))a++;
        if(a>=limit){budget.cutAt(t.get(select).a,"SQL_INSERT_SELECT_INCOMPLETE");return;}
        int depth=0,cases=0,col=0,part=a,i=a;
        List<Value> projected=new ArrayList<Value>();
        for(;i<=limit;i++){
            if(!budget.charge(1))return;
            Token x=i<limit?t.get(i):null;
            boolean stop=x==null||depth==0&&cases==0&&one(s,x,"FROM","WHERE","GROUP","ORDER","HAVING","LIMIT","UNION","INTERSECT","EXCEPT","RETURNING");
            if(stop||depth==0&&cases==0&&eq(s,x,",")){
                if(col>=keys.size()||part>=i){budget.cutAt(t.get(a).a,"SQL_INSERT_SELECT_COLUMN_COUNT");return;}
                int end=i;
                // Explicit projection alias is not a value operand.
                if(end-part>=3&&eq(s,t.get(end-2),"AS")&&(t.get(end-1).kind==WORD||t.get(end-1).kind==IDENT))end-=2;
                if(end==part+1&&eq(s,t.get(part),"*")){budget.cutAt(t.get(part).a,"SQL_INSERT_SELECT_WILDCARD");return;}
                literals(s,t,part,end,keys.get(col++),budget,projected,nesting);part=i+1;
                if(stop)break;
            }else if(eq(s,x,"("))depth++;else if(eq(s,x,")"))depth--;else if(eq(s,x,"CASE"))cases++;else if(eq(s,x,"END"))cases--;
        }
        if(col!=keys.size()||depth!=0||cases!=0){budget.cutAt(t.get(a).a,"SQL_INSERT_SELECT_COLUMN_COUNT");return;}
        out.addAll(projected);
        // Additional top-level set branches must also be mapped, not silently dropped.
        for(;i<limit;i++){
            if(!budget.charge(1))return;Token x=t.get(i);
            if(eq(s,x,"("))depth++;else if(eq(s,x,")"))depth--;
            else if(depth==0&&one(s,x,"UNION","INTERSECT","EXCEPT")){
                int next=i+1;if(next<limit&&one(s,t.get(next),"ALL","DISTINCT"))next++;
                if(next>=limit||!eq(s,t.get(next),"SELECT")){budget.cutAt(x.a,"SQL_INSERT_SELECT_BRANCH_UNRESOLVED");return;}
                selectValues(s,t,next,limit,keys,budget,out,branch+1,nesting);return;
            }
        }
    }
    /**
     * 단독 SELECT 투영 별칭(M39): "식 AS password", 인용 별칭 AS "password", 리터럴·닫는 괄호 뒤 암시 별칭 "식 password"는
     * 별칭을 열 역할로 보고 투영식의 리터럴을 같은 값 규칙(literals)으로 검사한다. 하위 SELECT도 같은 방식으로 본다.
     * 열 참조만 있는 투영("pwd AS password")은 리터럴이 없으므로 값이 생기지 않는다.
     */
    static void aliases(String s,List<Token> t,WorkLimit budget,List<Value> out){
        for(int i=0;i<t.size();i++){
            if(!budget.charge(1))return;
            if(t.get(i).kind!=WORD||!eq(s,t.get(i),"SELECT"))continue;
            int a=i+1;if(a<t.size()&&one(s,t.get(a),"DISTINCT","ALL"))a++;
            int depth=0,cases=0,part=a;
            for(int j=a;j<=t.size();j++){
                if(!budget.charge(1))return;
                Token x=j<t.size()?t.get(j):null;
                // 투영 목록 끝: 같은 깊이의 절 키워드, 하위 질의를 닫는 괄호, 문장 끝
                boolean stop=x==null||depth==0&&cases==0&&(one(s,x,"FROM","WHERE","GROUP","ORDER","HAVING","LIMIT","UNION","INTERSECT","EXCEPT","RETURNING","INTO")||eq(s,x,")")||eq(s,x,";"));
                if(stop||depth==0&&cases==0&&eq(s,x,",")){alias(s,t,part,j,budget,out);part=j+1;if(stop)break;}
                else if(eq(s,x,"("))depth++;else if(eq(s,x,")"))depth--;else if(eq(s,x,"CASE"))cases++;else if(eq(s,x,"END"))cases--;
            }
        }
    }
    /** 투영 항목 [a,b)의 별칭을 열 역할로 투영식 리터럴을 추가한다. 별칭이 없으면 아무것도 하지 않는다. */
    private static void alias(String s,List<Token> t,int a,int b,WorkLimit budget,List<Value> out){
        if(b-a<2)return;
        Token last=t.get(b-1);if(last.kind!=WORD&&last.kind!=IDENT)return;
        // 인용하지 않은 예약어는 별칭이 될 수 없다: "CASE ... ELSE 0 END"의 END를 암시 별칭으로 오인하면 CASE 식이 잘려 검사 불완전이 된다.
        if(last.kind==WORD&&one(s,last,"END","NULL","TRUE","FALSE","THEN","ELSE","WHEN","CASE","AND","OR","NOT","IS","IN","LIKE","BETWEEN"))return;
        int end;
        if(b-a>=3&&eq(s,t.get(b-2),"AS"))end=b-2;
        else{Token prev=t.get(b-2);if(!(prev.kind==STRING||prev.kind==NUMBER||eq(s,prev,")")))return;end=b-1;}
        String key=s.substring(last.a+(last.kind==IDENT?1:0),last.b-(last.kind==IDENT?1:0));
        literals(s,t,a,end,key,budget,out,0);
    }
    /** Assignment/predicate value extent. The same tokens are reused for every field in a SQL region. */
    static List<Value> expression(String s,List<Token> t,int start,String key,WorkLimit budget){
        if(t==null){budget.cutAt(start,"SQL_TOKENIZATION_INCOMPLETE");return java.util.Collections.emptyList();}
        int lo=0,hi=t.size();
        while(lo<hi){if(!budget.charge(1))return java.util.Collections.emptyList();int m=(lo+hi)>>>1;if(t.get(m).a<start)lo=m+1;else hi=m;}
        if(lo==t.size()||t.get(lo).a!=start)return null;
        int end=lo,depth=0,cases=0;
        for(;end<t.size();end++){
            if(!budget.charge(1))return java.util.Collections.emptyList();Token x=t.get(end);
            if(depth==0&&cases==0&&end>lo&&(eq(s,x,",")||eq(s,x,";")||eq(s,x,")")||one(s,x,"WHERE","AND","OR","FROM","GROUP","ORDER","HAVING","LIMIT","RETURNING","ON","JOIN","UNION","WHEN","THEN","ELSE","END")))break;
            if(eq(s,x,"("))depth++;else if(eq(s,x,")")){if(depth==0)break;depth--;}
            else if(eq(s,x,"CASE"))cases++;else if(eq(s,x,"END")&&cases>0)cases--;
        }
        List<Value> out=new ArrayList<Value>();
        if(depth!=0||cases!=0){budget.cutAt(start,"SQL_EXPRESSION_INCOMPLETE");return out;}
        // Bare unknown words preserve the existing field boundary fallback. Known SQL no-value tokens are explicit.
        if(end==lo+1&&t.get(lo).kind==WORD&&!one(s,t.get(lo),"NULL","TRUE","FALSE","UNKNOWN","DEFAULT"))return null;
        literals(s,t,lo,end,key,budget,out,0);
        return java.util.Collections.unmodifiableList(out);
    }
    /** 명시 술어의 컬럼과 값 구간. IN/BETWEEN/LIKE 및 비교 연산자는 동일 표현식 해석기를 사용한다. */
    static void predicates(String s,List<Token> t,int clause,WorkLimit budget,List<Value> out){
        if(t==null){budget.cutAt(clause,"SQL_TOKENIZATION_INCOMPLETE");return;}
        for(int i=1;i<t.size();i++){
            if(!budget.charge(1))return;
            Token op=t.get(i);
            if(op.a<clause)continue;
            // 양방향 비교는 같은 구조적 컬럼-리터럴 계약으로 표현한다.
            int distinctEnd=distinctComparison(s,t,i);
            // IS [NOT] '문자열'은 키워드 NULL/TRUE와 달리 실제 문자열 값과의 비교다(password IS 'NULL').
            if(distinctEnd<0)distinctEnd=stringComparison(s,t,i);
            if(one(s,op,"=","<",">","<=",">=","<>","!="))reverseExpression(s,t,i,i+1,budget,out);
            else if(distinctEnd>i)reverseExpression(s,t,i,distinctEnd,budget,out);
            if(distinctEnd<0&&!one(s,op,"=","IN","BETWEEN","LIKE","<",">","<=",">=","<>","!="))continue;
            int k=i-1;if(eq(s,t.get(k),"NOT"))k--;
            if(k<0)continue;
            Token field=t.get(k);
            if(field.kind!=WORD&&field.kind!=IDENT)continue;
            String key=s.substring(field.a+(field.kind==IDENT?1:0),field.b-(field.kind==IDENT?1:0));
            // An unquoted SQL qualifier is a structural table/alias path, not part of the column's role.
            if(field.kind==WORD&&key.indexOf('.')>=0)key=key.substring(key.lastIndexOf('.')+1);
            int a=distinctEnd>i?distinctEnd:i+1;
            if(a>=t.size()){out.add(new Value(key,op.a,op.b,false,true));continue;}
            if(eq(s,op,"IN")){
                if(!eq(s,t.get(a),"("))continue;
                int close=matching(s,t,a,budget);
                if(close<0){out.add(new Value(key,t.get(a).a,t.get(t.size()-1).b,false,true));continue;}
                if(a+1<close&&eq(s,t.get(a+1),"SELECT")){
                    literals(s,t,a,close+1,key,budget,out,0);
                    // Nested subquery filters are inspected in their own positions, not attributed to this column.
                    continue;
                }
                int part=a+1,depth=0,cases=0;
                for(int j=part;j<=close;j++){
                    if(!budget.charge(1))return;Token x=t.get(j);
                    if(j==close||depth==0&&cases==0&&eq(s,x,",")){
                        if(part==j){out.add(new Value(key,x.a,x.b,false,true));break;}
                        literals(s,t,part,j,key,budget,out,0);part=j+1;
                    }else if(eq(s,x,"("))depth++;else if(eq(s,x,")"))depth--;
                    else if(eq(s,x,"CASE"))cases++;else if(eq(s,x,"END"))cases--;
                }
                // Do not skip tokens in nested predicates: their independently scoped roles still matter.
            }else if(eq(s,op,"BETWEEN")){
                int mid=predicateBoundary(s,t,a,budget);
                if(mid<=a||mid>=t.size()||!eq(s,t.get(mid),"AND")){
                    out.add(new Value(key,t.get(a).a,t.get(Math.max(a,mid-1)).b,false,true));continue;
                }
                int end=predicateBoundary(s,t,mid+1,budget);
                if(end<=mid+1){out.add(new Value(key,t.get(mid).a,t.get(mid).b,false,true));continue;}
                literals(s,t,a,mid,key,budget,out,0);literals(s,t,mid+1,end,key,budget,out,0);
            }else{
                int end=predicateBoundary(s,t,a,budget);
                if(end<=a){out.add(new Value(key,op.a,op.b,false,true));continue;}
                literals(s,t,a,end,key,budget,out,0);
            }
        }
    }
    /** 복합 비교 연산자 전체를 소비하고 실제 오른쪽 피연산자 위치를 반환한다. */
    private static int distinctComparison(String s,List<Token> t,int i){
        if(!eq(s,t.get(i),"IS"))return -1;
        int j=i+1;if(j<t.size()&&eq(s,t.get(j),"NOT"))j++;
        return j+1<t.size()&&eq(s,t.get(j),"DISTINCT")&&eq(s,t.get(j+1),"FROM")?j+2:-1;
    }
    /** IS [NOT] 바로 뒤가 문자열 리터럴이면 그 위치, 아니면 -1 */
    private static int stringComparison(String s,List<Token> t,int i){
        if(!eq(s,t.get(i),"IS"))return -1;
        int j=i+1;if(j<t.size()&&eq(s,t.get(j),"NOT"))j++;
        return j<t.size()&&t.get(j).kind==STRING?j:-1;
    }
    /** 자연어 계사 후보가 실제 SQL 복합 연산자/중간 주석의 위치인지 확인한다. */
    static boolean distinctOperatorPosition(String s,List<Token> tokens,int pos,WorkLimit budget){
        if(tokens==null)return false;
        int lo=0,hi=tokens.size();
        while(lo<hi){if(!budget.charge(1))return false;int m=(lo+hi)>>>1;if(tokens.get(m).a<=pos)lo=m+1;else hi=m;}
        for(int i=lo-1;i>=0&&i>=lo-3;i--){
            if(!budget.charge(1))return false;int end=distinctComparison(s,tokens,i);
            if(end>i&&tokens.get(i).b<=pos&&pos<tokens.get(end-1).b)return true;
        }
        return false;
    }
    /** 오른쪽 명시 컬럼과 왼쪽 값 표현식의 구조적 연결. 결과 리터럴 해석은 정방향과 동일하다. */
    private static void reverseExpression(String s,List<Token> t,int i,int right,WorkLimit budget,List<Value> out){
        if(right>=t.size())return;
        int k=right;Token field=t.get(k);
        if(field.kind!=WORD&&field.kind!=IDENT)return;
        while(k+1<t.size()){
            // lexer의 일반 식별자에는 점이 포함되므로 qa.[column]도 같은 경계로 해석한다.
            if(field.kind==WORD&&SyntaxChars.at(s,field.b-1)=='.'&&(t.get(k+1).kind==WORD||t.get(k+1).kind==IDENT)){
                if(!budget.charge(1))return;field=t.get(++k);
            }else if(k+2<t.size()&&eq(s,t.get(k+1),".")&&(t.get(k+2).kind==WORD||t.get(k+2).kind==IDENT)){
                if(!budget.charge(1))return;field=t.get(k+=2);
            }else break;
        }
        if(k+1<t.size()&&!one(s,t.get(k+1),")",",","AND","OR","THEN","WHERE","ON","GROUP","ORDER","HAVING","LIMIT","RETURNING","UNION","INTERSECT","EXCEPT","JOIN"))return;
        int depth=0,cases=0,a=i-1;
        for(;a>=0;a--){
            if(!budget.charge(1))return;Token x=t.get(a);
            if(eq(s,x,")"))depth++;
            else if(eq(s,x,"(")){if(depth==0)break;depth--;}
            else if(eq(s,x,"END"))cases++;
            else if(eq(s,x,"CASE")){if(cases==0)return;cases--;}
            else if(depth==0&&cases==0){
                if(one(s,x,"WHERE","AND","OR","ON","HAVING","WHEN","NOT"))break;
                if(one(s,x,",","=","<",">","<=",">=","<>","!=","SET","FROM","SELECT"))return;
            }
            if(depth+cases>64){budget.cutAt(x.a,"SQL_REVERSE_EXPRESSION_DEPTH");return;}
        }
        if(a<0||a+1>=i||depth!=0||cases!=0)return;
        String key=s.substring(field.a+(field.kind==IDENT?1:0),field.b-(field.kind==IDENT?1:0));
        if(field.kind==WORD&&key.indexOf('.')>=0)key=key.substring(key.lastIndexOf('.')+1);
        literals(s,t,a+1,i,key,budget,out,0);
    }
    private static int predicateBoundary(String s,List<Token> t,int a,WorkLimit budget){
        int depth=0,cases=0,i=a;
        for(;i<t.size();i++){
            if(!budget.charge(1))return i;
            Token x=t.get(i);
            if(depth==0&&cases==0&&(eq(s,x,")")||eq(s,x,";")||eq(s,x,",")||one(s,x,"AND","OR","WHERE","FROM","GROUP","ORDER","HAVING","LIMIT","RETURNING","ON","JOIN","UNION","ESCAPE","WHEN","THEN","ELSE","END")))break;
            if(eq(s,x,"("))depth++;else if(eq(s,x,")"))depth--;
            else if(eq(s,x,"CASE"))cases++;else if(eq(s,x,"END"))cases--;
        }
        return i;
    }
    private static boolean one(String s,Token t,String... words){for(String word:words)if(eq(s,t,word))return true;return false;}
    /** Only result operands are propagated: CASE predicates, CAST type lengths, binds, and subquery filters are not field values. */
    private static void literals(String s,List<Token> t,int a,int b,String key,WorkLimit budget,List<Value> out,int nesting){
        if(a>=b||!budget.charge(b-a))return;
        if(nesting>=64){budget.cutAt(t.get(a).a,"SQL_EXPRESSION_DEPTH");return;}
        Token x=t.get(a);
        if(x.kind==WORD&&a+1<b&&(eq(s,x,"N")||eq(s,x,"E"))&&t.get(a+1).kind==STRING)x=t.get(++a);
        // Split concatenated result operands at the current expression level, not inside functions/CASE.
        int depth=0,cases=0,start=a;boolean split=false;
        for(int i=a;i<b;i++){
            if(!budget.charge(1))return;Token z=t.get(i);
            if(eq(s,z,"("))depth++;else if(eq(s,z,")"))depth--;
            else if(eq(s,z,"CASE"))cases++;else if(eq(s,z,"END"))cases--;
            if(depth==0&&cases==0&&eq(s,z,"||")){literals(s,t,start,i,key,budget,out,nesting+1);start=i+1;split=true;}
        }
        if(split){literals(s,t,start,b,key,budget,out,nesting+1);return;}
        // Type suffix belongs to the expression; the type tokens are not value operands.
        depth=0;cases=0;
        for(int i=a;i<b;i++){
            if(!budget.charge(1))return;Token z=t.get(i);
            if(depth==0&&cases==0&&eq(s,z,"::")){
                if(validType(s,t,i+1,b,budget)){literals(s,t,a,i,key,budget,out,nesting+1);return;}
                unresolved(s,t,a,b,key,budget,out);return;
            }
            if(eq(s,z,"("))depth++;else if(eq(s,z,")"))depth--;else if(eq(s,z,"CASE"))cases++;else if(eq(s,z,"END"))cases--;
        }
        if(x.kind==STRING||x.kind==NUMBER){if(a+1==b)add(x,key,out);else unresolved(s,t,a,b,key,budget,out);return;}
        if(eq(s,x,"(")){
            int close=matching(s,t,a,budget);
            if(close!=b-1){unresolved(s,t,a,b,key,budget,out);return;}
            if(a+1<close&&eq(s,t.get(a+1),"SELECT")){
                // Scalar SELECT uses the same bounded projection and set-branch mapping as INSERT SELECT.
                selectValues(s,t,a+1,close,java.util.Collections.singletonList(key),budget,out,0,nesting+1);
            }else literals(s,t,a+1,close,key,budget,out,nesting+1);
            return;
        }
        if(x.kind!=WORD||a+1>=b){unresolved(s,t,a,b,key,budget,out);return;}
        if(eq(s,x,"CASE")){
            int level=0,branch=-1;
            for(int i=a;i<b;i++){
                if(!budget.charge(1))return;Token z=t.get(i);
                if(eq(s,z,"CASE")){level++;continue;}
                if(level==1&&one(s,z,"THEN","ELSE","WHEN","END")){
                    if(branch>=0)literals(s,t,branch,i,key,budget,out,nesting+1);
                    branch=one(s,z,"THEN","ELSE")?i+1:-1;
                }
                if(eq(s,z,"END")&&--level==0){if(i!=b-1)unresolved(s,t,i+1,b,key,budget,out);return;}
            }
            budget.cutAt(x.a,"SQL_CASE_INCOMPLETE");return;
        }
        // 배열 생성자 ARRAY[원소, ...]: 각 원소를 같은 열 값으로 검사한다(M39).
        if(eq(s,x,"ARRAY")&&eq(s,t.get(a+1),"[")){
            int close=-1,d=0;
            for(int i=a+1;i<b;i++){if(!budget.charge(1))return;Token z=t.get(i);if(eq(s,z,"[")||eq(s,z,"("))d++;else if(eq(s,z,"]")||eq(s,z,")")){if(--d==0){close=i;break;}}}
            if(close!=b-1){unresolved(s,t,a,b,key,budget,out);return;}
            int part=a+2;d=0;
            for(int i=part;i<=close;i++){
                if(!budget.charge(1))return;Token z=t.get(i);
                if(i==close||d==0&&eq(s,z,",")){if(i>part)literals(s,t,part,i,key,budget,out,nesting+1);part=i+1;}
                else if(eq(s,z,"[")||eq(s,z,"("))d++;else if(eq(s,z,"]")||eq(s,z,")"))d--;
            }
            return;
        }
        if(!eq(s,t.get(a+1),"(")){unresolved(s,t,a,b,key,budget,out);return;}
        boolean cast=eq(s,x,"CAST"),convert=eq(s,x,"CONVERT"),alternatives=one(s,x,"COALESCE","NVL","IFNULL","ISNULL","NULLIF","CONCAT");
        if(!cast&&!convert&&!alternatives){unresolved(s,t,a,b,key,budget,out);return;}
        int close=matching(s,t,a+1,budget);if(close!=b-1){unresolved(s,t,a,b,key,budget,out);return;}
        int part=a+2,d=0,c=0,index=0;
        for(int i=part;i<=close;i++){
            if(!budget.charge(1))return;Token z=t.get(i);
            if(i==close||d==0&&c==0&&(cast?eq(s,z,"AS"):eq(s,z,","))){
                if(!convert||index==1)literals(s,t,part,i,key,budget,out,nesting+1);
                if(cast){if(i==close||!validType(s,t,i+1,close,budget))unresolved(s,t,a,b,key,budget,out);return;}
                index++;part=i+1;
            }else if(eq(s,z,"("))d++;else if(eq(s,z,")"))d--;else if(eq(s,z,"CASE"))c++;else if(eq(s,z,"END"))c--;
        }
    }
    /** Accept a type identifier and optional precision/array suffix, not arbitrary expressions. */
    private static boolean validType(String s,List<Token> t,int a,int b,WorkLimit budget){
        if(a>=b)return false;int depth=0;boolean name=false;
        for(int i=a;i<b;i++){
            if(!budget.charge(1))return false;Token x=t.get(i);
            if(eq(s,x,"(")){if(!name||depth++!=0)return false;}
            else if(eq(s,x,")")){if(depth--!=1)return false;}
            else if(depth==1){if(x.kind!=NUMBER&&!eq(s,x,","))return false;}
            else if(x.kind==WORD||x.kind==IDENT||eq(s,x,"."))name=true;
            else return false;
        }
        return name&&depth==0;
    }
    /** Unsupported value expression with actual literals is not a successfully resolved field.
     * Keep structural uncertainty separate from candidate classification; callers decide policy relevance. */
    private static void unresolved(String s,List<Token> t,int a,int b,String key,WorkLimit budget,List<Value> out){
        for(int i=a;i<b;i++){
            if(!budget.charge(1))return;
            Token x=t.get(i);
            if(x.kind==STRING||x.kind==NUMBER){
                out.add(new Value(key,t.get(a).a,t.get(b-1).b,false,true));return;
            }
        }
    }
    private static void add(Token t,String key,List<Value> out){int a=t.a+t.delimiter,b=t.b-t.delimiter;if(a<b)out.add(new Value(key,a,b,t.kind==STRING));}
}
