package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.rule.KeyVault;
import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.classification.PrivacyType;
import java.util.ArrayList;
import java.util.List;

/** 원문 SQL의 위치 기반 결과값을 독립적으로 교차 검사한다. 탐지 SQL 구역, 토큰 및 값 모델을 입력으로 받지 않는다. */
final class SqlTupleAudit {
    private SqlTupleAudit() {}
    interface Coverage { boolean covers(PrivacyType type,int a,int b); }

    /** 탐지 구문 모델을 사용하지 않고 결과 위치와 역할 상태로 보호 의무를 도출한다. */
    static boolean covered(String source,WorkLimit budget,Coverage coverage){
        Cursor c=new Cursor(source,budget,0);
        while(c.p<source.length()){
            if(!budget.charge(1))return false;
            if(c.takeComment())continue;
            char ch=SyntaxChars.at(source,c.p);
            if(ch=='\''||ch=='"'||ch=='`'){
                // SQL fragments in ordinary quoted text are handled by the enclosing format audit.
                int end=c.quoted(c.p,true);c.p=end<0?c.lineEnd(c.p):end;continue;
            }
            if(c.word("INSERT")){
                int start=c.p;
                c.p+=6;
                if(!c.insert(coverage))return false;
                if(c.p<=start)c.p=start+6;
            }else if(c.word("UPDATE")||c.word("SELECT")||c.word("DELETE")){
                boolean update=c.word("UPDATE"),select=c.word("SELECT");int start=c.p;c.p+=6;
                // 단독 SELECT 투영 별칭의 결과 값 의무(M39)를 먼저 확인하고 같은 위치에서 절 검사를 이어 간다.
                if(select&&!c.aliases(coverage))return false;
                if(!c.clauses(update,coverage))return false;
                if(c.p<=start)c.p=start+6;
            }else c.p++;
        }
        return !budget.exceeded();
    }

    private static final class Cursor {
        final String s; final WorkLimit budget; final int nesting; int p;
        Cursor(String s,WorkLimit budget,int nesting){this.s=s;this.budget=budget;this.nesting=nesting;}
        /** 하위 SELECT의 절을 독립적으로 검사하고 상위 역할과 절 상태를 격리한다. */
        boolean nestedSelect(Coverage coverage,boolean advance,int bound){
            if(nesting>=64)return incomplete("AUDIT_SQL_QUERY_DEPTH");
            Cursor child=new Cursor(s,budget,nesting+1);child.p=p;
            for(;;){
                // 분기 수는 반복으로 처리하므로 고정 한도 없이 요청 공통 작업량으로 제한한다.
                if(!child.clauses(false,coverage))return false;
                if(!(child.takeWord("UNION")||child.takeWord("INTERSECT")||child.takeWord("EXCEPT")))break;
                child.trivia();if(!child.takeWord("ALL"))child.takeWord("DISTINCT");child.trivia();
                if(!child.takeWord("SELECT"))return incomplete("AUDIT_SQL_QUERY_BRANCH");
            }
            // 하위 쿼리가 행 끝/일반 문장으로 빠져나가면 완전한 구조가 아니다.
            while(child.p<bound&&SyntaxChars.space(SyntaxChars.at(s,child.p))){if(!budget.charge(1))return false;child.p++;}
            if(child.p>=bound||SyntaxChars.at(s,child.p)!=')')return incomplete("AUDIT_SQL_QUERY_BOUNDARY");
            if(advance)p=child.p;
            return !budget.exceeded();
        }
        boolean word(String w){return s.regionMatches(true,p,w,0,w.length())&&!SyntaxChars.word(SyntaxChars.at(s,p-1))&&!SyntaxChars.word(SyntaxChars.at(s,p+w.length()));}
        boolean takeWord(String w){if(!word(w))return false;p+=w.length();return budget.charge(w.length());}
        int lineEnd(int a){while(a<s.length()&&SyntaxChars.at(s,a)!='\r'&&SyntaxChars.at(s,a)!='\n'){if(!budget.charge(1))return s.length();a++;}return a;}
        boolean takeComment(){
            if(s.startsWith("--",p)){p=lineEnd(p);return true;}
            if(!s.startsWith("/*",p))return false;
            int e=p+2;
            while(e+1<s.length()&&!s.startsWith("*/",e)){if(!budget.charge(1)){p=s.length();return true;}e++;}
            p=e+1<s.length()?e+2:s.length();return true;
        }
        void trivia(){while(p<s.length()){
            if(SyntaxChars.space(SyntaxChars.at(s,p))){if(!budget.charge(1))return;p++;}
            else if(!takeComment())return;
        }}
        /** Closing delimiter with SQL doubled-quote escaping. Return the index after it. */
        int quoted(int a,boolean physicalLine){
            char q=SyntaxChars.at(s,a)=='['?']':SyntaxChars.at(s,a);
            for(int i=a+1;i<s.length();i++){
                if(!budget.charge(1))return -1;
                char ch=s.charAt(i);
                if(physicalLine&&(ch=='\r'||ch=='\n'))return -1;
                if(ch==q){if(SyntaxChars.at(s,i+1)==q){i++;continue;}return i+1;}
            }
            return -1;
        }
        // Independent raw cursor: no detector token or delimiter helper is used.
        int dollarWidth(){
            if(SyntaxChars.at(s,p)!='$')return 0;
            int i=p+1;char c=SyntaxChars.at(s,i);
            if(c=='$')return 2;
            if(!Character.isLetter(c)&&c!='_')return 0;
            do{if(!budget.charge(1))return 0;i++;c=SyntaxChars.at(s,i);}while(Character.isLetterOrDigit(c)||c=='_');
            return c=='$'?i-p+1:0;
        }
        int dollarClose(int width,int bound){
            int start=p;
            for(int i=p+width;i<=bound-width;i++){
                if(!budget.charge(1))return -1;
                if(SyntaxChars.at(s,i)!='$')continue;
                int j=1;while(j<width){if(!budget.charge(1))return -1;if(s.charAt(start+j)!=s.charAt(i+j))break;j++;}
                if(j==width)return i+width;
            }
            return -1;
        }
        String identifier(){
            trivia();int a=p;char ch=SyntaxChars.at(s,p);
            if(ch=='"'||ch=='`'||ch=='['){int end=quoted(p,false);if(end<0)return null;p=end;return s.substring(a+1,end-1);}
            if(!SyntaxChars.letter(ch)&&ch!='_'&&!SyntaxChars.hangul(ch))return null;
            while(SyntaxChars.word(SyntaxChars.at(s,p))||SyntaxChars.hangul(SyntaxChars.at(s,p))){if(!budget.charge(1))return null;p++;}
            return s.substring(a,p);
        }
        boolean take(char ch){trivia();if(SyntaxChars.at(s,p)!=ch)return false;p++;return budget.charge(1);}
        boolean insert(Coverage coverage){
            trivia();if(!takeWord("INTO")||identifier()==null)return !budget.exceeded();
            while(take('.'))if(identifier()==null)return !budget.exceeded();
            if(!take('('))return !budget.exceeded(); // implicit columns have no independently provable mapping
            List<PrivacyType> roles=new ArrayList<PrivacyType>();
            do{
                String key=identifier();if(key==null)return !budget.exceeded();
                PrivacyType type=IndependentAudit.sqlRole(key);roles.add(type);
            }while(take(','));
            if(!take(')'))return !budget.exceeded();
            trivia();
            if(takeWord("SELECT"))return projection(roles,coverage);
            if(!takeWord("VALUES"))return !budget.exceeded();
            do{
                if(!take('('))return incomplete("AUDIT_SQL_TUPLE_EXPECTED");
                int slot=0;
                while(true){
                    trivia();int a=p;int delimiter=slotEnd();
                    if(delimiter<0||slot>=roles.size()||delimiter==a)return incomplete("AUDIT_SQL_TUPLE_BOUNDARY");
                    PrivacyType type=roles.get(slot++);
                    // 비민감 결과 슬롯에도 독립적인 하위 쿼리의 민감 조건이 있을 수 있다.
                    if(!resultValues(a,delimiter,type,coverage))return false;
                    p=delimiter+1;
                    if(s.charAt(delimiter)==')')break;
                }
                if(slot!=roles.size())return incomplete("AUDIT_SQL_TUPLE_COLUMN_COUNT");
            }while(take(','));
            // 완결된 튜플 뒤 여분의 닫는 괄호는 허용하지 않는다.
            if(take(')'))return incomplete("AUDIT_SQL_TUPLE_BOUNDARY");
            return !budget.exceeded();
        }
        boolean incomplete(String reason){budget.cutAt(p,reason);return false;}
        /** 템플릿 바인딩은 실제 SQL 값이 아니다. 쉼표와 등호를 포함해 하나의 경계로 소비한다. */
        boolean bindingStart(){return (SyntaxChars.at(s,p)=='#'||SyntaxChars.at(s,p)=='$')&&SyntaxChars.at(s,p+1)=='{';}
        boolean skipBinding(){
            p+=2;int depth=1;
            while(p<s.length()&&depth>0){if(!budget.charge(1))return false;char ch=s.charAt(p++);if(ch=='{')depth++;else if(ch=='}')depth--;}
            return depth==0;
        }
        /** Stream a tuple slot boundary, skipping nested expressions without interpreting their semantics. */
        int slotEnd(){
            int depth=0;
            while(p<s.length()){
                if(!budget.charge(1))return -1;
                if(takeComment())continue;
                if(bindingStart()){if(!skipBinding())return -1;continue;}
                char ch=s.charAt(p);
                int dw=dollarWidth();if(dw>0){int q=dollarClose(dw,s.length());if(q<0)return -1;p=q;continue;}
                if(ch=='\''||ch=='"'||ch=='`'||ch=='['){int end=quoted(p,false);if(end<0)return -1;p=end;continue;}
                if((ch==','||ch==')')&&depth==0)return p;
                if(ch=='('){if(++depth>64)return -1;}else if(ch==')')depth--;
                else if(ch==';')return -1;
                p++;
            }
            return -1;
        }
        /** DML의 명시 절을 독립적으로 확인한다. SQL 문장이 아닌 update 등의 일반 단어는 제외한다. */
        boolean clauses(boolean update,Coverage coverage){
            if(update){
                if(identifier()==null)return !budget.exceeded();
                while(take('.'))if(identifier()==null)return !budget.exceeded();
                trivia();if(!word("SET")){if(takeWord("AS"))trivia();if(identifier()==null)return !budget.exceeded();trivia();}
                if(!takeWord("SET"))return !budget.exceeded();
            }else{
                // SELECT/DELETE의 FROM 이전에는 일반 투영값과 CASE의 조건을 구별한다.
                int depth=0,cases=0;
                while(p<s.length()){
                    if(!budget.charge(1))return false;
                    if(takeComment())continue;
                    char ch=SyntaxChars.at(s,p);
                    int dw=dollarWidth();if(dw>0){int q=dollarClose(dw,s.length());if(q<0)return incomplete("AUDIT_SQL_DOLLAR_QUOTE");p=q;continue;}
                    if(ch=='\''||ch=='"'||ch=='`'||ch=='['){int q=quoted(p,true);if(q<0)return !budget.exceeded();p=q;continue;}
                    if(depth>0&&takeWord("SELECT")){if(!nestedSelect(coverage,true,s.length()))return false;continue;}
                    if(takeWord("CASE")){if(++cases>64)return incomplete("AUDIT_SQL_CASE_DEPTH");continue;}
                    if(cases>0&&takeWord("WHEN")){if(!caseCondition(coverage,s.length()))return false;continue;}
                    if(cases>0&&takeWord("END")){cases--;continue;}
                    if(depth==0&&takeWord("FROM"))break;
                    if(depth==0&&word("WHERE"))break;
                    if(ch=='\r'||ch=='\n'){if(!continueLine(false,depth>0||nesting>0))return !budget.exceeded();continue;}
                    if(ch==';'||ch=='|')return !budget.exceeded();
                    if(ch=='(')depth++;else if(ch==')'){if(depth==0)return !budget.exceeded();depth--;}
                    p++;
                }
            }
            return scanClauses(update,coverage);
        }
        boolean scanClauses(boolean active,Coverage coverage){
            return scanClauses(active,coverage,false,s.length());
        }
        boolean scanClauses(boolean active,Coverage coverage,boolean condition,int bound){
            int depth=0,cases=0;int[] operandStart=new int[65];operandStart[0]=p;
            while(p<bound){
                if(!budget.charge(1))return false;
                char ch=SyntaxChars.at(s,p);
                if(ch=='\r'||ch=='\n'){
                    if(!continueLine(active,depth>0||nesting>0)){p++;break;}continue;
                }
                if(ch=='|'&&SyntaxChars.at(s,p+1)=='|'){p+=2;continue;}
                // 주석 본문이 아니라 주석 앞 SQL 연산자를 기준으로 독립적인 행 연결을 판단한다.
                if(ch==';'||ch=='|')break;
                if(s.startsWith("--",p)){
                    int codeEnd=p;takeComment();
                    if(p>=s.length()||!continueLine(active,depth>0||nesting>0,codeEnd))break;
                    continue;
                }
                if(takeComment())continue;
                if(bindingStart()){if(!skipBinding())return incomplete("AUDIT_SQL_BIND_BOUNDARY");continue;}
                if(ch=='('){if(++depth>64)return incomplete("AUDIT_SQL_QUERY_DEPTH");operandStart[depth]=++p;continue;}
                if(ch==')'){if(depth==0)break;depth--;p++;continue;}
                if(depth>0&&takeWord("SELECT")){if(!nestedSelect(coverage,true,bound))return false;continue;}
                if(condition){
                    if(depth==0&&cases==0&&word("THEN"))break;
                    if(takeWord("CASE")){if(++cases>64)return incomplete("AUDIT_SQL_CASE_DEPTH");continue;}
                    if(cases>0&&takeWord("END")){cases--;continue;}
                }
                if(takeWord("WHERE")||takeWord("ON")||takeWord("HAVING")||takeWord("SET")){active=true;operandStart[depth]=p;continue;}
                if(takeWord("AND")||takeWord("OR")||takeWord("NOT")){operandStart[depth]=p;continue;}
                if(depth==0&&(word("UNION")||word("INTERSECT")||word("EXCEPT")))break;
                if(takeWord("ORDER")||takeWord("GROUP")||takeWord("RETURNING")||takeWord("LIMIT")){active=false;continue;}
                if(takeWord("JOIN")){active=false;continue;}
                int dw=dollarWidth();if(dw>0){int q=dollarClose(dw,bound);if(q<0)return incomplete("AUDIT_SQL_DOLLAR_QUOTE");p=q;continue;}
                if(ch=='\''){int q=quoted(p,true);if(q<0)break;p=q;continue;}
                if(active&&word("IS")){
                    int start=p;
                    if(takeDistinctComparison()){
                        int right=p;
                        if(operandStart[depth]>=0&&!reverseExpression(operandStart[depth],start,right,coverage))return false;
                        operandStart[depth]=-1;continue;
                    }
                }
                if(ch=='='||ch=='<'||ch=='>'||ch=='!'&&SyntaxChars.at(s,p+1)=='='){
                    if(active&&operandStart[depth]>=0&&!reverseExpression(operandStart[depth],p,coverage))return false;
                    operandStart[depth]=-1;
                    // Recognized reverse expressions may have advanced to the end of the right operand.
                    if(p<bound&&(SyntaxChars.at(s,p)=='='||SyntaxChars.at(s,p)=='<'||SyntaxChars.at(s,p)=='>'||SyntaxChars.at(s,p)=='!')){
                        char op=SyntaxChars.at(s,p++);if(SyntaxChars.at(s,p)=='='||op=='<'&&SyntaxChars.at(s,p)=='>')p++;
                    }
                    continue;
                }
                if(!SyntaxChars.letter(ch)&&!SyntaxChars.hangul(ch)&&ch!='_'&&ch!='['&&ch!='"'&&ch!='`'){p++;continue;}
                int start=p;String key=identifier();if(key==null){p=start+1;continue;}
                // Lookahead may not consume a following physical event.
                while(p<s.length()&&(SyntaxChars.at(s,p)==' '||SyntaxChars.at(s,p)=='\t')){if(!budget.charge(1))return false;p++;}
                while(SyntaxChars.at(s,p)=='.'){
                    p++;String part=identifier();if(part==null)break;key=part;
                    while(p<s.length()&&(SyntaxChars.at(s,p)==' '||SyntaxChars.at(s,p)=='\t')){if(!budget.charge(1))return false;p++;}
                }
                if(!active)continue;
                PrivacyType type=IndependentAudit.sqlRole(key);if(type==null)continue;
                boolean between=false;char op=SyntaxChars.at(s,p);
                if(op=='='||op=='<'||op=='>'||op=='!'&&SyntaxChars.at(s,p+1)=='='){p++;if(SyntaxChars.at(s,p)=='='||op=='<'&&SyntaxChars.at(s,p)=='>')p++;}
                else if(takeDistinctComparison()) { /* 복합 비교 연산자 뒤 실제 값만 검사 */ }
                else {
                    // NOT IN/LIKE/BETWEEN changes the predicate, not the sensitivity of its literal.
                    if(takeWord("NOT"))trivia();
                    if(takeWord("BETWEEN"))between=true;
                    else if(!takeWord("IN")&&!takeWord("LIKE"))continue;
                }
                trivia();int a=p,end=expressionEnd(true,condition);
                if(end<=a)return incomplete("AUDIT_SQL_PREDICATE_BOUNDARY");
                if(!resultValues(a,end,type,coverage))return false;p=end;operandStart[depth]=-1;
                if(between){if(!takeWord("AND"))return incomplete("AUDIT_SQL_BETWEEN_BOUNDARY");trivia();a=p;end=expressionEnd(true,condition);if(end<=a)return incomplete("AUDIT_SQL_BETWEEN_VALUE");if(!resultValues(a,end,type,coverage))return false;p=end;}
            }
            return !budget.exceeded();
        }
        /** CASE의 조건은 투영/할당 결과 역할과 무관하게 독립 검사한다. */
        boolean caseCondition(Coverage coverage,int bound){
            if(nesting>=64)return incomplete("AUDIT_SQL_CASE_DEPTH");
            Cursor condition=new Cursor(s,budget,nesting+1);condition.p=p;
            if(!condition.scanClauses(true,coverage,true,bound))return false;
            if(condition.p>=bound||!condition.word("THEN"))return incomplete("AUDIT_SQL_CASE_CONDITION_BOUNDARY");
            p=condition.p;return true;
        }
        /** 명시적인 절 또는 행 끝 연산자와 다음 직접 비교가 있는 경우에만 물리 행을 연결한다. */
        boolean continueLine(boolean active,boolean nested){return continueLine(active,nested,p);}
        boolean continueLine(boolean active,boolean nested,int codeEnd){
            int line=p;try{
                p++;if(SyntaxChars.at(s,line)=='\r'&&SyntaxChars.at(s,p)=='\n')p++;
                horizontal();
                // 주석 전용 물리 행은 다음 절의 존재를 독립 커서로 확인한 뒤에만 건너뛴다.
                while(s.startsWith("--",p)||SyntaxChars.at(s,p)=='\r'||SyntaxChars.at(s,p)=='\n'){
                    if(s.startsWith("--",p))takeComment();if(p>=s.length()){p=line;return false;}
                    int e=p++;if(SyntaxChars.at(s,e)=='\r'&&SyntaxChars.at(s,p)=='\n')p++;horizontal();
                }
                int next=p;
                if(nested&&SyntaxChars.at(s,p)==')'||word("SET")||word("WHERE")||word("FROM")||word("AND")||word("OR")||word("ON")||word("HAVING")||word("JOIN")||word("GROUP")||word("ORDER")||word("WHEN")||word("THEN")||word("ELSE")||word("END"))return true;
                if(!active){p=line;return false;}
                int previous=codeEnd-1;while(previous>=0&&(SyntaxChars.at(s,previous)==' '||SyntaxChars.at(s,previous)=='\t')){if(!budget.charge(1)){p=line;return false;}previous--;}
                boolean comma=SyntaxChars.at(s,previous)==',';int end=previous+1;
                while(previous>=0&&SyntaxChars.word(SyntaxChars.at(s,previous))){if(!budget.charge(1)){p=line;return false;}previous--;}
                boolean logical=end-previous-1==3&&s.regionMatches(true,previous+1,"AND",0,3)||end-previous-1==2&&s.regionMatches(true,previous+1,"OR",0,2);
                if(!comma&&!logical){p=line;return false;}
                char first=SyntaxChars.at(s,p);
                if(logical&&first=='\''){int q=quoted(p,true);if(q<0){p=line;return false;}p=q;}
                else if(logical&&SyntaxChars.digit(first)){while(SyntaxChars.digit(SyntaxChars.at(s,p))){if(!budget.charge(1)){p=line;return false;}p++;}}
                else {
                    if(identifier()==null){p=line;return false;}horizontal();
                    while(SyntaxChars.at(s,p)=='.'){p++;horizontal();if(SyntaxChars.at(s,p)=='\r'||SyntaxChars.at(s,p)=='\n'||identifier()==null){p=line;return false;}horizontal();}
                }
                horizontal();char op=SyntaxChars.at(s,p);
                boolean confirmed=op=='='||logical&&(op=='<'||op=='>'||op=='!'&&SyntaxChars.at(s,p+1)=='='||word("IN")||word("BETWEEN")||word("LIKE")||word("IS")||word("NOT"));
                p=confirmed?next:line;return confirmed;
            }catch(RuntimeException ex){p=line;throw ex;}
        }
        /** 원문 술어의 왼쪽 표현식 범위와 오른쪽 컬럼을 연결한다. 탐지 토큰/값 목록에 의존하지 않는다. */
        boolean reverseExpression(int a,int comparison,Coverage coverage){
            int right=comparison+1;char op=SyntaxChars.at(s,comparison);if(SyntaxChars.at(s,right)=='='||op=='<'&&SyntaxChars.at(s,right)=='>')right++;
            return reverseExpression(a,comparison,right,coverage);
        }
        /** 원문 커서에서 복합 비교 연산자를 독립적으로 인식한다. 실패하면 위치를 복구한다. */
        // 복합 연산자 사이 블록 주석은 허용하되 물리 행/다른 로그까지 소비하지 않는다.
        void operatorTrivia(){horizontal();while(s.startsWith("/*",p)){takeComment();horizontal();}}
        boolean takeDistinctComparison(){
            int start=p;
            if(takeWord("IS")){operatorTrivia();if(takeWord("NOT"))operatorTrivia();
                if(takeWord("DISTINCT")){operatorTrivia();if(takeWord("FROM"))return true;}}
            p=start;return false;
        }
        boolean reverseExpression(int a,int comparison,int right,Coverage coverage){
            int resume=SyntaxChars.at(s,comparison)=='I'||SyntaxChars.at(s,comparison)=='i'?right:comparison;
            try{
                p=right;horizontal();if(SyntaxChars.at(s,p)=='\r'||SyntaxChars.at(s,p)=='\n')return !budget.exceeded();
                String key=identifier();if(key==null)return !budget.exceeded();horizontal();
                while(SyntaxChars.at(s,p)=='.'){p++;horizontal();if(SyntaxChars.at(s,p)=='\r'||SyntaxChars.at(s,p)=='\n')return !budget.exceeded();key=identifier();if(key==null)return !budget.exceeded();horizontal();}
                char tail=SyntaxChars.at(s,p);
                if(p<s.length()&&tail!=')'&&tail!=','&&tail!=';'&&tail!='|'&&tail!='\r'&&tail!='\n'&&!s.startsWith("--",p)&&!s.startsWith("/*",p)
                        &&!(word("AND")||word("OR")||word("THEN")||word("WHERE")||word("ON")||word("GROUP")||word("ORDER")||word("HAVING")||word("LIMIT")||word("RETURNING")||word("UNION")||word("INTERSECT")||word("EXCEPT")||word("JOIN")))return !budget.exceeded();
                PrivacyType type=IndependentAudit.sqlRole(key);
                if(type==null)return !budget.exceeded();
                resume=p;
                return resultValues(a,comparison,type,coverage);
            }finally{p=resume;}
        }
        void horizontal(){while(SyntaxChars.at(s,p)==' '||SyntaxChars.at(s,p)=='\t'){if(!budget.charge(1))return;p++;}}
        int expressionEnd(boolean predicate){return expressionEnd(predicate,false);}
        int expressionEnd(boolean predicate,boolean condition){
            int depth=0,cases=0;
            while(p<s.length()){
                if(!budget.charge(1))return -1;
                if(s.startsWith("--",p)&&depth==0&&cases==0)return p;
                if(takeComment())continue;
                if(bindingStart()){if(!skipBinding())return -1;continue;}
                char ch=SyntaxChars.at(s,p);
                int dw=dollarWidth();if(dw>0){int q=dollarClose(dw,s.length());if(q<0)return -1;p=q;continue;}
                if(ch=='\''||ch=='"'||ch=='`'||ch=='['){int q=quoted(p,false);if(q<0)return -1;p=q;continue;}
                if(depth==0&&cases==0&&(condition&&(word("THEN")||word("ELSE")||word("END"))||ch==','||ch==';'||ch==')'||ch==']'||ch=='\r'||ch=='\n'||ch=='|'&&SyntaxChars.at(s,p+1)!='|'||predicate&&(word("AND")||word("OR")||word("ON")||word("JOIN")||word("ESCAPE"))||!predicate&&(word("INTERSECT")||word("EXCEPT"))||word("WHERE")||word("FROM")||word("GROUP")||word("ORDER")||word("HAVING")||word("LIMIT")||word("RETURNING")||word("UNION")))return p;
                if(ch=='|'&&SyntaxChars.at(s,p+1)=='|'){p+=2;continue;}
                if(takeWord("CASE")){cases++;continue;}if(takeWord("END")){cases--;continue;}
                if(ch=='(')depth++;else if(ch==')')depth--;
                if(depth<0||cases<0||depth+cases>64)return -1;p++;
            }
            return depth==0&&cases==0?p:-1;
        }
        /** SELECT 결과 슬롯과 집합 분기를 원문 위치에서 별도로 연결한다. */
        boolean projection(List<PrivacyType> roles,Coverage coverage){
            for(int branch=0;branch<64;branch++){
                trivia();if(!takeWord("DISTINCT"))takeWord("ALL");
                int col=0;
                while(true){
                    trivia();int a=p,end=projectionEnd();
                    if(end<=a||col>=roles.size())return incomplete("AUDIT_SQL_PROJECTION_BOUNDARY");
                    PrivacyType type=roles.get(col++);
                    if(!resultValues(a,end,type,coverage))return false;
                    p=end;if(SyntaxChars.at(s,p)!=',')break;p++;
                }
                if(col!=roles.size())return incomplete("AUDIT_SQL_PROJECTION_COUNT");
                if(!scanClauses(false,coverage))return false;
                int depth=0;boolean next=false;
                while(p<s.length()){
                    if(!budget.charge(1))return false;
                    if(takeComment())continue;
                    char ch=s.charAt(p);
                    int dw=dollarWidth();if(dw>0){int q=dollarClose(dw,s.length());if(q<0)return incomplete("AUDIT_SQL_DOLLAR_QUOTE");p=q;continue;}
                    if(ch=='\''||ch=='"'||ch=='`'||ch=='['){int q=quoted(p,false);if(q<0)return incomplete("AUDIT_SQL_PROJECTION_QUOTE");p=q;continue;}
                    if(depth==0&&(takeWord("UNION")||takeWord("INTERSECT")||takeWord("EXCEPT"))){next=true;break;}
                    if(depth==0&&(ch==';'||ch=='|'||ch==']'||ch=='\n'||ch=='\r'))break;
                    if(ch=='(')depth++;else if(ch==')'){if(depth==0)break;depth--;}
                    p++;
                }
                if(!next)return !budget.exceeded();
                trivia();if(!takeWord("ALL"))takeWord("DISTINCT");trivia();
                if(!takeWord("SELECT"))return incomplete("AUDIT_SQL_PROJECTION_BRANCH");
            }
            return incomplete("AUDIT_SQL_PROJECTION_LIMIT");
        }
        int projectionEnd(){return expressionEnd(false);}
        /**
         * 단독 SELECT 투영 별칭(M39, 감사 독립 판정): 별칭이 완전 보호 역할(인증 등)이면 그 투영식의 결과 값을 보호 의무로 검사한다.
         * 커서 위치는 바꾸지 않는다(호출 뒤 같은 위치에서 절 검사를 이어 간다).
         */
        boolean aliases(Coverage coverage){
            int save=p;
            try{
                trivia();if(!takeWord("DISTINCT"))takeWord("ALL");
                for(int col=0;col<4096;col++){
                    trivia();int a=p,end=projectionEnd();
                    if(end<=a)break;
                    int[] al=alias(a,end);
                    if(al!=null){PrivacyType type=IndependentAudit.sqlRole(s.substring(al[1],al[2]));if(type!=null&&!resultValues(a,al[0],type,coverage))return false;}
                    p=end;if(SyntaxChars.at(s,p)!=',')break;p++;
                }
                return !budget.exceeded();
            }finally{p=save;}
        }
        /** 투영식 [a,end)의 별칭 {식 끝, 이름 시작, 이름 끝}: "AS 이름"·"AS \"이름\""·리터럴/닫는 괄호/숫자 뒤 암시 별칭만 인정한다. */
        int[] alias(int a,int end){
            int e=end;while(e>a&&Character.isWhitespace(s.charAt(e-1)))e--;
            if(e<=a)return null;
            char last=s.charAt(e-1);int token,ns,ne;
            if(last=='"'||last=='`'||last==']'){char open=last==']'?'[':last;int q=s.lastIndexOf(open,e-2);if(q<a)return null;token=q;ns=q+1;ne=e-1;}
            else if(identChar(last)){int q=e;while(q>a&&identChar(s.charAt(q-1)))q--;token=q;ns=q;ne=e;}
            else return null;
            if(ne<=ns)return null;
            int w=token;while(w>a&&Character.isWhitespace(s.charAt(w-1)))w--;
            if(w==token||w<=a)return null;
            if(w-2>=a&&s.regionMatches(true,w-2,"AS",0,2)&&(w-2==a||!identChar(s.charAt(w-3)))){int x=w-2;while(x>a&&Character.isWhitespace(s.charAt(x-1)))x--;return x>a?new int[]{x,ns,ne}:null;}
            char prev=s.charAt(w-1);
            return prev=='\''||prev==')'||SyntaxChars.digit(prev)?new int[]{w,ns,ne}:null;
        }
        private static boolean identChar(char c){return Character.isLetterOrDigit(c)||c=='_'||c=='$';}
        /** 결과 문맥의 상태만 저장한다. 조건, 타입, 바인딩, 서브쿼리 필터는 값과 분리한다. */
        private static final class Frame {
            final String kind;final boolean parent,uncertain;boolean active;int argument;
            Frame(String kind,boolean parent,boolean active,boolean uncertain){this.kind=kind;this.parent=parent;this.active=active;this.uncertain=uncertain;}
        }
        boolean resultValues(int a,int end,PrivacyType type,Coverage coverage){
            p=a;List<Frame> stack=new ArrayList<Frame>();stack.add(new Frame("ROOT",type!=null,type!=null,false));
            while(p<end){
                if(!budget.charge(1))return false;
                if(takeComment())continue;
                char ch=SyntaxChars.at(s,p);Frame f=stack.get(stack.size()-1);
                if(SyntaxChars.space(ch)){p++;continue;}
                int dw=dollarWidth();if(dw>0){int q=dollarClose(dw,end);if(q<0)return incomplete("AUDIT_SQL_DOLLAR_QUOTE");if(f.active&&!witness(p+dw,q-dw,type,coverage,f.uncertain))return false;p=q;continue;}
                // 감사 측 배열 생성자: ARRAY 바로 뒤 '['부터 ']'까지 원소를 같은 결과 역할로 검사한다(M39, 탐지와 독립 판정).
                if(ch=='['&&arrayBefore(p)){stack.add(new Frame("ARRAY",f.active,f.active,f.uncertain));p++;continue;}
                if(ch==']'&&f.kind.equals("ARRAY")){stack.remove(stack.size()-1);p++;continue;}
                if(ch=='\''||ch=='"'||ch=='`'||ch=='['){
                    int q=quoted(p,false);if(q<0||q>end)return incomplete("AUDIT_SQL_RESULT_QUOTE");
                    if(ch=='\''&&f.active&&!witness(p+1,q-1,type,coverage,f.uncertain))return false;
                    p=q;continue;
                }
                if(ch==':'&&SyntaxChars.at(s,p+1)==':'){
                    p+=2;identifier();trivia();
                    if(SyntaxChars.at(s,p)=='('){p++;int q=slotEnd();if(q<0||SyntaxChars.at(s,q)!=')'||q>=end)return incomplete("AUDIT_SQL_TYPE_BOUNDARY");p=q+1;}
                    continue;
                }
                if(ch==':'||ch=='@'||ch=='$'||ch=='#'||ch=='?'){
                    p++;if(SyntaxChars.at(s,p)=='{'){int depth=1;p++;while(p<end&&depth>0){if(!budget.charge(1))return false;char z=s.charAt(p++);if(z=='{')depth++;else if(z=='}')depth--;}if(depth!=0)return incomplete("AUDIT_SQL_BIND_BOUNDARY");}
                    else while(p<end&&SyntaxChars.keyChar(SyntaxChars.at(s,p))){if(!budget.charge(1))return false;p++;}
                    continue;
                }
                if(SyntaxChars.digit(ch)||(ch=='+'||ch=='-')&&SyntaxChars.digit(SyntaxChars.at(s,p+1))){
                    int start=p++;while(p<end&&(SyntaxChars.digit(SyntaxChars.at(s,p))||".eE+-".indexOf(SyntaxChars.at(s,p))>=0)){if(!budget.charge(1))return false;p++;}
                    if(f.active&&!witness(start,p,type,coverage,f.uncertain))return false;continue;
                }
                if(ch==')'){if(stack.size()==1||f.kind.equals("CASE"))return incomplete("AUDIT_SQL_RESULT_BOUNDARY");stack.remove(stack.size()-1);p++;continue;}
                if(ch=='('){stack.add(new Frame("GROUP",f.active,f.active,f.uncertain));p++;}
                else if(ch==','){if(f.kind.equals("CONVERT"))f.active=f.parent&&++f.argument==1;p++;}
                else if(SyntaxChars.letter(ch)||ch=='_'||SyntaxChars.hangul(ch)){
                    String word=identifier().toUpperCase(java.util.Locale.ROOT);
                    if(word.equals("CASE"))stack.add(new Frame("CASE",f.active,false,f.uncertain));
                    else if(f.kind.equals("CASE")&&word.equals("WHEN")){
                        // CASE 조건은 결과 컬럼 역할을 상속하지 않는다. 조건 자신의 민감 컬럼만 검사한다.
                        if(!caseCondition(coverage,end))return false;f.active=false;
                    }
                    else if(f.kind.equals("CASE")&&(word.equals("THEN")||word.equals("ELSE")))f.active=f.parent;
                    else if(word.equals("END")&&f.kind.equals("CASE"))stack.remove(stack.size()-1);
                    else if(word.equals("AS")){if(f.kind.equals("CAST")||f.kind.equals("ROOT")||f.kind.equals("SELECT"))f.active=false;}
                    else if(f.kind.equals("GROUP")&&word.equals("SELECT")){
                        if(!nestedSelect(coverage,false,end))return false;
                        stack.set(stack.size()-1,new Frame("SELECT",f.parent,f.active,f.uncertain));
                    }
                    else if(f.kind.equals("SELECT")&&word.equals("SELECT"))f.active=f.parent;
                    else if(f.kind.equals("SELECT")&&(word.equals("UNION")||word.equals("INTERSECT")||word.equals("EXCEPT")))f.active=false;
                    else if(f.kind.equals("SELECT")&&(word.equals("FROM")||word.equals("WHERE")||word.equals("GROUP")||word.equals("ORDER")||word.equals("HAVING")||word.equals("LIMIT")))f.active=false;
                    else {
                        trivia();if(p<end&&SyntaxChars.at(s,p)=='('){
                            boolean known=word.equals("CAST")||word.equals("CONVERT")||word.equals("COALESCE")||word.equals("NVL")||word.equals("IFNULL")||word.equals("ISNULL")||word.equals("NULLIF")||word.equals("CONCAT");
                            stack.add(new Frame(word,f.active,f.active&&!word.equals("CONVERT"),f.uncertain||!known));p++;
                        }
                    }
                }else p++;
                if(stack.size()>65)return incomplete("AUDIT_SQL_RESULT_DEPTH");
            }
            if(stack.size()!=1)return incomplete("AUDIT_SQL_RESULT_BOUNDARY");
            return !budget.exceeded();
        }
        /** p 앞(공백 제외)이 낱말 ARRAY인지 */
        private boolean arrayBefore(int p){int i=p;while(i>0&&SyntaxChars.space(s.charAt(i-1)))i--;return i>=5&&s.regionMatches(true,i-5,"ARRAY",0,5)&&(i==5||!SyntaxChars.keyChar(s.charAt(i-6)));}
        boolean witness(int a,int b,PrivacyType type,Coverage coverage,boolean uncertain){
            if(a>=b||KeyVault.isEnvelopeToken(s.substring(a,b))||LiteralSyntax.placeholder(s.substring(a,b)))return true;
            if(uncertain)return incomplete("AUDIT_SQL_RESULT_UNRESOLVED");
            return coverage.covers(type,a,b);
        }
    }
}
