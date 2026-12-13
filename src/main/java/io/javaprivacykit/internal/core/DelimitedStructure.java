package io.javaprivacykit.internal.core;

import io.javaprivacykit.internal.text.SyntaxChars;
import io.javaprivacykit.internal.text.WorkLimit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** CSV/TSV 레코드와 셀의 원본 좌표를 제공한다. 유형·위험·정책은 판정하지 않는다. */
final class DelimitedStructure {
    private DelimitedStructure() {}
    static final class Cell {
        final int start,end,valueStart,valueEnd;
        final boolean quoted;
        Cell(String source,int start,int end){
            this.start=start;this.end=end;
            this.quoted=end-start>=2&&source.charAt(start)=='"'&&source.charAt(end-1)=='"';
            this.valueStart=quoted?start+1:start;this.valueEnd=quoted?end-1:end;
        }
        int[] trimmed(String source){
            int a=valueStart,b=valueEnd;
            while(a<b&&SyntaxChars.space(source.charAt(a)))a++;
            while(b>a&&SyntaxChars.space(source.charAt(b-1)))b--;
            return a<b?new int[]{a,b}:null;
        }
    }
    static final class Row {
        final int start,next;
        final List<Cell> cells;
        Row(int start,int next,List<Cell> cells){this.start=start;this.next=next;this.cells=Collections.unmodifiableList(cells);}
        boolean empty(){return cells.size()==1&&cells.get(0).start==cells.get(0).end;}
    }
    /** 명시 입력 전체 레코드의 불변 좌표와 미완료 경계. */
    static final class Table {
        final List<Row> rows;
        final char delimiter;
        final int failureAt;
        final boolean complete;
        Table(List<Row> rows,char delimiter,int failureAt){
            this.rows=Collections.unmodifiableList(new ArrayList<Row>(rows));
            this.delimiter=delimiter;this.failureAt=failureAt;this.complete=failureAt==Integer.MAX_VALUE;
        }
    }
    static Table read(String s,char delimiter,WorkLimit budget){
        List<Row> rows=new ArrayList<Row>();
        int i=firstRow(s,budget);
        if(i<0)return new Table(rows,delimiter,0);
        while(i<s.length()){
            Row row=readRow(s,i,delimiter,budget);
            if(row==null||row.next<=i)return new Table(rows,delimiter,i);
            rows.add(row);i=row.next;
        }
        return new Table(rows,delimiter,budget.exceeded()?i:Integer.MAX_VALUE);
    }
    static int nextLine(String s,int i){
        if(i<s.length()&&s.charAt(i++)=='\r'&&i<s.length()&&s.charAt(i)=='\n')i++;
        return i;
    }
    static int firstRow(String s,WorkLimit budget){
        int i=0;while(i<s.length()&&(s.charAt(i)=='\r'||s.charAt(i)=='\n')){
            if(!budget.charge(1))return -1;i=nextLine(s,i);
        }return i;
    }
    /** A physical line is not a record boundary within an escaped quoted cell. */
    static Row readRow(String s,int start,char delimiter,WorkLimit budget){
        List<Cell> cells=new ArrayList<Cell>();int a=start;
        boolean quoted=false,closed=false;
        for(int i=start;i<s.length();i++){
            if(!budget.charge(1))return null;char ch=s.charAt(i);
            if(quoted){
                if(ch=='"'){
                    if(i+1<s.length()&&s.charAt(i+1)=='"'){i++;}
                    else{quoted=false;closed=true;}
                }
            }else if(ch==delimiter||ch=='\r'||ch=='\n'){
                cells.add(new Cell(s,a,i));
                if(ch!=delimiter)return new Row(start,nextLine(s,i),cells);
                a=i+1;closed=false;
            }else if(ch=='"'&&i==a){quoted=true;}
            else if(closed||ch=='"')return null;
        }
        if(quoted)return null;
        cells.add(new Cell(s,a,s.length()));return new Row(start,s.length(),cells);
    }
}
