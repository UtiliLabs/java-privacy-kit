package io.javaprivacykit.integration;

import io.javaprivacykit.PrivacyKit;
import io.javaprivacykit.classification.PrivacyType;
import io.javaprivacykit.detection.Completeness;
import org.junit.jupiter.api.Test;

import javax.sql.rowset.CachedRowSet;
import javax.sql.rowset.RowSetMetaDataImpl;
import javax.sql.rowset.RowSetProvider;
import java.sql.Types;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** HTTP·JDBC 읽기 전용 경로와 호출자 데이터의 수명주기를 검증한다. */
class DataInspectionTest {

    @Test
    void headerValueIsDetectedWithoutChangingTheCallerData() {
        String value = "Header-Synthetic8!";
        try (PrivacyKit kit = PrivacyKit.create()) {
            DataInspection.Result result = DataInspection.headers(kit,
                    Collections.singletonMap("password", Collections.singletonList(value)));
            assertEquals(Completeness.COMPLETE, result.completeness());
            DataInspection.Field field = result.fields().get(0);
            assertEquals(9, field.valueStart());
            assertTrue(field.result().findings().stream().anyMatch(hit -> PrivacyType.PASSWORD.equals(hit.type())));
        }
    }

    @Test
    void jdbcInspectionKeepsCurrentCursorAndDoesNotChangeColumn() throws Exception {
        String value = "Jdbc-Synthetic8!";
        try (PrivacyKit kit = PrivacyKit.create(); CachedRowSet row = RowSetProvider.newFactory().createCachedRowSet()) {
            RowSetMetaDataImpl schema = new RowSetMetaDataImpl();
            schema.setColumnCount(1);
            schema.setColumnLabel(1, "password");
            schema.setColumnName(1, "password");
            schema.setColumnType(1, Types.VARCHAR);
            row.setMetaData(schema);
            row.moveToInsertRow();
            row.updateString(1, value);
            row.insertRow();
            row.moveToCurrentRow();
            row.beforeFirst();
            assertTrue(row.next());
            DataInspection.Result result = DataInspection.currentRow(kit, row);
            assertEquals(Completeness.COMPLETE, result.completeness());
            assertEquals(1, result.fields().get(0).result().count());
            assertEquals(1, row.getRow());
            assertEquals(value, row.getString(1));
        }
    }
}
