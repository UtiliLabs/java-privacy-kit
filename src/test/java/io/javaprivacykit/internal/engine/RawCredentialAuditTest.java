package io.javaprivacykit.internal.engine;
import io.javaprivacykit.internal.core.AuditProbe;
import io.javaprivacykit.internal.text.WorkLimit;
import io.javaprivacykit.policy.Policy;
import io.javaprivacykit.protection.InputFormat;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class RawCredentialAuditTest {
    @Test void independentlyReportsFormatCredentialsWithoutDetectorCandidates(){
        String[][] examples={{"Bearer qaSyntheticToken777","BEARER_TOKEN","qaSyntheticToken777"},
                {"Basic dGVzdDpzeW50aGV0aWM=","BASIC_AUTH","dGVzdDpzeW50aGV0aWM="},
                {"https://qa:synthetic@invalid.example","URI_USERINFO","qa:synthetic"},
                {"ghp_000000000000000000000000000000000000","SERVICE_TOKEN","ghp_000000000000000000000000000000000000"},
                {"-----BEGIN PRIVATE KEY-----\nQUJDRA==\n-----END PRIVATE KEY-----","PEM_PRIVATE_KEY","-----BEGIN PRIVATE KEY-----\nQUJDRA==\n-----END PRIVATE KEY-----"}};
        for(String[] x:examples){
            final boolean[] found={false};
            assertTrue(AuditProbe.covered(x[0],Policy.defaults(),new WorkLimit(1000000),null,InputFormat.TEXT,(t,a,b)->{
                if(t.id().equals(x[1])&&x[0].substring(a,b).equals(x[2]))found[0]=true;return true;
            }));
            assertTrue(found[0],x[1]);
            assertFalse(AuditProbe.covered(x[0],Policy.defaults(),new WorkLimit(1000000),null,InputFormat.TEXT,(t,a,b)->false));
        }
    }
    @Test void protectedMarkerWithClosingDelimiterIsNotASecret(){
        assertTrue(AuditProbe.covered("INFO password=[REDACTED])",Policy.defaults(),new WorkLimit(1000000),null,(t,a,b)->false));
        assertFalse(AuditProbe.covered("INFO password=[REDACTED]synthetic",Policy.defaults(),new WorkLimit(1000000),null,(t,a,b)->false));
    }
}
