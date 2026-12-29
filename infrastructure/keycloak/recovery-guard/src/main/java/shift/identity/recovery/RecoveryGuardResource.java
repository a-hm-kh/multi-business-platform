package shift.identity.recovery;

import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;

import java.net.URI;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Properties;
import java.util.UUID;

import org.keycloak.authentication.actiontoken.execactions.ExecuteActionsActionToken;
import org.keycloak.common.util.Time;
import org.keycloak.email.EmailSenderProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.Urls;
import org.keycloak.services.resources.LoginActionsService;

/**
 * Disposable development only. Receives no target identifier, address,
 * password, action URL or requested action from its caller. The only
 * authorization is a high-entropy, expiring, committed recovery permit;
 * PostgreSQL atomically consumes it before any provider-side action.
 */
@Provider
public final class RecoveryGuardResource {
    private final KeycloakSession session;
    RecoveryGuardResource(KeycloakSession session){this.session=session;}

    private record Target(String subject,String email,UUID baseline) {
        @Override public String toString(){return "[REDACTED]";}
    }

    @POST @Path("dispatch")
    public Response dispatch(@HeaderParam("Authorization") String authorization,
                             @HeaderParam("X-Shift-Recovery-Case") String caseValue) {
        if(!"1".equals(System.getenv("SHIFT_RECOVERY_GUARD_ENABLED"))) return status(404);
        byte[] permit=null;
        byte[] digest=null;
        try {
            if(authorization==null || !authorization.matches("ShiftRecovery [0-9A-F]{64}") ||
               caseValue==null || caseValue.length()!=36) return status(403);
            UUID recovery=UUID.fromString(caseValue);
            if(!recovery.toString().equals(caseValue) || recovery.equals(new UUID(0,0))) return status(403);
            RealmModel realm=session.getContext().getRealm();
            if(realm==null || !List.of("business","platform-admin").contains(realm.getName())) return status(403);
            String issuer=Urls.realmIssuer(session.getContext().getUri().getBaseUri(),realm.getName());
            URI origin=URI.create(issuer);
            if(!"http".equals(origin.getScheme()) || !"127.0.0.1".equals(origin.getHost()) ||
               !origin.getPath().equals("/realms/"+realm.getName()) ||
               origin.getUserInfo()!=null || origin.getQuery()!=null || origin.getFragment()!=null) return status(403);
            permit=HexFormat.of().parseHex(authorization.substring("ShiftRecovery ".length()));
            digest=MessageDigest.getInstance("SHA-256").digest(permit);
            Target target=consume(recovery,issuer,digest);
            if(target==null) return status(403);
            UserModel user=session.users().getUserById(realm,target.subject());
            if(user==null || !user.isEnabled() || !user.isEmailVerified() || !target.email().equals(user.getEmail())
               || !target.subject().equals(user.getId())) return status(409);
            var credentials=user.credentialManager().getStoredCredentialsByTypeStream("password")
                .limit(2).toList();
            if(credentials.size()!=1 || !target.baseline().toString().equals(credentials.get(0).getId()))
                return status(409);
            String nativeClient=realm.getName().equals("business")?"business-native":"platform-admin-native";
            if(realm.getClientByClientId(nativeClient)==null) return status(409);
            int expiration=Math.addExact(Time.currentTime(),900);
            // Keycloak's own signed execute-actions token, containing the
            // immutable approved email snapshot. Only UPDATE_PASSWORD; no
            // OTP removal, verification override, user enablement or custom
            // action token handler. No link is ever returned to the caller.
            var token=new ExecuteActionsActionToken(target.subject(),target.email(),expiration,
                List.of("UPDATE_PASSWORD"),null,nativeClient);
            String link=LoginActionsService.actionTokenProcessor(session.getContext().getUri())
                .queryParam("key",token.serialize(session,realm,session.getContext().getUri()))
                .build(realm.getName()).toString();
            EmailSenderProvider sender=session.getProvider(EmailSenderProvider.class);
            if(sender==null || "true".equalsIgnoreCase(realm.getSmtpConfig().get("debug"))) return status(503);
            // Crucial: use the literal-address overload, NOT the UserModel
            // overload. A concurrent profile edit cannot redirect the link.
            sender.send(realm.getSmtpConfig(),target.email(),"SHIFT account recovery",
                "Use this short-lived link to update your password. If you did not expect this request, contact your administrator.\n"+link,null);
            return ack(recovery,issuer,digest)?status(204):status(503);
        } catch(Exception failure) {
            // Never include exception text, URLs, credentials or email in
            // application logs or response. An uncertain send is not retried.
            return status(503);
        } finally {
            if(permit!=null) Arrays.fill(permit,(byte)0);
            if(digest!=null) Arrays.fill(digest,(byte)0);
        }
    }

    private static Connection open() throws Exception {
        String url=System.getenv("SHIFT_RECOVERY_GUARD_JDBC_URL");
        String password=System.getenv("SHIFT_RECOVERY_GUARD_DB_PASSWORD");
        if(url==null || !url.matches("jdbc:postgresql://[a-zA-Z0-9.-]+:[0-9]{1,5}/platform_control") ||
           password==null || password.isBlank()) throw new IllegalStateException("Guard unavailable");
        Properties props=new Properties();
        props.setProperty("user","platform_provider_recovery_guard_runtime");
        props.setProperty("password",password);
        props.setProperty("connectTimeout","5");
        props.setProperty("socketTimeout","10");
        props.setProperty("sslmode","disable"); // isolated disposable network only
        Connection db=DriverManager.getConnection(url,props);
        db.setAutoCommit(true);
        return db;
    }

    private static Target consume(UUID recovery,String issuer,byte[] digest) throws Exception {
        try(Connection db=open();PreparedStatement stmt=db.prepareStatement(
                "SELECT subject,email,baseline_credential FROM control.consume_provider_recovery_delivery(?,?,?)")){
            stmt.setQueryTimeout(10);
            stmt.setObject(1,recovery);stmt.setString(2,issuer);stmt.setBytes(3,digest);
            try(ResultSet rows=stmt.executeQuery()){
                if(!rows.next()) return null;
                String subject=rows.getString(1),email=rows.getString(2);
                UUID baseline=rows.getObject(3,UUID.class);
                if(rows.next() || subject==null || !UUID.fromString(subject).toString().equals(subject) ||
                   email==null || email.length()>254 || email.length()<3 ||
                   email.chars().anyMatch(c->Character.isISOControl(c)||Character.isWhitespace(c)) ||
                   baseline==null || baseline.equals(new UUID(0,0))) return null;
                return new Target(subject,email,baseline);
            }
        }
    }

    private static boolean ack(UUID recovery,String issuer,byte[] digest) throws Exception {
        try(Connection db=open();PreparedStatement stmt=db.prepareStatement(
                "SELECT control.ack_provider_recovery_delivery(?,?,?)")){
            stmt.setQueryTimeout(10);
            stmt.setObject(1,recovery);stmt.setString(2,issuer);stmt.setBytes(3,digest);
            try(ResultSet rows=stmt.executeQuery()){return rows.next() && rows.getBoolean(1) && !rows.next();}
        }
    }

    private static Response status(int code){return Response.status(code).header("Cache-Control","no-store").build();}
}
