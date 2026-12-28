package shift.identity.recovery;

import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

public final class RecoveryGuardProvider implements RealmResourceProvider {
    private final KeycloakSession session;
    RecoveryGuardProvider(KeycloakSession session){this.session=session;}
    @Override public Object getResource(){return new RecoveryGuardResource(session);}
    @Override public void close(){}
}
