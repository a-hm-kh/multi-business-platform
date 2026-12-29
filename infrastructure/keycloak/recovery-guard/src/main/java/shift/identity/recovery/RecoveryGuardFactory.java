package shift.identity.recovery;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

/** Separate realm resource, never an override or fallback to the admin API. */
public final class RecoveryGuardFactory implements RealmResourceProviderFactory {
    @Override public String getId(){return "shift-recovery";}
    @Override public RealmResourceProvider create(KeycloakSession session){return new RecoveryGuardProvider(session);}
    @Override public void init(Config.Scope config){}
    @Override public void postInit(KeycloakSessionFactory factory){}
    @Override public void close(){}
}
