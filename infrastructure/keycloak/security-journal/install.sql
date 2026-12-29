-- Run only against the pinned disposable Keycloak 26.8.3 PostgreSQL
-- database AFTER realm import and fixture service-account provisioning.
-- Run as separate bootstrap DBA, not keycloak_runtime. Keep journal ownership
-- independent of provider runtime; no password, representation or token copied.
\set ON_ERROR_STOP on
BEGIN;
DO $guard$
BEGIN
 IF current_database()<>'platform_identity' OR current_user='keycloak_runtime'
 OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='platform_identity_journal_reader' AND rolcanlogin
 AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls AND NOT rolinherit)
 OR EXISTS(SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname='platform_identity_journal_reader')
 THEN RAISE EXCEPTION 'Independent disposable journal reader required'; END IF;
END
$guard$;
CREATE SCHEMA shift_security_journal;
REVOKE ALL ON SCHEMA shift_security_journal FROM PUBLIC,keycloak_runtime;
CREATE TABLE shift_security_journal.streams (
 realm_id text PRIMARY KEY,
 realm_name text NOT NULL UNIQUE CHECK(realm_name IN ('business','platform-admin')),
 epoch uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
 head bigint NOT NULL DEFAULT 0 CHECK(head>=0),
 anchor uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000'
);
INSERT INTO shift_security_journal.streams(realm_id,realm_name)
 SELECT id,name FROM public.realm WHERE name IN ('business','platform-admin');
DO $guard$
BEGIN
 IF (SELECT count(*) FROM shift_security_journal.streams)<>2 THEN RAISE EXCEPTION 'Expected both imported realms'; END IF;
END
$guard$;
CREATE TABLE shift_security_journal.entries (
 realm_id text NOT NULL REFERENCES shift_security_journal.streams(realm_id),
 seq bigint NOT NULL CHECK(seq>0),
 entry_id uuid NOT NULL UNIQUE,
 prior_anchor uuid NOT NULL,
 subject text,
 kind text NOT NULL CHECK(kind IN ('password_changed','recovery_contact_changed','provider_account_changed','policy_changed')),
 occurred_at timestamptz NOT NULL,
 PRIMARY KEY(realm_id,seq),
 CHECK((kind='policy_changed' AND subject IS NULL) OR
 (kind<>'policy_changed' AND subject IS NOT NULL AND subject ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
);
REVOKE ALL ON ALL TABLES IN SCHEMA shift_security_journal FROM PUBLIC,keycloak_runtime;

CREATE FUNCTION shift_security_journal.append_entry(p_realm text,p_subject text,p_kind text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE s shift_security_journal.streams%ROWTYPE; v_id uuid:=gen_random_uuid();
BEGIN
 SELECT * INTO s FROM shift_security_journal.streams WHERE realm_id=p_realm FOR UPDATE;
 IF NOT FOUND THEN RETURN; END IF;
 INSERT INTO shift_security_journal.entries(realm_id,seq,entry_id,prior_anchor,subject,kind,occurred_at)
 VALUES(p_realm,s.head+1,v_id,s.anchor,p_subject,p_kind,clock_timestamp());
 UPDATE shift_security_journal.streams SET head=s.head+1,anchor=v_id WHERE realm_id=p_realm;
END
$fn$;
-- Journal direct committed security-state mutations, independently of event
-- configuration, event API pagination, retention and event table deletion.
-- Compare sensitive fields in the provider transaction; NEVER persist values.
CREATE FUNCTION shift_security_journal.capture_user() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF TG_OP='DELETE' THEN
  PERFORM shift_security_journal.append_entry(OLD.realm_id,OLD.id,'provider_account_changed');
  RETURN OLD;
 END IF;
 IF OLD.id IS DISTINCT FROM NEW.id OR OLD.realm_id IS DISTINCT FROM NEW.realm_id
 THEN RAISE EXCEPTION 'Provider subject/realm reassignment prohibited while journal active'; END IF;
 IF OLD.email IS DISTINCT FROM NEW.email OR OLD.email_verified IS DISTINCT FROM NEW.email_verified THEN
  PERFORM shift_security_journal.append_entry(NEW.realm_id,NEW.id,'recovery_contact_changed');
 END IF;
 IF OLD.enabled IS DISTINCT FROM NEW.enabled OR OLD.not_before IS DISTINCT FROM NEW.not_before
 OR OLD.username IS DISTINCT FROM NEW.username OR OLD.federation_link IS DISTINCT FROM NEW.federation_link THEN
  PERFORM shift_security_journal.append_entry(NEW.realm_id,NEW.id,'provider_account_changed');
 END IF;
 RETURN NEW;
END
$fn$;
CREATE FUNCTION shift_security_journal.capture_credential() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_subject text; v_realm text; v_type text;
BEGIN
 IF TG_OP='DELETE' THEN v_subject:=OLD.user_id;v_type:=OLD.type;
 ELSE v_subject:=NEW.user_id;v_type:=NEW.type; END IF;
 IF TG_OP='UPDATE' THEN
  IF OLD.user_id IS DISTINCT FROM NEW.user_id THEN RAISE EXCEPTION 'Credential reassignment prohibited'; END IF;
  IF OLD.type IS NOT DISTINCT FROM NEW.type AND OLD.secret_data IS NOT DISTINCT FROM NEW.secret_data
   AND OLD.credential_data IS NOT DISTINCT FROM NEW.credential_data AND OLD.salt IS NOT DISTINCT FROM NEW.salt
   AND OLD.created_date IS NOT DISTINCT FROM NEW.created_date THEN RETURN NEW; END IF;
 END IF;
 SELECT realm_id INTO v_realm FROM public.user_entity WHERE id=v_subject;
 -- The user DELETE trigger already journals a cascading deletion.
 IF FOUND THEN PERFORM shift_security_journal.append_entry(v_realm,v_subject,
  CASE WHEN v_type='password' THEN 'password_changed' ELSE 'provider_account_changed' END); END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END
$fn$;
CREATE FUNCTION shift_security_journal.capture_user_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.error IS NULL AND NEW.type IN ('UPDATE_PASSWORD','UPDATE_EMAIL') THEN
  PERFORM shift_security_journal.append_entry(NEW.realm_id,NEW.user_id,
   CASE WHEN NEW.type='UPDATE_PASSWORD' THEN 'password_changed' ELSE 'recovery_contact_changed' END);
 END IF;
 RETURN NEW;
END
$fn$;
CREATE FUNCTION shift_security_journal.capture_role_mapping() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_subject text; v_realm text;
BEGIN
 IF TG_OP='DELETE' THEN v_subject:=OLD.user_id; ELSE v_subject:=NEW.user_id; END IF;
 IF TG_OP='UPDATE' AND OLD.user_id IS DISTINCT FROM NEW.user_id THEN RAISE EXCEPTION 'Role reassignment prohibited'; END IF;
 SELECT realm_id INTO v_realm FROM public.user_entity WHERE id=v_subject;
 IF FOUND THEN PERFORM shift_security_journal.append_entry(v_realm,v_subject,'provider_account_changed'); END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END
$fn$;
-- Provider configuration/admin event changes also trigger a conservative
-- policy incident. User-level operations are covered by state and event rows.
CREATE FUNCTION shift_security_journal.capture_admin_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NEW.error IS NULL THEN
  IF NEW.resource_type='USER' AND ((NEW.operation_type IN ('UPDATE','DELETE') AND NEW.resource_path ~ '^users/[0-9a-f-]{36} THEN
   PERFORM shift_security_journal.append_entry(NEW.realm_id,split_part(NEW.resource_path,'/',2),
    CASE WHEN NEW.resource_path ~ '/reset-password$' THEN 'password_changed' ELSE 'provider_account_changed' END);
  ELSIF NEW.resource_type IN ('REALM','CLIENT','AUTH_EXECUTION','AUTH_FLOW','AUTHENTICATOR_CONFIG','REALM_ROLE','CLIENT_ROLE','GROUP','IDENTITY_PROVIDER','COMPONENT')
   THEN PERFORM shift_security_journal.append_entry(NEW.realm_id,NULL,'policy_changed');
  END IF;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER shift_journal_user AFTER UPDATE OR DELETE ON public.user_entity FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_user();
CREATE TRIGGER shift_journal_credential AFTER INSERT OR UPDATE OR DELETE ON public.credential FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_credential();
CREATE TRIGGER shift_journal_user_event AFTER INSERT ON public.event_entity FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_user_event();
CREATE TRIGGER shift_journal_role AFTER INSERT OR UPDATE OR DELETE ON public.user_role_mapping FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_role_mapping();
CREATE TRIGGER shift_journal_admin_event AFTER INSERT ON public.admin_event_entity FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_admin_event();

-- Direct configuration changes must be journaled even when admin events are off.
CREATE FUNCTION shift_security_journal.capture_policy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE old_realm text; new_realm text;
BEGIN
 IF TG_OP<>'INSERT' THEN
  IF TG_TABLE_NAME='realm' THEN old_realm:=OLD.id; ELSE old_realm:=OLD.realm_id; END IF;
 END IF;
 IF TG_OP<>'DELETE' THEN
  IF TG_TABLE_NAME='realm' THEN new_realm:=NEW.id; ELSE new_realm:=NEW.realm_id; END IF;
 END IF;
 IF old_realm IS NOT NULL THEN PERFORM shift_security_journal.append_entry(old_realm,NULL,'policy_changed'); END IF;
 IF new_realm IS NOT NULL AND new_realm IS DISTINCT FROM old_realm THEN
  PERFORM shift_security_journal.append_entry(new_realm,NULL,'policy_changed');
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.realm FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.client FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.authentication_flow FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.authentication_execution FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.authenticator_config FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.keycloak_role FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.keycloak_group FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.required_action_provider FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();

CREATE FUNCTION shift_security_journal.child_policy_realm(p_table text,p_parent text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE r text;
BEGIN
 IF p_parent IS NULL THEN RETURN NULL; END IF;
 IF p_table IN ('realm_attribute','realm_smtp_config','realm_default_groups','realm_events_listeners','realm_enabled_event_types') THEN RETURN p_parent;
 ELSIF p_table IN ('client_attributes','redirect_uris','client_auth_flow_bindings','web_origins','scope_mapping') THEN
  SELECT realm_id INTO r FROM public.client WHERE id=p_parent;
 ELSIF p_table='authenticator_config_entry' THEN
  SELECT realm_id INTO r FROM public.authenticator_config WHERE id=p_parent;
 ELSIF p_table='required_action_config' THEN
  SELECT realm_id INTO r FROM public.required_action_provider WHERE id=p_parent;
 ELSIF p_table='group_role_mapping' THEN
  SELECT realm_id INTO r FROM public.keycloak_group WHERE id=p_parent;
 END IF;
 RETURN r;
END
$fn$;
CREATE FUNCTION shift_security_journal.capture_policy_child() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE old_parent text; new_parent text; old_realm text; new_realm text;
BEGIN
 IF TG_OP<>'INSERT' THEN
  IF TG_TABLE_NAME IN ('realm_attribute','realm_smtp_config','realm_default_groups','realm_events_listeners','realm_enabled_event_types') THEN old_parent:=OLD.realm_id;
  ELSIF TG_TABLE_NAME IN ('client_attributes','redirect_uris','client_auth_flow_bindings','web_origins','scope_mapping') THEN old_parent:=OLD.client_id;
  ELSIF TG_TABLE_NAME='authenticator_config_entry' THEN old_parent:=OLD.authenticator_id;
  ELSIF TG_TABLE_NAME='required_action_config' THEN old_parent:=OLD.required_action_id;
  ELSIF TG_TABLE_NAME='group_role_mapping' THEN old_parent:=OLD.group_id; END IF;
 END IF;
 IF TG_OP<>'DELETE' THEN
  IF TG_TABLE_NAME IN ('realm_attribute','realm_smtp_config','realm_default_groups','realm_events_listeners','realm_enabled_event_types') THEN new_parent:=NEW.realm_id;
  ELSIF TG_TABLE_NAME IN ('client_attributes','redirect_uris','client_auth_flow_bindings','web_origins','scope_mapping') THEN new_parent:=NEW.client_id;
  ELSIF TG_TABLE_NAME='authenticator_config_entry' THEN new_parent:=NEW.authenticator_id;
  ELSIF TG_TABLE_NAME='required_action_config' THEN new_parent:=NEW.required_action_id;
  ELSIF TG_TABLE_NAME='group_role_mapping' THEN new_parent:=NEW.group_id; END IF;
 END IF;
 old_realm:=shift_security_journal.child_policy_realm(TG_TABLE_NAME,old_parent);
 new_realm:=shift_security_journal.child_policy_realm(TG_TABLE_NAME,new_parent);
 IF old_realm IS NOT NULL THEN PERFORM shift_security_journal.append_entry(old_realm,NULL,'policy_changed'); END IF;
 IF new_realm IS NOT NULL AND new_realm IS DISTINCT FROM old_realm THEN
  PERFORM shift_security_journal.append_entry(new_realm,NULL,'policy_changed'); END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.realm_attribute FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.realm_smtp_config FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.realm_default_groups FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.realm_events_listeners FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.realm_enabled_event_types FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.client_attributes FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.redirect_uris FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.client_auth_flow_bindings FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.web_origins FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.scope_mapping FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.authenticator_config_entry FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.required_action_config FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_policy_child AFTER INSERT OR UPDATE OR DELETE ON public.group_role_mapping FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy_child();
CREATE TRIGGER shift_journal_group_membership AFTER INSERT OR UPDATE OR DELETE ON public.user_group_membership FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_role_mapping();

-- Guard against missing/disabled capture triggers and replacement of realms.
-- The reader has no direct access to provider credentials, user tables or
-- journal writes. Source snapshots are read in one repeatable-read transaction.
CREATE FUNCTION shift_security_journal.capture_healthy() RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT (SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
 JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
 AND (c.relname,t.tgname,t.tgfoid) IN (
 ('user_entity','shift_journal_user','shift_security_journal.capture_user()'::regprocedure),
 ('credential','shift_journal_credential','shift_security_journal.capture_credential()'::regprocedure),
 ('event_entity','shift_journal_user_event','shift_security_journal.capture_user_event()'::regprocedure),
 ('user_role_mapping','shift_journal_role','shift_security_journal.capture_role_mapping()'::regprocedure),
 ('admin_event_entity','shift_journal_admin_event','shift_security_journal.capture_admin_event()'::regprocedure),
 ('realm','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('client','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('authentication_flow','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('authentication_execution','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('authenticator_config','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('keycloak_role','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('keycloak_group','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('required_action_provider','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('realm_attribute','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('realm_smtp_config','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('realm_default_groups','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('realm_events_listeners','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('realm_enabled_event_types','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('client_attributes','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('redirect_uris','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('client_auth_flow_bindings','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('web_origins','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('scope_mapping','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('authenticator_config_entry','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('required_action_config','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('group_role_mapping','shift_journal_policy_child','shift_security_journal.capture_policy_child()'::regprocedure),
 ('user_group_membership','shift_journal_group_membership','shift_security_journal.capture_role_mapping()'::regprocedure)))=27
 AND NOT EXISTS(SELECT 1 FROM shift_security_journal.streams s LEFT JOIN public.realm r
 ON r.id=s.realm_id AND r.name=s.realm_name WHERE r.id IS NULL)
 AND (SELECT count(*) FROM shift_security_journal.streams)=2
$fn$;
-- Provider table ownership is not authority to disable capture. Block
-- ordinary DDL that removes/disables these triggers. Installation requires
-- a separate disposable DBA with event-trigger creation privileges.
CREATE FUNCTION shift_security_journal.guard_capture_ddl() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NOT shift_security_journal.capture_healthy() OR (SELECT count(*) FROM pg_trigger t
 JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname IN ('user_entity','credential','user_role_mapping','realm','client','authentication_flow','authentication_execution','authenticator_config','keycloak_role','keycloak_group','required_action_provider','realm_attribute','realm_smtp_config','realm_default_groups','realm_events_listeners','realm_enabled_event_types','client_attributes','redirect_uris','client_auth_flow_bindings','web_origins','scope_mapping','authenticator_config_entry','required_action_config','group_role_mapping','user_group_membership')
 AND t.tgname='shift_journal_no_truncate' AND t.tgenabled IN ('O','A')
 AND t.tgfoid='shift_security_journal.reject_truncate()'::regprocedure)<>25 THEN
  RAISE EXCEPTION 'Security journal capture must remain installed';
 END IF;
END
$fn$;
-- Prevent truncate bypass of row-level security capture. Ordinary event
-- retention DELETE remains supported; the independent journal is untouched.
CREATE FUNCTION shift_security_journal.reject_truncate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RAISE EXCEPTION 'Security journal source truncate prohibited';
END
$fn$;
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.user_entity FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.credential FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.user_role_mapping FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.realm FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.client FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.authentication_flow FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.authentication_execution FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.authenticator_config FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.keycloak_role FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.keycloak_group FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.required_action_provider FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.realm_attribute FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.realm_smtp_config FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.realm_default_groups FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.realm_events_listeners FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.realm_enabled_event_types FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.client_attributes FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.redirect_uris FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.client_auth_flow_bindings FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.web_origins FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.scope_mapping FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.authenticator_config_entry FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.required_action_config FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.group_role_mapping FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.user_group_membership FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE EVENT TRIGGER shift_journal_capture_ddl ON ddl_command_end
 EXECUTE FUNCTION shift_security_journal.guard_capture_ddl();
CREATE FUNCTION shift_security_journal.read_head(p_realm text)
RETURNS TABLE(epoch uuid,head bigint,anchor uuid,healthy boolean)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT s.epoch,s.head,s.anchor,shift_security_journal.capture_healthy()
 AND EXISTS(SELECT 1 FROM pg_event_trigger t WHERE t.evtname='shift_journal_capture_ddl'
 AND t.evtenabled IN ('O','A') AND t.evtfoid='shift_security_journal.guard_capture_ddl()'::regprocedure)
 AND (SELECT count(*) FROM shift_security_journal.entries e WHERE e.realm_id=s.realm_id)=s.head
 AND (s.head=0 OR EXISTS(SELECT 1 FROM shift_security_journal.entries e WHERE e.realm_id=s.realm_id AND e.seq=s.head AND e.entry_id=s.anchor))
 FROM shift_security_journal.streams s WHERE s.realm_name=p_realm
$fn$;
CREATE FUNCTION shift_security_journal.read_entries(p_realm text,p_after bigint)
RETURNS TABLE(seq bigint,entry_id uuid,prior_anchor uuid,subject text,kind text,occurred_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT e.seq,e.entry_id,e.prior_anchor,e.subject,e.kind,e.occurred_at
 FROM shift_security_journal.entries e JOIN shift_security_journal.streams s ON s.realm_id=e.realm_id
 WHERE s.realm_name=p_realm AND p_after>=0 AND e.seq>p_after ORDER BY e.seq LIMIT 128
$fn$;
CREATE FUNCTION shift_security_journal.read_anchor(p_realm text,p_seq bigint)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT CASE WHEN p_seq=0 THEN '00000000-0000-0000-0000-000000000000'::uuid
 ELSE (SELECT e.entry_id FROM shift_security_journal.entries e WHERE e.realm_id=s.realm_id AND e.seq=p_seq) END
 FROM shift_security_journal.streams s WHERE s.realm_name=p_realm
$fn$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA shift_security_journal FROM PUBLIC,keycloak_runtime;
GRANT CONNECT ON DATABASE platform_identity TO platform_identity_journal_reader;
GRANT USAGE ON SCHEMA shift_security_journal TO platform_identity_journal_reader;
GRANT EXECUTE ON FUNCTION shift_security_journal.read_head(text),shift_security_journal.read_entries(text,bigint),shift_security_journal.read_anchor(text,bigint)
 TO platform_identity_journal_reader;
COMMIT;
)
    OR (NEW.operation_type='ACTION' AND NEW.resource_path ~ '^users/[0-9a-f-]{36}/reset-password THEN
   PERFORM shift_security_journal.append_entry(NEW.realm_id,split_part(NEW.resource_path,'/',2),
    CASE WHEN NEW.resource_path ~ '/reset-password$' THEN 'password_changed' ELSE 'provider_account_changed' END);
  ELSIF NEW.resource_type IN ('REALM','CLIENT','AUTH_EXECUTION','AUTH_FLOW','AUTHENTICATOR_CONFIG','REALM_ROLE','CLIENT_ROLE','GROUP','IDENTITY_PROVIDER','COMPONENT')
   THEN PERFORM shift_security_journal.append_entry(NEW.realm_id,NULL,'policy_changed');
  END IF;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER shift_journal_user AFTER UPDATE OR DELETE ON public.user_entity FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_user();
CREATE TRIGGER shift_journal_credential AFTER INSERT OR UPDATE OR DELETE ON public.credential FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_credential();
CREATE TRIGGER shift_journal_user_event AFTER INSERT ON public.event_entity FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_user_event();
CREATE TRIGGER shift_journal_role AFTER INSERT OR UPDATE OR DELETE ON public.user_role_mapping FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_role_mapping();
CREATE TRIGGER shift_journal_admin_event AFTER INSERT ON public.admin_event_entity FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_admin_event();

-- Direct configuration changes must be journaled even when admin events are off.
CREATE FUNCTION shift_security_journal.capture_policy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE old_realm text; new_realm text;
BEGIN
 IF TG_OP<>'INSERT' THEN
  IF TG_TABLE_NAME='realm' THEN old_realm:=OLD.id; ELSE old_realm:=OLD.realm_id; END IF;
 END IF;
 IF TG_OP<>'DELETE' THEN
  IF TG_TABLE_NAME='realm' THEN new_realm:=NEW.id; ELSE new_realm:=NEW.realm_id; END IF;
 END IF;
 IF old_realm IS NOT NULL THEN PERFORM shift_security_journal.append_entry(old_realm,NULL,'policy_changed'); END IF;
 IF new_realm IS NOT NULL AND new_realm IS DISTINCT FROM old_realm THEN
  PERFORM shift_security_journal.append_entry(new_realm,NULL,'policy_changed');
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.realm FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.client FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.authentication_flow FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.authentication_execution FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.authenticator_config FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.keycloak_role FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.keycloak_group FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.required_action_provider FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();

-- Guard against missing/disabled capture triggers and replacement of realms.
-- The reader has no direct access to provider credentials, user tables or
-- journal writes. Source snapshots are read in one repeatable-read transaction.
CREATE FUNCTION shift_security_journal.capture_healthy() RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT (SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
 JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
 AND (c.relname,t.tgname,t.tgfoid) IN (
 ('user_entity','shift_journal_user','shift_security_journal.capture_user()'::regprocedure),
 ('credential','shift_journal_credential','shift_security_journal.capture_credential()'::regprocedure),
 ('event_entity','shift_journal_user_event','shift_security_journal.capture_user_event()'::regprocedure),
 ('user_role_mapping','shift_journal_role','shift_security_journal.capture_role_mapping()'::regprocedure),
 ('admin_event_entity','shift_journal_admin_event','shift_security_journal.capture_admin_event()'::regprocedure),
 ('realm','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('client','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('authentication_flow','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('authentication_execution','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('authenticator_config','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('keycloak_role','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('keycloak_group','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('required_action_provider','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure)))=13
 AND NOT EXISTS(SELECT 1 FROM shift_security_journal.streams s LEFT JOIN public.realm r
 ON r.id=s.realm_id AND r.name=s.realm_name WHERE r.id IS NULL)
 AND (SELECT count(*) FROM shift_security_journal.streams)=2
$fn$;
-- Provider table ownership is not authority to disable capture. Block
-- ordinary DDL that removes/disables these triggers. Installation requires
-- a separate disposable DBA with event-trigger creation privileges.
CREATE FUNCTION shift_security_journal.guard_capture_ddl() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NOT shift_security_journal.capture_healthy() OR (SELECT count(*) FROM pg_trigger t
 JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname IN ('user_entity','credential','user_role_mapping','realm','client','authentication_flow','authentication_execution','authenticator_config','keycloak_role','keycloak_group','required_action_provider')
 AND t.tgname='shift_journal_no_truncate' AND t.tgenabled IN ('O','A')
 AND t.tgfoid='shift_security_journal.reject_truncate()'::regprocedure)<>11 THEN
  RAISE EXCEPTION 'Security journal capture must remain installed';
 END IF;
END
$fn$;
-- Prevent truncate bypass of row-level security capture. Ordinary event
-- retention DELETE remains supported; the independent journal is untouched.
CREATE FUNCTION shift_security_journal.reject_truncate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RAISE EXCEPTION 'Security journal source truncate prohibited';
END
$fn$;
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.user_entity FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.credential FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.user_role_mapping FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.realm FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.client FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.authentication_flow FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.authentication_execution FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.authenticator_config FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.keycloak_role FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.keycloak_group FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.required_action_provider FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE EVENT TRIGGER shift_journal_capture_ddl ON ddl_command_end
 EXECUTE FUNCTION shift_security_journal.guard_capture_ddl();
CREATE FUNCTION shift_security_journal.read_head(p_realm text)
RETURNS TABLE(epoch uuid,head bigint,anchor uuid,healthy boolean)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT s.epoch,s.head,s.anchor,shift_security_journal.capture_healthy()
 AND EXISTS(SELECT 1 FROM pg_event_trigger t WHERE t.evtname='shift_journal_capture_ddl'
 AND t.evtenabled IN ('O','A') AND t.evtfoid='shift_security_journal.guard_capture_ddl()'::regprocedure)
 AND (SELECT count(*) FROM shift_security_journal.entries e WHERE e.realm_id=s.realm_id)=s.head
 AND (s.head=0 OR EXISTS(SELECT 1 FROM shift_security_journal.entries e WHERE e.realm_id=s.realm_id AND e.seq=s.head AND e.entry_id=s.anchor))
 FROM shift_security_journal.streams s WHERE s.realm_name=p_realm
$fn$;
CREATE FUNCTION shift_security_journal.read_entries(p_realm text,p_after bigint)
RETURNS TABLE(seq bigint,entry_id uuid,prior_anchor uuid,subject text,kind text,occurred_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT e.seq,e.entry_id,e.prior_anchor,e.subject,e.kind,e.occurred_at
 FROM shift_security_journal.entries e JOIN shift_security_journal.streams s ON s.realm_id=e.realm_id
 WHERE s.realm_name=p_realm AND p_after>=0 AND e.seq>p_after ORDER BY e.seq LIMIT 128
$fn$;
CREATE FUNCTION shift_security_journal.read_anchor(p_realm text,p_seq bigint)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT CASE WHEN p_seq=0 THEN '00000000-0000-0000-0000-000000000000'::uuid
 ELSE (SELECT e.entry_id FROM shift_security_journal.entries e WHERE e.realm_id=s.realm_id AND e.seq=p_seq) END
 FROM shift_security_journal.streams s WHERE s.realm_name=p_realm
$fn$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA shift_security_journal FROM PUBLIC,keycloak_runtime;
GRANT CONNECT ON DATABASE platform_identity TO platform_identity_journal_reader;
GRANT USAGE ON SCHEMA shift_security_journal TO platform_identity_journal_reader;
GRANT EXECUTE ON FUNCTION shift_security_journal.read_head(text),shift_security_journal.read_entries(text,bigint),shift_security_journal.read_anchor(text,bigint)
 TO platform_identity_journal_reader;
COMMIT;
)) THEN
   PERFORM shift_security_journal.append_entry(NEW.realm_id,split_part(NEW.resource_path,'/',2),
    CASE WHEN NEW.resource_path ~ '/reset-password$' THEN 'password_changed' ELSE 'provider_account_changed' END);
  ELSIF NEW.resource_type IN ('REALM','CLIENT','AUTH_EXECUTION','AUTH_FLOW','AUTHENTICATOR_CONFIG','REALM_ROLE','CLIENT_ROLE','GROUP','IDENTITY_PROVIDER','COMPONENT')
   THEN PERFORM shift_security_journal.append_entry(NEW.realm_id,NULL,'policy_changed');
  END IF;
 END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER shift_journal_user AFTER UPDATE OR DELETE ON public.user_entity FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_user();
CREATE TRIGGER shift_journal_credential AFTER INSERT OR UPDATE OR DELETE ON public.credential FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_credential();
CREATE TRIGGER shift_journal_user_event AFTER INSERT ON public.event_entity FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_user_event();
CREATE TRIGGER shift_journal_role AFTER INSERT OR UPDATE OR DELETE ON public.user_role_mapping FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_role_mapping();
CREATE TRIGGER shift_journal_admin_event AFTER INSERT ON public.admin_event_entity FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_admin_event();

-- Direct configuration changes must be journaled even when admin events are off.
CREATE FUNCTION shift_security_journal.capture_policy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE old_realm text; new_realm text;
BEGIN
 IF TG_OP<>'INSERT' THEN
  IF TG_TABLE_NAME='realm' THEN old_realm:=OLD.id; ELSE old_realm:=OLD.realm_id; END IF;
 END IF;
 IF TG_OP<>'DELETE' THEN
  IF TG_TABLE_NAME='realm' THEN new_realm:=NEW.id; ELSE new_realm:=NEW.realm_id; END IF;
 END IF;
 IF old_realm IS NOT NULL THEN PERFORM shift_security_journal.append_entry(old_realm,NULL,'policy_changed'); END IF;
 IF new_realm IS NOT NULL AND new_realm IS DISTINCT FROM old_realm THEN
  PERFORM shift_security_journal.append_entry(new_realm,NULL,'policy_changed');
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END
$fn$;
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.realm FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.client FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.authentication_flow FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.authentication_execution FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.authenticator_config FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.keycloak_role FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.keycloak_group FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();
CREATE TRIGGER shift_journal_policy AFTER INSERT OR UPDATE OR DELETE ON public.required_action_provider FOR EACH ROW EXECUTE FUNCTION shift_security_journal.capture_policy();

-- Guard against missing/disabled capture triggers and replacement of realms.
-- The reader has no direct access to provider credentials, user tables or
-- journal writes. Source snapshots are read in one repeatable-read transaction.
CREATE FUNCTION shift_security_journal.capture_healthy() RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT (SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
 JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND NOT t.tgisinternal AND t.tgenabled IN ('O','A')
 AND (c.relname,t.tgname,t.tgfoid) IN (
 ('user_entity','shift_journal_user','shift_security_journal.capture_user()'::regprocedure),
 ('credential','shift_journal_credential','shift_security_journal.capture_credential()'::regprocedure),
 ('event_entity','shift_journal_user_event','shift_security_journal.capture_user_event()'::regprocedure),
 ('user_role_mapping','shift_journal_role','shift_security_journal.capture_role_mapping()'::regprocedure),
 ('admin_event_entity','shift_journal_admin_event','shift_security_journal.capture_admin_event()'::regprocedure),
 ('realm','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('client','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('authentication_flow','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('authentication_execution','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('authenticator_config','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('keycloak_role','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('keycloak_group','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure),
 ('required_action_provider','shift_journal_policy','shift_security_journal.capture_policy()'::regprocedure)))=13
 AND NOT EXISTS(SELECT 1 FROM shift_security_journal.streams s LEFT JOIN public.realm r
 ON r.id=s.realm_id AND r.name=s.realm_name WHERE r.id IS NULL)
 AND (SELECT count(*) FROM shift_security_journal.streams)=2
$fn$;
-- Provider table ownership is not authority to disable capture. Block
-- ordinary DDL that removes/disables these triggers. Installation requires
-- a separate disposable DBA with event-trigger creation privileges.
CREATE FUNCTION shift_security_journal.guard_capture_ddl() RETURNS event_trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF NOT shift_security_journal.capture_healthy() OR (SELECT count(*) FROM pg_trigger t
 JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='public' AND c.relname IN ('user_entity','credential','user_role_mapping','realm','client','authentication_flow','authentication_execution','authenticator_config','keycloak_role','keycloak_group','required_action_provider')
 AND t.tgname='shift_journal_no_truncate' AND t.tgenabled IN ('O','A')
 AND t.tgfoid='shift_security_journal.reject_truncate()'::regprocedure)<>11 THEN
  RAISE EXCEPTION 'Security journal capture must remain installed';
 END IF;
END
$fn$;
-- Prevent truncate bypass of row-level security capture. Ordinary event
-- retention DELETE remains supported; the independent journal is untouched.
CREATE FUNCTION shift_security_journal.reject_truncate() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 RAISE EXCEPTION 'Security journal source truncate prohibited';
END
$fn$;
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.user_entity FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.credential FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.user_role_mapping FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.realm FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.client FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.authentication_flow FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.authentication_execution FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.authenticator_config FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.keycloak_role FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.keycloak_group FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE TRIGGER shift_journal_no_truncate BEFORE TRUNCATE ON public.required_action_provider FOR EACH STATEMENT EXECUTE FUNCTION shift_security_journal.reject_truncate();
CREATE EVENT TRIGGER shift_journal_capture_ddl ON ddl_command_end
 EXECUTE FUNCTION shift_security_journal.guard_capture_ddl();
CREATE FUNCTION shift_security_journal.read_head(p_realm text)
RETURNS TABLE(epoch uuid,head bigint,anchor uuid,healthy boolean)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT s.epoch,s.head,s.anchor,shift_security_journal.capture_healthy()
 AND EXISTS(SELECT 1 FROM pg_event_trigger t WHERE t.evtname='shift_journal_capture_ddl'
 AND t.evtenabled IN ('O','A') AND t.evtfoid='shift_security_journal.guard_capture_ddl()'::regprocedure)
 AND (SELECT count(*) FROM shift_security_journal.entries e WHERE e.realm_id=s.realm_id)=s.head
 AND (s.head=0 OR EXISTS(SELECT 1 FROM shift_security_journal.entries e WHERE e.realm_id=s.realm_id AND e.seq=s.head AND e.entry_id=s.anchor))
 FROM shift_security_journal.streams s WHERE s.realm_name=p_realm
$fn$;
CREATE FUNCTION shift_security_journal.read_entries(p_realm text,p_after bigint)
RETURNS TABLE(seq bigint,entry_id uuid,prior_anchor uuid,subject text,kind text,occurred_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT e.seq,e.entry_id,e.prior_anchor,e.subject,e.kind,e.occurred_at
 FROM shift_security_journal.entries e JOIN shift_security_journal.streams s ON s.realm_id=e.realm_id
 WHERE s.realm_name=p_realm AND p_after>=0 AND e.seq>p_after ORDER BY e.seq LIMIT 128
$fn$;
CREATE FUNCTION shift_security_journal.read_anchor(p_realm text,p_seq bigint)
RETURNS uuid LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT CASE WHEN p_seq=0 THEN '00000000-0000-0000-0000-000000000000'::uuid
 ELSE (SELECT e.entry_id FROM shift_security_journal.entries e WHERE e.realm_id=s.realm_id AND e.seq=p_seq) END
 FROM shift_security_journal.streams s WHERE s.realm_name=p_realm
$fn$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA shift_security_journal FROM PUBLIC,keycloak_runtime;
GRANT CONNECT ON DATABASE platform_identity TO platform_identity_journal_reader;
GRANT USAGE ON SCHEMA shift_security_journal TO platform_identity_journal_reader;
GRANT EXECUTE ON FUNCTION shift_security_journal.read_head(text),shift_security_journal.read_entries(text,bigint),shift_security_journal.read_anchor(text,bigint)
 TO platform_identity_journal_reader;
COMMIT;
