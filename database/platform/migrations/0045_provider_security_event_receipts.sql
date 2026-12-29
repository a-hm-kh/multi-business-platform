-- Durable receipt for a successful security event read through the trusted
-- provider adapter. No client-supplied event route, no log deletion, no cursor
-- or assertion that a bounded read covers missing/delayed provider events.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=45 AND name='provider_security_event_receipts') AS already_applied \gset
\if :already_applied
\echo 'Migration 0045 already applied.'
\else
CREATE TABLE control.provider_security_event_receipts (
 issuer text COLLATE "C" NOT NULL CHECK(char_length(issuer) BETWEEN 1 AND 512),
 event_id text COLLATE "C" NOT NULL CHECK(char_length(event_id) BETWEEN 1 AND 512),
 subject text COLLATE "C" NOT NULL CHECK(char_length(subject) BETWEEN 1 AND 512),
 kind text NOT NULL CHECK(kind IN ('password_changed','recovery_contact_changed')),
 provider_occurred_at timestamptz NOT NULL,
 received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 audit_id uuid NOT NULL UNIQUE REFERENCES control.identity_security_audit(id) ON DELETE RESTRICT,
 PRIMARY KEY(issuer,event_id),
 CHECK(provider_occurred_at<=received_at)
);
REVOKE ALL ON TABLE control.provider_security_event_receipts
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.receive_provider_security_event(p_issuer text,p_event text,p_subject text,p_kind text,p_occurred timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_receipt control.provider_security_event_receipts%ROWTYPE; v_audit uuid; v_source text;
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/(business|platform-admin)$' OR char_length(p_issuer)>512
 OR p_event IS NULL OR char_length(p_event) NOT BETWEEN 1 AND 512 OR p_event !~ '^[A-Za-z0-9_-]+$'
 OR p_subject IS NULL OR char_length(p_subject) NOT BETWEEN 1 AND 512 OR btrim(p_subject)=''
 OR p_kind IS NULL OR p_kind NOT IN ('password_changed','recovery_contact_changed')
 OR p_occurred IS NULL OR NOT isfinite(p_occurred) OR p_occurred<=timestamptz '1970-01-01 00:00:00+00'
 OR p_occurred>clock_timestamp() THEN RETURN false; END IF;
 -- Lock the account first, in the same order as the existing event and
 -- recovery functions. A conflicting event ID must not revoke another subject.
 -- Previously received events remain idempotent even after suspension.
 SELECT * INTO v_receipt FROM control.provider_security_event_receipts WHERE issuer=p_issuer AND event_id=p_event;
 IF FOUND THEN RETURN v_receipt.subject=p_subject AND v_receipt.kind=p_kind AND v_receipt.provider_occurred_at=p_occurred; END IF;
 PERFORM 1 FROM control.lock_security_subject(p_issuer,p_subject);
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_issuer,p_event)::text,52445));
 SELECT * INTO v_receipt FROM control.provider_security_event_receipts WHERE issuer=p_issuer AND event_id=p_event;
 IF FOUND THEN RETURN v_receipt.subject=p_subject AND v_receipt.kind=p_kind AND v_receipt.provider_occurred_at=p_occurred; END IF;
 -- Namespace provider IDs away from existing recovery and internal event IDs.
 -- Hash fixed-length encoding to preserve the existing source ID bound.
 v_source:='provider-event:'||encode(sha256(convert_to(p_event,'UTF8')),'hex');
 IF NOT control.apply_verified_identity_security_event(p_issuer,p_subject,v_source,p_kind) THEN RETURN false; END IF;
 SELECT id INTO v_audit FROM control.identity_security_audit
 WHERE issuer=p_issuer AND subject=p_subject AND source_id=v_source AND kind=p_kind;
 IF NOT FOUND THEN RAISE EXCEPTION 'Provider event audit missing'; END IF;
 INSERT INTO control.provider_security_event_receipts(issuer,event_id,subject,kind,provider_occurred_at,audit_id)
 VALUES(p_issuer,p_event,p_subject,p_kind,p_occurred,v_audit);
 RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION control.receive_provider_security_event(text,text,text,text,timestamptz)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(45,'provider_security_event_receipts');
\endif
COMMIT;
