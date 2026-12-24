-- Repeated read-only inspection of cancelled or expired pre-staging
-- reservations. Missing is not permanent absence; late creates remain
-- possible. Never bind, activate, create, delete or alter provider accounts.
\set ON_ERROR_STOP on
BEGIN;
SELECT pg_advisory_xact_lock(91022001);
SELECT EXISTS (SELECT 1 FROM control.schema_migrations WHERE version=40 AND name='abandoned_reservation_observation') AS already_applied \gset
\if :already_applied
\echo 'Migration 0040 already applied.'
\else
CREATE TABLE control.abandoned_reservation_observations (
 request_id uuid PRIMARY KEY REFERENCES control.provider_enrollment_reservations(request_id) ON DELETE RESTRICT,
 queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
 lease_id uuid,
 lease_until timestamptz,
 last_observed_at timestamptz,
 last_result text CHECK(last_result IN ('missing','disabled')),
 observed_subject uuid,
 next_check_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((lease_id IS NULL)=(lease_until IS NULL)),
 CHECK((last_observed_at IS NULL AND last_result IS NULL AND observed_subject IS NULL)
 OR (last_observed_at IS NOT NULL AND last_result IS NOT NULL AND last_observed_at>=queued_at
 AND ((last_result='missing' AND observed_subject IS NULL)
 OR (last_result='disabled' AND observed_subject IS NOT NULL AND observed_subject<>'00000000-0000-0000-0000-000000000000'))))
);
CREATE VIEW control.abandoned_reservation_targets AS
 SELECT r.request_id,r.organization_id,r.ownership_nonce,r.issuer,r.provider_subject
 FROM control.provider_enrollment_reservations r
 LEFT JOIN control.approved_enrollments a ON a.request_id=r.approval_request_id
 WHERE r.staged_at IS NULL AND (r.cancelled_at IS NOT NULL OR r.expires_at<=clock_timestamp())
 AND (r.approval_request_id IS NULL OR (a.request_id=r.request_id AND a.staged_at IS NULL
 AND a.activated_at IS NULL AND a.target_issuer=r.issuer AND a.target_subject=r.provider_subject::text
 AND a.cancelled_at IS NOT DISTINCT FROM r.cancelled_at))
 AND NOT EXISTS(SELECT 1 FROM control.external_identities e WHERE e.issuer=r.issuer AND e.subject=r.provider_subject::text);
REVOKE ALL ON TABLE control.abandoned_reservation_observations,control.abandoned_reservation_targets
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;

CREATE FUNCTION control.claim_abandoned_reservation(p_issuer text)
RETURNS TABLE(request_id uuid,lease_id uuid,organization_id uuid,ownership_nonce uuid,provider_subject uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE v_request uuid; v_lease uuid:=gen_random_uuid(); v_now timestamptz:=clock_timestamp();
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '/realms/business$' THEN RETURN; END IF;
 SELECT t.request_id INTO v_request
 FROM control.abandoned_reservation_targets t
 JOIN control.provider_enrollment_reservations r ON r.request_id=t.request_id
 LEFT JOIN control.abandoned_reservation_observations q ON q.request_id=t.request_id
 WHERE t.issuer=p_issuer AND (q.next_check_at IS NULL OR q.next_check_at<=v_now)
 AND (q.lease_until IS NULL OR q.lease_until<=v_now)
 ORDER BY coalesce(q.next_check_at,r.reserved_at),r.request_id
 LIMIT 1 FOR UPDATE OF r SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM control.abandoned_reservation_targets t WHERE t.request_id=v_request AND t.issuer=p_issuer)
 THEN RETURN; END IF;
 INSERT INTO control.abandoned_reservation_observations AS q(request_id,lease_id,lease_until,attempts)
 VALUES(v_request,v_lease,v_now+interval '2 minutes',1)
 ON CONFLICT ON CONSTRAINT abandoned_reservation_observations_pkey DO UPDATE
 SET lease_id=v_lease,lease_until=v_now+interval '2 minutes',attempts=q.attempts+1
 WHERE q.next_check_at<=v_now AND (q.lease_until IS NULL OR q.lease_until<=v_now);
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT t.request_id,v_lease,t.organization_id,t.ownership_nonce,t.provider_subject
 FROM control.abandoned_reservation_targets t WHERE t.request_id=v_request AND t.issuer=p_issuer;
END
$fn$;

CREATE FUNCTION control.observe_abandoned_reservation(p_request uuid,p_lease uuid,p_issuer text,p_org uuid,p_nonce uuid,p_result text,p_subject uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
 IF p_result IS NULL OR p_result NOT IN ('missing','disabled')
 OR (p_result='missing' AND p_subject IS NOT NULL)
 OR (p_result='disabled' AND (p_subject IS NULL OR p_subject='00000000-0000-0000-0000-000000000000'))
 THEN RETURN false; END IF;
 PERFORM 1 FROM control.provider_enrollment_reservations r WHERE r.request_id=p_request FOR UPDATE;
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM control.abandoned_reservation_targets t WHERE t.request_id=p_request
 AND t.issuer=p_issuer AND t.organization_id=p_org AND t.ownership_nonce=p_nonce
 AND (p_result='missing' OR t.provider_subject IS NULL OR t.provider_subject=p_subject))
 THEN RETURN false; END IF;
 -- Never adopt an observed subject that is linked elsewhere. Observation
 -- does not create an approval or reserve this subject for any purpose.
 IF p_subject IS NOT NULL AND (EXISTS(SELECT 1 FROM control.external_identities e WHERE e.issuer=p_issuer AND e.subject=p_subject::text)
 OR EXISTS(SELECT 1 FROM control.provider_enrollment_reservations r WHERE r.issuer=p_issuer AND r.provider_subject=p_subject AND r.request_id<>p_request)
 OR EXISTS(SELECT 1 FROM control.approved_enrollments a WHERE a.target_issuer=p_issuer AND a.target_subject=p_subject::text AND a.request_id<>p_request))
 THEN RETURN false; END IF;
 UPDATE control.abandoned_reservation_observations q
 SET last_observed_at=clock_timestamp(),last_result=p_result,observed_subject=p_subject,
 next_check_at=clock_timestamp()+interval '5 minutes',lease_id=NULL,lease_until=NULL
 WHERE q.request_id=p_request AND q.lease_id=p_lease AND q.lease_until>clock_timestamp();
 RETURN FOUND;
END
$fn$;
REVOKE ALL ON FUNCTION control.claim_abandoned_reservation(text),control.observe_abandoned_reservation(uuid,uuid,text,uuid,uuid,text,uuid)
 FROM PUBLIC,platform_runtime,platform_session_writer,platform_enrollment_writer;
INSERT INTO control.schema_migrations(version,name) VALUES(40,'abandoned_reservation_observation');
\endif
COMMIT;
