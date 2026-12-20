-- Refuse new delivery attempts in a restored database until restore-hold
-- has run (GOAL §17).
--
-- restore-hold (migration 178) only helps if the operator remembers it. A
-- database restored with stock pg_restore into a new database has a new
-- database OID, while the restored rows still carry the old one: like a
-- photocopied ledger whose page header names the original book. So this
-- migration records the database's own OID in installation_identity, and
-- the delivery guard refuses every new attempt (the move to staging that
-- starts a send) while the recorded OID is not this database's: an error
-- with SQLSTATE 55000 that names restore-hold. restore-hold holds the
-- in-flight deliveries and then records the new OID, which acknowledges
-- the restore. Nothing else is refused: drafts, status, releases and
-- cancellations work, and a delivery already publishing keeps its own
-- recovery. Migrating a database records its OID only when none is
-- recorded yet, so running init after a restore cannot acknowledge it.
--
-- Only a logical restore is detected. A physical copy of the whole cluster
-- keeps every OID: a restore from a base backup replayed from WAL and a
-- promoted replica are not detected, so run restore-hold yourself after a
-- physical restore. A dump restored into the very database it came from
-- also keeps the OID; restore into a new database, as the drill does.
CREATE TABLE installation_identity(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 database_oid oid NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO installation_identity(database_oid) SELECT oid FROM pg_database WHERE datname=current_database();
ALTER TABLE installation_identity ENABLE ROW LEVEL SECURITY;
ALTER TABLE installation_identity FORCE ROW LEVEL SECURITY;
-- It names no tenant: every role may read it, and only deployment
-- maintenance (restore-hold, with the admin reference) changes it.
CREATE POLICY readable ON installation_identity FOR SELECT USING (true);
REVOKE ALL ON installation_identity FROM PUBLIC;
GRANT SELECT ON installation_identity TO freightctl_runtime;

-- Every name is schema-qualified and the search path puts pg_temp last: a
-- session's temporary tables are otherwise searched before public and even
-- pg_catalog, so an unqualified name could read a look-alike table the
-- session made itself.
CREATE FUNCTION freightctl_restore_acknowledged() RETURNS boolean LANGUAGE sql STABLE
 SET search_path=pg_catalog,public,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM public.installation_identity i JOIN pg_catalog.pg_database d ON d.oid=i.database_oid WHERE d.datname=pg_catalog.current_database())
$$;

-- The rest of the guard is migration 178's, unchanged.
CREATE OR REPLACE FUNCTION freightctl_delivery_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE k text; p jsonb; valid boolean:=false; replay boolean:=false; cutoff timestamptz;
BEGIN
 SELECT kind,payload INTO k,p FROM events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id) AND actor_id=NEW.actor_id AND resource_id=NEW.delivery_id;
 IF k IS DISTINCT FROM 'DeliveryTransitioned' OR p->>'file_id' IS DISTINCT FROM NEW.file_id::text OR
  p->'definition' IS DISTINCT FROM NEW.definition OR p->>'definition_hash' IS DISTINCT FROM NEW.definition_hash OR
  p->>'state' IS DISTINCT FROM NEW.state OR p->>'revision' IS DISTINCT FROM NEW.revision::text OR
  p->>'fence' IS DISTINCT FROM NEW.fence::text OR p->>'attempts' IS DISTINCT FROM NEW.attempts::text OR
  p->>'lease_owner' IS DISTINCT FROM coalesce(NEW.lease_owner::text,'') OR
  (p->>'lease_until')::timestamptz IS DISTINCT FROM NEW.lease_until OR
  (p->>'next_at')::timestamptz IS DISTINCT FROM NEW.next_at OR p->'observation' IS DISTINCT FROM NEW.observation THEN
  RAISE EXCEPTION 'delivery requires its exact event' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  valid:=NEW.state='draft' AND NEW.revision=1 AND NEW.fence=0 AND NEW.attempts=0;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.delivery_id,NEW.actor_id,NEW.file_id,NEW.definition,NEW.definition_hash) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.delivery_id,OLD.actor_id,OLD.file_id,OLD.definition,OLD.definition_hash) OR NEW.revision<>OLD.revision+1 THEN
   RAISE EXCEPTION 'delivery definition is immutable' USING ERRCODE='23514';
  END IF;
  IF OLD.definition->'as2' ? 'receiver_contract' THEN
   replay:=freightctl_as2_replay_authorized(OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.delivery_id,OLD.revision);
   cutoff:=(OLD.definition->'as2'->'receiver_contract'->>'replay_until')::timestamptz;
  END IF;
  IF NEW.state='staging' AND (OLD.state IN ('queued','retry') OR (OLD.state='staging' AND OLD.lease_until<=clock_timestamp())) THEN
   IF NOT freightctl_restore_acknowledged() THEN
    RAISE EXCEPTION 'this database was restored from a backup and restore-hold has not run: no delivery may start until it does' USING ERRCODE='55000';
   END IF;
   valid:=(NOT replay OR cutoff>clock_timestamp()) AND NEW.fence=OLD.fence+1 AND NEW.attempts=OLD.attempts+1 AND OLD.attempts<8 AND OLD.next_at<=clock_timestamp() AND NEW.lease_until>clock_timestamp() AND NEW.lease_until<=clock_timestamp()+interval '31 seconds';
  ELSIF OLD.state IN ('staging','publishing') AND NEW.state IN ('staging','publishing') THEN
   valid:=(NOT replay OR OLD.state='publishing' OR NEW.state<>'publishing' OR cutoff>clock_timestamp())
    AND OLD.lease_until>clock_timestamp() AND NEW.lease_owner=OLD.lease_owner AND NEW.lease_until>=OLD.lease_until AND NEW.lease_until<=clock_timestamp()+interval '31 seconds' AND NEW.fence=OLD.fence AND NEW.attempts=OLD.attempts AND (NEW.state=OLD.state OR (OLD.state='staging' AND NEW.state='publishing'));
  ELSE
   valid:=NEW.fence=OLD.fence AND NEW.attempts=OLD.attempts AND (
    (OLD.state='draft' AND NEW.state='queued') OR
    (OLD.state='ambiguous' AND NEW.state='retry' AND NOT replay AND cutoff>clock_timestamp()
      AND OLD.attempts<8 AND NEW.next_at<=clock_timestamp() AND OLD.lease_owner IS NULL AND OLD.lease_until IS NULL
      AND OLD.observation->>'code' IN ('as2_http_reply_unconfirmed','as2_signed_mdn_unconfirmed',
        'as2_receipt_retention_unavailable','worker_lost_during_publication')
      AND NEW.observation='{"code":"as2_contracted_replay_queued"}'::jsonb) OR
    (replay AND OLD.state IN ('retry','staging') AND NEW.state='ambiguous'
      AND NEW.observation='{"code":"as2_contracted_replay_abandoned"}'::jsonb) OR
    (OLD.state IN ('draft','queued','retry','ambiguous') AND NEW.state='cancelled') OR
    (NOT replay AND OLD.state='staging' AND NEW.state='cancelled' AND NEW.lease_owner IS NULL AND NEW.lease_until IS NULL
      AND NEW.observation IN ('{"code":"cancelled_while_staging"}'::jsonb,'{"code":"workflow_cancelled_while_staging"}'::jsonb)) OR
    (OLD.state IN ('blocked','staging') AND NEW.state='cancelled' AND NEW.observation->>'code'='onboarding_handoff' AND (OLD.state='blocked' OR OLD.lease_until<=clock_timestamp())) OR
    (NOT replay AND OLD.state='staging' AND NEW.state IN ('retry','blocked') AND OLD.lease_until>clock_timestamp()) OR
    (OLD.state='publishing' AND NEW.state='succeeded' AND OLD.lease_until>clock_timestamp()) OR
    (OLD.state='publishing' AND NEW.state='ambiguous') OR
    (OLD.state='ambiguous' AND NEW.state='succeeded') OR
    (OLD.state='ambiguous' AND NEW.state='ambiguous' AND NEW.definition->>'schema_version'='4'
      AND freightctl_as2_callback_observation(NEW.definition->'as2',OLD.observation,NEW.observation,false)) OR
    (NOT replay AND OLD.state IN ('queued','retry','staging') AND NEW.state='blocked') OR
    (OLD.state='blocked' AND OLD.observation->>'code'='held_after_restore' AND NEW.state='queued'
      AND NEW.observation='{"code":"released_after_restore"}'::jsonb AND NEW.lease_owner IS NULL AND NEW.lease_until IS NULL
      AND NEW.next_at<=clock_timestamp()) OR
    (OLD.state='blocked' AND OLD.observation->>'code'='held_after_restore' AND NEW.state='cancelled'
      AND NEW.observation='{"code":"cancelled_after_restore"}'::jsonb));
  END IF;
 END IF;
 IF NOT coalesce(valid,false) THEN RAISE EXCEPTION 'invalid delivery state or fence' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
