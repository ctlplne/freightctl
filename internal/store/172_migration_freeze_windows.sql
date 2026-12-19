-- Migration freeze windows (GOAL §15): periods when no migration wave of
-- the partner may be cut over. Think of a shop that does not move house in
-- its busiest week: an account manager writes the dates on the calendar,
-- and until they pass the movers will not start, however ready the boxes
-- are. Moving back (rollback) stays allowed, because it restores the state
-- everyone already knew. A window is never edited or deleted; it can be
-- ended early (cancelled), and both acts are kept with their events.
--
-- Every account of the partner may read the windows, because the cut-over
-- check runs as the account that copied the wave; only account managers
-- declare or cancel them.
CREATE TABLE migration_freeze_windows (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, window_id uuid NOT NULL,
 starts_at timestamptz NOT NULL CHECK(date_trunc('second',starts_at)=starts_at),
 ends_at timestamptz NOT NULL CHECK(date_trunc('second',ends_at)=ends_at),
 reason text NOT NULL CHECK(octet_length(reason) BETWEEN 1 AND 500 AND reason !~ '[[:cntrl:]]'),
 declared_by uuid NOT NULL, declared_event_id uuid NOT NULL, declared_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 cancelled_by uuid, cancelled_event_id uuid, cancelled_at timestamptz,
 PRIMARY KEY(tenant_id,partner_id,window_id),
 CHECK(ends_at>starts_at AND ends_at-starts_at<=interval '90 days'),
 CHECK((cancelled_by IS NULL)=(cancelled_event_id IS NULL) AND (cancelled_by IS NULL)=(cancelled_at IS NULL)),
 FOREIGN KEY(tenant_id,partner_id) REFERENCES partners(tenant_id,partner_id),
 FOREIGN KEY(tenant_id,partner_id,declared_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,cancelled_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,declared_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,cancelled_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE INDEX migration_freeze_windows_in_force ON migration_freeze_windows(tenant_id,partner_id,ends_at) WHERE cancelled_at IS NULL;
ALTER TABLE migration_freeze_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE migration_freeze_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON migration_freeze_windows USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid);
CREATE POLICY migration_freeze_insert ON migration_freeze_windows AS RESTRICTIVE FOR INSERT TO freightctl_runtime
 WITH CHECK(freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY migration_freeze_update ON migration_freeze_windows AS RESTRICTIVE FOR UPDATE TO freightctl_runtime
 USING(freightctl_account_manager(tenant_id,partner_id)) WITH CHECK(freightctl_account_manager(tenant_id,partner_id));
REVOKE ALL ON migration_freeze_windows FROM PUBLIC;
GRANT SELECT,INSERT ON migration_freeze_windows TO freightctl_runtime;
GRANT UPDATE(cancelled_by,cancelled_event_id,cancelled_at) ON migration_freeze_windows TO freightctl_runtime;

-- Instants in events are written to the second in UTC, as freightctl
-- answers them.
CREATE FUNCTION freightctl_utc_second(t timestamptz) RETURNS text LANGUAGE sql IMMUTABLE AS $$
 SELECT to_char(t AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')
$$;

CREATE FUNCTION freightctl_migration_freeze_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE me uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'freeze windows are kept' USING ERRCODE='23514'; END IF;
 IF NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) THEN
  RAISE EXCEPTION 'freeze windows are declared and cancelled by account managers' USING ERRCODE='42501';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.declared_by IS DISTINCT FROM me OR NEW.cancelled_at IS NOT NULL OR NEW.ends_at<=clock_timestamp()
   OR NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.declared_event_id,me,'MigrationFreezeDeclared')
    AND e.resource_id::text=NEW.window_id::text AND e.payload=jsonb_build_object('window_id',NEW.window_id::text,
     'starts_at',public.freightctl_utc_second(NEW.starts_at),'ends_at',public.freightctl_utc_second(NEW.ends_at),'reason',NEW.reason))
  THEN RAISE EXCEPTION 'a freeze window ends in the future and requires its exact event' USING ERRCODE='23514'; END IF;
  NEW.declared_at:=clock_timestamp();
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.window_id,NEW.starts_at,NEW.ends_at,NEW.reason,NEW.declared_by,NEW.declared_event_id,NEW.declared_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.window_id,OLD.starts_at,OLD.ends_at,OLD.reason,OLD.declared_by,OLD.declared_event_id,OLD.declared_at)
  OR OLD.cancelled_at IS NOT NULL OR NEW.cancelled_by IS DISTINCT FROM me
  OR NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.cancelled_event_id,me,'MigrationFreezeCancelled')
   AND e.resource_id::text=NEW.window_id::text AND e.payload=jsonb_build_object('window_id',NEW.window_id::text))
 THEN RAISE EXCEPTION 'a freeze window is only cancelled, once, with its exact event' USING ERRCODE='23514'; END IF;
 NEW.cancelled_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER migration_freeze_guard BEFORE INSERT OR UPDATE OR DELETE ON migration_freeze_windows
 FOR EACH ROW EXECUTE FUNCTION freightctl_migration_freeze_guard();

CREATE FUNCTION freightctl_migration_freeze_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM migration_freeze_windows f WHERE (f.tenant_id,f.partner_id)=(NEW.tenant_id,NEW.partner_id)
  AND NEW.event_id IN (f.declared_event_id,f.cancelled_event_id))
 THEN RAISE EXCEPTION 'a freeze window event requires its window' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER migration_freeze_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind IN ('MigrationFreezeDeclared','MigrationFreezeCancelled')) EXECUTE FUNCTION freightctl_migration_freeze_event_complete();

-- The wave guard of migration 170, refusing a cut-over while a freeze
-- window is in force.
CREATE OR REPLACE FUNCTION freightctl_migration_wave_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'migration waves are kept' USING ERRCODE='23514'; END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'copied' THEN RAISE EXCEPTION 'a migration wave is first recorded as copied' USING ERRCODE='23514'; END IF;
  IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.recorded_event_id,NEW.actor_id,'MigrationWaveRecorded')
   AND e.resource_id::text=NEW.wave_id::text AND e.payload=freightctl_migration_wave_recorded(NEW))
  THEN RAISE EXCEPTION 'a migration wave requires its exact record event' USING ERRCODE='23514'; END IF;
  NEW.recorded_at:=clock_timestamp();
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.wave_id,NEW.source_address,NEW.source_user,NEW.source_host_fingerprint,NEW.source_root,
     NEW.target,NEW.manifest_sha256,NEW.copied,NEW.refused,NEW.bytes,NEW.recorded_at,NEW.recorded_event_id)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.wave_id,OLD.source_address,OLD.source_user,OLD.source_host_fingerprint,OLD.source_root,
     OLD.target,OLD.manifest_sha256,OLD.copied,OLD.refused,OLD.bytes,OLD.recorded_at,OLD.recorded_event_id)
 THEN RAISE EXCEPTION 'a migration wave keeps its identity' USING ERRCODE='23514'; END IF;
 IF OLD.state='copied' AND NEW.state='cut_over' THEN
  IF NEW.returned IS NOT NULL OR NEW.rollback_sha256 IS NOT NULL OR NOT EXISTS(SELECT 1 FROM events e
   WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.cut_over_event_id,NEW.actor_id,'MigrationWaveCutOver')
   AND e.resource_id::text=NEW.wave_id::text AND e.payload=jsonb_build_object('wave_id',NEW.wave_id::text,'comparison_sha256',NEW.comparison_sha256))
   -- The comparison named is one recorded for this wave's cut-over that
   -- found nothing different.
   OR NOT EXISTS(SELECT 1 FROM migration_comparisons c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.wave_id,c.purpose,c.report_sha256)
    =(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.wave_id,'cut_over',NEW.comparison_sha256)
    AND c.source_changed+c.target_changed+c.new_at_source+c.gone_from_source+c.not_copied=0)
  THEN RAISE EXCEPTION 'a cut-over requires its exact event and a recorded identical comparison' USING ERRCODE='23514'; END IF;
  -- (172) and never while a freeze window of the partner is in force.
  IF EXISTS(SELECT 1 FROM migration_freeze_windows f WHERE (f.tenant_id,f.partner_id)=(NEW.tenant_id,NEW.partner_id)
   AND f.cancelled_at IS NULL AND clock_timestamp()>=f.starts_at AND clock_timestamp()<f.ends_at)
  THEN RAISE EXCEPTION 'a migration wave is not cut over during a freeze window' USING ERRCODE='23514'; END IF;
  NEW.cut_over_at:=clock_timestamp();
  RETURN NEW;
 END IF;
 IF OLD.state='cut_over' AND NEW.state='rolled_back' THEN
  IF (NEW.comparison_sha256,NEW.cut_over_at,NEW.cut_over_event_id) IS DISTINCT FROM (OLD.comparison_sha256,OLD.cut_over_at,OLD.cut_over_event_id)
   OR NOT EXISTS(SELECT 1 FROM events e
   WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.rolled_back_event_id,NEW.actor_id,'MigrationWaveRolledBack')
   AND e.resource_id::text=NEW.wave_id::text AND e.payload=jsonb_build_object('wave_id',NEW.wave_id::text,'returned',NEW.returned,'rollback_sha256',NEW.rollback_sha256))
  THEN RAISE EXCEPTION 'a rollback requires its exact event and keeps the cut-over' USING ERRCODE='23514'; END IF;
  NEW.rolled_back_at:=clock_timestamp();
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'a migration wave moves only from copied to cut over to rolled back' USING ERRCODE='23514';
END $$;

REVOKE ALL ON FUNCTION freightctl_migration_freeze_guard(),freightctl_migration_freeze_event_complete() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_utc_second(timestamptz) TO freightctl_runtime;
