-- Migration waves (J07): moving an incumbent's estate in controlled steps.
-- Think of moving house room by room with an inventory. A wave's boxes are
-- carried and listed (copied); when a walk-through finds the old room and
-- the new one identical, the new room becomes home (cut over); if the move
-- must be undone, everything put in the new room since is carried back and
-- the wave is marked undone (rolled back). Each step is written down once,
-- in order, with its exact event, and a wave's identity never changes.
CREATE TABLE migration_waves (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 wave_id uuid NOT NULL,
 source_address text NOT NULL CHECK(source_address ~ '^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]{2,45}\]):[0-9]{1,5}$'),
 source_user text NOT NULL CHECK(source_user ~ '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$'),
 source_host_fingerprint text NOT NULL CHECK(source_host_fingerprint ~ '^SHA256:[A-Za-z0-9+/]{43}$'),
 source_root text NOT NULL CHECK(source_root ~ '^/' AND octet_length(source_root)<=1024 AND source_root !~ '[[:cntrl:]]'),
 target text NOT NULL CHECK(target ~ '^/[^/]' AND octet_length(target)<=768 AND target !~ '[[:cntrl:]]' AND target !~ '/$'),
 manifest_sha256 text NOT NULL CHECK(manifest_sha256 ~ '^[0-9a-f]{64}$'),
 copied integer NOT NULL CHECK(copied>=0), refused integer NOT NULL CHECK(refused>=0), bytes bigint NOT NULL CHECK(bytes>=0),
 state text NOT NULL CHECK(state IN ('copied','cut_over','rolled_back')),
 comparison_sha256 text CHECK(comparison_sha256 ~ '^[0-9a-f]{64}$'),
 returned integer CHECK(returned>=0),
 rollback_sha256 text CHECK(rollback_sha256 ~ '^[0-9a-f]{64}$'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(), cut_over_at timestamptz, rolled_back_at timestamptz,
 recorded_event_id uuid NOT NULL, cut_over_event_id uuid, rolled_back_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,wave_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,recorded_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,cut_over_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,rolled_back_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='copied')=(comparison_sha256 IS NULL AND cut_over_at IS NULL AND cut_over_event_id IS NULL)),
 CHECK((state='rolled_back')=(returned IS NOT NULL AND rollback_sha256 IS NOT NULL AND rolled_back_at IS NOT NULL AND rolled_back_event_id IS NOT NULL))
);
-- One target folder has at most one wave in effect (cut over) at a time.
CREATE UNIQUE INDEX migration_wave_in_effect ON migration_waves(tenant_id,partner_id,target) WHERE state='cut_over';
ALTER TABLE migration_waves ENABLE ROW LEVEL SECURITY;
ALTER TABLE migration_waves FORCE ROW LEVEL SECURITY;
CREATE POLICY migration_wave_scope ON migration_waves USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON migration_waves FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON migration_waves TO freightctl_runtime;

CREATE FUNCTION freightctl_migration_wave_recorded(r migration_waves) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
 SELECT jsonb_build_object('wave_id',r.wave_id::text,'source_address',r.source_address,'source_user',r.source_user,
  'source_host_fingerprint',r.source_host_fingerprint,'source_root',r.source_root,'target',r.target,
  'manifest_sha256',r.manifest_sha256,'copied',r.copied,'refused',r.refused,'bytes',r.bytes)
$$;

CREATE FUNCTION freightctl_migration_wave_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
  THEN RAISE EXCEPTION 'a cut-over requires its exact event and comparison' USING ERRCODE='23514'; END IF;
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
CREATE TRIGGER migration_wave_guard BEFORE INSERT OR UPDATE OR DELETE ON migration_waves
 FOR EACH ROW EXECUTE FUNCTION freightctl_migration_wave_guard();

CREATE FUNCTION freightctl_migration_wave_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM migration_waves w WHERE (w.tenant_id,w.partner_id,w.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
  AND NEW.event_id IN (w.recorded_event_id,w.cut_over_event_id,w.rolled_back_event_id))
 THEN RAISE EXCEPTION 'a migration wave event requires its wave row' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER migration_wave_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind IN ('MigrationWaveRecorded','MigrationWaveCutOver','MigrationWaveRolledBack')) EXECUTE FUNCTION freightctl_migration_wave_event_complete();
REVOKE ALL ON FUNCTION freightctl_migration_wave_recorded(migration_waves),freightctl_migration_wave_guard(),freightctl_migration_wave_event_complete() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_migration_wave_recorded(migration_waves) TO freightctl_runtime;
