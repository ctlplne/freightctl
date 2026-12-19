-- Migration comparisons (J07): every walk-through of a wave, written down.
-- Think of the moving-house inventory again. Each time someone walks
-- through both houses and ticks the list, the ticked list is filed with the
-- move: when it was done, why (a check, or the last look before moving in),
-- how many rooms matched, and exactly which did not. Anyone deciding
-- whether to move in reads it without the checker's own notebook. A filed
-- walk-through is never edited, and nothing can be slipped into it later.
--
-- Comparisons stay private to the account that copied the wave, like the
-- wave itself: the foreign key carries actor_id, so a comparison can only
-- be filed against the filer's own wave.
CREATE UNIQUE INDEX migration_wave_actor ON migration_waves(tenant_id,partner_id,actor_id,wave_id);

CREATE TABLE migration_comparisons (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 wave_id uuid NOT NULL, comparison_id uuid NOT NULL,
 purpose text NOT NULL CHECK(purpose IN ('check','cut_over')),
 report_sha256 text NOT NULL CHECK(report_sha256 ~ '^[0-9a-f]{64}$'),
 identical integer NOT NULL CHECK(identical>=0),
 source_changed integer NOT NULL CHECK(source_changed>=0),
 target_changed integer NOT NULL CHECK(target_changed>=0),
 new_at_source integer NOT NULL CHECK(new_at_source>=0),
 gone_from_source integer NOT NULL CHECK(gone_from_source>=0),
 not_copied integer NOT NULL CHECK(not_copied>=0),
 checked_at timestamptz NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 recorded_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,comparison_id),
 UNIQUE(tenant_id,partner_id,actor_id,comparison_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id,wave_id) REFERENCES migration_waves(tenant_id,partner_id,actor_id,wave_id),
 FOREIGN KEY(tenant_id,partner_id,recorded_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 -- A comparison walks at most the wave's 100,000 listed entries plus
 -- 100,000 more at the source.
 CHECK(source_changed::bigint+target_changed+new_at_source+gone_from_source+not_copied<=200000)
);
CREATE INDEX migration_comparisons_newest ON migration_comparisons(tenant_id,partner_id,wave_id,recorded_at DESC,comparison_id DESC);

-- One row per file that did not match, in the report's path order
-- (ordinal 1, 2, …). Paths are relative to the incumbent's root, as in the
-- report; only source_changed has a source digest, and only a file that
-- was copied has a copied digest.
CREATE TABLE migration_comparison_differences (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 comparison_id uuid NOT NULL, ordinal integer NOT NULL CHECK(ordinal>=1),
 path text NOT NULL CHECK(octet_length(path) BETWEEN 1 AND 65535),
 status text NOT NULL CHECK(status IN ('source_changed','target_changed','new_at_source','gone_from_source','not_copied')),
 source_sha256 text CHECK(source_sha256 ~ '^[0-9a-f]{64}$'),
 copied_sha256 text CHECK(copied_sha256 ~ '^[0-9a-f]{64}$'),
 PRIMARY KEY(tenant_id,partner_id,comparison_id,ordinal),
 FOREIGN KEY(tenant_id,partner_id,actor_id,comparison_id) REFERENCES migration_comparisons(tenant_id,partner_id,actor_id,comparison_id),
 CHECK((status='source_changed')=(source_sha256 IS NOT NULL)),
 CHECK((status IN ('source_changed','target_changed','gone_from_source'))=(copied_sha256 IS NOT NULL))
);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['migration_comparisons','migration_comparison_differences'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING(
   tenant_id=nullif(current_setting(''freightctl.tenant_id'',true),'''')::uuid
   AND partner_id=nullif(current_setting(''freightctl.partner_id'',true),'''')::uuid
   AND actor_id=nullif(current_setting(''freightctl.actor_id'',true),'''')::uuid)
   WITH CHECK(tenant_id=nullif(current_setting(''freightctl.tenant_id'',true),'''')::uuid
   AND partner_id=nullif(current_setting(''freightctl.partner_id'',true),'''')::uuid
   AND actor_id=nullif(current_setting(''freightctl.actor_id'',true),'''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
  EXECUTE format('GRANT SELECT,INSERT ON %I TO freightctl_runtime', t);
 END LOOP;
END $$;

CREATE FUNCTION freightctl_migration_comparison_recorded(r migration_comparisons) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
 SELECT jsonb_build_object('comparison_id',r.comparison_id::text,'wave_id',r.wave_id::text,'purpose',r.purpose,'report_sha256',r.report_sha256,
  'identical',r.identical,'source_changed',r.source_changed,'target_changed',r.target_changed,'new_at_source',r.new_at_source,
  'gone_from_source',r.gone_from_source,'not_copied',r.not_copied)
$$;

CREATE FUNCTION freightctl_migration_comparison_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'migration comparisons are kept as recorded' USING ERRCODE='23514'; END IF;
 IF TG_TABLE_NAME='migration_comparisons' THEN
  IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.recorded_event_id,NEW.actor_id,'MigrationWaveCompared')
   AND e.resource_id::text=NEW.wave_id::text AND e.payload=freightctl_migration_comparison_recorded(NEW))
  THEN RAISE EXCEPTION 'a migration comparison requires its exact record event' USING ERRCODE='23514'; END IF;
  NEW.recorded_at:=clock_timestamp();
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER migration_comparison_guard BEFORE INSERT OR UPDATE OR DELETE ON migration_comparisons
 FOR EACH ROW EXECUTE FUNCTION freightctl_migration_comparison_guard();
CREATE TRIGGER migration_comparison_difference_guard BEFORE INSERT OR UPDATE OR DELETE ON migration_comparison_differences
 FOR EACH ROW EXECUTE FUNCTION freightctl_migration_comparison_guard();

-- At commit, a comparison holds exactly the differences its counts name.
CREATE FUNCTION freightctl_migration_comparison_complete() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE found jsonb;
BEGIN
 SELECT jsonb_build_object('source_changed',count(*) FILTER(WHERE d.status='source_changed'),'target_changed',count(*) FILTER(WHERE d.status='target_changed'),
  'new_at_source',count(*) FILTER(WHERE d.status='new_at_source'),'gone_from_source',count(*) FILTER(WHERE d.status='gone_from_source'),
  'not_copied',count(*) FILTER(WHERE d.status='not_copied'))
 INTO found FROM migration_comparison_differences d WHERE (d.tenant_id,d.partner_id,d.comparison_id)=(NEW.tenant_id,NEW.partner_id,NEW.comparison_id);
 IF found<>jsonb_build_object('source_changed',NEW.source_changed,'target_changed',NEW.target_changed,'new_at_source',NEW.new_at_source,
  'gone_from_source',NEW.gone_from_source,'not_copied',NEW.not_copied)
 THEN RAISE EXCEPTION 'a migration comparison records exactly the differences it counts' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER migration_comparison_complete AFTER INSERT ON migration_comparisons DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW EXECUTE FUNCTION freightctl_migration_comparison_complete();

-- Nothing is added afterwards: a difference's ordinal never exceeds the
-- count its comparison recorded, so once the commit-time check has seen
-- them all, every ordinal is taken.
CREATE FUNCTION freightctl_migration_comparison_bounded() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM added a JOIN migration_comparisons c ON (c.tenant_id,c.partner_id,c.comparison_id)=(a.tenant_id,a.partner_id,a.comparison_id)
  WHERE a.ordinal>c.source_changed+c.target_changed+c.new_at_source+c.gone_from_source+c.not_copied)
 THEN RAISE EXCEPTION 'a migration comparison takes no differences beyond those it counts' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER migration_comparison_bounded AFTER INSERT ON migration_comparison_differences
 REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION freightctl_migration_comparison_bounded();

CREATE FUNCTION freightctl_migration_comparison_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM migration_comparisons c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.recorded_event_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.event_id))
 THEN RAISE EXCEPTION 'a migration comparison event requires its comparison row' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER migration_comparison_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='MigrationWaveCompared') EXECUTE FUNCTION freightctl_migration_comparison_event_complete();
-- A wave is cut over only on a recorded cut-over comparison of that wave
-- that found every file identical: the same guard as migration 115 with
-- that one requirement added.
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

REVOKE ALL ON FUNCTION freightctl_migration_comparison_recorded(migration_comparisons),freightctl_migration_comparison_guard(),
 freightctl_migration_comparison_complete(),freightctl_migration_comparison_bounded(),freightctl_migration_comparison_event_complete() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_migration_comparison_recorded(migration_comparisons) TO freightctl_runtime;
