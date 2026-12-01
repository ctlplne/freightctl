-- Actor-owned recurring report plans. The first profile uses a fixed UTC
-- cadence; later worker migrations add fenced due claims and retained runs.
CREATE TABLE activity_report_schedules (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL, schedule_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key~'^[A-Za-z0-9._:-]{1,128}$'),
 input_wire text NOT NULL CHECK(octet_length(input_wire) BETWEEN 1 AND 4096 AND jsonb_typeof(input_wire::jsonb)='object'),
 input_hash text NOT NULL CHECK(input_hash=encode(sha256(convert_to(input_wire,'UTF8')),'hex')),
 definition_id uuid NOT NULL, definition_hash text NOT NULL CHECK(definition_hash~'^[0-9a-f]{64}$'),
 state text NOT NULL CHECK(state IN ('active','paused')),
 revision bigint NOT NULL CHECK(revision>=1), authority_revision bigint NOT NULL CHECK(authority_revision>=1),
 next_due timestamptz NOT NULL, fence bigint NOT NULL CHECK(fence>=0),
 lease_owner uuid, lease_until timestamptz, claimed_due timestamptz,
 created_at timestamptz NOT NULL, changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,schedule_id),
 UNIQUE(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,definition_id) REFERENCES activity_report_definitions(tenant_id,partner_id,definition_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK ((lease_owner IS NULL AND lease_until IS NULL AND claimed_due IS NULL) OR
        (lease_owner IS NOT NULL AND lease_until IS NOT NULL AND claimed_due IS NOT NULL AND state='active'))
);
CREATE INDEX activity_report_schedules_actor_due ON activity_report_schedules(tenant_id,partner_id,actor_id,state,next_due);
ALTER TABLE activity_report_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE activity_report_schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON activity_report_schedules
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
  AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
  AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON activity_report_schedules FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON activity_report_schedules TO freightctl_runtime;

CREATE FUNCTION freightctl_report_schedule_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d jsonb;e jsonb;definition_hash text;authority bigint;event_kind text;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'report schedule history cannot be erased' USING ERRCODE='23514';END IF;
 PERFORM freightctl_authority_read_lock(NEW.tenant_id,NEW.partner_id);
 SELECT c.authority_revision INTO authority FROM credentials c WHERE
  (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
  AND c.namespace_root='/' AND 'audit_read'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp());
 IF authority IS NULL THEN RAISE EXCEPTION 'current root audit reader required' USING ERRCODE='42501';END IF;
 d:=NEW.input_wire::jsonb;
 IF d-ARRAY['request_key','definition_id','first_due','every_seconds','late_grace_seconds'] IS DISTINCT FROM '{}'::jsonb
  OR d->>'request_key' IS DISTINCT FROM NEW.request_key
  OR d->>'definition_id' IS DISTINCT FROM NEW.definition_id::text
  OR coalesce(d->>'first_due','') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
  OR jsonb_typeof(d->'every_seconds') IS DISTINCT FROM 'number'
  OR coalesce(d->>'every_seconds','') !~ '^[0-9]{2,8}$'
  OR (d->>'every_seconds')::bigint NOT BETWEEN 60 AND 31622400
  OR jsonb_typeof(d->'late_grace_seconds') IS DISTINCT FROM 'number'
  OR coalesce(d->>'late_grace_seconds','') !~ '^[0-9]{1,5}$'
  OR (d->>'late_grace_seconds')::bigint NOT BETWEEN 1 AND 86400
  OR (d->>'late_grace_seconds')::bigint >= (d->>'every_seconds')::bigint THEN
  RAISE EXCEPTION 'invalid fixed UTC report schedule' USING ERRCODE='23514';
 END IF;
 SELECT a.definition_hash INTO definition_hash FROM activity_report_definitions a WHERE
  (a.tenant_id,a.partner_id,a.actor_id,a.definition_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.definition_id);
 IF definition_hash IS DISTINCT FROM NEW.definition_hash THEN
  RAISE EXCEPTION 'report schedule must bind the actor-owned saved definition' USING ERRCODE='42501';
 END IF;
 SELECT kind,payload INTO event_kind,e FROM events WHERE
  (tenant_id,partner_id,event_id,actor_id,resource_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,NEW.actor_id,NEW.schedule_id);
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'active' OR NEW.revision<>1 OR NEW.authority_revision<>authority OR NEW.fence<>0
   OR NEW.lease_owner IS NOT NULL OR NEW.next_due IS DISTINCT FROM (d->>'first_due')::timestamptz
   OR event_kind<>'ActivityReportScheduleCreated' OR e IS DISTINCT FROM jsonb_build_object(
    'input',d,'input_hash',NEW.input_hash,'definition_hash',NEW.definition_hash,
    'authority_revision',NEW.authority_revision,'created_at_us',floor(extract(epoch from NEW.created_at)*1000000)::bigint,
    'next_due_us',floor(extract(epoch from NEW.next_due)*1000000)::bigint,
    'revision',NEW.revision,'state',NEW.state,'fence',NEW.fence) THEN
   RAISE EXCEPTION 'schedule creation requires exact active event and current authority' USING ERRCODE='23514';
  END IF;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.schedule_id,NEW.request_key,NEW.input_wire,NEW.input_hash,
      NEW.definition_id,NEW.definition_hash,NEW.created_at) IS DISTINCT FROM
     (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.schedule_id,OLD.request_key,OLD.input_wire,OLD.input_hash,
      OLD.definition_id,OLD.definition_hash,OLD.created_at)
   OR NEW.revision<>OLD.revision+1 OR NEW.fence<>OLD.fence+1
   OR NEW.next_due IS DISTINCT FROM OLD.next_due
   OR NEW.lease_owner IS NOT NULL OR NEW.lease_until IS NOT NULL OR NEW.claimed_due IS NOT NULL
   OR NEW.state=OLD.state
   OR (NEW.state='active' AND NEW.authority_revision<>authority)
   OR (NEW.state='paused' AND NEW.authority_revision<>OLD.authority_revision)
   OR (NEW.state='active' AND event_kind<>'ActivityReportScheduleResumed')
   OR (NEW.state='paused' AND event_kind<>'ActivityReportSchedulePaused')
   OR e IS DISTINCT FROM jsonb_build_object(
    'old_revision',OLD.revision,'revision',NEW.revision,'state',NEW.state,
    'next_due_us',floor(extract(epoch from NEW.next_due)*1000000)::bigint,
    'authority_revision',NEW.authority_revision,'fence',NEW.fence) THEN
   RAISE EXCEPTION 'schedule management requires exact event, revision and fence' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER report_schedule_guard BEFORE INSERT OR UPDATE OR DELETE ON activity_report_schedules
 FOR EACH ROW EXECUTE FUNCTION freightctl_report_schedule_guard();

CREATE FUNCTION freightctl_report_schedule_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM activity_report_schedules s WHERE
  (s.tenant_id,s.partner_id,s.actor_id,s.schedule_id,s.changed_event_id)=
  (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id,NEW.event_id)) THEN
  RAISE EXCEPTION 'report schedule event requires its current projection' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER report_schedule_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(NEW.kind IN ('ActivityReportScheduleCreated','ActivityReportSchedulePaused','ActivityReportScheduleResumed'))
 EXECUTE FUNCTION freightctl_report_schedule_complete();
REVOKE ALL ON FUNCTION freightctl_report_schedule_guard(),freightctl_report_schedule_complete() FROM PUBLIC;
