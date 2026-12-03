-- Signed report bytes are retained under actor RLS. A result and the schedule
-- advance are one transaction; the event cannot outlive only one side.
CREATE TABLE activity_report_schedule_results (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 result_id uuid NOT NULL, schedule_id uuid NOT NULL, due timestamptz NOT NULL,
 claim_fence bigint NOT NULL CHECK(claim_fence>=1), lease_owner uuid NOT NULL,
 definition_hash text NOT NULL CHECK(definition_hash~'^[0-9a-f]{64}$'),
 snapshot_id uuid NOT NULL,
 envelope_wire text NOT NULL CHECK(octet_length(envelope_wire) BETWEEN 1 AND 25165824 AND jsonb_typeof(envelope_wire::jsonb)='object'),
 envelope_hash text NOT NULL CHECK(envelope_hash=encode(sha256(convert_to(envelope_wire,'UTF8')),'hex')),
 payload_hash text NOT NULL CHECK(payload_hash~'^[0-9a-f]{64}$'),
 key_fingerprint text NOT NULL CHECK(key_fingerprint~'^[0-9a-f]{64}$'),
 total_count bigint NOT NULL CHECK(total_count>=0 AND total_count<=100000),
 created_at timestamptz NOT NULL, event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,result_id),
 UNIQUE(tenant_id,partner_id,schedule_id,due),
 FOREIGN KEY(tenant_id,partner_id,schedule_id) REFERENCES activity_report_schedules(tenant_id,partner_id,schedule_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE INDEX activity_report_results_actor_due ON activity_report_schedule_results(tenant_id,partner_id,actor_id,schedule_id,due DESC);
ALTER TABLE activity_report_schedule_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE activity_report_schedule_results FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON activity_report_schedule_results
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
  AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
  AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON activity_report_schedule_results FROM PUBLIC;
GRANT SELECT,INSERT ON activity_report_schedule_results TO freightctl_runtime;

CREATE FUNCTION freightctl_report_result_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE s activity_report_schedules;e jsonb;wire jsonb;payload bytea;snapshot jsonb;authority bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'signed report result is immutable' USING ERRCODE='23514';END IF;
 PERFORM freightctl_authority_read_lock(NEW.tenant_id,NEW.partner_id);
 SELECT c.authority_revision INTO authority FROM credentials c WHERE
  (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
  AND c.namespace_root='/' AND 'audit_read'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp());
 IF authority IS NULL THEN RAISE EXCEPTION 'current root audit reader required' USING ERRCODE='42501';END IF;
 SELECT x.* INTO s FROM activity_report_schedules x WHERE
  (x.tenant_id,x.partner_id,x.actor_id,x.schedule_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.schedule_id)
  FOR UPDATE;
 IF s.schedule_id IS NULL OR s.state<>'active' OR s.authority_revision<>authority
  OR s.next_due IS DISTINCT FROM NEW.due OR s.claimed_due IS DISTINCT FROM NEW.due
  OR s.fence<>NEW.claim_fence OR s.lease_owner IS DISTINCT FROM NEW.lease_owner
  OR s.lease_until<=clock_timestamp() OR s.definition_hash IS DISTINCT FROM NEW.definition_hash THEN
  RAISE EXCEPTION 'signed result requires current exact due claim' USING ERRCODE='23514';
 END IF;
 wire:=NEW.envelope_wire::jsonb;
 IF wire-ARRAY['format','payload_base64','signature_base64','public_key_pem','key_sha256_der'] IS DISTINCT FROM '{}'::jsonb
  OR wire->>'format'<>'freightctl-activity-report-snapshot-v1'
  OR wire->>'key_sha256_der' IS DISTINCT FROM NEW.key_fingerprint
  OR octet_length(decode(wire->>'signature_base64','base64'))<>64 THEN
  RAISE EXCEPTION 'invalid signed report envelope fields' USING ERRCODE='23514';
 END IF;
 payload:=decode(wire->>'payload_base64','base64');
 IF octet_length(payload) NOT BETWEEN 1 AND 16777216
  OR encode(sha256(payload),'hex') IS DISTINCT FROM NEW.payload_hash THEN
  RAISE EXCEPTION 'signed report payload hash or bound differs' USING ERRCODE='23514';
 END IF;
 snapshot:=convert_from(payload,'UTF8')::jsonb;
 IF snapshot->>'format'<>'freightctl-activity-report-snapshot-v1'
  OR snapshot->>'id' IS DISTINCT FROM NEW.snapshot_id::text
  OR snapshot#>>'{report,tenant_id}' IS DISTINCT FROM NEW.tenant_id::text
  OR snapshot#>>'{report,partner_id}' IS DISTINCT FROM NEW.partner_id::text
  OR snapshot#>>'{report,reader_actor_id}' IS DISTINCT FROM NEW.actor_id::text
  OR (snapshot#>>'{report,until}')::timestamptz IS DISTINCT FROM NEW.due
  OR (snapshot#>>'{report,total}')::bigint IS DISTINCT FROM NEW.total_count THEN
  RAISE EXCEPTION 'signed report snapshot does not bind due or scope' USING ERRCODE='23514';
 END IF;
 SELECT x.payload INTO e FROM events x WHERE
  (x.tenant_id,x.partner_id,x.event_id,x.actor_id,x.resource_id,x.kind)=
  (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.schedule_id,'ActivityReportScheduleCompleted');
 IF e IS DISTINCT FROM jsonb_build_object(
  'result_id',NEW.result_id::text,'snapshot_id',NEW.snapshot_id::text,
  'due_us',floor(extract(epoch from NEW.due)*1000000)::bigint,
  'claim_fence',NEW.claim_fence,'lease_owner',NEW.lease_owner::text,
  'definition_hash',NEW.definition_hash,'envelope_hash',NEW.envelope_hash,
  'payload_hash',NEW.payload_hash,'key_sha256_der',NEW.key_fingerprint,
  'total',NEW.total_count,
  'next_due_us',floor(extract(epoch from (NEW.due+(s.input_wire::jsonb->>'every_seconds')::bigint*interval '1 second'))*1000000)::bigint) THEN
  RAISE EXCEPTION 'signed report result requires exact completion event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER report_result_guard BEFORE INSERT OR UPDATE OR DELETE ON activity_report_schedule_results
 FOR EACH ROW EXECUTE FUNCTION freightctl_report_result_guard();
REVOKE ALL ON FUNCTION freightctl_report_result_guard() FROM PUBLIC;

CREATE OR REPLACE FUNCTION freightctl_report_schedule_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
   OR NEW.revision<>OLD.revision+1 OR NEW.fence<>OLD.fence+1 THEN
   RAISE EXCEPTION 'report schedule immutable binding, revision or fence changed' USING ERRCODE='23514';
  END IF;
  IF NEW.state<>OLD.state THEN
   IF NEW.next_due IS DISTINCT FROM OLD.next_due
    OR NEW.lease_owner IS NOT NULL OR NEW.lease_until IS NOT NULL OR NEW.claimed_due IS NOT NULL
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
  ELSIF event_kind='ActivityReportScheduleClaimed' THEN
   IF NEW.state<>'active' OR OLD.authority_revision<>authority OR NEW.authority_revision<>authority
    OR NEW.next_due IS DISTINCT FROM OLD.next_due OR NEW.claimed_due IS DISTINCT FROM OLD.next_due
    OR NEW.lease_owner IS NULL OR NEW.lease_until IS NULL
    OR NEW.lease_until<=clock_timestamp() OR NEW.lease_until>clock_timestamp()+interval '121 seconds'
    OR (OLD.lease_owner IS NOT NULL AND OLD.lease_until>clock_timestamp())
    OR NEW.next_due>clock_timestamp()
    OR NEW.next_due+(d->>'late_grace_seconds')::bigint*interval '1 second'<clock_timestamp()
    OR e IS DISTINCT FROM jsonb_build_object(
     'old_revision',OLD.revision,'revision',NEW.revision,
     'due_us',floor(extract(epoch from NEW.next_due)*1000000)::bigint,
     'lease_owner',NEW.lease_owner::text,'lease_until_us',floor(extract(epoch from NEW.lease_until)*1000000)::bigint,
     'fence',NEW.fence,'authority_revision',NEW.authority_revision) THEN
    RAISE EXCEPTION 'due claim requires exact eligible window, bounded lease and event' USING ERRCODE='23514';
   END IF;
  ELSIF event_kind='ActivityReportScheduleWindowsMissed' THEN
   IF NEW.state<>'active' OR OLD.authority_revision<>authority OR NEW.authority_revision<>authority
    OR NEW.lease_owner IS NOT NULL OR NEW.lease_until IS NOT NULL OR NEW.claimed_due IS NOT NULL
    OR (OLD.lease_owner IS NOT NULL AND OLD.lease_until>clock_timestamp())
    OR coalesce(e->>'missed','') !~ '^[0-9]{1,12}$' OR (e->>'missed')::bigint<1
    OR NEW.next_due IS DISTINCT FROM OLD.next_due+(e->>'missed')::bigint*(d->>'every_seconds')::bigint*interval '1 second'
    OR OLD.next_due+(d->>'late_grace_seconds')::bigint*interval '1 second'>=clock_timestamp()
    OR NEW.next_due+(d->>'late_grace_seconds')::bigint*interval '1 second'<clock_timestamp()
    OR e IS DISTINCT FROM jsonb_build_object(
     'old_revision',OLD.revision,'revision',NEW.revision,
     'old_due_us',floor(extract(epoch from OLD.next_due)*1000000)::bigint,
     'next_due_us',floor(extract(epoch from NEW.next_due)*1000000)::bigint,
     'missed',(e->>'missed')::bigint,'fence',NEW.fence,'authority_revision',NEW.authority_revision) THEN
    RAISE EXCEPTION 'missed windows require exact expired count and event' USING ERRCODE='23514';
   END IF;
  ELSIF event_kind='ActivityReportScheduleCompleted' THEN
   IF NEW.state<>'active' OR OLD.state<>'active'
    OR OLD.authority_revision<>authority OR NEW.authority_revision<>authority
    OR OLD.lease_owner IS NULL OR OLD.claimed_due IS DISTINCT FROM OLD.next_due
    OR OLD.lease_until<=clock_timestamp()
    OR NEW.lease_owner IS NOT NULL OR NEW.lease_until IS NOT NULL OR NEW.claimed_due IS NOT NULL
    OR NEW.next_due IS DISTINCT FROM OLD.next_due+(d->>'every_seconds')::bigint*interval '1 second'
    OR NOT EXISTS(SELECT 1 FROM activity_report_schedule_results r WHERE
     (r.tenant_id,r.partner_id,r.actor_id,r.schedule_id,r.event_id,r.due,r.claim_fence,r.lease_owner,r.definition_hash)=
     (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.schedule_id,NEW.changed_event_id,
      OLD.next_due,OLD.fence,OLD.lease_owner,OLD.definition_hash)) THEN
    RAISE EXCEPTION 'completion requires current lease and one durable signed result' USING ERRCODE='23514';
   END IF;
  ELSE
   RAISE EXCEPTION 'report schedule transition requires recognized event' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER report_schedule_complete ON events;
CREATE CONSTRAINT TRIGGER report_schedule_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(NEW.kind IN ('ActivityReportScheduleCreated','ActivityReportSchedulePaused','ActivityReportScheduleResumed',
  'ActivityReportScheduleClaimed','ActivityReportScheduleWindowsMissed','ActivityReportScheduleCompleted'))
 EXECUTE FUNCTION freightctl_report_schedule_complete();
