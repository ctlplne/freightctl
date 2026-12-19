-- Stop notices (R009): the person behind an account is told by mail before
-- the unused-accounts rule stops it.
--
-- ELI5: like a library sending "your card lapses on Friday unless you
-- visit". A partner's account managers turn notices on with how many days
-- ahead to warn and the operator's mail relay (named by file reference and
-- SHA-256 pin, as digests name it; the worker opens the files only when it
-- sends). A manager's worker then queues one notice per account and stop
-- date, for accounts with a notice address (migration 167) that will stop
-- inside that window, mails it once through the relay, and records what
-- happened. An account used since, or whose address changed, is not mailed:
-- its notice is superseded. Each step is written with its exact event, and
-- the database recomputes the stop date itself before it queues anything.

CREATE TABLE account_notice_settings (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL,
 lead_days smallint CHECK(lead_days IS NULL OR lead_days BETWEEN 1 AND 30),
 mail jsonb CHECK(mail IS NULL OR (jsonb_typeof(mail)='object' AND octet_length(mail::text)<=4096)),
 mail_sha256 text CHECK(mail_sha256 IS NULL OR mail_sha256 ~ '^[0-9a-f]{64}$'),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_by uuid NOT NULL, changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id),
 FOREIGN KEY(tenant_id,partner_id,changed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((lead_days IS NULL)=(mail IS NULL) AND (mail IS NULL)=(mail_sha256 IS NULL))
);

CREATE TABLE account_stop_notices (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, notice_id uuid NOT NULL,
 actor_id uuid NOT NULL, stops_at timestamptz NOT NULL,
 address_sha256 text NOT NULL CHECK(address_sha256 ~ '^[0-9a-f]{64}$'),
 queued_by uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 state text NOT NULL CHECK(state IN ('queued','sent','failed','superseded')),
 attempts smallint NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 8),
 next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 lease_until timestamptz, fence bigint NOT NULL DEFAULT 0 CHECK(fence>=0),
 last_status integer CHECK(last_status IS NULL OR last_status BETWEEN 100 AND 599),
 last_error text CHECK(last_error IS NULL OR (octet_length(last_error)<=256 AND last_error !~ '[[:cntrl:]]')),
 created_event_id uuid NOT NULL, outcome_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,notice_id),
 UNIQUE(tenant_id,partner_id,actor_id,stops_at),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,queued_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,created_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,outcome_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK(state='queued' OR outcome_event_id IS NOT NULL)
);
CREATE INDEX account_stop_notices_due ON account_stop_notices(tenant_id,partner_id,next_attempt_at) WHERE state='queued';

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['account_notice_settings','account_stop_notices'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  -- Notices name accounts and stop dates: only account managers see them.
  EXECUTE format('CREATE POLICY manager_only ON %I AS RESTRICTIVE FOR ALL TO freightctl_runtime USING (freightctl_account_manager(tenant_id,partner_id)) WITH CHECK (freightctl_account_manager(tenant_id,partner_id))', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
GRANT SELECT,INSERT ON account_notice_settings TO freightctl_runtime;
GRANT UPDATE(lead_days,mail,mail_sha256,revision,changed_by,changed_event_id) ON account_notice_settings TO freightctl_runtime;
GRANT SELECT,INSERT ON account_stop_notices TO freightctl_runtime;
GRANT UPDATE(state,attempts,next_attempt_at,lease_until,fence,last_status,last_error,outcome_event_id) ON account_stop_notices TO freightctl_runtime;

CREATE FUNCTION freightctl_account_notice_settings_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;me uuid;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'notice settings are turned off, never deleted' USING ERRCODE='23514'; END IF;
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.partner_id,'AccountNoticeSettingsChanged');
 IF e IS NULL OR NEW.changed_by IS DISTINCT FROM me OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id)
  OR e<>jsonb_build_object('lead_days',NEW.lead_days,'mail_sha256',NEW.mail_sha256,'revision',NEW.revision)
  OR (TG_OP='INSERT' AND NEW.revision<>1) OR (TG_OP='UPDATE' AND NEW.revision<>OLD.revision+1) THEN
  RAISE EXCEPTION 'notice settings change needs an account manager and its exact event' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_notice_settings_guard BEFORE INSERT OR UPDATE OR DELETE ON account_notice_settings
 FOR EACH ROW EXECUTE FUNCTION freightctl_account_notice_settings_guard();

CREATE FUNCTION freightctl_account_stop_notice_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid; e public.events; s public.account_notice_settings;
 stops timestamptz; current_sha text; transition boolean;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'stop notices are never deleted' USING ERRCODE='23514'; END IF;
 IF actor IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) THEN
  RAISE EXCEPTION 'only an account manager''s worker queues and works stop notices' USING ERRCODE='42501'; END IF;
 IF TG_OP='INSERT' THEN
  -- Queue: notices are on, the account has this address now, and the rule
  -- stops it at exactly this time, inside the warning window.
  SELECT * INTO s FROM public.account_notice_settings WHERE (tenant_id,partner_id)=(NEW.tenant_id,NEW.partner_id);
  SELECT encode(sha256(convert_to(a.address,'UTF8')),'hex') INTO current_sha FROM public.account_notice_addresses a
   WHERE (a.tenant_id,a.partner_id,a.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND a.address IS NOT NULL;
  SELECT GREATEST(x.enabled_at,y.last_used_at)+make_interval(days=>x.inactive_days) INTO stops
   FROM public.credentials c
   JOIN public.account_inactivity_policies x ON (x.tenant_id,x.partner_id)=(c.tenant_id,c.partner_id) AND x.inactive_days IS NOT NULL
   LEFT JOIN public.account_activity y ON (y.tenant_id,y.partner_id,y.actor_id)=(c.tenant_id,c.partner_id,c.actor_id)
   WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
    AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
    AND NOT (c.namespace_root='/' AND c.permissions @> ARRAY['admin','accounts_manage']::text[]);
  SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.created_event_id,actor,'AccountStopNoticeDue');
  IF s.lead_days IS NULL OR current_sha IS DISTINCT FROM NEW.address_sha256 OR stops IS DISTINCT FROM NEW.stops_at
   OR NEW.stops_at<=clock_timestamp() OR NEW.stops_at>clock_timestamp()+make_interval(days=>s.lead_days)
   OR NEW.queued_by<>actor OR NEW.state<>'queued' OR NEW.attempts<>0 OR NEW.fence<>0 OR NEW.lease_until IS NOT NULL
   OR NEW.outcome_event_id IS NOT NULL OR NEW.last_status IS NOT NULL OR NEW.last_error IS NOT NULL
   OR e.event_id IS NULL OR e.resource_id<>NEW.notice_id
   OR e.payload<>jsonb_build_object('notice_id',NEW.notice_id::text,'account_id',NEW.actor_id::text,
     'stops_at',to_char(NEW.stops_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'address_sha256',NEW.address_sha256)
  THEN RAISE EXCEPTION 'a stop notice is queued only inside the warning window, for the account''s current address and stop date, with its exact event' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.notice_id,NEW.actor_id,NEW.stops_at,NEW.address_sha256,NEW.queued_by,NEW.created_at,NEW.created_event_id)
    IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.notice_id,OLD.actor_id,OLD.stops_at,OLD.address_sha256,OLD.queued_by,OLD.created_at,OLD.created_event_id)
  OR OLD.state<>'queued' THEN
  RAISE EXCEPTION 'only a queued stop notice changes, and keeps its identity' USING ERRCODE='23514'; END IF;
 -- Claim: take the lease and raise the fence, nothing else.
 IF NEW.fence=OLD.fence+1 THEN
  IF NEW.state<>'queued' OR (NEW.attempts,NEW.next_attempt_at,NEW.last_status,NEW.last_error,NEW.outcome_event_id) IS DISTINCT FROM (OLD.attempts,OLD.next_attempt_at,OLD.last_status,OLD.last_error,OLD.outcome_event_id)
   OR OLD.next_attempt_at>clock_timestamp() OR (OLD.lease_until IS NOT NULL AND OLD.lease_until>clock_timestamp())
   OR NEW.lease_until IS NULL OR NEW.lease_until<=clock_timestamp() OR NEW.lease_until>clock_timestamp()+interval '5 minutes'
  THEN RAISE EXCEPTION 'a stop notice claim takes only a free, due notice for at most five minutes' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 -- Outcome: under the current lease and fence, with its exact event.
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.outcome_event_id,actor);
 transition:=CASE NEW.state
   WHEN 'queued' THEN e.kind='AccountStopNoticeAttemptFailed' AND NEW.attempts=OLD.attempts+1 AND NEW.attempts<8 AND NEW.next_attempt_at>clock_timestamp()
   WHEN 'sent' THEN e.kind='AccountStopNoticeSent' AND NEW.attempts=OLD.attempts+1 AND NEW.last_status BETWEEN 200 AND 299
   WHEN 'failed' THEN e.kind='AccountStopNoticeFailed' AND NEW.attempts=OLD.attempts+1
   WHEN 'superseded' THEN e.kind='AccountStopNoticeSuperseded' AND NEW.attempts=OLD.attempts AND NEW.last_status IS NULL
   ELSE false END;
 IF NEW.fence<>OLD.fence OR OLD.lease_until IS NULL OR OLD.lease_until<=clock_timestamp() OR NEW.lease_until IS NOT NULL
  OR e.event_id IS NULL OR e.resource_id<>NEW.notice_id OR NEW.outcome_event_id IS NOT DISTINCT FROM OLD.outcome_event_id
  OR e.payload<>jsonb_build_object('notice_id',NEW.notice_id::text,'state',NEW.state,'attempts',NEW.attempts,'status',NEW.last_status,'error',NEW.last_error)
  OR transition IS NOT TRUE
 THEN RAISE EXCEPTION 'a stop notice outcome needs the current lease and fence and its exact event' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_stop_notice_guard BEFORE INSERT OR UPDATE OR DELETE ON account_stop_notices
 FOR EACH ROW EXECUTE FUNCTION freightctl_account_stop_notice_guard();
