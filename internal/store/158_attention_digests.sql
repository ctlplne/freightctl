-- Attention digests: a person may have their own Attention list mailed to
-- them on a cadence, as counts only.
--
-- ELI5: the Attention tab is a to-do list you must open to read. A digest
-- is a note through your letterbox: every few hours, if anything on your
-- list needs you, freightctl mails you how many things are in each part of
-- it and when the soonest is due, through the operator's mail relay. It
-- never mails names, labels, paths or file contents (some of those words
-- come from strangers, such as a sign-up request's name), so you open
-- freightctl to see and act on them. Each due window is one run: claimed
-- under a lease and fence like a file notification, finished with its
-- event in one transaction, never sent twice, and never backfilled for
-- windows nobody ran.

CREATE TABLE attention_digests (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, digest_id uuid NOT NULL,
 owner_actor_id uuid NOT NULL,
 mail jsonb NOT NULL CHECK(jsonb_typeof(mail)='object' AND octet_length(mail::text)<=4096
  AND mail ?& ARRAY['address','server_name','ca_reference','ca_sha256','starttls','user','password_reference','password_sha256','from','to']
  AND mail - ARRAY['address','server_name','ca_reference','ca_sha256','starttls','user','password_reference','password_sha256','from','to']='{}'::jsonb
  AND mail->>'ca_sha256' ~ '^[0-9a-f]{64}$'),
 mail_sha256 text NOT NULL CHECK(mail_sha256 ~ '^[0-9a-f]{64}$'),
 horizon_seconds integer NOT NULL CHECK(horizon_seconds BETWEEN 3600 AND 7776000),
 every_seconds integer NOT NULL CHECK(every_seconds BETWEEN 3600 AND 604800),
 next_due_at timestamptz NOT NULL,
 state text NOT NULL CHECK(state IN ('active','revoked')),
 created_event_id uuid NOT NULL, revoked_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,digest_id),
 FOREIGN KEY(tenant_id,partner_id,owner_actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,created_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,revoked_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='revoked')=(revoked_event_id IS NOT NULL))
);
CREATE INDEX attention_digests_due ON attention_digests(tenant_id,partner_id,owner_actor_id,next_due_at) WHERE state='active';

CREATE TABLE attention_digest_runs (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, run_id uuid NOT NULL,
 digest_id uuid NOT NULL, window_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 state text NOT NULL CHECK(state IN ('queued','sent','nothing_to_report','failed','superseded')),
 attempts smallint NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 8),
 next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 lease_until timestamptz, fence bigint NOT NULL DEFAULT 0 CHECK(fence>=0),
 last_status integer CHECK(last_status IS NULL OR last_status BETWEEN 100 AND 599),
 last_error text CHECK(last_error IS NULL OR (octet_length(last_error)<=256 AND last_error !~ '[[:cntrl:]]')),
 items integer CHECK(items IS NULL OR items BETWEEN 0 AND 10000),
 created_event_id uuid NOT NULL, outcome_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,run_id),
 UNIQUE(tenant_id,partner_id,digest_id,window_at),
 FOREIGN KEY(tenant_id,partner_id,digest_id) REFERENCES attention_digests(tenant_id,partner_id,digest_id),
 FOREIGN KEY(tenant_id,partner_id,created_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,outcome_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK(state IN ('queued') OR outcome_event_id IS NOT NULL)
);
CREATE INDEX attention_digest_runs_due ON attention_digest_runs(tenant_id,partner_id,digest_id,next_attempt_at) WHERE state='queued';

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['attention_digests','attention_digest_runs'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
GRANT SELECT,INSERT ON attention_digests TO freightctl_runtime;
GRANT UPDATE(next_due_at,state,revoked_event_id) ON attention_digests TO freightctl_runtime;
GRANT SELECT,INSERT ON attention_digest_runs TO freightctl_runtime;
GRANT UPDATE(state,attempts,next_attempt_at,lease_until,fence,last_status,last_error,items,outcome_event_id) ON attention_digest_runs TO freightctl_runtime;

CREATE FUNCTION freightctl_attention_digest_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid; c public.credentials; e public.events;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'attention digests are revoked, never deleted' USING ERRCODE='23514'; END IF;
 SELECT * INTO c FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,actor);
 IF c.actor_id IS NULL OR c.revoked_at IS NOT NULL OR (c.expires_at IS NOT NULL AND c.expires_at<=clock_timestamp()) THEN
  RAISE EXCEPTION 'an attention digest needs a current account' USING ERRCODE='42501'; END IF;
 IF TG_OP='INSERT' THEN
  SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.created_event_id,actor,'AttentionDigestCreated');
  IF NEW.owner_actor_id<>actor OR NEW.state<>'active' OR NEW.revoked_event_id IS NOT NULL
   OR NOT ('admin'=ANY(c.permissions) OR 'connections_manage'=ANY(c.permissions))
   OR NEW.next_due_at<now() OR NEW.next_due_at>clock_timestamp()
   OR e.event_id IS NULL OR e.resource_id<>NEW.digest_id
   OR e.payload<>jsonb_build_object('digest_id',NEW.digest_id::text,'horizon_seconds',NEW.horizon_seconds,'every_seconds',NEW.every_seconds,'mail_sha256',NEW.mail_sha256)
  THEN RAISE EXCEPTION 'an attention digest needs its owner, an outbound-connection manager, a first window now and its exact event' USING ERRCODE='23514'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':attention-digests',0));
  IF (SELECT count(*) FROM public.attention_digests d WHERE (d.tenant_id,d.partner_id,d.owner_actor_id,d.state)=(NEW.tenant_id,NEW.partner_id,actor,'active'))>=4 THEN
   RAISE EXCEPTION 'at most four active attention digests per account' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.digest_id,NEW.owner_actor_id,NEW.mail,NEW.mail_sha256,NEW.horizon_seconds,NEW.every_seconds,NEW.created_event_id)
    IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.digest_id,OLD.owner_actor_id,OLD.mail,OLD.mail_sha256,OLD.horizon_seconds,OLD.every_seconds,OLD.created_event_id)
  OR OLD.state<>'active' THEN
  RAISE EXCEPTION 'an attention digest keeps its definition; only an active one advances or is revoked' USING ERRCODE='23514'; END IF;
 IF NEW.state='revoked' THEN
  SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.revoked_event_id,actor,'AttentionDigestRevoked');
  IF NEW.next_due_at<>OLD.next_due_at OR NOT (actor=OLD.owner_actor_id OR 'admin'=ANY(c.permissions))
   OR e.event_id IS NULL OR e.resource_id<>NEW.digest_id OR e.payload<>jsonb_build_object('digest_id',NEW.digest_id::text)
  THEN RAISE EXCEPTION 'an attention digest is revoked once, by its owner or an administrator, with its exact event' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 -- Advancing: only the owner, past the window it just queued, to the first
 -- window after now on the digest's own cadence: a whole number of periods
 -- later, after this transaction began, with the window before it not in
 -- the future (missed windows are not backfilled).
 IF actor<>OLD.owner_actor_id OR NEW.revoked_event_id IS NOT NULL
  OR NOT EXISTS(SELECT 1 FROM public.attention_digest_runs r WHERE (r.tenant_id,r.partner_id,r.digest_id,r.window_at)=(OLD.tenant_id,OLD.partner_id,OLD.digest_id,OLD.next_due_at))
  OR OLD.next_due_at>clock_timestamp() OR NEW.next_due_at<=now()
  OR NEW.next_due_at-make_interval(secs=>OLD.every_seconds)>clock_timestamp()
  OR mod(extract(epoch FROM NEW.next_due_at)-extract(epoch FROM OLD.next_due_at),OLD.every_seconds::numeric)<>0 THEN
  RAISE EXCEPTION 'a digest advances only past its queued window to its next window after now' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER attention_digest_guard BEFORE INSERT OR UPDATE OR DELETE ON attention_digests
 FOR EACH ROW EXECUTE FUNCTION freightctl_attention_digest_guard();

CREATE FUNCTION freightctl_attention_digest_run_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid; d public.attention_digests; e public.events; transition boolean;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'attention digest runs are never deleted' USING ERRCODE='23514'; END IF;
 SELECT * INTO d FROM public.attention_digests WHERE (tenant_id,partner_id,digest_id)=(NEW.tenant_id,NEW.partner_id,NEW.digest_id);
 IF d.digest_id IS NULL OR d.owner_actor_id IS DISTINCT FROM actor THEN
  RAISE EXCEPTION 'only the digest owner''s worker queues and works its runs' USING ERRCODE='42501'; END IF;
 IF TG_OP='INSERT' THEN
  -- Queue: the digest's current window, due now, with its exact event.
  SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.created_event_id,actor,'AttentionDigestDue');
  IF d.state<>'active' OR NEW.window_at<>d.next_due_at OR NEW.window_at>clock_timestamp() OR NEW.state<>'queued' OR NEW.attempts<>0 OR NEW.fence<>0
   OR NEW.lease_until IS NOT NULL OR NEW.outcome_event_id IS NOT NULL OR NEW.last_status IS NOT NULL OR NEW.last_error IS NOT NULL OR NEW.items IS NOT NULL
   OR e.event_id IS NULL OR e.resource_id<>NEW.run_id
   OR e.payload<>jsonb_build_object('run_id',NEW.run_id::text,'digest_id',NEW.digest_id::text,'window_at',to_char(NEW.window_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
  THEN RAISE EXCEPTION 'a digest run is the active digest''s current window, queued with its exact event' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.run_id,NEW.digest_id,NEW.window_at,NEW.created_at,NEW.created_event_id)
    IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.run_id,OLD.digest_id,OLD.window_at,OLD.created_at,OLD.created_event_id)
  OR OLD.state<>'queued' THEN
  RAISE EXCEPTION 'only a queued digest run changes, and keeps its identity' USING ERRCODE='23514'; END IF;
 -- Claim: take the lease and raise the fence, nothing else.
 IF NEW.fence=OLD.fence+1 THEN
  IF NEW.state<>'queued' OR (NEW.attempts,NEW.next_attempt_at,NEW.last_status,NEW.last_error,NEW.items,NEW.outcome_event_id) IS DISTINCT FROM (OLD.attempts,OLD.next_attempt_at,OLD.last_status,OLD.last_error,OLD.items,OLD.outcome_event_id)
   OR OLD.next_attempt_at>clock_timestamp() OR (OLD.lease_until IS NOT NULL AND OLD.lease_until>clock_timestamp())
   OR NEW.lease_until IS NULL OR NEW.lease_until<=clock_timestamp() OR NEW.lease_until>clock_timestamp()+interval '5 minutes'
  THEN RAISE EXCEPTION 'a digest claim takes only a free, due run for at most five minutes' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 -- Outcome: under the current lease and fence, with its exact event.
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.outcome_event_id,actor);
 transition:=CASE NEW.state
   WHEN 'queued' THEN e.kind='AttentionDigestAttemptFailed' AND NEW.attempts=OLD.attempts+1 AND NEW.attempts<8 AND NEW.next_attempt_at>clock_timestamp() AND NEW.items IS NULL
   WHEN 'sent' THEN e.kind='AttentionDigestSent' AND NEW.attempts=OLD.attempts+1 AND NEW.last_status BETWEEN 200 AND 299 AND NEW.items>=1
   WHEN 'nothing_to_report' THEN e.kind='AttentionDigestNothingToReport' AND NEW.attempts=OLD.attempts AND NEW.items=0 AND NEW.last_status IS NULL
   WHEN 'failed' THEN e.kind='AttentionDigestFailed' AND NEW.attempts=OLD.attempts+1 AND NEW.items IS NULL
   WHEN 'superseded' THEN e.kind='AttentionDigestSuperseded' AND NEW.attempts=OLD.attempts AND NEW.items IS NULL AND NEW.last_status IS NULL
   ELSE false END;
 IF NEW.fence<>OLD.fence OR OLD.lease_until IS NULL OR OLD.lease_until<=clock_timestamp() OR NEW.lease_until IS NOT NULL
  OR e.event_id IS NULL OR e.resource_id<>NEW.run_id OR NEW.outcome_event_id IS NOT DISTINCT FROM OLD.outcome_event_id
  OR e.payload<>jsonb_build_object('run_id',NEW.run_id::text,'state',NEW.state,'attempts',NEW.attempts,'status',NEW.last_status,'error',NEW.last_error,'items',NEW.items)
  OR transition IS NOT TRUE
 THEN RAISE EXCEPTION 'a digest run outcome needs the current lease and fence and its exact event' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER attention_digest_run_guard BEFORE INSERT OR UPDATE OR DELETE ON attention_digest_runs
 FOR EACH ROW EXECUTE FUNCTION freightctl_attention_digest_run_guard();
REVOKE ALL ON FUNCTION freightctl_attention_digest_guard(),freightctl_attention_digest_run_guard() FROM PUBLIC;
