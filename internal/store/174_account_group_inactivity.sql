-- Account inactivity per group: a stricter unused-accounts rule for one
-- group of accounts (R009, GOAL section 9 groups and lifecycle policies).
--
-- ELI5: the partner's rule says "an account unused for N days stops". Some
-- accounts deserve a shorter leash, such as a group of contractors whose
-- access should lapse after 30 days while staff keep 90. An account
-- manager may give an active group its own rule. An account then stops at
-- the earliest date any of its rules gives: the partner's, or that of any
-- active group it belongs to. A group rule can only make things stricter,
-- never looser, and account managers are still never stopped. Turning a
-- group's rule off, retiring the group or taking the account out of it
-- lifts that group's rule at once; nothing is deleted.
--
-- Sign-in asks before it knows who is signing in, and group members are
-- private to managers and the members themselves, so sign-in learns only
-- the earliest stop date, through the isolated group reader.

CREATE TABLE account_group_inactivity_policies (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, group_id uuid NOT NULL,
 inactive_days integer CHECK(inactive_days BETWEEN 7 AND 3650),
 enabled_at timestamptz,
 revision bigint NOT NULL CHECK(revision>=1),
 changed_by uuid NOT NULL,
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,group_id),
 CHECK((inactive_days IS NULL)=(enabled_at IS NULL)),
 FOREIGN KEY(tenant_id,partner_id,group_id) REFERENCES account_groups(tenant_id,partner_id,group_id),
 FOREIGN KEY(tenant_id,partner_id,changed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX account_group_inactivity_event ON account_group_inactivity_policies(tenant_id,partner_id,changed_event_id);
ALTER TABLE account_group_inactivity_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_group_inactivity_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON account_group_inactivity_policies USING (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid);
-- Only account managers read or write group rules over the runtime.
CREATE POLICY account_group_inactivity_read ON account_group_inactivity_policies AS RESTRICTIVE FOR SELECT TO freightctl_runtime USING (freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY account_group_inactivity_insert ON account_group_inactivity_policies AS RESTRICTIVE FOR INSERT TO freightctl_runtime WITH CHECK (freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY account_group_inactivity_update ON account_group_inactivity_policies AS RESTRICTIVE FOR UPDATE TO freightctl_runtime
 USING (freightctl_account_manager(tenant_id,partner_id)) WITH CHECK (freightctl_account_manager(tenant_id,partner_id));
REVOKE ALL ON account_group_inactivity_policies FROM PUBLIC;
GRANT SELECT,INSERT ON account_group_inactivity_policies TO freightctl_runtime;
GRANT UPDATE(inactive_days,enabled_at,revision,changed_by,changed_event_id) ON account_group_inactivity_policies TO freightctl_runtime;

-- Each change is an account manager's, with its exact event; a rule starts
-- at revision 1 and advances one at a time; only an active group is given
-- a rule; a rule that stays on keeps when it was turned on, and one turned
-- on counts from now, so no member stops the moment it is saved.
CREATE FUNCTION freightctl_account_group_inactivity_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.group_id,'AccountGroupInactivityChanged');
 IF e IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.changed_by IS DISTINCT FROM me
  OR ARRAY(SELECT jsonb_object_keys(e) ORDER BY 1)<>ARRAY['group_id','inactive_days','revision']::text[]
  OR e->>'group_id' IS DISTINCT FROM NEW.group_id::text
  OR e->>'inactive_days' IS DISTINCT FROM NEW.inactive_days::text OR e->>'revision' IS DISTINCT FROM NEW.revision::text THEN
  RAISE EXCEPTION 'a group inactivity rule change requires an account manager and exact event proof' USING ERRCODE='42501';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 THEN RAISE EXCEPTION 'a group inactivity rule starts at revision 1' USING ERRCODE='23514';END IF;
 ELSIF (NEW.tenant_id,NEW.partner_id,NEW.group_id)<>(OLD.tenant_id,OLD.partner_id,OLD.group_id) OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'a group inactivity rule advances one revision at a time' USING ERRCODE='23514';
 END IF;
 IF NEW.inactive_days IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.account_groups g
   WHERE (g.tenant_id,g.partner_id,g.group_id)=(NEW.tenant_id,NEW.partner_id,NEW.group_id) AND g.state='active') THEN
  RAISE EXCEPTION 'only an active group carries an inactivity rule' USING ERRCODE='23514';
 END IF;
 IF NEW.inactive_days IS NULL THEN
  NULL;
 ELSIF TG_OP='UPDATE' AND OLD.inactive_days IS NOT NULL THEN
  IF NEW.enabled_at IS DISTINCT FROM OLD.enabled_at THEN
   RAISE EXCEPTION 'a group rule that stays on keeps the time it was turned on' USING ERRCODE='23514';
  END IF;
 ELSIF NEW.enabled_at<now() OR NEW.enabled_at>clock_timestamp() THEN
  RAISE EXCEPTION 'a group rule turned on counts from the current time' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_group_inactivity_guard BEFORE INSERT OR UPDATE ON account_group_inactivity_policies FOR EACH ROW EXECUTE FUNCTION freightctl_account_group_inactivity_guard();
CREATE FUNCTION freightctl_account_group_inactivity_kept() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'a group inactivity rule is turned off, never deleted' USING ERRCODE='23514';END $$;
CREATE TRIGGER account_group_inactivity_kept BEFORE DELETE ON account_group_inactivity_policies FOR EACH ROW EXECUTE FUNCTION freightctl_account_group_inactivity_kept();

-- The earliest stop date the account's active groups give, for a last use
-- at used. It runs as the isolated group reader, which sees only the
-- caller's tenant and partner, so sign-in can ask without reading who
-- belongs to which group.
CREATE FUNCTION freightctl_account_group_stops_at(t uuid,p uuid,a uuid,used timestamptz) RETURNS timestamptz LANGUAGE sql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
 SELECT min(GREATEST(r.enabled_at,used)+make_interval(days=>r.inactive_days))
  FROM public.account_group_inactivity_policies r
  JOIN public.account_groups g ON (g.tenant_id,g.partner_id,g.group_id)=(r.tenant_id,r.partner_id,r.group_id)
  WHERE t IS NOT DISTINCT FROM nullif(current_setting('freightctl.tenant_id',true),'')::uuid
   AND p IS NOT DISTINCT FROM nullif(current_setting('freightctl.partner_id',true),'')::uuid
   AND (r.tenant_id,r.partner_id)=(t,p) AND r.inactive_days IS NOT NULL AND g.state='active' AND g.members @> ARRAY[a]
$$;
GRANT SELECT(tenant_id,partner_id,group_id,inactive_days,enabled_at) ON account_group_inactivity_policies TO freightctl_group_reader;
GRANT CREATE ON SCHEMA public TO freightctl_group_reader;
ALTER FUNCTION freightctl_account_group_stops_at(uuid,uuid,uuid,timestamptz) OWNER TO freightctl_group_reader;
REVOKE CREATE ON SCHEMA public FROM freightctl_group_reader;
REVOKE ALL ON FUNCTION freightctl_account_group_stops_at(uuid,uuid,uuid,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_account_group_stops_at(uuid,uuid,uuid,timestamptz) TO freightctl_runtime;

-- When an account stops: the earliest date the partner's rule or any of its
-- active groups' rules gives, counted from its last use or the rule's
-- start, whichever is later. NULL for an account manager, or when no rule
-- is on. Sign-in, stop notices, Attention and the account list all read
-- this one answer.
CREATE FUNCTION freightctl_account_stops_at(t uuid,p uuid,a uuid) RETURNS timestamptz LANGUAGE sql STABLE AS $$
 SELECT LEAST(
   (SELECT GREATEST(x.enabled_at,y.last_used_at)+make_interval(days=>x.inactive_days) FROM public.account_inactivity_policies x
     WHERE (x.tenant_id,x.partner_id)=(t,p) AND x.inactive_days IS NOT NULL),
   public.freightctl_account_group_stops_at(t,p,a,y.last_used_at))
  FROM public.credentials c
  LEFT JOIN public.account_activity y ON (y.tenant_id,y.partner_id,y.actor_id)=(c.tenant_id,c.partner_id,c.actor_id)
  WHERE (c.tenant_id,c.partner_id,c.actor_id)=(t,p,a)
   AND NOT (c.namespace_root='/' AND c.permissions @> ARRAY['admin','accounts_manage']::text[])
$$;
REVOKE ALL ON FUNCTION freightctl_account_stops_at(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_account_stops_at(uuid,uuid,uuid) TO freightctl_runtime;

-- Whether an account may still be used: not past its stop date.
CREATE OR REPLACE FUNCTION freightctl_account_in_use(t uuid,p uuid,a uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT coalesce(public.freightctl_account_stops_at(t,p,a)>clock_timestamp(),true)
$$;

-- Stop notices queue for the date any of the account's rules gives.
CREATE OR REPLACE FUNCTION freightctl_account_stop_notice_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid; e public.events; s public.account_notice_settings;
 stops timestamptz; current_sha text; transition boolean;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'stop notices are never deleted' USING ERRCODE='23514'; END IF;
 IF actor IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) THEN
  RAISE EXCEPTION 'only an account manager''s worker queues and works stop notices' USING ERRCODE='42501'; END IF;
 IF TG_OP='INSERT' THEN
  -- Queue: notices are on, the account has this address now, and the rule
  -- stops it at exactly this time (by any of its rules), inside the warning
  -- window.
  SELECT * INTO s FROM public.account_notice_settings WHERE (tenant_id,partner_id)=(NEW.tenant_id,NEW.partner_id);
  SELECT encode(sha256(convert_to(a.address,'UTF8')),'hex') INTO current_sha FROM public.account_notice_addresses a
   WHERE (a.tenant_id,a.partner_id,a.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND a.address IS NOT NULL;
  SELECT public.freightctl_account_stops_at(c.tenant_id,c.partner_id,c.actor_id) INTO stops
   FROM public.credentials c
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
