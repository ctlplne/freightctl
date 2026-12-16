-- Migration 117 -> 118: file-published notifications.
--
-- ELI5: a subscription is a doorbell wired to one folder. When a complete
-- file appears there (uploaded, copied or renamed into place), PostgreSQL
-- writes a "ring the bell" card into an outbox in the same transaction that
-- put the file on the shelf, so a bell can never be forgotten and never
-- rings for a file that was not published. A separate worker carries each
-- card to the subscriber's HTTPS endpoint and writes down what happened.
-- The card says only that a file is available (path, id, size, SHA-256); it
-- never carries the bytes, and fetching them is a separate, separately
-- authorized step.

CREATE TABLE notification_subscriptions (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, subscription_id uuid NOT NULL,
 owner_actor_id uuid NOT NULL,
 folder text NOT NULL CHECK(folder ~ '^/' AND (folder='/' OR folder !~ '/$') AND octet_length(folder)<=768 AND folder !~ '[[:cntrl:]]'),
 recursive boolean NOT NULL,
 filename_regex text NOT NULL CHECK(octet_length(filename_regex) BETWEEN 1 AND 256),
 endpoint jsonb NOT NULL CHECK(jsonb_typeof(endpoint)='object' AND octet_length(endpoint::text)<=4096
  AND endpoint ?& ARRAY['address','ca_reference','ca_sha256','path','secret_reference','secret_sha256','server_name']
  AND endpoint - ARRAY['address','ca_reference','ca_sha256','path','secret_reference','secret_sha256','server_name']='{}'::jsonb
  AND endpoint->>'ca_sha256' ~ '^[0-9a-f]{64}$' AND endpoint->>'secret_sha256' ~ '^[0-9a-f]{64}$' AND octet_length(endpoint->>'path')<=512 AND endpoint->>'path' ~ '^/[!-~]*$'),
 endpoint_sha256 text NOT NULL CHECK(endpoint_sha256 ~ '^[0-9a-f]{64}$'),
 state text NOT NULL CHECK(state IN ('active','revoked')),
 created_event_id uuid NOT NULL, revoked_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,subscription_id),
 FOREIGN KEY(tenant_id,partner_id,owner_actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,created_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,revoked_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='revoked')=(revoked_event_id IS NOT NULL))
);
CREATE INDEX notification_subscriptions_active ON notification_subscriptions(tenant_id,partner_id) WHERE state='active';

CREATE TABLE notification_outbox (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, notification_id uuid NOT NULL DEFAULT gen_random_uuid(),
 subscription_id uuid NOT NULL, path text NOT NULL, file_id uuid NOT NULL, publication_event_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 state text NOT NULL CHECK(state IN ('queued','delivered','failed','superseded','suppressed','skipped_backlog')),
 attempts smallint NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 8),
 next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 lease_until timestamptz, fence bigint NOT NULL DEFAULT 0 CHECK(fence>=0),
 last_status integer CHECK(last_status IS NULL OR last_status BETWEEN 100 AND 599),
 last_error text CHECK(last_error IS NULL OR (octet_length(last_error)<=256 AND last_error !~ '[[:cntrl:]]')),
 outcome_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,notification_id),
 UNIQUE(tenant_id,partner_id,subscription_id,publication_event_id,path),
 FOREIGN KEY(tenant_id,partner_id,subscription_id) REFERENCES notification_subscriptions(tenant_id,partner_id,subscription_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,publication_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,outcome_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK(state<>'queued' OR outcome_event_id IS NULL OR attempts>=1),
 CHECK(state IN ('queued','skipped_backlog') OR outcome_event_id IS NOT NULL)
);
CREATE INDEX notification_outbox_due ON notification_outbox(tenant_id,partner_id,subscription_id,next_attempt_at) WHERE state='queued';

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['notification_subscriptions','notification_outbox'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
GRANT SELECT,INSERT,UPDATE ON notification_subscriptions TO freightctl_runtime;
-- No INSERT or DELETE: only publication (below) creates outbox rows.
GRANT SELECT,UPDATE ON notification_outbox TO freightctl_runtime;

CREATE FUNCTION freightctl_notification_subscription_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid; c credentials; e events;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'notification subscriptions are revoked, never deleted' USING ERRCODE='23514'; END IF;
 SELECT * INTO c FROM credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,actor);
 IF c.actor_id IS NULL OR c.revoked_at IS NOT NULL OR (c.expires_at IS NOT NULL AND c.expires_at<=clock_timestamp()) THEN
  RAISE EXCEPTION 'notification subscription needs a current account' USING ERRCODE='42501'; END IF;
 IF TG_OP='INSERT' THEN
  SELECT * INTO e FROM events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.created_event_id,actor,'NotificationSubscriptionCreated');
  IF NEW.owner_actor_id<>actor OR NEW.state<>'active' OR NEW.revoked_event_id IS NOT NULL
   OR NOT ('admin'=ANY(c.permissions) OR ('connections_manage'=ANY(c.permissions) AND 'list'=ANY(c.permissions)))
   OR NOT (c.namespace_root='/' OR NEW.folder=c.namespace_root OR starts_with(NEW.folder,c.namespace_root||'/'))
   OR e.event_id IS NULL OR e.resource_id::text<>NEW.subscription_id::text
   OR e.payload<>jsonb_build_object('subscription_id',NEW.subscription_id::text,'folder',NEW.folder,'recursive',NEW.recursive,'filename_regex',NEW.filename_regex,'endpoint_sha256',NEW.endpoint_sha256)
  THEN RAISE EXCEPTION 'a notification subscription needs its owner, an outbound-connection manager who can list the folder, and its exact event' USING ERRCODE='23514'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':notification-subscriptions',0));
  IF (SELECT count(*) FROM notification_subscriptions s WHERE (s.tenant_id,s.partner_id,s.state)=(NEW.tenant_id,NEW.partner_id,'active'))>=64 THEN
   RAISE EXCEPTION 'at most 64 active notification subscriptions per partner' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 SELECT * INTO e FROM events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.revoked_event_id,actor,'NotificationSubscriptionRevoked');
 IF (NEW.tenant_id,NEW.partner_id,NEW.subscription_id,NEW.owner_actor_id,NEW.folder,NEW.recursive,NEW.filename_regex,NEW.endpoint,NEW.endpoint_sha256,NEW.created_event_id)
    IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.subscription_id,OLD.owner_actor_id,OLD.folder,OLD.recursive,OLD.filename_regex,OLD.endpoint,OLD.endpoint_sha256,OLD.created_event_id)
  OR OLD.state<>'active' OR NEW.state<>'revoked' OR NOT (actor=OLD.owner_actor_id OR 'admin'=ANY(c.permissions))
  OR e.event_id IS NULL OR e.resource_id::text<>NEW.subscription_id::text OR e.payload<>jsonb_build_object('subscription_id',NEW.subscription_id::text)
 THEN RAISE EXCEPTION 'a notification subscription can only be revoked, once, by its owner or an administrator with its exact event' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER notification_subscription_guard BEFORE INSERT OR UPDATE OR DELETE ON notification_subscriptions
 FOR EACH ROW EXECUTE FUNCTION freightctl_notification_subscription_guard();

-- Runs with the definer's rights so the runtime role never needs INSERT on
-- the outbox; row security still limits it to the publishing transaction's
-- tenant and partner.
CREATE FUNCTION freightctl_notification_enqueue() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
DECLARE s public.notification_subscriptions; queued integer; name text:=regexp_replace(NEW.path,'^.*/','');
BEGIN
 IF TG_OP='UPDATE' AND NOT OLD.deleted AND OLD.path=NEW.path AND OLD.file_id IS NOT DISTINCT FROM NEW.file_id THEN RETURN NULL; END IF;
 IF NEW.path ~ '(^|/)[.]freightctl' OR NOT public.freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN RETURN NULL; END IF;
 FOR s IN SELECT x.* FROM public.notification_subscriptions x JOIN public.credentials c ON (c.tenant_id,c.partner_id,c.actor_id)=(x.tenant_id,x.partner_id,x.owner_actor_id)
  WHERE (x.tenant_id,x.partner_id,x.state)=(NEW.tenant_id,NEW.partner_id,'active') AND c.revoked_at IS NULL
   AND (c.namespace_root='/' OR starts_with(NEW.path,c.namespace_root||'/'))
   AND (CASE WHEN x.recursive THEN x.folder='/' OR starts_with(NEW.path,x.folder||'/') ELSE NEW.parent_path=x.folder END)
   AND name ~ x.filename_regex
  ORDER BY x.subscription_id
 LOOP
  SELECT count(*) INTO queued FROM public.notification_outbox o WHERE (o.tenant_id,o.partner_id,o.subscription_id,o.state)=(s.tenant_id,s.partner_id,s.subscription_id,'queued');
  INSERT INTO public.notification_outbox(tenant_id,partner_id,subscription_id,path,file_id,publication_event_id,state)
  VALUES(NEW.tenant_id,NEW.partner_id,s.subscription_id,NEW.path,NEW.file_id,NEW.changed_event_id,CASE WHEN queued>=10000 THEN 'skipped_backlog' ELSE 'queued' END)
  ON CONFLICT DO NOTHING;
 END LOOP;
 RETURN NULL;
END $$;
CREATE TRIGGER notification_enqueue AFTER INSERT OR UPDATE OF path,file_id,deleted ON namespace_entries
 FOR EACH ROW WHEN (NEW.kind='file' AND NOT NEW.deleted AND NEW.file_id IS NOT NULL) EXECUTE FUNCTION freightctl_notification_enqueue();

CREATE FUNCTION freightctl_notification_outbox_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid; e events; transition boolean;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'notifications are never deleted' USING ERRCODE='23514'; END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.notification_id,NEW.subscription_id,NEW.path,NEW.file_id,NEW.publication_event_id,NEW.created_at)
    IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.notification_id,OLD.subscription_id,OLD.path,OLD.file_id,OLD.publication_event_id,OLD.created_at)
  OR OLD.state<>'queued' OR NOT EXISTS(SELECT 1 FROM notification_subscriptions s WHERE (s.tenant_id,s.partner_id,s.subscription_id,s.owner_actor_id)=(OLD.tenant_id,OLD.partner_id,OLD.subscription_id,actor))
 THEN RAISE EXCEPTION 'only the notifier of the subscribing account may change a queued notification' USING ERRCODE='42501'; END IF;
 -- Claim: take the lease and raise the fence, nothing else.
 IF NEW.fence=OLD.fence+1 THEN
  IF NEW.state<>'queued' OR (NEW.attempts,NEW.next_attempt_at,NEW.last_status,NEW.last_error,NEW.outcome_event_id) IS DISTINCT FROM (OLD.attempts,OLD.next_attempt_at,OLD.last_status,OLD.last_error,OLD.outcome_event_id)
   OR OLD.next_attempt_at>clock_timestamp() OR (OLD.lease_until IS NOT NULL AND OLD.lease_until>clock_timestamp())
   OR NEW.lease_until IS NULL OR NEW.lease_until<=clock_timestamp() OR NEW.lease_until>clock_timestamp()+interval '5 minutes'
  THEN RAISE EXCEPTION 'a notification claim takes only a free, due notification for at most five minutes' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 -- Outcome: under the current lease and fence, with its exact event.
 SELECT * INTO e FROM events WHERE (tenant_id,partner_id,event_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.outcome_event_id,actor);
 transition:=CASE NEW.state
   WHEN 'queued' THEN e.kind='NotificationAttemptFailed' AND NEW.attempts=OLD.attempts+1 AND NEW.attempts<8 AND NEW.next_attempt_at>clock_timestamp()
   WHEN 'delivered' THEN e.kind='NotificationDelivered' AND NEW.attempts=OLD.attempts+1 AND NEW.last_status BETWEEN 200 AND 299
   WHEN 'failed' THEN e.kind='NotificationFailed' AND NEW.attempts=OLD.attempts+1
   WHEN 'superseded' THEN e.kind='NotificationSuperseded' AND NEW.attempts=OLD.attempts
   WHEN 'suppressed' THEN e.kind='NotificationSuppressed' AND NEW.attempts=OLD.attempts
   ELSE false END;
 IF NEW.fence<>OLD.fence OR OLD.lease_until IS NULL OR OLD.lease_until<=clock_timestamp() OR NEW.lease_until IS NOT NULL
  OR e.event_id IS NULL OR e.resource_id::text<>NEW.notification_id::text OR NEW.outcome_event_id IS NOT DISTINCT FROM OLD.outcome_event_id
  OR e.payload<>jsonb_build_object('notification_id',NEW.notification_id::text,'state',NEW.state,'attempts',NEW.attempts,'status',NEW.last_status,'error',NEW.last_error)
  OR transition IS NOT TRUE
 THEN RAISE EXCEPTION 'a notification outcome needs the current lease and fence and its exact event' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
-- INSERT needs no guard: the runtime role has no INSERT grant, so only the
-- definer-rights publication trigger above can add rows.
CREATE TRIGGER notification_outbox_guard BEFORE UPDATE OR DELETE ON notification_outbox
 FOR EACH ROW EXECUTE FUNCTION freightctl_notification_outbox_guard();
REVOKE ALL ON FUNCTION freightctl_notification_subscription_guard(),freightctl_notification_enqueue(),freightctl_notification_outbox_guard() FROM PUBLIC;
