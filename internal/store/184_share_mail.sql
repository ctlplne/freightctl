-- freightctl emails a share link to its recipient.
--
-- ELI5: the front desk posts the locker card for you. It writes down that a
-- card is on its way before it goes to the post office, and the locker
-- stays shut until the post office has taken the card. If the post office
-- refuses it, or the desk cannot tell whether it went, the desk changes the
-- lock (the link is recalled) rather than leave a working key somewhere
-- unknown. The passcode is never on the card; the sender passes it on
-- another way.
--
-- One attempt per share, written in the same transaction as the share with
-- its exact FileShareMailStarted event; it settles once, sent on the relay's
-- 250 or recalled (with the link recalled first) with a FileShareMailSettled
-- event. A link whose email is not confirmed sent cannot be retrieved.
CREATE TABLE file_share_mails (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, share_id uuid NOT NULL,
 actor_id uuid NOT NULL,
 address text NOT NULL CHECK(char_length(address) BETWEEN 3 AND 200 AND address ~ '^[^[:cntrl:][:space:]<>@]+@[a-z0-9.-]+$'),
 notification_id text NOT NULL CHECK(notification_id ~ '^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@[a-z0-9.-]{1,253}>$'),
 state text NOT NULL CHECK(state IN ('sending','sent','recalled')),
 outcome text NOT NULL CHECK(octet_length(outcome)<=512 AND outcome !~ '[[:cntrl:]]'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 settled_at timestamptz,
 started_event_id uuid NOT NULL, settled_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,share_id),
 UNIQUE(notification_id),
 FOREIGN KEY(tenant_id,partner_id,share_id) REFERENCES file_shares(tenant_id,partner_id,share_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,started_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,settled_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='sending')=(settled_at IS NULL AND settled_event_id IS NULL)),
 CHECK(state<>'sending' OR outcome=''),
 CHECK(state<>'sent' OR outcome ~ '^250[ -]'),
 CHECK(state<>'recalled' OR outcome IN ('relay_refused','relay_unavailable','relay_ambiguous'))
);
ALTER TABLE file_share_mails ENABLE ROW LEVEL SECURITY;
ALTER TABLE file_share_mails FORCE ROW LEVEL SECURITY;
CREATE POLICY file_share_mail_scope ON file_share_mails USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON file_share_mails FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON file_share_mails TO freightctl_runtime;

CREATE FUNCTION freightctl_share_mail_started(r file_share_mails) RETURNS jsonb LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT jsonb_build_object('share_id',r.share_id::text,'address',r.address,'notification_id',r.notification_id)
$$;

-- An attempt starts only for a link its creator issued a moment ago that is
-- still unused and working, with its exact start event; it settles once,
-- sent on a 250 or recalled after the link itself was recalled.
CREATE FUNCTION freightctl_share_mail_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'share mail attempts are kept' USING ERRCODE='23514'; END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'sending' OR NEW.outcome<>'' OR NEW.settled_at IS NOT NULL OR NEW.settled_event_id IS NOT NULL
   OR NOT EXISTS(SELECT 1 FROM public.file_shares f WHERE (f.tenant_id,f.partner_id,f.share_id,f.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.share_id,NEW.actor_id)
       AND f.state='active' AND f.downloads=0 AND f.revision=1 AND f.created_at>clock_timestamp()-interval '1 minute' AND f.expires_at>clock_timestamp())
  THEN RAISE EXCEPTION 'a share mail starts sending for a link its creator just issued' USING ERRCODE='23514'; END IF;
  IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,NEW.actor_id,'FileShareMailStarted')
   AND e.resource_id=NEW.share_id AND e.payload=freightctl_share_mail_started(NEW))
  THEN RAISE EXCEPTION 'a share mail requires its exact start event' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.share_id,NEW.actor_id,NEW.address,NEW.notification_id,NEW.created_at,NEW.started_event_id)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.share_id,OLD.actor_id,OLD.address,OLD.notification_id,OLD.created_at,OLD.started_event_id)
  OR OLD.state<>'sending' OR NEW.state='sending'
 THEN RAISE EXCEPTION 'a share mail settles once and its identity is immutable' USING ERRCODE='23514'; END IF;
 IF NEW.state='recalled' AND NOT EXISTS(SELECT 1 FROM public.file_shares f WHERE (f.tenant_id,f.partner_id,f.share_id)=(NEW.tenant_id,NEW.partner_id,NEW.share_id) AND f.state='recalled')
 THEN RAISE EXCEPTION 'a recalled share mail requires its link recalled' USING ERRCODE='23514'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.settled_event_id,NEW.actor_id,'FileShareMailSettled')
  AND e.resource_id=NEW.share_id AND e.payload=jsonb_build_object('share_id',NEW.share_id::text,'state',NEW.state,'outcome',NEW.outcome))
 THEN RAISE EXCEPTION 'a share mail settlement requires its exact event' USING ERRCODE='23514'; END IF;
 NEW.settled_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER file_share_mail_guard BEFORE INSERT OR UPDATE OR DELETE ON file_share_mails
 FOR EACH ROW EXECUTE FUNCTION freightctl_share_mail_guard();

-- Neither event can exist without the attempt row it describes.
CREATE FUNCTION freightctl_share_mail_event_complete() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.file_share_mails m WHERE (m.tenant_id,m.partner_id,m.actor_id,m.share_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id)
  AND NEW.event_id IN (m.started_event_id,m.settled_event_id))
 THEN RAISE EXCEPTION 'a share mail event requires its attempt row' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER file_share_mail_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind IN ('FileShareMailStarted','FileShareMailSettled')) EXECUTE FUNCTION freightctl_share_mail_event_complete();

-- A link whose email is not confirmed sent cannot be retrieved: like a
-- locker that stays shut until the post office has taken the card.
CREATE FUNCTION freightctl_share_mail_ready() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.file_share_mails m WHERE (m.tenant_id,m.partner_id,m.share_id)=(NEW.tenant_id,NEW.partner_id,NEW.share_id) AND m.state<>'sent')
 THEN RAISE EXCEPTION 'a share link whose email is not confirmed sent cannot be used' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER file_share_mail_ready BEFORE UPDATE ON file_shares
 FOR EACH ROW WHEN(NEW.operation='retrieve') EXECUTE FUNCTION freightctl_share_mail_ready();

REVOKE ALL ON FUNCTION freightctl_share_mail_started(file_share_mails),freightctl_share_mail_guard(),freightctl_share_mail_event_complete(),freightctl_share_mail_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_share_mail_started(file_share_mails) TO freightctl_runtime;
