-- freightctl emails a guest package link to its recipient.
--
-- ELI5: the sealed box with the list on the lid gets a posted pickup card.
-- The box stays shut until the post office has taken the card (and, as
-- always, until the approver signs the list); if the post office refuses the
-- card, or the desk cannot tell whether it went, the desk recalls the box.
-- The passcode is never on the card.
--
-- One attempt per package, written with the proposal and its exact
-- FilePackageMailStarted event; it settles once, sent on the relay's 250 or
-- recalled (the package recalled first) with a FilePackageMailSettled event.
-- A package whose email is not confirmed sent cannot be retrieved.
CREATE TABLE file_package_mails (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, package_id uuid NOT NULL,
 actor_id uuid NOT NULL,
 address text NOT NULL CHECK(char_length(address) BETWEEN 3 AND 200 AND address ~ '^[^[:cntrl:][:space:]<>@]+@[a-z0-9.-]+$'),
 notification_id text NOT NULL CHECK(notification_id ~ '^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@[a-z0-9.-]{1,253}>$'),
 state text NOT NULL CHECK(state IN ('sending','sent','recalled')),
 outcome text NOT NULL CHECK(octet_length(outcome)<=512 AND outcome !~ '[[:cntrl:]]'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 settled_at timestamptz,
 started_event_id uuid NOT NULL, settled_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,package_id),
 UNIQUE(notification_id),
 FOREIGN KEY(tenant_id,partner_id,package_id) REFERENCES file_packages(tenant_id,partner_id,package_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,started_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,settled_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='sending')=(settled_at IS NULL AND settled_event_id IS NULL)),
 CHECK(state<>'sending' OR outcome=''),
 CHECK(state<>'sent' OR outcome ~ '^250[ -]'),
 CHECK(state<>'recalled' OR outcome IN ('relay_refused','relay_unavailable','relay_ambiguous'))
);
ALTER TABLE file_package_mails ENABLE ROW LEVEL SECURITY;
ALTER TABLE file_package_mails FORCE ROW LEVEL SECURITY;
CREATE POLICY file_package_mail_scope ON file_package_mails USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON file_package_mails FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON file_package_mails TO freightctl_runtime;

CREATE FUNCTION freightctl_package_mail_started(r file_package_mails) RETURNS jsonb LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT jsonb_build_object('package_id',r.package_id::text,'address',r.address,'notification_id',r.notification_id)
$$;

-- An attempt starts only for a package its sender proposed a moment ago that
-- is still pending, with its exact start event; it settles once, sent on a
-- 250 or recalled after the package was recalled.
CREATE FUNCTION freightctl_package_mail_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'package mail attempts are kept' USING ERRCODE='23514'; END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'sending' OR NEW.outcome<>'' OR NEW.settled_at IS NOT NULL OR NEW.settled_event_id IS NOT NULL
   OR NOT EXISTS(SELECT 1 FROM public.file_packages p WHERE (p.tenant_id,p.partner_id,p.package_id,p.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.package_id,NEW.actor_id)
       AND p.state='pending' AND p.revision=1 AND p.created_at>clock_timestamp()-interval '1 minute' AND p.expires_at>clock_timestamp())
  THEN RAISE EXCEPTION 'a package mail starts sending for a package its sender just proposed' USING ERRCODE='23514'; END IF;
  IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,NEW.actor_id,'FilePackageMailStarted')
   AND e.resource_id=NEW.package_id AND e.payload=freightctl_package_mail_started(NEW))
  THEN RAISE EXCEPTION 'a package mail requires its exact start event' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.package_id,NEW.actor_id,NEW.address,NEW.notification_id,NEW.created_at,NEW.started_event_id)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.package_id,OLD.actor_id,OLD.address,OLD.notification_id,OLD.created_at,OLD.started_event_id)
  OR OLD.state<>'sending' OR NEW.state='sending'
 THEN RAISE EXCEPTION 'a package mail settles once and its identity is immutable' USING ERRCODE='23514'; END IF;
 IF NEW.state='recalled' AND NOT EXISTS(SELECT 1 FROM public.file_packages p WHERE (p.tenant_id,p.partner_id,p.package_id)=(NEW.tenant_id,NEW.partner_id,NEW.package_id) AND p.state='recalled')
 THEN RAISE EXCEPTION 'a recalled package mail requires its package recalled' USING ERRCODE='23514'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.settled_event_id,NEW.actor_id,'FilePackageMailSettled')
  AND e.resource_id=NEW.package_id AND e.payload=jsonb_build_object('package_id',NEW.package_id::text,'state',NEW.state,'outcome',NEW.outcome))
 THEN RAISE EXCEPTION 'a package mail settlement requires its exact event' USING ERRCODE='23514'; END IF;
 NEW.settled_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER file_package_mail_guard BEFORE INSERT OR UPDATE OR DELETE ON file_package_mails
 FOR EACH ROW EXECUTE FUNCTION freightctl_package_mail_guard();

-- Neither event can exist without the attempt row it describes.
CREATE FUNCTION freightctl_package_mail_event_complete() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.file_package_mails m WHERE (m.tenant_id,m.partner_id,m.actor_id,m.package_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id)
  AND NEW.event_id IN (m.started_event_id,m.settled_event_id))
 THEN RAISE EXCEPTION 'a package mail event requires its attempt row' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER file_package_mail_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind IN ('FilePackageMailStarted','FilePackageMailSettled')) EXECUTE FUNCTION freightctl_package_mail_event_complete();

-- A package whose email is not confirmed sent cannot be retrieved.
CREATE FUNCTION freightctl_package_mail_ready() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.file_package_mails m WHERE (m.tenant_id,m.partner_id,m.package_id)=(NEW.tenant_id,NEW.partner_id,NEW.package_id) AND m.state<>'sent')
 THEN RAISE EXCEPTION 'a package whose email is not confirmed sent cannot be used' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER file_package_mail_ready BEFORE UPDATE ON file_packages
 FOR EACH ROW WHEN(NEW.operation='retrieve') EXECUTE FUNCTION freightctl_package_mail_ready();

REVOKE ALL ON FUNCTION freightctl_package_mail_started(file_package_mails),freightctl_package_mail_guard(),freightctl_package_mail_event_complete(),freightctl_package_mail_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_package_mail_started(file_package_mails) TO freightctl_runtime;
