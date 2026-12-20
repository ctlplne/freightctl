-- freightctl emails a secure form's link to the person who should fill it.
--
-- ELI5: the questionnaire gets a posted invitation card. The questionnaire
-- stays locked -- nobody can read its questions, answer it, or have a wrong
-- passcode counted against it -- until the post office has taken the card.
-- If the post office refuses the card, or the desk cannot tell whether it
-- went, the desk closes the questionnaire for good. The passcode is never
-- on the card.
--
-- One attempt per form, written with the form and its exact
-- SecureFormMailStarted event; it settles once, sent on the relay's 250 or
-- recalled (the form closed first) with a SecureFormMailSettled event.
-- A form whose email is not confirmed sent cannot take a submission or count
-- a passcode.
CREATE TABLE secure_form_mails (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, form_id uuid NOT NULL,
 actor_id uuid NOT NULL,
 address text NOT NULL CHECK(char_length(address) BETWEEN 3 AND 200 AND address ~ '^[^[:cntrl:][:space:]<>@]+@[a-z0-9.-]+$'),
 notification_id text NOT NULL CHECK(notification_id ~ '^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@[a-z0-9.-]{1,253}>$'),
 state text NOT NULL CHECK(state IN ('sending','sent','recalled')),
 outcome text NOT NULL CHECK(octet_length(outcome)<=512 AND outcome !~ '[[:cntrl:]]'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 settled_at timestamptz,
 started_event_id uuid NOT NULL, settled_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,form_id),
 UNIQUE(notification_id),
 FOREIGN KEY(tenant_id,partner_id,form_id) REFERENCES secure_forms(tenant_id,partner_id,form_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,started_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,settled_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='sending')=(settled_at IS NULL AND settled_event_id IS NULL)),
 CHECK(state<>'sending' OR outcome=''),
 CHECK(state<>'sent' OR outcome ~ '^250[ -]'),
 CHECK(state<>'recalled' OR outcome IN ('relay_refused','relay_unavailable','relay_ambiguous'))
);
ALTER TABLE secure_form_mails ENABLE ROW LEVEL SECURITY;
ALTER TABLE secure_form_mails FORCE ROW LEVEL SECURITY;
CREATE POLICY secure_form_mail_scope ON secure_form_mails USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON secure_form_mails FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON secure_form_mails TO freightctl_runtime;

CREATE FUNCTION freightctl_form_mail_started(r secure_form_mails) RETURNS jsonb LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT jsonb_build_object('form_id',r.form_id::text,'address',r.address,'notification_id',r.notification_id)
$$;

-- An attempt starts only for a form its owner published a moment ago that is
-- still open and untouched, with its exact start event; it settles once,
-- sent on a 250 or recalled after the form was closed.
CREATE FUNCTION freightctl_form_mail_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'form mail attempts are kept' USING ERRCODE='23514'; END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'sending' OR NEW.outcome<>'' OR NEW.settled_at IS NOT NULL OR NEW.settled_event_id IS NOT NULL
   OR NOT EXISTS(SELECT 1 FROM public.secure_forms f WHERE (f.tenant_id,f.partner_id,f.form_id,f.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.form_id,NEW.actor_id)
       AND f.state='active' AND f.operation='publish' AND f.revision=1 AND f.submissions=0
       AND f.created_at>clock_timestamp()-interval '1 minute' AND f.expires_at>clock_timestamp())
  THEN RAISE EXCEPTION 'a form mail starts sending for a form its owner just published' USING ERRCODE='23514'; END IF;
  IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,NEW.actor_id,'SecureFormMailStarted')
   AND e.resource_id=NEW.form_id AND e.payload=freightctl_form_mail_started(NEW))
  THEN RAISE EXCEPTION 'a form mail requires its exact start event' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.form_id,NEW.actor_id,NEW.address,NEW.notification_id,NEW.created_at,NEW.started_event_id)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.form_id,OLD.actor_id,OLD.address,OLD.notification_id,OLD.created_at,OLD.started_event_id)
  OR OLD.state<>'sending' OR NEW.state='sending'
 THEN RAISE EXCEPTION 'a form mail settles once and its identity is immutable' USING ERRCODE='23514'; END IF;
 IF NEW.state='recalled' AND NOT EXISTS(SELECT 1 FROM public.secure_forms f WHERE (f.tenant_id,f.partner_id,f.form_id)=(NEW.tenant_id,NEW.partner_id,NEW.form_id) AND f.state='closed')
 THEN RAISE EXCEPTION 'a recalled form mail requires its form closed' USING ERRCODE='23514'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.settled_event_id,NEW.actor_id,'SecureFormMailSettled')
  AND e.resource_id=NEW.form_id AND e.payload=jsonb_build_object('form_id',NEW.form_id::text,'state',NEW.state,'outcome',NEW.outcome))
 THEN RAISE EXCEPTION 'a form mail settlement requires its exact event' USING ERRCODE='23514'; END IF;
 NEW.settled_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER secure_form_mail_guard BEFORE INSERT OR UPDATE OR DELETE ON secure_form_mails
 FOR EACH ROW EXECUTE FUNCTION freightctl_form_mail_guard();

-- Neither event can exist without the attempt row it describes.
CREATE FUNCTION freightctl_form_mail_event_complete() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.secure_form_mails m WHERE (m.tenant_id,m.partner_id,m.actor_id,m.form_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id)
  AND NEW.event_id IN (m.started_event_id,m.settled_event_id))
 THEN RAISE EXCEPTION 'a form mail event requires its attempt row' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER secure_form_mail_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind IN ('SecureFormMailStarted','SecureFormMailSettled')) EXECUTE FUNCTION freightctl_form_mail_event_complete();

-- A form whose email is not confirmed sent cannot take a submission or count
-- a wrong passcode.
CREATE FUNCTION freightctl_form_mail_ready() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.secure_form_mails m WHERE (m.tenant_id,m.partner_id,m.form_id)=(NEW.tenant_id,NEW.partner_id,NEW.form_id) AND m.state<>'sent')
 THEN RAISE EXCEPTION 'a form whose email is not confirmed sent cannot be used' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER secure_form_mail_ready BEFORE UPDATE ON secure_forms
 FOR EACH ROW WHEN(NEW.operation IN ('submit','fail')) EXECUTE FUNCTION freightctl_form_mail_ready();

REVOKE ALL ON FUNCTION freightctl_form_mail_started(secure_form_mails),freightctl_form_mail_guard(),freightctl_form_mail_event_complete(),freightctl_form_mail_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_form_mail_started(secure_form_mails) TO freightctl_runtime;
