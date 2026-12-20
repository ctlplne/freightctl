-- freightctl emails a guest invitation link to the person invited.
--
-- ELI5: the same front desk as for share links, posting a visitor-badge
-- pickup card. The badge cannot be collected until the post office has taken
-- the card; if it refuses the card, or the desk cannot tell whether it went,
-- the desk cancels that pickup (the invitation is withdrawn) and the inviter
-- sends a new one with Recover. The passcode is never on the card.
--
-- One attempt per invitation, written with the invitation and its exact
-- GuestInvitationMailStarted event; it settles once, sent on the relay's 250
-- or recalled (the invitation withdrawn in the same transaction) with a
-- GuestInvitationMailSettled event. An invitation whose email is not
-- confirmed sent cannot be redeemed.
CREATE TABLE guest_invitation_mails (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, invitation_id uuid NOT NULL,
 actor_id uuid NOT NULL,
 address text NOT NULL CHECK(char_length(address) BETWEEN 3 AND 200 AND address ~ '^[^[:cntrl:][:space:]<>@]+@[a-z0-9.-]+$'),
 notification_id text NOT NULL CHECK(notification_id ~ '^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@[a-z0-9.-]{1,253}>$'),
 state text NOT NULL CHECK(state IN ('sending','sent','recalled')),
 outcome text NOT NULL CHECK(octet_length(outcome)<=512 AND outcome !~ '[[:cntrl:]]'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 settled_at timestamptz,
 started_event_id uuid NOT NULL, settled_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,invitation_id),
 UNIQUE(notification_id),
 FOREIGN KEY(tenant_id,partner_id,invitation_id) REFERENCES guest_invitations(tenant_id,partner_id,invitation_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,started_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,settled_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='sending')=(settled_at IS NULL AND settled_event_id IS NULL)),
 CHECK(state<>'sending' OR outcome=''),
 CHECK(state<>'sent' OR outcome ~ '^250[ -]'),
 CHECK(state<>'recalled' OR outcome IN ('relay_refused','relay_unavailable','relay_ambiguous'))
);
ALTER TABLE guest_invitation_mails ENABLE ROW LEVEL SECURITY;
ALTER TABLE guest_invitation_mails FORCE ROW LEVEL SECURITY;
CREATE POLICY guest_invitation_mail_scope ON guest_invitation_mails USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON guest_invitation_mails FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON guest_invitation_mails TO freightctl_runtime;

CREATE FUNCTION freightctl_invitation_mail_started(r guest_invitation_mails) RETURNS jsonb LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT jsonb_build_object('invitation_id',r.invitation_id::text,'address',r.address,'notification_id',r.notification_id)
$$;

-- An attempt starts only for an invitation its inviter issued a moment ago
-- that is still pending and unused, with its exact start event; it settles
-- once, sent on a 250 or recalled after the invitation was withdrawn.
CREATE FUNCTION freightctl_invitation_mail_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'invitation mail attempts are kept' USING ERRCODE='23514'; END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'sending' OR NEW.outcome<>'' OR NEW.settled_at IS NOT NULL OR NEW.settled_event_id IS NOT NULL
   OR NOT EXISTS(SELECT 1 FROM public.guest_invitations i WHERE (i.tenant_id,i.partner_id,i.invitation_id,i.inviter_id)=(NEW.tenant_id,NEW.partner_id,NEW.invitation_id,NEW.actor_id)
       AND i.state='pending' AND i.failures=0 AND i.revision=1 AND i.created_at>clock_timestamp()-interval '1 minute' AND i.expires_at>clock_timestamp())
  THEN RAISE EXCEPTION 'an invitation mail starts sending for an invitation its inviter just issued' USING ERRCODE='23514'; END IF;
  IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,NEW.actor_id,'GuestInvitationMailStarted')
   AND e.resource_id=NEW.invitation_id AND e.payload=freightctl_invitation_mail_started(NEW))
  THEN RAISE EXCEPTION 'an invitation mail requires its exact start event' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.invitation_id,NEW.actor_id,NEW.address,NEW.notification_id,NEW.created_at,NEW.started_event_id)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.invitation_id,OLD.actor_id,OLD.address,OLD.notification_id,OLD.created_at,OLD.started_event_id)
  OR OLD.state<>'sending' OR NEW.state='sending'
 THEN RAISE EXCEPTION 'an invitation mail settles once and its identity is immutable' USING ERRCODE='23514'; END IF;
 IF NEW.state='recalled' AND NOT EXISTS(SELECT 1 FROM public.guest_invitations i WHERE (i.tenant_id,i.partner_id,i.invitation_id)=(NEW.tenant_id,NEW.partner_id,NEW.invitation_id) AND i.state='withdrawn')
 THEN RAISE EXCEPTION 'a recalled invitation mail requires its invitation withdrawn' USING ERRCODE='23514'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.settled_event_id,NEW.actor_id,'GuestInvitationMailSettled')
  AND e.resource_id=NEW.invitation_id AND e.payload=jsonb_build_object('invitation_id',NEW.invitation_id::text,'state',NEW.state,'outcome',NEW.outcome))
 THEN RAISE EXCEPTION 'an invitation mail settlement requires its exact event' USING ERRCODE='23514'; END IF;
 NEW.settled_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER guest_invitation_mail_guard BEFORE INSERT OR UPDATE OR DELETE ON guest_invitation_mails
 FOR EACH ROW EXECUTE FUNCTION freightctl_invitation_mail_guard();

-- Neither event can exist without the attempt row it describes.
CREATE FUNCTION freightctl_invitation_mail_event_complete() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.guest_invitation_mails m WHERE (m.tenant_id,m.partner_id,m.actor_id,m.invitation_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id)
  AND NEW.event_id IN (m.started_event_id,m.settled_event_id))
 THEN RAISE EXCEPTION 'an invitation mail event requires its attempt row' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER guest_invitation_mail_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind IN ('GuestInvitationMailStarted','GuestInvitationMailSettled')) EXECUTE FUNCTION freightctl_invitation_mail_event_complete();

-- An invitation whose email is not confirmed sent cannot be redeemed.
CREATE FUNCTION freightctl_invitation_mail_ready() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM public.guest_invitation_mails m WHERE (m.tenant_id,m.partner_id,m.invitation_id)=(NEW.tenant_id,NEW.partner_id,NEW.invitation_id) AND m.state<>'sent')
 THEN RAISE EXCEPTION 'an invitation whose email is not confirmed sent cannot be redeemed' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guest_invitation_mail_ready BEFORE UPDATE ON guest_invitations
 FOR EACH ROW WHEN(NEW.operation='redeem') EXECUTE FUNCTION freightctl_invitation_mail_ready();

REVOKE ALL ON FUNCTION freightctl_invitation_mail_started(guest_invitation_mails),freightctl_invitation_mail_guard(),freightctl_invitation_mail_event_complete(),freightctl_invitation_mail_ready() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_invitation_mail_started(guest_invitation_mails) TO freightctl_runtime;
