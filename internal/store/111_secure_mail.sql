-- Secure mail: a person sends an ordinary email with attachments from their
-- own mail client to an outside recipient through freightctl's SMTPS
-- listener. freightctl keeps the attachments in custody, issues one share
-- link per attachment, and hands the recipient a message that carries only
-- the links, through the operator's relay; the sender gets the passcodes in
-- a separate receipt. The bytes never travel in the mail.
--
-- Each try at sending those two messages is an attempt. Think of a courier
-- desk that writes a dispatch slip before the van leaves: the slip names the
-- lockers it opened for this parcel. When the van comes back with a signed
-- slip (the relay's 250) the attempt is "sent". When it does not, the desk
-- changes every one of those locks before anyone can rely on them
-- ("recalled"), and the sender's mail client tries again with new lockers.
-- Link secrets and passcodes exist only in memory during the attempt.
CREATE TABLE secure_mail_attempts (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 attempt_id uuid NOT NULL,
 message_sha256 text NOT NULL CHECK(message_sha256 ~ '^[0-9a-f]{64}$'),
 attempt integer NOT NULL CHECK(attempt BETWEEN 1 AND 64),
 sender text NOT NULL CHECK(char_length(sender) BETWEEN 3 AND 254 AND sender ~ '^[^[:cntrl:][:space:]<>@]+@[a-z0-9.-]+$'),
 recipient text NOT NULL CHECK(char_length(recipient) BETWEEN 3 AND 200 AND recipient ~ '^[^[:cntrl:][:space:]<>@]+@[a-z0-9.-]+$'),
 share_ids uuid[] NOT NULL CHECK(cardinality(share_ids) BETWEEN 1 AND 64 AND array_position(share_ids,NULL) IS NULL),
 notification_id text NOT NULL CHECK(notification_id ~ '^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@[a-z0-9.-]{1,253}>$'),
 state text NOT NULL CHECK(state IN ('sending','sent','recalled')),
 outcome text NOT NULL CHECK(octet_length(outcome)<=512 AND outcome !~ '[[:cntrl:]]'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 settled_at timestamptz,
 started_event_id uuid NOT NULL, settled_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,attempt_id),
 UNIQUE(tenant_id,partner_id,message_sha256,attempt),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,started_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,settled_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='sending')=(settled_at IS NULL AND settled_event_id IS NULL)),
 CHECK(state<>'sending' OR outcome=''),
 CHECK(state<>'sent' OR outcome ~ '^250[ -]'),
 CHECK(state<>'recalled' OR outcome IN ('relay_refused','relay_unavailable','relay_ambiguous','link_unavailable','superseded'))
);
-- One message has at most one attempt in flight or sent: a resend after a
-- lost 250 finds the sent attempt instead of mailing the recipient again.
CREATE UNIQUE INDEX secure_mail_live ON secure_mail_attempts(tenant_id,partner_id,message_sha256) WHERE state IN ('sending','sent');
ALTER TABLE secure_mail_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE secure_mail_attempts FORCE ROW LEVEL SECURITY;
CREATE POLICY secure_mail_attempt_scope ON secure_mail_attempts USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON secure_mail_attempts FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON secure_mail_attempts TO freightctl_runtime;

CREATE FUNCTION freightctl_secure_mail_started(r secure_mail_attempts) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
 SELECT jsonb_build_object('attempt_id',r.attempt_id::text,'message_sha256',r.message_sha256,'attempt',r.attempt,'sender',r.sender,
  'recipient',r.recipient,'share_ids',to_jsonb(r.share_ids::text[]),'notification_id',r.notification_id)
$$;

-- An attempt starts only as the next try for its message, after every
-- earlier try was recalled, naming links this sender issued to this
-- recipient a moment ago and that still work; it settles once, either sent
-- on the relay's 250 or recalled with every one of its links recalled.
CREATE FUNCTION freightctl_secure_mail_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE live integer; prior integer;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'secure mail attempts are kept' USING ERRCODE='23514'; END IF;
 IF TG_OP='INSERT' THEN
  SELECT count(*),count(*) FILTER(WHERE state<>'recalled') INTO prior,live FROM secure_mail_attempts
   WHERE (tenant_id,partner_id,message_sha256)=(NEW.tenant_id,NEW.partner_id,NEW.message_sha256);
  IF NEW.state<>'sending' OR NEW.attempt<>prior+1 OR live<>0 THEN RAISE EXCEPTION 'secure mail attempt must be the next try after recalled ones' USING ERRCODE='23514'; END IF;
  IF (SELECT count(DISTINCT s) FROM unnest(NEW.share_ids) s)<>cardinality(NEW.share_ids)
   OR (SELECT count(*) FROM file_shares f WHERE (f.tenant_id,f.partner_id)=(NEW.tenant_id,NEW.partner_id) AND f.share_id=ANY(NEW.share_ids)
       AND f.actor_id=NEW.actor_id AND f.recipient=NEW.recipient AND f.state='active' AND f.downloads=0 AND f.revision=1
       AND f.expires_at>clock_timestamp())<>cardinality(NEW.share_ids)
   OR EXISTS(SELECT 1 FROM secure_mail_attempts a WHERE (a.tenant_id,a.partner_id)=(NEW.tenant_id,NEW.partner_id) AND a.share_ids && NEW.share_ids)
  THEN RAISE EXCEPTION 'secure mail attempt must name fresh links this sender issued to this recipient' USING ERRCODE='23514'; END IF;
  IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,NEW.actor_id,'SecureMailAttemptStarted')
   AND e.resource_id::text=NEW.attempt_id::text AND e.payload=freightctl_secure_mail_started(NEW))
  THEN RAISE EXCEPTION 'secure mail attempt requires its exact start event' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.attempt_id,NEW.message_sha256,NEW.attempt,NEW.sender,NEW.recipient,NEW.share_ids,NEW.notification_id,NEW.created_at,NEW.started_event_id)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.attempt_id,OLD.message_sha256,OLD.attempt,OLD.sender,OLD.recipient,OLD.share_ids,OLD.notification_id,OLD.created_at,OLD.started_event_id)
  OR OLD.state<>'sending' OR NEW.state='sending'
 THEN RAISE EXCEPTION 'secure mail attempt settles once and its identity is immutable' USING ERRCODE='23514'; END IF;
 IF NEW.state='recalled' AND EXISTS(SELECT 1 FROM file_shares f WHERE (f.tenant_id,f.partner_id)=(NEW.tenant_id,NEW.partner_id) AND f.share_id=ANY(NEW.share_ids) AND f.state<>'recalled')
 THEN RAISE EXCEPTION 'a recalled secure mail attempt requires every one of its links recalled' USING ERRCODE='23514'; END IF;
 IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.settled_event_id,NEW.actor_id,'SecureMailAttemptSettled')
  AND e.resource_id::text=NEW.attempt_id::text AND e.payload=jsonb_build_object('attempt_id',NEW.attempt_id::text,'state',NEW.state,'outcome',NEW.outcome))
 THEN RAISE EXCEPTION 'secure mail settlement requires its exact event' USING ERRCODE='23514'; END IF;
 NEW.settled_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER secure_mail_guard BEFORE INSERT OR UPDATE OR DELETE ON secure_mail_attempts
 FOR EACH ROW EXECUTE FUNCTION freightctl_secure_mail_guard();

-- Neither event can exist without the attempt row it describes.
CREATE FUNCTION freightctl_secure_mail_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM secure_mail_attempts a WHERE (a.tenant_id,a.partner_id,a.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
  AND NEW.event_id IN (a.started_event_id,a.settled_event_id))
 THEN RAISE EXCEPTION 'secure mail event requires its attempt row' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER secure_mail_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind IN ('SecureMailAttemptStarted','SecureMailAttemptSettled')) EXECUTE FUNCTION freightctl_secure_mail_event_complete();
REVOKE ALL ON FUNCTION freightctl_secure_mail_started(secure_mail_attempts),freightctl_secure_mail_guard(),freightctl_secure_mail_event_complete() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_secure_mail_started(secure_mail_attempts) TO freightctl_runtime;
