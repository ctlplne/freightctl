-- Self-service sign-up for guest accounts, decided by the inviter.
--
-- ELI5: a sign-up sheet at the front desk. An inviter who may already hand
-- out visitor badges (a guest delegation, migration 91) pins a sheet for one
-- of their delegated folders: what a badge from it allows, how long it
-- lasts, until when the sheet hangs and how many lines it has. Anyone holding
-- the sheet's link writes their name, email, organization and why they need
-- access, and keeps a claim ticket (a 256-bit secret shown once). Nothing is
-- granted by signing. The inviter reads each line and approves or declines
-- it. Approving prints an ordinary guest invitation whose link half is that
-- person's claim ticket; the inviter tells them the passcode by another
-- route, such as a phone call to the number they gave or a message to the
-- address they gave. The person redeems claim plus passcode for their own
-- credential exactly like an invited guest, so reaching them is the
-- identity check. An account manager can also decline a request or close a
-- sheet.
--
-- The sheet borrows the inviter's authority stamp, not their exact
-- credential: a person whose provider sign-in renews their credential keeps
-- their sheets, but any change to what the inviter may do (the authority
-- revision), a withdrawn or narrowed delegation, or a revoked inviter stops
-- the sheet taking requests. The details a person typed live only in their
-- request row; events carry a digest of them, so the journal proves exactly
-- what was submitted without holding the personal details twice.

CREATE TABLE guest_registration_forms (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, form_id uuid NOT NULL,
 inviter_id uuid NOT NULL,
 authority_revision bigint NOT NULL CHECK(authority_revision>=1),
 label text NOT NULL CHECK(char_length(label) BETWEEN 1 AND 128 AND label !~ '[[:cntrl:]]' AND btrim(label)=label),
 namespace_root text NOT NULL CHECK(left(namespace_root,1)='/' AND octet_length(namespace_root)<=1024),
 permissions text[] NOT NULL CHECK(cardinality(permissions) BETWEEN 1 AND 3 AND permissions <@ ARRAY['list','read','write']::text[]),
 guest_seconds integer NOT NULL CHECK(guest_seconds BETWEEN 3600 AND 2592000),
 secret_hash text NOT NULL CHECK(secret_hash ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>=created_at+interval '1 hour' AND expires_at<=created_at+interval '30 days'),
 max_requests integer NOT NULL CHECK(max_requests BETWEEN 1 AND 200),
 requests integer NOT NULL CHECK(requests>=0 AND requests<=max_requests),
 state text NOT NULL CHECK(state IN ('open','closed')),
 operation text NOT NULL CHECK(operation IN ('publish','request','close')),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,form_id),
 FOREIGN KEY(tenant_id,partner_id,inviter_id) REFERENCES guest_delegations(tenant_id,partner_id,inviter_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX guest_registration_forms_secret ON guest_registration_forms(secret_hash);
CREATE UNIQUE INDEX guest_registration_forms_event ON guest_registration_forms(tenant_id,partner_id,changed_event_id);
CREATE INDEX guest_registration_forms_inviter ON guest_registration_forms(tenant_id,partner_id,inviter_id,created_at DESC);

-- One row per signed line. request_hash makes a retried submission (same
-- form, same client key) return the same request instead of a second one.
CREATE TABLE guest_registration_requests (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, request_id uuid NOT NULL,
 form_id uuid NOT NULL, inviter_id uuid NOT NULL,
 ordinal integer NOT NULL CHECK(ordinal BETWEEN 1 AND 200),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 name text NOT NULL CHECK(char_length(name) BETWEEN 1 AND 128 AND name !~ '[[:cntrl:]]' AND btrim(name)=name),
 email text NOT NULL CHECK(octet_length(email) BETWEEN 3 AND 254 AND email ~ '^[^[:space:][:cntrl:]@]+@[^[:space:][:cntrl:]@]+$'),
 organization text NOT NULL CHECK(char_length(organization)<=128 AND organization !~ '[[:cntrl:]]' AND btrim(organization)=organization),
 message text NOT NULL CHECK(char_length(message)<=2000 AND message !~ '[\x01-\x09\x0b-\x1f\x7f]'),
 claim_hash text NOT NULL CHECK(claim_hash ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at=created_at+interval '7 days'),
 state text NOT NULL CHECK(state IN ('pending','approved','declined')),
 operation text NOT NULL CHECK(operation IN ('submit','approve','decline')),
 decided_by uuid,
 guest_id uuid, invitation_id uuid,
 revision bigint NOT NULL CHECK(revision>=1),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,request_id),
 UNIQUE(tenant_id,partner_id,form_id,ordinal),
 UNIQUE(tenant_id,partner_id,form_id,request_hash),
 FOREIGN KEY(tenant_id,partner_id,form_id) REFERENCES guest_registration_forms(tenant_id,partner_id,form_id),
 FOREIGN KEY(tenant_id,partner_id,guest_id) REFERENCES guest_accounts(tenant_id,partner_id,guest_id),
 FOREIGN KEY(tenant_id,partner_id,invitation_id) REFERENCES guest_invitations(tenant_id,partner_id,invitation_id),
 FOREIGN KEY(tenant_id,partner_id,decided_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='pending')=(decided_by IS NULL)),
 CHECK((state='approved')=(guest_id IS NOT NULL) AND (guest_id IS NULL)=(invitation_id IS NULL))
);
CREATE UNIQUE INDEX guest_registration_requests_claim ON guest_registration_requests(claim_hash);
CREATE UNIQUE INDEX guest_registration_requests_event ON guest_registration_requests(tenant_id,partner_id,changed_event_id);
CREATE UNIQUE INDEX guest_registration_requests_guest ON guest_registration_requests(tenant_id,partner_id,guest_id) WHERE guest_id IS NOT NULL;
CREATE INDEX guest_registration_requests_inviter ON guest_registration_requests(tenant_id,partner_id,inviter_id,created_at DESC);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['guest_registration_forms','guest_registration_requests'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
-- A sheet is visible to its inviter, to an account manager, or to a request
-- presenting its link secret's digest; a request to its sheet's inviter, to
-- an account manager, or to a request presenting its claim's digest. Only
-- the inviter writes new rows; the inviter or an account manager changes
-- them, and the guards below decide which changes each may make.
CREATE POLICY guest_registration_form_reader ON guest_registration_forms AS RESTRICTIVE FOR SELECT
 USING(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id)
  OR secret_hash=nullif(current_setting('freightctl.share_secret_hash',true),''));
CREATE POLICY guest_registration_form_insert ON guest_registration_forms AS RESTRICTIVE FOR INSERT
 WITH CHECK(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY guest_registration_form_update ON guest_registration_forms AS RESTRICTIVE FOR UPDATE
 USING(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id))
 WITH CHECK(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY guest_registration_request_reader ON guest_registration_requests AS RESTRICTIVE FOR SELECT
 USING(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id)
  OR claim_hash=nullif(current_setting('freightctl.share_secret_hash',true),''));
CREATE POLICY guest_registration_request_insert ON guest_registration_requests AS RESTRICTIVE FOR INSERT
 WITH CHECK(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY guest_registration_request_update ON guest_registration_requests AS RESTRICTIVE FOR UPDATE
 USING(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id))
 WITH CHECK(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
GRANT SELECT,INSERT ON guest_registration_forms,guest_registration_requests TO freightctl_runtime;
GRANT UPDATE(requests,state,operation,revision,changed_event_id) ON guest_registration_forms TO freightctl_runtime;
GRANT UPDATE(state,operation,decided_by,guest_id,invitation_id,revision,changed_event_id) ON guest_registration_requests TO freightctl_runtime;

-- The digest an event carries for what a person typed. Name, email and
-- organization never hold a newline, so joining them with newlines before
-- the free-text message is unambiguous. STABLE because convert_to is.
CREATE FUNCTION freightctl_registration_details(n text,e text,o text,m text) RETURNS text LANGUAGE sql STABLE AS $$
 SELECT encode(sha256(convert_to('guest-registration-details.v1'||chr(10)||n||chr(10)||e||chr(10)||o||chr(10)||m,'UTF8')),'hex')
$$;

-- Sheets: published by the inviter inside its active delegation under its
-- current authority revision, counted up by one request at a time while
-- open, unexpired and still covered, and closed by the inviter or an
-- account manager. Their terms never change.
CREATE FUNCTION freightctl_guest_registration_form_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;me uuid;d public.guest_delegations;c public.credentials;open_forms integer;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me);
 IF NEW.operation='request' THEN
  -- A request shares its own submit event with the sheet's count, so one
  -- event binds the count and the line it counts.
  IF e.kind IS DISTINCT FROM 'GuestRegistrationRequestChanged' OR e.payload->>'form_id' IS DISTINCT FROM NEW.form_id::text
   OR e.payload->>'operation' IS DISTINCT FROM 'submit' OR e.payload->>'ordinal' IS DISTINCT FROM NEW.requests::text OR me IS DISTINCT FROM NEW.inviter_id THEN
   RAISE EXCEPTION 'a sign-up form counts a request only with that request''s own event' USING ERRCODE='23514';
  END IF;
 ELSIF e.kind IS DISTINCT FROM 'GuestRegistrationFormChanged' OR e.resource_id IS DISTINCT FROM NEW.form_id
  OR ARRAY(SELECT jsonb_object_keys(e.payload) ORDER BY 1)<>ARRAY['expires_at','form_id','guest_seconds','inviter_id','label','max_requests','namespace_root','operation','permissions','requests','revision','state']::text[]
  OR e.payload->>'form_id' IS DISTINCT FROM NEW.form_id::text OR e.payload->>'inviter_id' IS DISTINCT FROM NEW.inviter_id::text
  OR e.payload->>'label' IS DISTINCT FROM NEW.label OR e.payload->>'namespace_root' IS DISTINCT FROM NEW.namespace_root
  OR e.payload->'permissions' IS DISTINCT FROM to_jsonb(NEW.permissions) OR e.payload->>'guest_seconds' IS DISTINCT FROM NEW.guest_seconds::text
  OR (e.payload->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at OR e.payload->>'max_requests' IS DISTINCT FROM NEW.max_requests::text
  OR e.payload->>'requests' IS DISTINCT FROM NEW.requests::text OR e.payload->>'operation' IS DISTINCT FROM NEW.operation
  OR e.payload->>'state' IS DISTINCT FROM NEW.state OR e.payload->>'revision' IS DISTINCT FROM NEW.revision::text THEN
  RAISE EXCEPTION 'sign-up form change requires exact event proof' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  SELECT * INTO d FROM public.guest_delegations WHERE (tenant_id,partner_id,inviter_id)=(NEW.tenant_id,NEW.partner_id,NEW.inviter_id) FOR SHARE;
  SELECT * INTO c FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.inviter_id);
  IF me IS DISTINCT FROM NEW.inviter_id OR NEW.operation<>'publish' OR NEW.state<>'open' OR NEW.requests<>0 OR NEW.revision<>1
   OR NEW.permissions<>ARRAY(SELECT DISTINCT unnest(NEW.permissions) ORDER BY 1)
   OR NEW.created_at<clock_timestamp()-interval '1 minute' OR NEW.created_at>clock_timestamp()
   OR d.state IS DISTINCT FROM 'active' OR NEW.guest_seconds>d.max_days*86400
   OR c.authority_revision IS DISTINCT FROM NEW.authority_revision
   OR NOT public.freightctl_guest_covered(NEW.tenant_id,NEW.partner_id,NEW.inviter_id,NEW.namespace_root,NEW.permissions)
   OR (NEW.namespace_root<>'/' AND NOT EXISTS(SELECT 1 FROM public.namespace_entries n WHERE (n.tenant_id,n.partner_id,n.path,n.kind,n.deleted)=(NEW.tenant_id,NEW.partner_id,NEW.namespace_root,'dir',false))) THEN
   RAISE EXCEPTION 'a sign-up form is published by its inviter, inside the delegation, under its current authority' USING ERRCODE='42501';
  END IF;
  SELECT count(*) INTO open_forms FROM public.guest_registration_forms f WHERE (f.tenant_id,f.partner_id,f.inviter_id)=(NEW.tenant_id,NEW.partner_id,NEW.inviter_id) AND f.state='open' AND f.expires_at>clock_timestamp();
  IF open_forms>=20 THEN RAISE EXCEPTION 'an inviter has at most 20 open sign-up forms' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.form_id,NEW.inviter_id,NEW.authority_revision,NEW.label,NEW.namespace_root,NEW.permissions,NEW.guest_seconds,NEW.secret_hash,NEW.created_at,NEW.expires_at,NEW.max_requests)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.form_id,OLD.inviter_id,OLD.authority_revision,OLD.label,OLD.namespace_root,OLD.permissions,OLD.guest_seconds,OLD.secret_hash,OLD.created_at,OLD.expires_at,OLD.max_requests)
  OR NEW.revision<>OLD.revision+1 OR OLD.state<>'open' THEN
  RAISE EXCEPTION 'a sign-up form''s terms are fixed and a closed form stays closed' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='request' THEN
  IF NEW.state<>'open' OR NEW.requests<>OLD.requests+1 OR OLD.expires_at<=clock_timestamp()
   OR NOT EXISTS(SELECT 1 FROM public.credentials k WHERE (k.tenant_id,k.partner_id,k.actor_id,k.authority_revision)=(NEW.tenant_id,NEW.partner_id,NEW.inviter_id,NEW.authority_revision)
    AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at>clock_timestamp()))
   OR NOT public.freightctl_guest_covered(NEW.tenant_id,NEW.partner_id,NEW.inviter_id,NEW.namespace_root,NEW.permissions) THEN
   RAISE EXCEPTION 'only an open, unexpired sign-up form under its inviter''s unchanged authority takes a request' USING ERRCODE='42501';
  END IF;
 ELSIF NEW.operation='close' THEN
  IF NEW.state<>'closed' OR NEW.requests<>OLD.requests OR NOT (me=NEW.inviter_id OR public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id)) THEN
   RAISE EXCEPTION 'only the inviter or an account manager closes a sign-up form' USING ERRCODE='42501';
  END IF;
 ELSE
  RAISE EXCEPTION 'a sign-up form is published once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guest_registration_form_guard BEFORE INSERT OR UPDATE ON guest_registration_forms FOR EACH ROW EXECUTE FUNCTION freightctl_guest_registration_form_guard();
CREATE FUNCTION freightctl_guest_registration_form_kept() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'sign-up forms are records; close one instead' USING ERRCODE='23514';END $$;
CREATE TRIGGER guest_registration_form_kept BEFORE DELETE ON guest_registration_forms FOR EACH ROW EXECUTE FUNCTION freightctl_guest_registration_form_kept();

-- Requests: written once through their open sheet (sharing the event that
-- counts them), then decided once. Only the sheet's inviter approves, and
-- only by inviting exactly the person who asked: a fresh guest named as they
-- signed, in the sheet's folder with its permissions and lifetime, whose
-- pending invitation's link secret is the request's own claim. The inviter
-- or an account manager declines.
CREATE FUNCTION freightctl_guest_registration_request_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;me uuid;f public.guest_registration_forms;g public.guest_accounts;i public.guest_invitations;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.request_id,'GuestRegistrationRequestChanged');
 SELECT * INTO f FROM public.guest_registration_forms WHERE (tenant_id,partner_id,form_id)=(NEW.tenant_id,NEW.partner_id,NEW.form_id);
 IF e.event_id IS NULL OR f.form_id IS NULL OR f.inviter_id IS DISTINCT FROM NEW.inviter_id
  OR ARRAY(SELECT jsonb_object_keys(e.payload) ORDER BY 1)<>ARRAY['details_sha256','expires_at','form_id','guest_id','invitation_id','operation','ordinal','request_id','revision','state']::text[]
  OR e.payload->>'request_id' IS DISTINCT FROM NEW.request_id::text OR e.payload->>'form_id' IS DISTINCT FROM NEW.form_id::text
  OR e.payload->>'ordinal' IS DISTINCT FROM NEW.ordinal::text
  OR e.payload->>'details_sha256' IS DISTINCT FROM public.freightctl_registration_details(NEW.name,NEW.email,NEW.organization,NEW.message)
  OR (e.payload->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at
  OR e.payload->>'operation' IS DISTINCT FROM NEW.operation OR e.payload->>'state' IS DISTINCT FROM NEW.state OR e.payload->>'revision' IS DISTINCT FROM NEW.revision::text
  OR e.payload->'guest_id' IS DISTINCT FROM coalesce(to_jsonb(NEW.guest_id::text),'null'::jsonb)
  OR e.payload->'invitation_id' IS DISTINCT FROM coalesce(to_jsonb(NEW.invitation_id::text),'null'::jsonb) THEN
  RAISE EXCEPTION 'sign-up request change requires exact event proof' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF me IS DISTINCT FROM NEW.inviter_id OR NEW.operation<>'submit' OR NEW.state<>'pending' OR NEW.revision<>1
   OR NEW.decided_by IS NOT NULL OR NEW.guest_id IS NOT NULL OR NEW.invitation_id IS NOT NULL
   OR f.changed_event_id IS DISTINCT FROM NEW.changed_event_id OR f.operation<>'request' OR f.requests<>NEW.ordinal
   OR NEW.claim_hash=f.secret_hash
   OR NEW.created_at<clock_timestamp()-interval '1 minute' OR NEW.created_at>clock_timestamp() THEN
   RAISE EXCEPTION 'a sign-up request arrives through its open form' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.request_id,NEW.form_id,NEW.inviter_id,NEW.ordinal,NEW.request_hash,NEW.name,NEW.email,NEW.organization,NEW.message,NEW.claim_hash,NEW.created_at,NEW.expires_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.request_id,OLD.form_id,OLD.inviter_id,OLD.ordinal,OLD.request_hash,OLD.name,OLD.email,OLD.organization,OLD.message,OLD.claim_hash,OLD.created_at,OLD.expires_at)
  OR NEW.revision<>OLD.revision+1 OR OLD.state<>'pending' OR NEW.decided_by IS DISTINCT FROM me THEN
  RAISE EXCEPTION 'a sign-up request''s details are fixed and it is decided once, by the one deciding' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='approve' THEN
  SELECT * INTO g FROM public.guest_accounts WHERE (tenant_id,partner_id,guest_id)=(NEW.tenant_id,NEW.partner_id,NEW.guest_id);
  SELECT * INTO i FROM public.guest_invitations WHERE (tenant_id,partner_id,invitation_id)=(NEW.tenant_id,NEW.partner_id,NEW.invitation_id);
  IF NEW.state<>'approved' OR me IS DISTINCT FROM NEW.inviter_id OR OLD.expires_at<=clock_timestamp()
   OR g.inviter_id IS DISTINCT FROM NEW.inviter_id OR g.state IS DISTINCT FROM 'invited' OR g.revision<>1 OR g.label IS DISTINCT FROM NEW.name
   OR g.namespace_root IS DISTINCT FROM f.namespace_root OR g.permissions IS DISTINCT FROM f.permissions
   OR g.expires_at IS DISTINCT FROM g.created_at+make_interval(secs=>f.guest_seconds) OR g.created_at<clock_timestamp()-interval '1 minute'
   OR i.guest_id IS DISTINCT FROM NEW.guest_id OR i.secret_hash IS DISTINCT FROM NEW.claim_hash OR i.purpose IS DISTINCT FROM 'invite'
   OR i.state IS DISTINCT FROM 'pending' OR i.revision<>1 THEN
   RAISE EXCEPTION 'approval invites exactly the person who asked into the form''s folder' USING ERRCODE='42501';
  END IF;
 ELSIF NEW.operation='decline' THEN
  IF NEW.state<>'declined' OR NEW.guest_id IS NOT NULL OR NEW.invitation_id IS NOT NULL
   OR NOT (me=NEW.inviter_id OR public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id)) THEN
   RAISE EXCEPTION 'only the inviter or an account manager declines a sign-up request' USING ERRCODE='42501';
  END IF;
 ELSE
  RAISE EXCEPTION 'a sign-up request is submitted once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guest_registration_request_guard BEFORE INSERT OR UPDATE ON guest_registration_requests FOR EACH ROW EXECUTE FUNCTION freightctl_guest_registration_request_guard();
CREATE FUNCTION freightctl_guest_registration_request_kept() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'sign-up requests are records; decline one instead' USING ERRCODE='23514';END $$;
CREATE TRIGGER guest_registration_request_kept BEFORE DELETE ON guest_registration_requests FOR EACH ROW EXECUTE FUNCTION freightctl_guest_registration_request_kept();

-- Publishing, closing, approving and declining keep their idempotency
-- receipts beside the other guest commands.
CREATE OR REPLACE FUNCTION freightctl_guest_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'guest command receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.resource_id)
  AND e.kind IN ('GuestDelegationChanged','GuestAccountChanged','GuestInvitationChanged','GuestRegistrationFormChanged','GuestRegistrationRequestChanged')) THEN
  RAISE EXCEPTION 'guest command receipt requires its event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

REVOKE ALL ON FUNCTION freightctl_guest_registration_form_guard(),freightctl_guest_registration_form_kept(),freightctl_guest_registration_request_guard(),freightctl_guest_registration_request_kept() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_registration_details(text,text,text,text) TO freightctl_runtime;
