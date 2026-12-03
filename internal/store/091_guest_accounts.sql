-- Temporary guest accounts that a regular user invites into delegated folders.
--
-- ELI5: an administrator gives one colleague, the inviter, a visitor badge
-- printer. The printer only prints badges for the folders the administrator
-- listed (at most 8), with at most list, read and write, lasting at most a set
-- number of days, and only so many at once. The inviter prints a badge for a
-- visitor: a guest account with one folder, its permissions and an expiry.
-- The badge is mailed as an invitation, a link secret plus a passcode sent a
-- different way. The visitor redeems it once and receives their own
-- credential. If they lose it, the inviter mails a recovery invitation; the
-- old credential stops when the new one is issued. The inviter or an
-- administrator can revoke the badge at any time.
--
-- A guest is never more than the badge and the printer behind it: it works
-- only while it is unexpired, the delegation still lists its folder and
-- permissions, and the inviter's own credential is current and still covers
-- that folder and those permissions. Any change that breaks this stops the
-- guest's next request; nothing has to be cleaned up first.

CREATE TABLE guest_delegations (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, inviter_id uuid NOT NULL,
 folders text[] NOT NULL CHECK(cardinality(folders) BETWEEN 1 AND 8),
 permissions text[] NOT NULL CHECK(cardinality(permissions) BETWEEN 1 AND 3 AND permissions <@ ARRAY['list','read','write']::text[]),
 max_days integer NOT NULL CHECK(max_days BETWEEN 1 AND 30),
 max_guests integer NOT NULL CHECK(max_guests BETWEEN 1 AND 50),
 state text NOT NULL CHECK(state IN ('active','withdrawn')),
 operation text NOT NULL CHECK(operation IN ('grant','withdraw')),
 granted_by uuid NOT NULL,
 revision bigint NOT NULL CHECK(revision>=1),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,inviter_id),
 FOREIGN KEY(tenant_id,partner_id,inviter_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,granted_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX guest_delegations_event ON guest_delegations(tenant_id,partner_id,changed_event_id);

-- One row per guest. The guest's credential row (credentials) exists only
-- after the first redemption; until then the guest is "invited".
CREATE TABLE guest_accounts (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, guest_id uuid NOT NULL,
 inviter_id uuid NOT NULL CHECK(inviter_id<>guest_id),
 label text NOT NULL CHECK(char_length(label) BETWEEN 1 AND 128 AND label !~ '[[:cntrl:]]' AND btrim(label)=label),
 namespace_root text NOT NULL CHECK(left(namespace_root,1)='/' AND octet_length(namespace_root)<=1024),
 permissions text[] NOT NULL CHECK(cardinality(permissions) BETWEEN 1 AND 3 AND permissions <@ ARRAY['list','read','write']::text[]),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>created_at AND expires_at<=created_at+interval '30 days'),
 state text NOT NULL CHECK(state IN ('invited','active','revoked')),
 operation text NOT NULL CHECK(operation IN ('invite','redeem','revoke')),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,guest_id),
 FOREIGN KEY(tenant_id,partner_id,inviter_id) REFERENCES guest_delegations(tenant_id,partner_id,inviter_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX guest_accounts_event ON guest_accounts(tenant_id,partner_id,changed_event_id);
CREATE INDEX guest_accounts_inviter ON guest_accounts(tenant_id,partner_id,inviter_id,created_at DESC);

-- An invitation is a single-use envelope: a link secret and a passcode,
-- issued under the inviter's exact current credential and authority
-- revision. "invite" makes the guest's first credential; "recover" replaces
-- it. At most one invitation per guest is pending at a time.
CREATE TABLE guest_invitations (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, invitation_id uuid NOT NULL,
 guest_id uuid NOT NULL, inviter_id uuid NOT NULL,
 credential_hash text NOT NULL CHECK(credential_hash ~ '^[0-9a-f]{64}$'),
 authority_revision bigint NOT NULL CHECK(authority_revision>=1),
 purpose text NOT NULL CHECK(purpose IN ('invite','recover')),
 secret_hash text NOT NULL CHECK(secret_hash ~ '^[0-9a-f]{64}$'),
 passcode_hash text NOT NULL CHECK(passcode_hash ~ '^[0-9a-f]{64}$' AND passcode_hash<>secret_hash),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>=created_at+interval '5 minutes' AND expires_at<=created_at+interval '7 days'),
 failures integer NOT NULL CHECK(failures BETWEEN 0 AND 5),
 state text NOT NULL CHECK(state IN ('pending','redeemed','locked','withdrawn')),
 operation text NOT NULL CHECK(operation IN ('issue','redeem','fail','withdraw')),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,invitation_id),
 FOREIGN KEY(tenant_id,partner_id,guest_id) REFERENCES guest_accounts(tenant_id,partner_id,guest_id),
 FOREIGN KEY(tenant_id,partner_id,inviter_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='locked')=(failures=5))
);
CREATE UNIQUE INDEX guest_invitations_secret ON guest_invitations(secret_hash);
CREATE UNIQUE INDEX guest_invitations_event ON guest_invitations(tenant_id,partner_id,changed_event_id);
CREATE UNIQUE INDEX guest_invitations_pending ON guest_invitations(tenant_id,partner_id,guest_id) WHERE state='pending';

-- The guest's credential journal. Each row is one credential fact (issued,
-- rotated or revoked) and is the only way a guest credential row is written.
CREATE TABLE guest_credentials (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, guest_id uuid NOT NULL,
 revision bigint NOT NULL CHECK(revision>=1),
 operation text NOT NULL CHECK(operation IN ('issue','rotate','revoke')),
 credential_hash text CHECK(credential_hash ~ '^[0-9a-f]{64}$'),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,guest_id,revision),
 UNIQUE(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,guest_id) REFERENCES guest_accounts(tenant_id,partner_id,guest_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((operation='revoke')=(credential_hash IS NULL))
);

CREATE TABLE guest_commands (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 resource_id uuid NOT NULL, event_id uuid NOT NULL,
 result jsonb NOT NULL CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=16384),
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['guest_delegations','guest_accounts','guest_invitations','guest_credentials','guest_commands'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
-- Delegations, guest rows and the credential journal hold no secrets and are
-- read during authentication, before the actor is known, like credentials.
-- An invitation is visible to its inviter, to an account manager, or to a
-- request presenting its link secret's digest.
CREATE POLICY guest_invitation_reader ON guest_invitations AS RESTRICTIVE FOR SELECT
 USING(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id)
  OR secret_hash=nullif(current_setting('freightctl.share_secret_hash',true),''));
CREATE POLICY guest_invitation_insert ON guest_invitations AS RESTRICTIVE FOR INSERT
 WITH CHECK(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY guest_invitation_update ON guest_invitations AS RESTRICTIVE FOR UPDATE
 USING(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id))
 WITH CHECK(inviter_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY guest_command_identity ON guest_commands AS RESTRICTIVE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
GRANT SELECT,INSERT ON guest_delegations,guest_accounts,guest_invitations,guest_credentials,guest_commands TO freightctl_runtime;
GRANT UPDATE(folders,permissions,max_days,max_guests,state,operation,granted_by,revision,changed_event_id) ON guest_delegations TO freightctl_runtime;
GRANT UPDATE(state,operation,revision,changed_event_id) ON guest_accounts TO freightctl_runtime;
GRANT UPDATE(failures,state,operation,revision,changed_event_id) ON guest_invitations TO freightctl_runtime;

-- p is root itself or somewhere beneath it. Both are canonical virtual paths.
CREATE FUNCTION freightctl_path_within(p text, root text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT root='/' OR p=root OR left(p,length(root)+1)=root||'/'
$$;

-- Does the inviter's delegation, and the inviter's own current credential,
-- still cover this folder and these permissions? Shared by invitation,
-- redemption and every guest authentication.
CREATE FUNCTION freightctl_guest_covered(t uuid,p uuid,inviter uuid,root text,perms text[]) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS(SELECT 1 FROM public.guest_delegations d JOIN public.credentials c ON (c.tenant_id,c.partner_id,c.actor_id)=(d.tenant_id,d.partner_id,d.inviter_id)
  WHERE (d.tenant_id,d.partner_id,d.inviter_id)=(t,p,inviter) AND d.state='active'
   AND perms <@ d.permissions AND perms <@ c.permissions
   AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
   AND public.freightctl_path_within(root,c.namespace_root)
   AND EXISTS(SELECT 1 FROM unnest(d.folders) f WHERE public.freightctl_path_within(root,f))
   AND NOT EXISTS(SELECT 1 FROM public.guest_accounts i WHERE (i.tenant_id,i.partner_id,i.guest_id)=(t,p,inviter)))
$$;

-- Authentication asks this for every credential. An ordinary account has no
-- guest row and is unaffected. A guest must be active, unexpired and still
-- covered, judged against the credential row it actually presents.
CREATE FUNCTION freightctl_guest_live(t uuid,p uuid,a uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT NOT EXISTS(SELECT 1 FROM public.guest_accounts g WHERE (g.tenant_id,g.partner_id,g.guest_id)=(t,p,a))
  OR EXISTS(SELECT 1 FROM public.guest_accounts g JOIN public.credentials c ON (c.tenant_id,c.partner_id,c.actor_id)=(g.tenant_id,g.partner_id,g.guest_id)
   WHERE (g.tenant_id,g.partner_id,g.guest_id)=(t,p,a) AND g.state='active' AND g.expires_at>clock_timestamp()
    AND c.revoked_at IS NULL AND c.expires_at IS NOT NULL AND c.expires_at<=g.expires_at
    AND public.freightctl_guest_covered(t,p,g.inviter_id,c.namespace_root,c.permissions))
$$;

-- An administrator (admin and accounts_manage at the partner root) grants,
-- changes or withdraws one inviter's delegation with an exact
-- GuestDelegationChanged event. Folders are sorted, distinct, existing
-- directories inside the inviter's own root. A guest cannot be an inviter.
CREATE FUNCTION freightctl_guest_delegation_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;me uuid;c public.credentials;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.inviter_id,'GuestDelegationChanged');
 IF e IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.granted_by IS DISTINCT FROM me
  OR ARRAY(SELECT jsonb_object_keys(e) ORDER BY 1)<>ARRAY['folders','inviter_id','max_days','max_guests','operation','permissions','revision','state']::text[]
  OR e->>'inviter_id' IS DISTINCT FROM NEW.inviter_id::text OR e->'folders' IS DISTINCT FROM to_jsonb(NEW.folders) OR e->'permissions' IS DISTINCT FROM to_jsonb(NEW.permissions)
  OR e->>'max_days' IS DISTINCT FROM NEW.max_days::text OR e->>'max_guests' IS DISTINCT FROM NEW.max_guests::text
  OR e->>'operation' IS DISTINCT FROM NEW.operation OR e->>'state' IS DISTINCT FROM NEW.state OR e->>'revision' IS DISTINCT FROM NEW.revision::text THEN
  RAISE EXCEPTION 'guest delegation requires an account manager and exact event proof' USING ERRCODE='42501';
 END IF;
 IF NEW.folders<>ARRAY(SELECT DISTINCT unnest(NEW.folders) ORDER BY 1) OR NEW.permissions<>ARRAY(SELECT DISTINCT unnest(NEW.permissions) ORDER BY 1) THEN
  RAISE EXCEPTION 'delegated folders and permissions are sorted and distinct' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 OR NEW.operation<>'grant' OR NEW.state<>'active' THEN RAISE EXCEPTION 'a delegation starts granted' USING ERRCODE='23514';END IF;
 ELSE
  IF NEW.inviter_id<>OLD.inviter_id OR NEW.revision<>OLD.revision+1 THEN RAISE EXCEPTION 'a delegation keeps its inviter and advances by one' USING ERRCODE='23514';END IF;
  IF NEW.operation='withdraw' AND NOT (OLD.state='active' AND NEW.state='withdrawn' AND (NEW.folders,NEW.permissions,NEW.max_days,NEW.max_guests)=(OLD.folders,OLD.permissions,OLD.max_days,OLD.max_guests)) THEN
   RAISE EXCEPTION 'withdrawal changes only the state' USING ERRCODE='23514';
  END IF;
  IF NEW.operation='grant' AND NEW.state<>'active' THEN RAISE EXCEPTION 'a grant is active' USING ERRCODE='23514';END IF;
 END IF;
 IF NEW.state='active' THEN
  SELECT * INTO c FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.inviter_id);
  IF c.actor_id IS NULL OR c.revoked_at IS NOT NULL OR (c.expires_at IS NOT NULL AND c.expires_at<=clock_timestamp())
   OR EXISTS(SELECT 1 FROM public.guest_accounts g WHERE (g.tenant_id,g.partner_id,g.guest_id)=(NEW.tenant_id,NEW.partner_id,NEW.inviter_id))
   OR EXISTS(SELECT 1 FROM unnest(NEW.folders) f WHERE NOT public.freightctl_path_within(f,c.namespace_root)
    OR (f<>'/' AND NOT EXISTS(SELECT 1 FROM public.namespace_entries n WHERE (n.tenant_id,n.partner_id,n.path,n.kind,n.deleted)=(NEW.tenant_id,NEW.partner_id,f,'dir',false)))) THEN
   RAISE EXCEPTION 'a delegation names a current non-guest inviter and existing folders inside its root' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guest_delegation_guard BEFORE INSERT OR UPDATE ON guest_delegations FOR EACH ROW EXECUTE FUNCTION freightctl_guest_delegation_guard();

-- Guest rows: the inviter invites, redemption (running under the inviter's
-- credential) activates, and the inviter or an account manager revokes.
-- Folder, permissions, label and expiry never change after the invitation.
CREATE FUNCTION freightctl_guest_account_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;me uuid;d public.guest_delegations;i public.guest_invitations;open_count integer;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me);
 IF NEW.operation='redeem' THEN
  -- Redemption shares the invitation's own redeem event, so one event binds
  -- the invitation, the guest row and the credential journal together.
  SELECT * INTO i FROM public.guest_invitations WHERE (tenant_id,partner_id,changed_event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id);
  IF e.kind IS DISTINCT FROM 'GuestInvitationChanged' OR e.resource_id IS DISTINCT FROM i.invitation_id OR i.guest_id IS DISTINCT FROM NEW.guest_id
   OR i.state<>'redeemed' OR i.operation<>'redeem' OR e.payload->>'operation' IS DISTINCT FROM 'redeem' OR me IS DISTINCT FROM NEW.inviter_id THEN
   RAISE EXCEPTION 'guest activation requires its redeemed invitation' USING ERRCODE='23514';
  END IF;
 ELSIF e.kind IS DISTINCT FROM 'GuestAccountChanged' OR e.resource_id IS DISTINCT FROM NEW.guest_id
  OR ARRAY(SELECT jsonb_object_keys(e.payload) ORDER BY 1)<>ARRAY['expires_at','guest_id','inviter_id','label','namespace_root','operation','permissions','revision','state']::text[]
  OR e.payload->>'guest_id' IS DISTINCT FROM NEW.guest_id::text OR e.payload->>'inviter_id' IS DISTINCT FROM NEW.inviter_id::text
  OR e.payload->>'label' IS DISTINCT FROM NEW.label OR e.payload->>'namespace_root' IS DISTINCT FROM NEW.namespace_root
  OR e.payload->'permissions' IS DISTINCT FROM to_jsonb(NEW.permissions) OR (e.payload->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at
  OR e.payload->>'operation' IS DISTINCT FROM NEW.operation OR e.payload->>'state' IS DISTINCT FROM NEW.state OR e.payload->>'revision' IS DISTINCT FROM NEW.revision::text THEN
  RAISE EXCEPTION 'guest change requires exact event proof' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  SELECT * INTO d FROM public.guest_delegations WHERE (tenant_id,partner_id,inviter_id)=(NEW.tenant_id,NEW.partner_id,NEW.inviter_id) FOR SHARE;
  IF me IS DISTINCT FROM NEW.inviter_id OR NEW.operation<>'invite' OR NEW.state<>'invited' OR NEW.revision<>1
   OR NEW.permissions<>ARRAY(SELECT DISTINCT unnest(NEW.permissions) ORDER BY 1)
   OR NEW.created_at<clock_timestamp()-interval '1 minute' OR NEW.created_at>clock_timestamp()
   OR NEW.expires_at>NEW.created_at+make_interval(days=>d.max_days) OR NEW.expires_at<NEW.created_at+interval '1 hour'
   OR NOT public.freightctl_guest_covered(NEW.tenant_id,NEW.partner_id,NEW.inviter_id,NEW.namespace_root,NEW.permissions)
   OR (NEW.namespace_root<>'/' AND NOT EXISTS(SELECT 1 FROM public.namespace_entries n WHERE (n.tenant_id,n.partner_id,n.path,n.kind,n.deleted)=(NEW.tenant_id,NEW.partner_id,NEW.namespace_root,'dir',false)))
   OR EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.guest_id)) THEN
   RAISE EXCEPTION 'a guest is invited by its inviter, inside the delegation, with a bounded expiry' USING ERRCODE='42501';
  END IF;
  SELECT count(*) INTO open_count FROM public.guest_accounts g WHERE (g.tenant_id,g.partner_id,g.inviter_id)=(NEW.tenant_id,NEW.partner_id,NEW.inviter_id) AND g.state IN ('invited','active') AND g.expires_at>clock_timestamp();
  IF open_count>=d.max_guests THEN RAISE EXCEPTION 'the delegation''s guest limit is reached' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.guest_id,NEW.inviter_id,NEW.label,NEW.namespace_root,NEW.permissions,NEW.created_at,NEW.expires_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.guest_id,OLD.inviter_id,OLD.label,OLD.namespace_root,OLD.permissions,OLD.created_at,OLD.expires_at)
  OR NEW.revision<>OLD.revision+1 OR OLD.state NOT IN ('invited','active') THEN
  RAISE EXCEPTION 'a guest''s folder, permissions and expiry are fixed; a revoked guest stays revoked' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='redeem' THEN
  IF NEW.state<>'active' OR OLD.expires_at<=clock_timestamp() OR NOT public.freightctl_guest_covered(NEW.tenant_id,NEW.partner_id,NEW.inviter_id,NEW.namespace_root,NEW.permissions) THEN
   RAISE EXCEPTION 'only an unexpired, covered guest is activated' USING ERRCODE='42501';
  END IF;
 ELSIF NEW.operation='revoke' THEN
  IF NEW.state<>'revoked' OR NOT (me=NEW.inviter_id OR public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id)) THEN
   RAISE EXCEPTION 'only the inviter or an account manager revokes a guest' USING ERRCODE='42501';
  END IF;
 ELSE
  RAISE EXCEPTION 'a guest is invited once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guest_account_guard BEFORE INSERT OR UPDATE ON guest_accounts FOR EACH ROW EXECUTE FUNCTION freightctl_guest_account_guard();

-- Invitations: issued by the inviter under its exact current credential,
-- redeemed once while pending and unexpired, five wrong passcodes lock one,
-- and the inviter or an account manager can withdraw a pending one.
CREATE FUNCTION freightctl_guest_invitation_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p jsonb;me uuid;g public.guest_accounts;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.invitation_id,'GuestInvitationChanged');
 IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['credential_sha256','expires_at','failures','guest_id','invitation_id','operation','purpose','revision','state']::text[]
  OR p->>'invitation_id' IS DISTINCT FROM NEW.invitation_id::text OR p->>'guest_id' IS DISTINCT FROM NEW.guest_id::text
  OR p->>'purpose' IS DISTINCT FROM NEW.purpose OR (p->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at
  OR p->>'failures' IS DISTINCT FROM NEW.failures::text OR p->>'operation' IS DISTINCT FROM NEW.operation
  OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'revision' IS DISTINCT FROM NEW.revision::text
  OR (NEW.operation='redeem')<>(jsonb_typeof(p->'credential_sha256')='string') OR (NEW.operation<>'redeem' AND p->'credential_sha256'<>'null'::jsonb)
  OR me IS DISTINCT FROM (CASE WHEN NEW.operation='withdraw' AND public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) THEN me ELSE NEW.inviter_id END) THEN
  RAISE EXCEPTION 'guest invitation change requires exact event proof by its inviter' USING ERRCODE='23514';
 END IF;
 SELECT * INTO g FROM public.guest_accounts WHERE (tenant_id,partner_id,guest_id)=(NEW.tenant_id,NEW.partner_id,NEW.guest_id);
 IF TG_OP='INSERT' THEN
  IF NEW.operation<>'issue' OR NEW.state<>'pending' OR NEW.failures<>0 OR NEW.revision<>1 OR g.inviter_id IS DISTINCT FROM NEW.inviter_id OR g.state NOT IN ('invited','active')
   OR NEW.purpose<>(CASE g.state WHEN 'invited' THEN 'invite' WHEN 'active' THEN 'recover' END)
   OR NEW.created_at<clock_timestamp()-interval '1 minute' OR NEW.created_at>clock_timestamp() OR NEW.expires_at>g.expires_at
   OR NOT public.freightctl_guest_covered(NEW.tenant_id,NEW.partner_id,g.inviter_id,g.namespace_root,g.permissions)
   OR NOT EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.token_hash,c.authority_revision)=(NEW.tenant_id,NEW.partner_id,NEW.inviter_id,NEW.credential_hash,NEW.authority_revision)
    AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) THEN
   RAISE EXCEPTION 'an invitation binds its inviter''s current credential and a covered guest' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.invitation_id,NEW.guest_id,NEW.inviter_id,NEW.credential_hash,NEW.authority_revision,NEW.purpose,NEW.secret_hash,NEW.passcode_hash,NEW.created_at,NEW.expires_at)
  IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.invitation_id,OLD.guest_id,OLD.inviter_id,OLD.credential_hash,OLD.authority_revision,OLD.purpose,OLD.secret_hash,OLD.passcode_hash,OLD.created_at,OLD.expires_at)
  OR NEW.revision<>OLD.revision+1 OR OLD.state<>'pending' THEN
  RAISE EXCEPTION 'an invitation''s binding is immutable and only a pending one changes' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='redeem' AND NOT (NEW.state='redeemed' AND NEW.failures=0 AND OLD.expires_at>clock_timestamp() AND g.state IN ('invited','active')
   AND NEW.purpose=(CASE g.state WHEN 'invited' THEN 'invite' ELSE 'recover' END)
   AND EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.token_hash,c.authority_revision)=(NEW.tenant_id,NEW.partner_id,NEW.inviter_id,NEW.credential_hash,NEW.authority_revision)
    AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))) THEN
  RAISE EXCEPTION 'invalid invitation redemption' USING ERRCODE='23514';
 ELSIF NEW.operation='fail' AND NOT (NEW.failures=OLD.failures+1 AND NEW.state=(CASE WHEN NEW.failures=5 THEN 'locked' ELSE 'pending' END)) THEN
  RAISE EXCEPTION 'invalid invitation passcode failure' USING ERRCODE='23514';
 ELSIF NEW.operation='withdraw' AND NOT (NEW.state='withdrawn' AND NEW.failures=OLD.failures) THEN
  RAISE EXCEPTION 'invalid invitation withdrawal' USING ERRCODE='23514';
 ELSIF NEW.operation='issue' THEN
  RAISE EXCEPTION 'an invitation is issued once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guest_invitation_guard BEFORE INSERT OR UPDATE ON guest_invitations FOR EACH ROW EXECUTE FUNCTION freightctl_guest_invitation_guard();

CREATE FUNCTION freightctl_guest_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'guest command receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.resource_id)
  AND e.kind IN ('GuestDelegationChanged','GuestAccountChanged','GuestInvitationChanged')) THEN
  RAISE EXCEPTION 'guest command receipt requires its event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guest_command_guard BEFORE INSERT OR UPDATE OR DELETE ON guest_commands FOR EACH ROW EXECUTE FUNCTION freightctl_guest_command_guard();

-- The only writer of a guest's credential row. It runs as the isolated,
-- non-login freightctl_accounts_writer role (the runtime can only read
-- credentials) and writes exactly what one journal row proves:
--   issue   first redemption: a new credential with the guest's fixed
--           folder, permissions, label and expiry
--   rotate  recovery redemption: only the credential digest changes
--   revoke  the guest row was revoked in this same event
CREATE FUNCTION freightctl_project_guest_credential() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
DECLARE me uuid;g public.guest_accounts;i public.guest_invitations;c public.credentials;e public.events;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 IF NOT public.freightctl_guest_writer_safe() THEN RAISE EXCEPTION 'guest credential writer is not isolated' USING ERRCODE='42501';END IF;
 SELECT * INTO g FROM public.guest_accounts WHERE (tenant_id,partner_id,guest_id)=(NEW.tenant_id,NEW.partner_id,NEW.guest_id);
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,me);
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':'||NEW.guest_id::text||':browser-sessions',0));
 SELECT * INTO c FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.guest_id) FOR UPDATE;
 IF e.event_id IS NULL OR g.changed_event_id IS DISTINCT FROM NEW.event_id OR g.revision IS DISTINCT FROM NEW.revision THEN
  RAISE EXCEPTION 'a guest credential change requires the guest change in the same event' USING ERRCODE='23514';
 END IF;
 IF NEW.operation IN ('issue','rotate') THEN
  SELECT * INTO i FROM public.guest_invitations WHERE (tenant_id,partner_id,changed_event_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id);
  IF g.operation<>'redeem' OR g.state<>'active' OR me IS DISTINCT FROM g.inviter_id OR i.guest_id IS DISTINCT FROM NEW.guest_id OR i.state<>'redeemed'
   OR i.purpose<>(CASE NEW.operation WHEN 'issue' THEN 'invite' ELSE 'recover' END) OR e.payload->>'credential_sha256' IS DISTINCT FROM NEW.credential_hash
   OR NOT public.freightctl_guest_covered(NEW.tenant_id,NEW.partner_id,g.inviter_id,g.namespace_root,g.permissions) THEN
   RAISE EXCEPTION 'a guest credential is issued only by its redeemed invitation' USING ERRCODE='42501';
  END IF;
  IF NEW.operation='issue' THEN
   IF c.actor_id IS NOT NULL THEN RAISE EXCEPTION 'a guest credential is issued once' USING ERRCODE='23514';END IF;
   IF (SELECT count(*) FROM public.credentials)>=10000 THEN RAISE EXCEPTION 'account admission bound reached' USING ERRCODE='23514';END IF;
   INSERT INTO public.credentials(tenant_id,partner_id,actor_id,token_hash,permissions,namespace_root,account_label,expires_at,account_event_id)
    VALUES(NEW.tenant_id,NEW.partner_id,NEW.guest_id,NEW.credential_hash,g.permissions,g.namespace_root,g.label,g.expires_at,NEW.event_id);
  ELSE
   IF c.actor_id IS NULL OR c.revoked_at IS NOT NULL OR c.token_hash=NEW.credential_hash THEN RAISE EXCEPTION 'recovery replaces a current guest credential' USING ERRCODE='23514';END IF;
   UPDATE public.credentials SET token_hash=NEW.credential_hash,account_event_id=NEW.event_id WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.guest_id);
  END IF;
 ELSE
  IF g.operation<>'revoke' OR g.state<>'revoked' OR e.kind<>'GuestAccountChanged' OR c.actor_id IS NULL OR c.revoked_at IS NOT NULL THEN
   RAISE EXCEPTION 'a guest credential is revoked with its guest' USING ERRCODE='23514';
  END IF;
  UPDATE public.credentials SET revoked_at=e.happened_at,account_event_id=NEW.event_id WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.guest_id);
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guest_credential_projection AFTER INSERT ON guest_credentials FOR EACH ROW EXECUTE FUNCTION freightctl_project_guest_credential();
CREATE FUNCTION freightctl_guest_credential_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'the guest credential journal is append-only' USING ERRCODE='23514';END $$;
CREATE TRIGGER guest_credential_immutable BEFORE UPDATE OR DELETE ON guest_credentials FOR EACH ROW EXECUTE FUNCTION freightctl_guest_credential_immutable();

CREATE FUNCTION freightctl_guest_writer_safe() RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS(SELECT 1 FROM pg_roles r JOIN pg_proc f ON f.oid='public.freightctl_project_guest_credential()'::regprocedure AND f.proowner=r.oid
 WHERE r.rolname='freightctl_accounts_writer' AND NOT(r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND f.prosecdef AND 'row_security=on'=ANY(f.proconfig) AND EXISTS(SELECT 1 FROM unnest(f.proconfig) c WHERE replace(c,' ','')='search_path=pg_catalog,public,pg_temp')
 AND NOT has_function_privilege('freightctl_runtime',f.oid,'EXECUTE') AND NOT has_schema_privilege(r.oid,'public','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relowner=r.oid))
$$;

GRANT SELECT ON guest_delegations,guest_accounts,guest_invitations,guest_credentials TO freightctl_accounts_writer;
GRANT CREATE ON SCHEMA public TO freightctl_accounts_writer;
ALTER FUNCTION freightctl_project_guest_credential() OWNER TO freightctl_accounts_writer;
REVOKE CREATE ON SCHEMA public FROM freightctl_accounts_writer;
REVOKE ALL ON FUNCTION freightctl_project_guest_credential(),freightctl_guest_delegation_guard(),freightctl_guest_account_guard(),freightctl_guest_invitation_guard(),freightctl_guest_command_guard(),freightctl_guest_credential_immutable() FROM PUBLIC;
-- The helpers stay callable by the runtime and the writer: they only read
-- rows those roles can already see.
GRANT EXECUTE ON FUNCTION freightctl_path_within(text,text),freightctl_guest_covered(uuid,uuid,uuid,text,text[]),freightctl_guest_live(uuid,uuid,uuid),freightctl_guest_writer_safe() TO freightctl_runtime,freightctl_accounts_writer;
