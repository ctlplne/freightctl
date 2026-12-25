-- What a person hands out may outlast their sign-in.
--
-- Share links, packages, secure forms, guest invitations and guests all act
-- with their creator's authority each time they are used. Somebody who signs
-- in through an identity provider gets a new credential at every sign-in,
-- good for minutes or hours. So their links stopped at the next sign-in or
-- after 15 minutes, whichever came first: like a cloakroom that stops giving
-- out coats the moment its attendant goes to lunch.
--
-- An account manager may now say how many days after a person's latest
-- sign-in the things they handed out keep working. Without such a rule
-- everything stays as it was. The days are the answer to a question that
-- freightctl cannot settle: somebody who left the company and somebody on
-- holiday look the same until the identity provider is asked again, which
-- happens only when they sign in.
--
-- The rule never helps a link past something freightctl does know. A revoked
-- account, a rotated credential, changed permissions or a changed folder
-- move the account's authority stamp and end every link at once, as before.

-- When the account last signed in through its identity provider under the
-- authority it has now. Only the trigger below sets it. It is empty for
-- accounts that do not sign in that way, and from the moment the authority
-- stamp moves until the next sign-in.
ALTER TABLE credentials ADD COLUMN signed_in_at timestamptz;

-- Creating a renewable account and renewing it are the two things that only a
-- sign-in does. A renewal is the one change of the credential proof that
-- leaves the stamp alone (migrations 148 and 149), so that is how it is told
-- here. The name sorts after credential_revision: triggers run in that order,
-- and the stamp has to be settled first.
CREATE FUNCTION freightctl_credential_signed_in() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  NEW.signed_in_at:=CASE WHEN NEW.renewable THEN clock_timestamp() END;
 ELSIF NEW.authority_revision<>OLD.authority_revision OR NEW.revoked_at IS NOT NULL THEN
  NEW.signed_in_at:=NULL;
 ELSIF NEW.token_hash<>OLD.token_hash THEN
  NEW.signed_in_at:=clock_timestamp();
 ELSE
  NEW.signed_in_at:=OLD.signed_in_at;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER credential_signed_in BEFORE INSERT OR UPDATE ON credentials FOR EACH ROW EXECUTE FUNCTION freightctl_credential_signed_in();

-- One rule per partner. grace_days is NULL when it is off.
CREATE TABLE link_grace_policies (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL,
 grace_days integer CHECK(grace_days BETWEEN 1 AND 90),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_by uuid NOT NULL,
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id),
 FOREIGN KEY(tenant_id,partner_id) REFERENCES partners(tenant_id,partner_id),
 FOREIGN KEY(tenant_id,partner_id,changed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX link_grace_policies_event ON link_grace_policies(tenant_id,partner_id,changed_event_id);
ALTER TABLE link_grace_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE link_grace_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON link_grace_policies USING (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid);
-- Opening a link reads the rule before it knows for whom, so any transaction
-- of the partner may read it; only account managers write.
CREATE POLICY link_grace_insert ON link_grace_policies AS RESTRICTIVE FOR INSERT TO freightctl_runtime WITH CHECK (freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY link_grace_update ON link_grace_policies AS RESTRICTIVE FOR UPDATE TO freightctl_runtime
 USING (freightctl_account_manager(tenant_id,partner_id)) WITH CHECK (freightctl_account_manager(tenant_id,partner_id));
REVOKE ALL ON link_grace_policies FROM PUBLIC;
GRANT SELECT,INSERT ON link_grace_policies TO freightctl_runtime;
GRANT UPDATE(grace_days,revision,changed_by,changed_event_id) ON link_grace_policies TO freightctl_runtime;
-- The writer of guest credentials asks whether the inviter still covers the
-- guest, and that now depends on the rule.
GRANT SELECT ON link_grace_policies TO freightctl_accounts_writer;

CREATE FUNCTION freightctl_link_grace_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE e jsonb;me uuid;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'a link rule is turned off, never deleted' USING ERRCODE='23514';END IF;
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.partner_id,'LinkGraceChanged');
 IF e IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.changed_by IS DISTINCT FROM me
  OR e IS DISTINCT FROM jsonb_build_object('grace_days',NEW.grace_days,'revision',NEW.revision) THEN
  RAISE EXCEPTION 'a link rule change requires an account manager and its exact event' USING ERRCODE='42501';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 THEN RAISE EXCEPTION 'a link rule starts at revision 1' USING ERRCODE='23514';END IF;
 ELSIF (NEW.tenant_id,NEW.partner_id)<>(OLD.tenant_id,OLD.partner_id) OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'a link rule advances one revision at a time' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER link_grace_guard BEFORE INSERT OR UPDATE OR DELETE ON link_grace_policies FOR EACH ROW EXECUTE FUNCTION freightctl_link_grace_guard();

-- Until when the rule keeps alive what an account handed out that signed in
-- at s: NULL without a rule or without such a sign-in.
CREATE FUNCTION freightctl_links_until(t uuid,p uuid,s timestamptz) RETURNS timestamptz LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT s+make_interval(days=>g.grace_days) FROM public.link_grace_policies g WHERE (g.tenant_id,g.partner_id)=(t,p)
$$;

-- Whether a link still has its creator's authority: the account carries the
-- same authority stamp as when the link was made, is not revoked, and either
-- the very credential that made the link is still good or the rule covers it.
CREATE FUNCTION freightctl_link_creator_live(t uuid,p uuid,a uuid,credential text,authority bigint) RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.authority_revision)=(t,p,a,authority) AND c.revoked_at IS NULL
  AND ((c.token_hash=credential AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) OR public.freightctl_links_until(t,p,c.signed_in_at)>clock_timestamp()))
$$;

-- The three checks that asked for an unexpired inviter, otherwise unchanged:
-- a guest is covered, an invitation is redeemed, a sign-up form takes a
-- request.
CREATE OR REPLACE FUNCTION public.freightctl_guest_covered(t uuid, p uuid, inviter uuid, root text, perms text[])
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
 SELECT EXISTS(SELECT 1 FROM public.guest_delegations d JOIN public.credentials c ON (c.tenant_id,c.partner_id,c.actor_id)=(d.tenant_id,d.partner_id,d.inviter_id)
  WHERE (d.tenant_id,d.partner_id,d.inviter_id)=(t,p,inviter) AND d.state='active'
   AND perms <@ d.permissions AND perms <@ c.permissions
   AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp() OR public.freightctl_links_until(t,p,c.signed_in_at)>clock_timestamp())
   AND public.freightctl_path_within(root,c.namespace_root)
   AND EXISTS(SELECT 1 FROM unnest(d.folders) f WHERE public.freightctl_path_within(root,f))
   AND NOT EXISTS(SELECT 1 FROM public.guest_accounts i WHERE (i.tenant_id,i.partner_id,i.guest_id)=(t,p,inviter)))
$function$;
CREATE OR REPLACE FUNCTION public.freightctl_guest_invitation_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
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
   AND public.freightctl_link_creator_live(NEW.tenant_id,NEW.partner_id,NEW.inviter_id,NEW.credential_hash,NEW.authority_revision)) THEN
  RAISE EXCEPTION 'invalid invitation redemption' USING ERRCODE='23514';
 ELSIF NEW.operation='fail' AND NOT (NEW.failures=OLD.failures+1 AND NEW.state=(CASE WHEN NEW.failures=5 THEN 'locked' ELSE 'pending' END)) THEN
  RAISE EXCEPTION 'invalid invitation passcode failure' USING ERRCODE='23514';
 ELSIF NEW.operation='withdraw' AND NOT (NEW.state='withdrawn' AND NEW.failures=OLD.failures) THEN
  RAISE EXCEPTION 'invalid invitation withdrawal' USING ERRCODE='23514';
 ELSIF NEW.operation='issue' THEN
  RAISE EXCEPTION 'an invitation is issued once' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_guest_registration_form_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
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
    AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at>clock_timestamp() OR public.freightctl_links_until(k.tenant_id,k.partner_id,k.signed_in_at)>clock_timestamp()))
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
END $function$;

-- A form starts its owner's workflow. The question who owns a workflow is also
-- asked for schedules, and those need an owner who is signed in. So the rule
-- counts here only in a transaction that says it was opened by a link, or by
-- an intake operator who checks what came in through one.
CREATE OR REPLACE FUNCTION public.freightctl_schedule_owner(t uuid, p uuid, a uuid, g text[])
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
 SELECT (t,p,a)=(nullif(current_setting('freightctl.tenant_id',true),'')::uuid,nullif(current_setting('freightctl.partner_id',true),'')::uuid,nullif(current_setting('freightctl.actor_id',true),'')::uuid) AND EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(t,p,a) AND c.namespace_root='/' AND c.permissions @> g AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()
  OR (current_setting('freightctl.by_link_rule',true)='on' AND public.freightctl_links_until(t,p,c.signed_in_at)>clock_timestamp())))
$function$;

REVOKE ALL ON FUNCTION freightctl_credential_signed_in(),freightctl_link_grace_guard(),freightctl_link_creator_live(uuid,uuid,uuid,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_link_creator_live(uuid,uuid,uuid,text,bigint) TO freightctl_runtime;
