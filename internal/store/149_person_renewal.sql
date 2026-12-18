-- Renewal for people, and ending the browser sessions a renewal replaces.
--
-- Migration 148 let token exchange agents renew: a sign-in with an
-- unchanged delegation replaces the credential and a near expiry but keeps
-- the authority revision, the stamp that approvals, schedules, reviews and
-- exchange endpoints copy so they stop applying when what the account may do
-- changes. People who sign in through OIDC, SAML, LDAP or RADIUS still
-- rotated at every sign-in, so an approval a reviewer gave on Monday stopped
-- counting when they signed in again on Tuesday with exactly the same
-- groups. Think of a staff badge reissued each morning: the doors on it are
-- the same, so yesterday's signatures should still be theirs.
--
-- Two things stood in the way:
--
-- 1. Renewability was fixed when an account was created, so every person
--    account created before renewal existed could never renew. A rotation
--    may now switch it on, once and one way. A rotation always replaces the
--    credential and therefore always moves the authority revision, so no
--    record bound to the account's earlier authority can survive the switch.
--    Nothing can switch renewability off, and no other operation can switch
--    it on.
--
-- 2. A person's sign-in also opens a browser session bound to the exact
--    credential. A renewal replaces that credential, so the earlier session
--    already stops authenticating, but its row still said "active" and still
--    counted toward the eight-session admission bound: the ninth sign-in in a
--    session lifetime would have been refused. A renewal now records each
--    active session holding another credential as revoked, with a
--    BrowserSessionChanged event naming the renew revision, exactly as an
--    authority change already does. The session guard admits that manager
--    revocation only for a recorded renew of the same authority whose new
--    credential differs from the session's.
--
-- Everything else is unchanged: a rotation, policy update, revocation or
-- expiry change made any other way still moves the stamp and ends every
-- session, and a renewal still may change only the credential proof and an
-- expiry at most a day ahead of a renewable, unrevoked account.

-- The authority stamp rule of 148, plus the one-way switch: an update that
-- turns renewability on must move the authority revision, run as the
-- accounts writer, and be the projection of a recorded rotate revision.
CREATE OR REPLACE FUNCTION freightctl_credential_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.renewable AND NOT NEW.renewable THEN RAISE EXCEPTION 'credential renewability cannot be switched off' USING ERRCODE='23514';END IF;
 IF OLD.renewable AND NEW.revoked_at IS NULL AND OLD.revoked_at IS NULL AND current_user='freightctl_accounts_writer'
  AND (ARRAY(SELECT unnest(NEW.permissions) ORDER BY 1),NEW.namespace_root) IS NOT DISTINCT FROM (ARRAY(SELECT unnest(OLD.permissions) ORDER BY 1),OLD.namespace_root)
  AND NEW.token_hash IS DISTINCT FROM OLD.token_hash AND NEW.account_event_id IS DISTINCT FROM OLD.account_event_id
  AND EXISTS(SELECT 1 FROM public.account_revisions a WHERE (a.tenant_id,a.partner_id,a.account_id,a.event_id,a.operation,a.authority_revision)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.account_event_id,'renew',OLD.authority_revision)) THEN
  IF NEW.authority_revision<>OLD.authority_revision THEN
   RAISE EXCEPTION 'authority revision cannot be assigned independently' USING ERRCODE='23514';
  END IF;
 ELSIF (ARRAY(SELECT unnest(NEW.permissions) ORDER BY 1),NEW.namespace_root,NEW.revoked_at,NEW.token_hash,NEW.expires_at)
  IS DISTINCT FROM (ARRAY(SELECT unnest(OLD.permissions) ORDER BY 1),OLD.namespace_root,OLD.revoked_at,OLD.token_hash,OLD.expires_at) THEN
  NEW.authority_revision:=OLD.authority_revision+1;
 ELSIF NEW.authority_revision<>OLD.authority_revision THEN
  RAISE EXCEPTION 'authority revision cannot be assigned independently' USING ERRCODE='23514';
 END IF;
 IF NEW.renewable AND NOT OLD.renewable AND (NEW.authority_revision=OLD.authority_revision OR current_user<>'freightctl_accounts_writer'
  OR NOT EXISTS(SELECT 1 FROM public.account_revisions a WHERE (a.tenant_id,a.partner_id,a.account_id,a.event_id,a.operation)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.account_event_id,'rotate'))) THEN
  RAISE EXCEPTION 'credential renewability can be switched on only by a rotation that moves the authority revision' USING ERRCODE='23514';
 END IF;
 NEW.account_revision:=OLD.account_revision+1;
 RETURN NEW;
END $$;

-- The account projection of 148 with three changes: a rotate definition may
-- carry renewable:true for an account that is not yet renewable (and the
-- credentials row records it), no definition may drop it once set, and a
-- renew revokes the account's active browser sessions that hold any other
-- credential. The function keeps its owner (the accounts writer), SECURITY
-- DEFINER, row security and search path, which
-- freightctl_account_writer_safe() verifies before every account command.
CREATE OR REPLACE FUNCTION freightctl_project_account() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
DECLARE e public.events;m public.credentials;prior public.credentials;d jsonb;p text[];x timestamptz;revoked boolean;renewable boolean;actual_auth bigint;actual_revision bigint;s public.browser_sessions;sid uuid;count_sessions integer;
BEGIN
 IF NOT public.freightctl_account_writer_safe() OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.manager_actor_id<>nullif(current_setting('freightctl.actor_id',true),'')::uuid OR NEW.account_id=NEW.manager_actor_id THEN RAISE EXCEPTION 'account command requires a scoped manager and another target' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':accounts',0));
 SELECT * INTO m FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.manager_actor_id) FOR SHARE;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.manager_actor_id,NEW.account_id,'AccountChanged');d:=NEW.definition;
 IF e.payload->>'account_id' IS DISTINCT FROM NEW.account_id::text OR e.payload->>'revision' IS DISTINCT FROM NEW.revision::text OR e.payload->>'authority_revision' IS DISTINCT FROM NEW.authority_revision::text OR e.payload->>'operation' IS DISTINCT FROM NEW.operation OR e.payload->>'request_key' IS DISTINCT FROM NEW.request_key OR e.payload->>'request_hash' IS DISTINCT FROM NEW.request_hash OR e.payload->'definition' IS DISTINCT FROM d THEN RAISE EXCEPTION 'account revision requires its exact journal event' USING ERRCODE='23514';END IF;
 IF ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1)<>ARRAY['credential_sha256','expires_at','label','namespace_root','permissions','revoked']::text[]
  AND (ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1)<>ARRAY['credential_sha256','expires_at','label','namespace_root','permissions','renewable','revoked']::text[] OR d->'renewable' IS DISTINCT FROM 'true'::jsonb) OR jsonb_typeof(d->'permissions') IS DISTINCT FROM 'array' OR jsonb_typeof(d->'revoked') IS DISTINCT FROM 'boolean' OR jsonb_typeof(d->'credential_sha256') IS DISTINCT FROM 'string' OR d->>'credential_sha256' !~ '^[0-9a-f]{64}$' OR jsonb_typeof(d->'label') IS DISTINCT FROM 'string' OR jsonb_typeof(d->'namespace_root') IS DISTINCT FROM 'string' OR jsonb_typeof(d->'expires_at') NOT IN ('string','null') OR octet_length(d->>'label')>128 OR d->>'label' ~ '[[:cntrl:]]' THEN RAISE EXCEPTION 'invalid account definition' USING ERRCODE='23514';END IF;
 p:=ARRAY(SELECT jsonb_array_elements_text(d->'permissions'));x:=(d->>'expires_at')::timestamptz;revoked:=(d->>'revoked')::boolean;renewable:=d ? 'renewable';
 IF cardinality(p)>21 OR p<>ARRAY(SELECT DISTINCT unnest(p) ORDER BY 1) OR NOT(p<@m.permissions) THEN RAISE EXCEPTION 'account grant exceeds manager authority' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':'||NEW.account_id::text||':browser-sessions',0));
 SELECT * INTO prior FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.account_id) FOR UPDATE;
 IF prior.actor_id IS NULL THEN
  IF (SELECT count(*) FROM public.credentials)>=10000 THEN RAISE EXCEPTION 'account admission bound reached' USING ERRCODE='23514';END IF;
  IF NEW.operation<>'create' OR NEW.revision<>1 OR NEW.authority_revision<>1 OR revoked THEN RAISE EXCEPTION 'invalid account creation' USING ERRCODE='23514';END IF;
 ELSE
  IF NEW.operation='create' OR NEW.revision<>prior.account_revision+1 OR prior.revoked_at IS NOT NULL OR NOT(prior.permissions<@m.permissions) THEN RAISE EXCEPTION 'invalid account transition or target authority' USING ERRCODE='23514';END IF;
  IF (prior.renewable AND NOT renewable) OR (renewable AND NOT prior.renewable AND NEW.operation<>'rotate') THEN RAISE EXCEPTION 'renewability can be switched on only by a rotation and never off' USING ERRCODE='23514';END IF;
  IF NEW.operation='renew' AND (NOT prior.renewable OR d->>'credential_sha256'=prior.token_hash OR revoked OR NEW.authority_revision<>prior.authority_revision
   OR (d->>'label',p,d->>'namespace_root') IS DISTINCT FROM (prior.account_label,ARRAY(SELECT unnest(prior.permissions) ORDER BY 1),prior.namespace_root)
   OR x IS NULL OR x<=clock_timestamp() OR x>clock_timestamp()+interval '1 day') THEN RAISE EXCEPTION 'renewal can change only the credential proof and a near expiry of a renewable account' USING ERRCODE='23514';END IF;
  IF NEW.operation='rotate' AND (d->>'credential_sha256'=prior.token_hash OR (d->>'label',p,d->>'namespace_root',x,revoked) IS DISTINCT FROM (prior.account_label,ARRAY(SELECT unnest(prior.permissions) ORDER BY 1),prior.namespace_root,prior.expires_at,false)) THEN RAISE EXCEPTION 'rotation can change only credential proof' USING ERRCODE='23514';END IF;
  IF NEW.operation='revoke' AND ((d->>'credential_sha256',d->>'label',p,d->>'namespace_root',x,revoked) IS DISTINCT FROM (prior.token_hash,prior.account_label,ARRAY(SELECT unnest(prior.permissions) ORDER BY 1),prior.namespace_root,prior.expires_at,true)) THEN RAISE EXCEPTION 'revocation cannot change account policy' USING ERRCODE='23514';END IF;
  IF NEW.operation='update' AND (d->>'credential_sha256'<>prior.token_hash OR revoked) THEN RAISE EXCEPTION 'policy update cannot rotate or revoke implicitly' USING ERRCODE='23514';END IF;
 END IF;
 IF NEW.operation IN ('create','update') AND ((x IS NOT NULL AND x<=clock_timestamp()) OR (d->>'namespace_root'<>'/' AND NOT EXISTS(SELECT 1 FROM public.namespace_entries n WHERE (n.tenant_id,n.partner_id,n.path,n.kind,n.deleted)=(NEW.tenant_id,NEW.partner_id,d->>'namespace_root','dir',false)))) THEN RAISE EXCEPTION 'account requires future expiry and an existing virtual root' USING ERRCODE='23514';END IF;
 IF prior.actor_id IS NULL THEN
  INSERT INTO public.credentials(tenant_id,partner_id,actor_id,token_hash,permissions,namespace_root,account_label,expires_at,account_revision,authority_revision,account_event_id,renewable)
  VALUES(NEW.tenant_id,NEW.partner_id,NEW.account_id,d->>'credential_sha256',p,d->>'namespace_root',d->>'label',x,NEW.revision,NEW.authority_revision,NEW.event_id,renewable) RETURNING authority_revision,account_revision INTO actual_auth,actual_revision;
 ELSE
  UPDATE public.credentials SET token_hash=d->>'credential_sha256',permissions=p,namespace_root=d->>'namespace_root',account_label=d->>'label',expires_at=x,revoked_at=CASE WHEN revoked THEN e.happened_at ELSE NULL END,account_event_id=NEW.event_id,renewable=(d ? 'renewable')
  WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.account_id) RETURNING authority_revision,account_revision INTO actual_auth,actual_revision;
 END IF;
 IF ARRAY(SELECT jsonb_object_keys(e.payload->'account') ORDER BY 1) IS DISTINCT FROM (CASE WHEN renewable THEN ARRAY['authority_revision','changed_event_id','expires_at','id','label','namespace_root','observed_at','permissions','renewable','revision','state']::text[] ELSE ARRAY['authority_revision','changed_event_id','expires_at','id','label','namespace_root','observed_at','permissions','revision','state']::text[] END)
 OR (renewable AND e.payload->'account'->'renewable' IS DISTINCT FROM 'true'::jsonb)
 OR (e.payload->'account'->>'id',e.payload->'account'->>'label',e.payload->'account'->>'namespace_root',e.payload->'account'->>'revision',e.payload->'account'->>'authority_revision',e.payload->'account'->>'changed_event_id',e.payload->'account'->>'state') IS DISTINCT FROM (NEW.account_id::text,d->>'label',d->>'namespace_root',NEW.revision::text,NEW.authority_revision::text,NEW.event_id::text,CASE WHEN revoked THEN 'revoked' WHEN x<=e.happened_at THEN 'expired' ELSE 'active' END)
 OR e.payload->'account'->'permissions' IS DISTINCT FROM d->'permissions' OR (e.payload->'account'->>'expires_at')::timestamptz IS DISTINCT FROM x OR (e.payload->'account'->>'observed_at')::timestamptz IS DISTINCT FROM e.happened_at THEN RAISE EXCEPTION 'account result differs from its projection' USING ERRCODE='23514';END IF;
 IF actual_auth IS DISTINCT FROM NEW.authority_revision OR actual_revision IS DISTINCT FROM NEW.revision THEN RAISE EXCEPTION 'account authority projection differs' USING ERRCODE='23514';END IF;
 IF prior.actor_id IS NOT NULL AND (actual_auth<>prior.authority_revision OR NEW.operation='renew') THEN
  count_sessions:=0;
  FOR s IN SELECT * FROM public.browser_sessions WHERE (tenant_id,partner_id,actor_id,state)=(NEW.tenant_id,NEW.partner_id,NEW.account_id,'active') AND expires_at>clock_timestamp()
   AND (actual_auth<>prior.authority_revision OR credential_hash IS DISTINCT FROM d->>'credential_sha256') ORDER BY session_id LIMIT 9 FOR UPDATE LOOP
   count_sessions:=count_sessions+1;IF count_sessions>8 THEN RAISE EXCEPTION 'account session invalidation exceeds admission bound' USING ERRCODE='23514';END IF;
   sid:=gen_random_uuid();
   INSERT INTO public.events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) VALUES(NEW.tenant_id,NEW.partner_id,sid,NEW.manager_actor_id,'BrowserSessionChanged',s.session_id,
    jsonb_build_object('id',s.session_id,'secret_sha256',s.secret_hash,'credential_sha256',s.credential_hash,'request_key',s.request_key,'namespace_root',s.namespace_root,'authority_revision',s.authority_revision,'lifetime_seconds',s.lifetime_seconds,'expires_at',s.expires_at,'state','revoked','revision',s.revision+1,'account_change_event_id',NEW.event_id));
   UPDATE public.browser_sessions SET state='revoked',revision=s.revision+1,changed_event_id=sid WHERE (tenant_id,partner_id,session_id)=(s.tenant_id,s.partner_id,s.session_id);
  END LOOP;
 END IF;RETURN NEW;
END $$;

-- The browser session guard of 016 with one more managed revocation: the
-- account projection, running as the accounts writer for the account's
-- manager, may revoke a session for a recorded renew of the session's own
-- authority revision whose new credential is not the session's credential.
-- Revocations for an authority change are admitted exactly as before.
CREATE OR REPLACE FUNCTION freightctl_browser_session_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p jsonb;e events;active_count integer;managed boolean;
BEGIN
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid AND resource_id=NEW.session_id AND kind='BrowserSessionChanged';p:=e.payload;
 managed:=TG_OP='UPDATE' AND current_user='freightctl_accounts_writer' AND freightctl_account_manager(NEW.tenant_id,NEW.partner_id) AND EXISTS(
  SELECT 1 FROM public.account_revisions a WHERE (a.tenant_id,a.partner_id,a.account_id,a.manager_actor_id,a.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,e.actor_id,(p->>'account_change_event_id')::uuid)
  AND (a.authority_revision>NEW.authority_revision
   OR (a.operation='renew' AND a.authority_revision=NEW.authority_revision AND a.definition->>'credential_sha256' IS DISTINCT FROM NEW.credential_hash)));
 IF p IS NULL OR (e.actor_id IS DISTINCT FROM NEW.actor_id AND NOT coalesce(managed,false)) OR p->>'id' IS DISTINCT FROM NEW.session_id::text OR p->>'secret_sha256' IS DISTINCT FROM NEW.secret_hash OR p->>'credential_sha256' IS DISTINCT FROM NEW.credential_hash OR p->>'request_key' IS DISTINCT FROM NEW.request_key OR p->>'namespace_root' IS DISTINCT FROM NEW.namespace_root OR p->>'authority_revision' IS DISTINCT FROM NEW.authority_revision::text OR p->>'lifetime_seconds' IS DISTINCT FROM NEW.lifetime_seconds::text OR (p->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'revision' IS DISTINCT FROM NEW.revision::text THEN RAISE EXCEPTION 'browser session requires exact event proof' USING ERRCODE='23514';END IF;
 IF TG_OP='INSERT' THEN
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':'||NEW.actor_id::text||':browser-sessions',0));
  SELECT count(*) INTO active_count FROM public.browser_sessions WHERE (tenant_id,partner_id,actor_id,state)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,'active') AND expires_at>clock_timestamp();
  IF NEW.state<>'active' OR NEW.revision<>1 OR NEW.expires_at<=clock_timestamp() OR NEW.expires_at>e.happened_at+make_interval(secs=>NEW.lifetime_seconds) OR active_count>=8 OR NOT EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.namespace_root,c.authority_revision,c.token_hash)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.namespace_root,NEW.authority_revision,NEW.credential_hash) AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>=NEW.expires_at)) THEN RAISE EXCEPTION 'invalid browser session admission' USING ERRCODE='23514';END IF;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.session_id,NEW.secret_hash,NEW.credential_hash,NEW.request_key,NEW.namespace_root,NEW.authority_revision,NEW.lifetime_seconds,NEW.expires_at) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.session_id,OLD.secret_hash,OLD.credential_hash,OLD.request_key,OLD.namespace_root,OLD.authority_revision,OLD.lifetime_seconds,OLD.expires_at) OR OLD.state<>'active' OR NEW.state<>'revoked' OR NEW.revision<>OLD.revision+1 THEN RAISE EXCEPTION 'browser session authority and expiry are immutable' USING ERRCODE='23514';END IF;
 END IF;RETURN NEW;
END $$;
