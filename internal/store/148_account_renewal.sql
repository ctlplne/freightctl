-- Renewal that keeps an agent's authority.
--
-- An account's authority revision is a stamp that changes whenever what the
-- account may do, or the secret that proves it is that account, changes.
-- Records that must not outlive a change of authority (exchange endpoint
-- registrations, offers waiting for a recipient, approvals) copy the stamp
-- and stop applying when it moves on. That is right when an operator
-- rotates a credential, perhaps because it leaked.
--
-- An agent that signs in with its identity provider's token gets a fresh
-- credential every few minutes, though, with exactly the same delegation.
-- Treating each of those as a security rotation would cancel its endpoints
-- and waiting offers several times an hour. Think of a building pass that is
-- reprinted every morning with the same doors on it: the visitor book should
-- not forget the visitor each time.
--
-- So an account created "renewable" (token exchange agents) gets one more
-- transition, renew. It may change only two things: the credential proof
-- and an expiry at most a day ahead. The label, permissions and root must
-- stay as they are, and the account must not be revoked. A renewal keeps
-- the authority stamp. The old credential still stops working at once,
-- because authentication matches the exact credential proof.
--
-- Everything else is unchanged. A rotation, policy update, revocation or
-- expiry change made any other way still moves the stamp, and renewability
-- itself cannot be switched on or off after creation.

ALTER TABLE credentials ADD COLUMN renewable boolean NOT NULL DEFAULT false;

ALTER TABLE account_revisions DROP CONSTRAINT account_revisions_operation_check;
ALTER TABLE account_revisions ADD CONSTRAINT account_revisions_operation_check CHECK(operation IN ('create','update','rotate','revoke','renew'));

-- The authority stamp moves on any change of access, root, revocation,
-- credential proof or expiry, except for one transition. A renewable,
-- unrevoked account may change only its credential proof and expiry inside
-- the account projection, running as the accounts writer, for a recorded
-- renew revision that names this exact event and the current stamp.
-- Renewability is fixed at creation.
CREATE OR REPLACE FUNCTION freightctl_credential_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.renewable IS DISTINCT FROM OLD.renewable THEN RAISE EXCEPTION 'credential renewability is fixed at creation' USING ERRCODE='23514';END IF;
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
 NEW.account_revision:=OLD.account_revision+1;
 RETURN NEW;
END $$;

-- The account projection accepts renewable:true in a definition and its
-- result (and nothing else new), records it at creation, refuses changing
-- it, and checks the renew transition. The function keeps its owner (the
-- accounts writer), SECURITY DEFINER, row security and search path, which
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
  IF renewable IS DISTINCT FROM prior.renewable THEN RAISE EXCEPTION 'renewability is fixed when the account is created' USING ERRCODE='23514';END IF;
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
  UPDATE public.credentials SET token_hash=d->>'credential_sha256',permissions=p,namespace_root=d->>'namespace_root',account_label=d->>'label',expires_at=x,revoked_at=CASE WHEN revoked THEN e.happened_at ELSE NULL END,account_event_id=NEW.event_id
  WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.account_id) RETURNING authority_revision,account_revision INTO actual_auth,actual_revision;
 END IF;
 IF ARRAY(SELECT jsonb_object_keys(e.payload->'account') ORDER BY 1) IS DISTINCT FROM (CASE WHEN renewable THEN ARRAY['authority_revision','changed_event_id','expires_at','id','label','namespace_root','observed_at','permissions','renewable','revision','state']::text[] ELSE ARRAY['authority_revision','changed_event_id','expires_at','id','label','namespace_root','observed_at','permissions','revision','state']::text[] END)
 OR (renewable AND e.payload->'account'->'renewable' IS DISTINCT FROM 'true'::jsonb)
 OR (e.payload->'account'->>'id',e.payload->'account'->>'label',e.payload->'account'->>'namespace_root',e.payload->'account'->>'revision',e.payload->'account'->>'authority_revision',e.payload->'account'->>'changed_event_id',e.payload->'account'->>'state') IS DISTINCT FROM (NEW.account_id::text,d->>'label',d->>'namespace_root',NEW.revision::text,NEW.authority_revision::text,NEW.event_id::text,CASE WHEN revoked THEN 'revoked' WHEN x<=e.happened_at THEN 'expired' ELSE 'active' END)
 OR e.payload->'account'->'permissions' IS DISTINCT FROM d->'permissions' OR (e.payload->'account'->>'expires_at')::timestamptz IS DISTINCT FROM x OR (e.payload->'account'->>'observed_at')::timestamptz IS DISTINCT FROM e.happened_at THEN RAISE EXCEPTION 'account result differs from its projection' USING ERRCODE='23514';END IF;
 IF actual_auth IS DISTINCT FROM NEW.authority_revision OR actual_revision IS DISTINCT FROM NEW.revision THEN RAISE EXCEPTION 'account authority projection differs' USING ERRCODE='23514';END IF;
 IF prior.actor_id IS NOT NULL AND actual_auth<>prior.authority_revision THEN
  count_sessions:=0;
  FOR s IN SELECT * FROM public.browser_sessions WHERE (tenant_id,partner_id,actor_id,state)=(NEW.tenant_id,NEW.partner_id,NEW.account_id,'active') AND expires_at>clock_timestamp() ORDER BY session_id LIMIT 9 FOR UPDATE LOOP
   count_sessions:=count_sessions+1;IF count_sessions>8 THEN RAISE EXCEPTION 'account session invalidation exceeds admission bound' USING ERRCODE='23514';END IF;
   sid:=gen_random_uuid();
   INSERT INTO public.events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) VALUES(NEW.tenant_id,NEW.partner_id,sid,NEW.manager_actor_id,'BrowserSessionChanged',s.session_id,
    jsonb_build_object('id',s.session_id,'secret_sha256',s.secret_hash,'credential_sha256',s.credential_hash,'request_key',s.request_key,'namespace_root',s.namespace_root,'authority_revision',s.authority_revision,'lifetime_seconds',s.lifetime_seconds,'expires_at',s.expires_at,'state','revoked','revision',s.revision+1,'account_change_event_id',NEW.event_id));
   UPDATE public.browser_sessions SET state='revoked',revision=s.revision+1,changed_event_id=sid WHERE (tenant_id,partner_id,session_id)=(s.tenant_id,s.partner_id,s.session_id);
  END LOOP;
 END IF;RETURN NEW;
END $$;
