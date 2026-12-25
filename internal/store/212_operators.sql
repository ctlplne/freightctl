-- Migration 212: one worker for everybody.
--
-- Whoever approved a delivery also had to run a worker with their own credential.
-- That is one process for each account, and impossible for people who sign in
-- through an identity provider: they have no credential in a file, and their
-- sign-in is good for minutes. What they approved in the evening was not sent at
-- night.
--
-- ELI5: an office has one postman and not one for each desk. He carries what lies
-- in the trays for outgoing mail. He writes no letter, opens none and decides
-- nothing, and the book says of every letter who sent it and who carried it.
--
-- An account with the new permission "operate" and the whole workspace as its
-- folder may carry out what others approved. The server takes the owner's place
-- for that, as it does for checks since migration 195, so everything that guards
-- an owner's delivery guards it still.
ALTER TABLE credentials DROP CONSTRAINT credential_permissions_valid;
ALTER TABLE credentials ADD CONSTRAINT credential_permissions_valid CHECK(cardinality(permissions)<=22 AND permissions <@ ARRAY['read','write','list','manage_paths','inspect','audit_read','admin','connections_manage','deliver','workflow_manage','workflow_approve','workflow_execute','ai_manage','ai_use','ai_disclose','intake_manage','check_run','check_release','pgp_manage','scanner_manage','accounts_manage','operate']::text[]);
ALTER TABLE credentials ALTER COLUMN permissions SET DEFAULT ARRAY['read','write','list','manage_paths','inspect','audit_read','admin','connections_manage','deliver','workflow_manage','workflow_approve','workflow_execute','ai_manage','ai_use','ai_disclose','intake_manage','check_run','check_release','pgp_manage','scanner_manage','accounts_manage','operate']::text[];

CREATE FUNCTION freightctl_operator() RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM public.credentials c WHERE c.tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
  AND c.partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid AND c.actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
  AND c.namespace_root='/' AND 'operate'=ANY(c.permissions) AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))
$$;

-- Everybody's deliveries in one line for each server, as migration 208 has them
-- for one account.
CREATE INDEX delivery_intents_line ON delivery_intents(tenant_id,partner_id,server,next_at,delivery_id) WHERE state IN ('queued','retry','staging','publishing');

-- The row rules keep each account's deliveries to itself, for an operator, too.
-- What it hears is only which delivery is next, whose it is and to which server
-- it goes: no name, no file, no place. The isolated reader of migration 173 looks
-- it up, and may read these columns for it and nothing else.
DO $$ DECLARE p record; BEGIN
 SELECT * INTO STRICT p FROM pg_policies WHERE schemaname='public' AND tablename='workflow_steps' AND policyname='identity_scope';
 EXECUTE format('ALTER POLICY identity_scope ON workflow_steps USING ((%s) OR current_user=''freightctl_drain_reader'') WITH CHECK (%s)', p.qual, coalesce(p.with_check,p.qual));
END $$;
ALTER POLICY scope ON outbound_dispatch_reviews TO freightctl_runtime;
CREATE POLICY drain_scope ON outbound_dispatch_reviews FOR SELECT TO freightctl_drain_reader
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid);
GRANT SELECT(tenant_id,partner_id,run_id,step_id,ordinal,delivery_id) ON workflow_steps TO freightctl_drain_reader;
GRANT SELECT(tenant_id,partner_id,delivery_id,state) ON outbound_dispatch_reviews TO freightctl_drain_reader;
GRANT SELECT(tenant_id,partner_id,event_id,happened_at) ON events TO freightctl_drain_reader;

-- What comes next, for the accounts in owners with the authority that each of
-- them has now, and whether it may run workflows. The words are those of
-- internal/store/due_deliveries.go: each server has its line, and the lines take
-- turns.
CREATE FUNCTION freightctl_deliveries_due(owners uuid[],revisions bigint[],runs boolean[],skip uuid[],closed text[],served text[],most integer,uncertain double precision)
 RETURNS TABLE(delivery_id uuid,owner_id uuid,run_id uuid,step_id text,state text,server text,changed_at timestamptz)
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET row_security = on SET enable_bitmapscan = off SET enable_sort = off AS $$
#variable_conflict use_column
BEGIN
 IF NOT public.freightctl_operator() THEN RAISE EXCEPTION 'the list of due deliveries is for an account that carries them out' USING ERRCODE='42501';END IF;
 IF most IS NULL OR most NOT BETWEEN 1 AND 100 OR cardinality(owners)<>cardinality(revisions) OR cardinality(owners)<>cardinality(runs) THEN RAISE EXCEPTION 'invalid question for due deliveries' USING ERRCODE='22023';END IF;
 RETURN QUERY WITH RECURSIVE servers(server) AS (
  (SELECT i.server FROM public.delivery_intents i WHERE i.state IN ('queued','retry','staging','publishing') ORDER BY i.server LIMIT 1)
  UNION ALL SELECT (SELECT i.server FROM public.delivery_intents i WHERE i.state IN ('queued','retry','staging','publishing') AND i.server>v.server ORDER BY i.server LIMIT 1) FROM servers v WHERE v.server IS NOT NULL
 ),able(actor_id,authority,may_run) AS (SELECT * FROM unnest(owners,revisions,runs)
 ),ready AS (
  SELECT head.* FROM servers v CROSS JOIN LATERAL (
   SELECT i.tenant_id,i.partner_id,i.delivery_id,i.actor_id,s.run_id,s.step_id,i.state,i.server,i.next_at,i.changed_event_id FROM public.delivery_intents i JOIN able o ON o.actor_id=i.actor_id
    LEFT JOIN public.workflow_steps s ON (s.tenant_id,s.partner_id,s.delivery_id)=(i.tenant_id,i.partner_id,i.delivery_id)
   WHERE i.server=v.server AND i.state IN ('queued','retry','staging','publishing') AND i.next_at<=statement_timestamp() AND (i.state IN ('queued','retry') OR i.lease_until<=statement_timestamp())
    AND i.definition->>'authority_revision'=o.authority::text AND i.definition->>'namespace_root'='/' AND i.delivery_id<>ALL(skip) AND (i.state='publishing' OR (coalesce(i.definition->'dispatch_approval_policy'->>'mode','author')<>'independent' OR EXISTS(SELECT 1 FROM public.outbound_dispatch_reviews v WHERE (v.tenant_id,v.partner_id,v.delivery_id)=(i.tenant_id,i.partner_id,i.delivery_id) AND v.state='approved'))) AND (s.run_id IS NULL OR EXISTS(SELECT 1 FROM public.workflow_runs w WHERE (w.tenant_id,w.partner_id,w.run_id)=(s.tenant_id,s.partner_id,s.run_id) AND w.state NOT IN ('succeeded','cancelled','kept_local'))
     AND NOT EXISTS(SELECT 1 FROM public.workflow_steps b JOIN public.delivery_intents j ON (j.tenant_id,j.partner_id,j.delivery_id)=(b.tenant_id,b.partner_id,b.delivery_id) WHERE (b.tenant_id,b.partner_id,b.run_id)=(s.tenant_id,s.partner_id,s.run_id) AND b.ordinal<s.ordinal AND j.state<>'succeeded')) AND (s.run_id IS NULL OR o.may_run)
   ORDER BY i.next_at,i.delivery_id LIMIT most) head WHERE v.server<>ALL(closed)
  UNION ALL SELECT i.tenant_id,i.partner_id,i.delivery_id,i.actor_id,s.run_id,s.step_id,i.state,i.server,i.next_at,i.changed_event_id FROM public.delivery_intents i JOIN able o ON o.actor_id=i.actor_id
   JOIN public.events e ON (e.tenant_id,e.partner_id,e.event_id)=(i.tenant_id,i.partner_id,i.changed_event_id)
   LEFT JOIN public.workflow_steps s ON (s.tenant_id,s.partner_id,s.delivery_id)=(i.tenant_id,i.partner_id,i.delivery_id)
  WHERE i.state='ambiguous' AND NOT i.definition ? 'as2' AND e.happened_at>statement_timestamp()-make_interval(secs=>uncertain)
   AND i.definition->>'authority_revision'=o.authority::text AND i.definition->>'namespace_root'='/' AND i.delivery_id<>ALL(skip) AND i.server<>ALL(closed) AND (s.run_id IS NULL OR EXISTS(SELECT 1 FROM public.workflow_runs w WHERE (w.tenant_id,w.partner_id,w.run_id)=(s.tenant_id,s.partner_id,s.run_id) AND w.state NOT IN ('succeeded','cancelled','kept_local'))
     AND NOT EXISTS(SELECT 1 FROM public.workflow_steps b JOIN public.delivery_intents j ON (j.tenant_id,j.partner_id,j.delivery_id)=(b.tenant_id,b.partner_id,b.delivery_id) WHERE (b.tenant_id,b.partner_id,b.run_id)=(s.tenant_id,s.partner_id,s.run_id) AND b.ordinal<s.ordinal AND j.state<>'succeeded')) AND (s.run_id IS NULL OR o.may_run)
 ),turns AS (
  SELECT *,row_number() OVER (PARTITION BY r.server,r.state='ambiguous' ORDER BY r.next_at,r.delivery_id) AS turn,coalesce(array_position(served,r.server),0) AS had
  FROM ready r ORDER BY turn,had,next_at,delivery_id LIMIT most)
 SELECT q.delivery_id,q.actor_id,q.run_id,q.step_id,q.state,q.server,e.happened_at
 FROM turns q JOIN public.events e ON (e.tenant_id,e.partner_id,e.event_id)=(q.tenant_id,q.partner_id,q.changed_event_id) ORDER BY q.turn,q.had,q.next_at,q.delivery_id;
END $$;

-- How many due deliveries nobody carries for now: those that still need a second
-- person, and those whose owner may no longer send, or has other rights than when
-- the delivery was approved.
CREATE FUNCTION freightctl_deliveries_waiting(owners uuid[],revisions bigint[],OUT consent bigint,OUT access bigint)
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET row_security = on AS $$
BEGIN
 IF NOT public.freightctl_operator() THEN RAISE EXCEPTION 'the count of waiting deliveries is for an account that carries them out' USING ERRCODE='42501';END IF;
 IF cardinality(owners) IS DISTINCT FROM cardinality(revisions) THEN RAISE EXCEPTION 'invalid question for waiting deliveries' USING ERRCODE='22023';END IF;
 SELECT count(*) FILTER(WHERE o.actor_id IS NOT NULL AND NOT (coalesce(i.definition->'dispatch_approval_policy'->>'mode','author')<>'independent' OR EXISTS(SELECT 1 FROM public.outbound_dispatch_reviews v WHERE (v.tenant_id,v.partner_id,v.delivery_id)=(i.tenant_id,i.partner_id,i.delivery_id) AND v.state='approved'))),count(*) FILTER(WHERE o.actor_id IS NULL) INTO consent,access
 FROM public.delivery_intents i LEFT JOIN unnest(owners,revisions) o(actor_id,authority) ON (o.actor_id,o.authority::text,'/')=(i.actor_id,i.definition->>'authority_revision',i.definition->>'namespace_root')
 WHERE i.state IN ('queued','retry','staging') AND i.next_at<=statement_timestamp() AND (i.state<>'staging' OR i.lease_until<=statement_timestamp());
END $$;

CREATE OR REPLACE FUNCTION freightctl_drain_reader_safe() RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='freightctl_drain_reader' AND NOT(r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 -- It owns exactly these three, and each keeps the row rules on.
 AND (SELECT array_agg(f.proname::text ORDER BY f.proname) FROM pg_proc f WHERE f.proowner=r.oid)=ARRAY['freightctl_deliveries_due','freightctl_deliveries_waiting','freightctl_partner_drain']
 AND NOT EXISTS(SELECT 1 FROM pg_proc f WHERE f.proowner=r.oid AND NOT (f.prosecdef AND f.pronamespace='public'::regnamespace AND 'row_security=on'=ANY(f.proconfig) AND EXISTS(SELECT 1 FROM unnest(f.proconfig) c WHERE replace(c,' ','')='search_path=pg_catalog,public,pg_temp')))
 AND NOT has_schema_privilege(r.oid,'public','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relowner=r.oid)
 AND NOT has_table_privilege(r.oid,'credentials','SELECT') AND NOT has_column_privilege(r.oid,'credentials','token_hash','SELECT')
 AND public.freightctl_role_only_reads(r.rolname,NULL))
$$;
REVOKE ALL ON FUNCTION freightctl_operator(),freightctl_deliveries_due(uuid[],bigint[],boolean[],uuid[],text[],text[],integer,double precision),freightctl_deliveries_waiting(uuid[],bigint[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_operator() TO freightctl_runtime,freightctl_drain_reader;
GRANT EXECUTE ON FUNCTION freightctl_deliveries_due(uuid[],bigint[],boolean[],uuid[],text[],text[],integer,double precision),freightctl_deliveries_waiting(uuid[],bigint[]) TO freightctl_runtime;
GRANT CREATE ON SCHEMA public TO freightctl_drain_reader;
ALTER FUNCTION freightctl_deliveries_due(uuid[],bigint[],boolean[],uuid[],text[],text[],integer,double precision) OWNER TO freightctl_drain_reader;
ALTER FUNCTION freightctl_deliveries_waiting(uuid[],bigint[]) OWNER TO freightctl_drain_reader;
REVOKE CREATE ON SCHEMA public FROM freightctl_drain_reader;

-- A consent is something that a person hands out, like a share link. It holds as
-- long as the partner's rule for that says after their latest sign-in (migration
-- 206), and no longer only while they happen to be signed in.
CREATE OR REPLACE FUNCTION public.freightctl_outbound_dispatch_current(t uuid, p uuid, a uuid, id uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE policy jsonb;d jsonb;h text;
BEGIN
 PERFORM pg_advisory_xact_lock_shared(hashtextextended(t::text||':'||p::text||':outbound-dispatch-policy',0));
 policy:=freightctl_outbound_dispatch_policy_binding(t,p);
 SELECT definition,definition_hash INTO d,h FROM delivery_intents WHERE (tenant_id,partner_id,actor_id,delivery_id)=(t,p,a,id);
 IF d IS NULL OR coalesce(d->'dispatch_approval_policy','{"revision":0,"mode":"author"}'::jsonb) IS DISTINCT FROM policy THEN RETURN false;END IF;
 IF policy->>'mode'='author' THEN RETURN true;END IF;
 RETURN EXISTS(SELECT 1 FROM outbound_dispatch_reviews r JOIN credentials reviewer ON (reviewer.tenant_id,reviewer.partner_id,reviewer.actor_id)=(r.tenant_id,r.partner_id,r.reviewer_id) JOIN credentials author ON (author.tenant_id,author.partner_id,author.actor_id)=(r.tenant_id,r.partner_id,r.actor_id)
 WHERE (r.tenant_id,r.partner_id,r.actor_id,r.delivery_id)=(t,p,a,id) AND r.state='approved' AND r.definition->'policy'=policy AND r.definition->>'delivery_hash'=h
 AND r.definition->'source'=d->'source' AND r.definition->>'authority_revision'=d->>'authority_revision'
 AND author.authority_revision::text=d->>'authority_revision' AND author.namespace_root=d->>'namespace_root' AND author.permissions @> ARRAY['read','deliver']::text[] AND author.revoked_at IS NULL AND (author.expires_at IS NULL OR author.expires_at>clock_timestamp() OR freightctl_links_until(t,p,author.signed_in_at)>clock_timestamp())
 AND reviewer.authority_revision::text=r.definition->>'reviewer_authority_revision' AND reviewer.namespace_root='/' AND reviewer.permissions @> ARRAY['inspect','workflow_approve']::text[] AND reviewer.revoked_at IS NULL AND (reviewer.expires_at IS NULL OR reviewer.expires_at>clock_timestamp() OR freightctl_links_until(t,p,reviewer.signed_in_at)>clock_timestamp()));
END $function$;

-- An operator in the author's place sees the consent under the same rule.
CREATE OR REPLACE FUNCTION freightctl_outbound_dispatch_reader(t uuid,p uuid,a uuid,r uuid) RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT t=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND p=nullif(current_setting('freightctl.partner_id',true),'')::uuid AND EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(t,p,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 AND c.namespace_root='/' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()
  OR (c.actor_id=a AND current_setting('freightctl.by_link_rule',true)='on' AND freightctl_links_until(t,p,c.signed_in_at)>clock_timestamp()))
 AND ((c.actor_id=a AND c.permissions @> ARRAY['read','deliver']::text[]) OR (c.actor_id=r AND c.permissions @> ARRAY['inspect','workflow_approve']::text[])))
$$;

-- A manager gives away no right that they do not have, but for this one. In a
-- workspace that is older than it nobody has it, and it lets an account see and
-- decide nothing.
CREATE OR REPLACE FUNCTION public.freightctl_project_account()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
 SET row_security TO 'on'
AS $function$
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
 IF cardinality(p)>22 OR p<>ARRAY(SELECT DISTINCT unnest(p) ORDER BY 1) OR NOT(p<@(m.permissions||'operate'::text)) THEN RAISE EXCEPTION 'account grant exceeds manager authority' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':'||NEW.account_id::text||':browser-sessions',0));
 SELECT * INTO prior FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.account_id) FOR UPDATE;
 IF prior.actor_id IS NULL THEN
  IF (SELECT count(*) FROM public.credentials)>=10000 THEN RAISE EXCEPTION 'account admission bound reached' USING ERRCODE='23514';END IF;
  IF NEW.operation<>'create' OR NEW.revision<>1 OR NEW.authority_revision<>1 OR revoked THEN RAISE EXCEPTION 'invalid account creation' USING ERRCODE='23514';END IF;
 ELSE
  IF NEW.operation='create' OR NEW.revision<>prior.account_revision+1 OR prior.revoked_at IS NOT NULL OR NOT(prior.permissions<@(m.permissions||'operate'::text)) THEN RAISE EXCEPTION 'invalid account transition or target authority' USING ERRCODE='23514';END IF;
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
END $function$;
-- The same for the first administrator of a new partner.
CREATE OR REPLACE FUNCTION public.freightctl_project_partner()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
 SET row_security TO 'on'
AS $function$
DECLARE e public.events;m public.credentials;d jsonb;p text[];control_partner text;manager text;tenant_revision bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'partner enrollment is immutable' USING ERRCODE='23514';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':partner-directory',0));
 control_partner:=current_setting('freightctl.partner_id',true);manager:=current_setting('freightctl.actor_id',true);
 IF NOT public.freightctl_partner_writer_safe() OR NOT public.freightctl_tenant_manager(NEW.tenant_id) OR NEW.partner_id::text IS DISTINCT FROM control_partner OR NEW.actor_id::text IS DISTINCT FROM manager THEN RAISE EXCEPTION 'partner enrollment needs tenant authority' USING ERRCODE='42501';END IF;
 SELECT * INTO m FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) FOR SHARE;
 SELECT revision INTO tenant_revision FROM public.tenant_administrators WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND state='active' AND authority_revision=m.authority_revision;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.target_partner_id,'PartnerRegistered');d:=NEW.definition;
 IF e.payload->>'request_key' IS DISTINCT FROM NEW.request_key OR e.payload->>'request_hash' IS DISTINCT FROM NEW.request_hash OR e.payload->'definition' IS DISTINCT FROM d OR e.payload->'partner' IS DISTINCT FROM NEW.result OR e.payload->>'enrollment_event_id' IS DISTINCT FROM NEW.enrollment_event_id::text THEN RAISE EXCEPTION 'partner enrollment requires exact event/receipt' USING ERRCODE='23514';END IF;
 IF ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1) IS DISTINCT FROM ARRAY['admin_id','admin_label','credential_sha256','expected_authority_revision','expected_tenant_revision','label','partner_id','permissions']::text[] OR d->>'partner_id' IS DISTINCT FROM NEW.target_partner_id::text OR d->>'admin_id' IS DISTINCT FROM NEW.admin_id::text OR d->>'credential_sha256' !~ '^[0-9a-f]{64}$' OR jsonb_typeof(d->'permissions') IS DISTINCT FROM 'array' OR jsonb_typeof(d->'label') IS DISTINCT FROM 'string' OR jsonb_typeof(d->'admin_label') IS DISTINCT FROM 'string' THEN RAISE EXCEPTION 'invalid partner definition' USING ERRCODE='23514';END IF;
 IF (d->>'expected_authority_revision')::bigint IS DISTINCT FROM m.authority_revision OR (d->>'expected_tenant_revision')::bigint IS DISTINCT FROM tenant_revision THEN RAISE EXCEPTION 'reviewed tenant authority changed' USING ERRCODE='23514';END IF;
 IF octet_length(d->>'label') NOT BETWEEN 1 AND 128 OR octet_length(d->>'admin_label') NOT BETWEEN 1 AND 128 OR d->>'label' ~ '[[:cntrl:]]' OR d->>'admin_label' ~ '[[:cntrl:]]' THEN RAISE EXCEPTION 'invalid partner labels' USING ERRCODE='23514';END IF;
 p:=ARRAY(SELECT jsonb_array_elements_text(d->'permissions'));
 IF cardinality(p)>22 OR p<>ARRAY(SELECT DISTINCT unnest(p) ORDER BY 1) OR NOT(p<@(m.permissions||'operate'::text)) OR NOT(p @> ARRAY['admin','accounts_manage']::text[]) THEN RAISE EXCEPTION 'initial administrator grants exceed manager authority' USING ERRCODE='42501';END IF;
 IF (NEW.result->>'id',NEW.result->>'admin_id',NEW.result->>'label',NEW.result->>'admin_label',NEW.result->>'event_id',NEW.result->>'namespace_root') IS DISTINCT FROM (NEW.target_partner_id::text,NEW.admin_id::text,d->>'label',d->>'admin_label',NEW.event_id::text,'/') OR NEW.result->'permissions' IS DISTINCT FROM d->'permissions' OR (NEW.result->>'registered_at')::timestamptz IS DISTINCT FROM e.happened_at THEN RAISE EXCEPTION 'partner result differs from definition' USING ERRCODE='23514';END IF;
 -- The definer has no bypass privilege. Switch only after validating the
 -- controlling actor; restore both settings before returning to its caller.
 PERFORM set_config('freightctl.partner_id',NEW.target_partner_id::text,true),set_config('freightctl.actor_id',NEW.admin_id::text,true);
 INSERT INTO public.partners(tenant_id,partner_id) VALUES(NEW.tenant_id,NEW.target_partner_id);
 INSERT INTO public.credentials(tenant_id,partner_id,actor_id,token_hash,permissions,namespace_root,account_label) VALUES(NEW.tenant_id,NEW.target_partner_id,NEW.admin_id,d->>'credential_sha256',p,'/',d->>'admin_label');
 INSERT INTO public.events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) VALUES(NEW.tenant_id,NEW.target_partner_id,NEW.enrollment_event_id,NEW.admin_id,'PartnerAdministratorEnrolled',NEW.admin_id,jsonb_build_object('control_partner_id',NEW.partner_id,'manager_actor_id',NEW.actor_id,'registration_event_id',NEW.event_id,'permissions',p,'namespace_root','/','authority_revision',1));
 PERFORM set_config('freightctl.partner_id',control_partner,true),set_config('freightctl.actor_id',manager,true);
 RETURN NEW;
END $function$;
