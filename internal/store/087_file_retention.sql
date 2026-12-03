-- Retention policy, legal holds and file deletion.
--
-- ELI5: a file row is the label on a box; the bytes are what is inside.
-- Deleting empties the box and stamps the label "emptied on <date> by <who>",
-- so size, SHA-256 and every receipt stay as evidence while the bytes (and
-- the upload checkpoints, ciphertexts and prepared AS2 envelopes that copy
-- them) are removed. A legal hold or the minimum retention period keeps the
-- box closed; anything still using the file (a queued delivery, an open
-- exchange, a current path) must finish or be cancelled first.

DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='freightctl_retention_reader') THEN
  BEGIN CREATE ROLE freightctl_retention_reader NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;END;
 END IF;
 IF EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='freightctl_retention_reader' AND
  (r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR
   EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))) THEN
  RAISE EXCEPTION 'retention reader must be an isolated non-login role';
 END IF;
END $$;

CREATE TABLE retention_policies (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, revision bigint NOT NULL CHECK(revision>=1),
 minimum_seconds bigint NOT NULL CHECK(minimum_seconds BETWEEN 0 AND 315360000),
 expire_after_seconds bigint CHECK(expire_after_seconds IS NULL OR (expire_after_seconds BETWEEN 3600 AND 315360000 AND expire_after_seconds>=minimum_seconds)),
 actor_id uuid NOT NULL, changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,revision),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);

CREATE TABLE legal_holds (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, hold_id uuid NOT NULL, file_id uuid NOT NULL,
 case_reference text NOT NULL CHECK(case_reference ~ '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$'),
 placed_by uuid NOT NULL, placed_event_id uuid NOT NULL,
 released_by uuid, released_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,hold_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,placed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,released_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,placed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,released_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((released_by IS NULL)=(released_event_id IS NULL))
);
CREATE UNIQUE INDEX legal_holds_active ON legal_holds(tenant_id,partner_id,file_id,case_reference) WHERE released_event_id IS NULL;
CREATE INDEX legal_holds_file ON legal_holds(tenant_id,partner_id,file_id);

CREATE TABLE file_deletions (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, file_id uuid NOT NULL,
 reason text NOT NULL CHECK(reason IN ('operator','retention_expired')),
 policy_revision bigint CHECK(policy_revision IS NULL OR policy_revision>=1),
 objects jsonb NOT NULL CHECK(jsonb_typeof(objects)='array' AND jsonb_array_length(objects) BETWEEN 1 AND 4200 AND octet_length(objects::text)<=1048576),
 state text NOT NULL CHECK(state IN ('removing','deleted')),
 actor_id uuid NOT NULL, requested_event_id uuid NOT NULL, completed_event_id uuid,
 PRIMARY KEY(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,requested_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,completed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='deleted')=(completed_event_id IS NOT NULL))
);

CREATE TABLE retention_commands (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 result jsonb NOT NULL CHECK(jsonb_typeof(result)='object' AND octet_length(result::text)<=8192),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['retention_policies','legal_holds','file_deletions','retention_commands'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY scope ON %I USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
  EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', t);
 END LOOP;
END $$;
CREATE POLICY command_identity ON retention_commands AS RESTRICTIVE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
GRANT SELECT,INSERT ON retention_policies,file_deletions,legal_holds,retention_commands TO freightctl_runtime;
GRANT UPDATE(state,completed_event_id) ON file_deletions TO freightctl_runtime;
GRANT UPDATE(released_by,released_event_id) ON legal_holds TO freightctl_runtime;

-- The in-use question must see every actor's work in the caller's tenant and
-- partner, while the runtime itself stays actor-restricted. Only the isolated
-- reader below, inside one SECURITY DEFINER function that returns a reason
-- word and never rows, is exempt from the actor restriction.
DO $$ DECLARE p record; BEGIN
 FOR p IN SELECT tablename,policyname,cmd,qual,with_check FROM pg_policies WHERE schemaname='public' AND permissive='RESTRICTIVE' AND qual IS NOT NULL
  AND tablename IN ('delivery_intents','workflow_runs','artifact_exchanges','artifact_exchange_closures','file_checks','upload_sessions','upload_chunks','delivery_ciphertexts','as2_prepared_messages','workflow_collection_inputs')
 LOOP
  IF p.cmd IN ('ALL','UPDATE','INSERT') THEN
   EXECUTE format('ALTER POLICY %I ON %I USING ((%s) OR current_user=''freightctl_retention_reader'') WITH CHECK (%s)', p.policyname, p.tablename, p.qual, coalesce(p.with_check,p.qual));
  ELSE
   EXECUTE format('ALTER POLICY %I ON %I USING ((%s) OR current_user=''freightctl_retention_reader'')', p.policyname, p.tablename, p.qual);
  END IF;
 END LOOP;
END $$;
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['file_rechecks','record_projections'] LOOP
  EXECUTE format('CREATE POLICY retention_reader ON %I AS PERMISSIVE FOR SELECT TO freightctl_retention_reader USING (tenant_id = nullif(current_setting(''freightctl.tenant_id'', true), '''')::uuid AND partner_id = nullif(current_setting(''freightctl.partner_id'', true), '''')::uuid)', t);
 END LOOP;
END $$;

-- Returns why a file cannot be deleted yet, or NULL. Reason words are fixed.
CREATE FUNCTION freightctl_file_in_use(t uuid,p uuid,f uuid) RETURNS text LANGUAGE plpgsql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
BEGIN
 IF t IS DISTINCT FROM nullif(current_setting('freightctl.tenant_id',true),'')::uuid OR p IS DISTINCT FROM nullif(current_setting('freightctl.partner_id',true),'')::uuid THEN
  RAISE EXCEPTION 'retention scope mismatch' USING ERRCODE='42501';
 END IF;
 IF EXISTS(SELECT 1 FROM public.namespace_entries n WHERE (n.tenant_id,n.partner_id,n.file_id)=(t,p,f) AND NOT n.deleted) THEN RETURN 'current_path';END IF;
 IF EXISTS(SELECT 1 FROM public.delivery_intents d WHERE (d.tenant_id,d.partner_id,d.file_id)=(t,p,f) AND d.state IN ('draft','queued','staging','publishing','retry','ambiguous')) THEN RETURN 'delivery_active';END IF;
 IF EXISTS(SELECT 1 FROM public.workflow_runs r WHERE (r.tenant_id,r.partner_id,r.file_id)=(t,p,f) AND r.state IN ('queued','running','attention')) THEN RETURN 'workflow_run_active';END IF;
 IF EXISTS(SELECT 1 FROM public.artifact_exchanges x WHERE (x.tenant_id,x.partner_id,x.file_id)=(t,p,f) AND x.expires_at>clock_timestamp()
   AND NOT EXISTS(SELECT 1 FROM public.artifact_exchange_closures c WHERE (c.tenant_id,c.partner_id,c.exchange_id)=(x.tenant_id,x.partner_id,x.exchange_id))) THEN RETURN 'exchange_open';END IF;
 IF EXISTS(SELECT 1 FROM public.file_checks c WHERE (c.tenant_id,c.partner_id,c.file_id)=(t,p,f) AND c.state='running') THEN RETURN 'check_running';END IF;
 IF EXISTS(SELECT 1 FROM public.file_rechecks r WHERE (r.tenant_id,r.partner_id,r.source_file_id)=(t,p,f) AND r.state IN ('proposed','approved')) THEN RETURN 'recheck_pending';END IF;
 IF EXISTS(SELECT 1 FROM public.record_projections r WHERE (r.tenant_id,r.partner_id,r.source_file_id)=(t,p,f) AND r.state IN ('proposed','approved','running','failed')) THEN RETURN 'projection_pending';END IF;
 IF EXISTS(SELECT 1 FROM public.workflow_collection_inputs i WHERE (i.tenant_id,i.partner_id,i.file_id)=(t,p,f) AND i.state='accepted') THEN RETURN 'collection_active';END IF;
 RETURN NULL;
END $$;

-- Every custody object that holds the file's content or a copy of it: the
-- accepted object, the upload checkpoints it was assembled from, delivery
-- ciphertexts and prepared AS2 envelopes. Identities and digests only.
CREATE FUNCTION freightctl_file_objects(t uuid,p uuid,f uuid) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
DECLARE out jsonb;
BEGIN
 IF t IS DISTINCT FROM nullif(current_setting('freightctl.tenant_id',true),'')::uuid OR p IS DISTINCT FROM nullif(current_setting('freightctl.partner_id',true),'')::uuid THEN
  RAISE EXCEPTION 'retention scope mismatch' USING ERRCODE='42501';
 END IF;
 SELECT coalesce(jsonb_agg(jsonb_build_object('class',x.class,'object_id',x.id,'size_bytes',x.size,'sha256',x.digest) ORDER BY x.class,x.id),'[]'::jsonb) INTO out FROM (
  SELECT 'file' class,v.file_id::text id,v.size_bytes size,v.sha256 digest FROM public.files v WHERE (v.tenant_id,v.partner_id,v.file_id)=(t,p,f)
  UNION ALL SELECT 'checkpoint',c.object_id::text,c.size_bytes,c.sha256 FROM public.upload_chunks c JOIN public.upload_sessions s ON (s.tenant_id,s.partner_id,s.upload_id)=(c.tenant_id,c.partner_id,c.upload_id)
   WHERE (s.tenant_id,s.partner_id,s.file_id)=(t,p,f)
  UNION ALL SELECT 'ciphertext',d.object_id::text,d.size_bytes,d.sha256 FROM public.delivery_ciphertexts d WHERE (d.tenant_id,d.partner_id,d.source_file_id)=(t,p,f)
  UNION ALL SELECT 'ciphertext',m.prepared_id::text,m.size_bytes,m.sha256 FROM public.as2_prepared_messages m WHERE (m.tenant_id,m.partner_id,m.file_id)=(t,p,f)
 ) x;
 RETURN out;
END $$;

CREATE FUNCTION freightctl_retention_reader_safe() RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT (SELECT count(*) FROM pg_proc f JOIN pg_roles r ON r.oid=f.proowner WHERE r.rolname='freightctl_retention_reader' AND f.prosecdef
  AND 'row_security=on'=ANY(f.proconfig) AND f.oid IN ('public.freightctl_file_in_use(uuid,uuid,uuid)'::regprocedure,'public.freightctl_file_objects(uuid,uuid,uuid)'::regprocedure))=2
 AND (SELECT count(*) FROM pg_proc f JOIN pg_roles r ON r.oid=f.proowner WHERE r.rolname='freightctl_retention_reader')=2
 AND EXISTS(SELECT 1 FROM pg_roles r JOIN pg_proc f ON f.oid='public.freightctl_file_in_use(uuid,uuid,uuid)'::regprocedure AND f.proowner=r.oid
 WHERE r.rolname='freightctl_retention_reader' AND NOT(r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND f.prosecdef AND 'row_security=on'=ANY(f.proconfig) AND EXISTS(SELECT 1 FROM unnest(f.proconfig) c WHERE replace(c,' ','')='search_path=pg_catalog,public,pg_temp')
 AND NOT has_schema_privilege(r.oid,'public','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relowner=r.oid)
 AND NOT EXISTS(SELECT 1 FROM information_schema.role_table_grants g WHERE g.grantee='freightctl_retention_reader' AND g.privilege_type<>'SELECT')
 AND NOT has_table_privilege(r.oid,'credentials','SELECT') AND NOT has_column_privilege(r.oid,'credentials','token_hash','SELECT')
 AND NOT EXISTS(SELECT 1 FROM information_schema.column_privileges g WHERE g.grantee='freightctl_retention_reader' AND g.privilege_type<>'SELECT'))
$$;

GRANT USAGE ON SCHEMA public TO freightctl_retention_reader;
GRANT SELECT ON files,namespace_entries,delivery_intents,workflow_runs,artifact_exchanges,artifact_exchange_closures,file_checks,file_rechecks,record_projections,workflow_collection_inputs,upload_sessions,upload_chunks,delivery_ciphertexts,as2_prepared_messages TO freightctl_retention_reader;
-- Existing actor policies join these while being evaluated, so PostgreSQL
-- checks the reader's privilege on them even though the reader's own branch
-- is true. Credentials are column-limited: never token_hash.
GRANT SELECT ON exchange_endpoint_versions TO freightctl_retention_reader;
GRANT SELECT(tenant_id,partner_id,actor_id,revoked_at,permissions,namespace_root,expires_at,authority_revision) ON credentials TO freightctl_retention_reader;
GRANT EXECUTE ON FUNCTION freightctl_account_manager(uuid,uuid),freightctl_exchange_participant_current(uuid,uuid,jsonb,text[]),freightctl_exchange_participant_shape(jsonb) TO freightctl_retention_reader;
GRANT CREATE ON SCHEMA public TO freightctl_retention_reader;
ALTER FUNCTION freightctl_file_in_use(uuid,uuid,uuid) OWNER TO freightctl_retention_reader;
ALTER FUNCTION freightctl_file_objects(uuid,uuid,uuid) OWNER TO freightctl_retention_reader;
REVOKE CREATE ON SCHEMA public FROM freightctl_retention_reader;
REVOKE ALL ON FUNCTION freightctl_file_in_use(uuid,uuid,uuid),freightctl_file_objects(uuid,uuid,uuid),freightctl_retention_reader_safe() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_file_in_use(uuid,uuid,uuid),freightctl_file_objects(uuid,uuid,uuid),freightctl_retention_reader_safe() TO freightctl_runtime;

-- Root authority words a retention action needs, checked against the
-- current credential inside the database as well as in Go.
CREATE FUNCTION freightctl_retention_authority(t uuid,p uuid,a uuid,need text[]) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(t,p,a)
  AND a=nullif(current_setting('freightctl.actor_id',true),'')::uuid
  AND c.namespace_root='/' AND c.permissions @> need AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))
$$;
REVOKE ALL ON FUNCTION freightctl_retention_authority(uuid,uuid,uuid,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_retention_authority(uuid,uuid,uuid,text[]) TO freightctl_runtime;

CREATE FUNCTION freightctl_retention_policy_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE latest bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'retention policy revisions are immutable' USING ERRCODE='23514';END IF;
 IF NOT freightctl_retention_authority(NEW.tenant_id,NEW.partner_id,NEW.actor_id,ARRAY['admin','accounts_manage']) THEN
  RAISE EXCEPTION 'root admin and accounts_manage required' USING ERRCODE='42501';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':retention',0));
 SELECT max(revision) INTO latest FROM retention_policies WHERE (tenant_id,partner_id)=(NEW.tenant_id,NEW.partner_id);
 IF NEW.revision<>coalesce(latest,0)+1 THEN RAISE EXCEPTION 'retention policy revision conflict' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,NEW.actor_id,'RetentionPolicyChanged')
  AND e.payload->>'revision'=NEW.revision::text AND e.payload->>'minimum_seconds'=NEW.minimum_seconds::text
  AND (e.payload->>'expire_after_seconds') IS NOT DISTINCT FROM NEW.expire_after_seconds::text) THEN
  RAISE EXCEPTION 'retention policy requires its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER retention_policy_guard BEFORE INSERT OR UPDATE OR DELETE ON retention_policies FOR EACH ROW EXECUTE FUNCTION freightctl_retention_policy_guard();

CREATE FUNCTION freightctl_legal_hold_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'legal holds are never deleted' USING ERRCODE='23514';END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.released_event_id IS NOT NULL OR NOT freightctl_retention_authority(NEW.tenant_id,NEW.partner_id,NEW.placed_by,ARRAY['admin','audit_read']) THEN
   RAISE EXCEPTION 'root admin and audit_read required to place a hold' USING ERRCODE='42501';
  END IF;
  IF EXISTS(SELECT 1 FROM file_deletions d WHERE (d.tenant_id,d.partner_id,d.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id)) THEN
   RAISE EXCEPTION 'file bytes are already being deleted' USING ERRCODE='23514';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.placed_event_id,NEW.placed_by,NEW.hold_id,'LegalHoldPlaced')
   AND e.payload->>'file_id'=NEW.file_id::text AND e.payload->>'case_reference'=NEW.case_reference) THEN
   RAISE EXCEPTION 'legal hold requires its exact event' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.hold_id,NEW.file_id,NEW.case_reference,NEW.placed_by,NEW.placed_event_id) IS DISTINCT FROM
    (OLD.tenant_id,OLD.partner_id,OLD.hold_id,OLD.file_id,OLD.case_reference,OLD.placed_by,OLD.placed_event_id)
  OR OLD.released_event_id IS NOT NULL OR NEW.released_event_id IS NULL THEN
  RAISE EXCEPTION 'a hold may only be released once' USING ERRCODE='23514';
 END IF;
 IF NOT freightctl_retention_authority(NEW.tenant_id,NEW.partner_id,NEW.released_by,ARRAY['admin','audit_read']) THEN
  RAISE EXCEPTION 'root admin and audit_read required to release a hold' USING ERRCODE='42501';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.released_event_id,NEW.released_by,NEW.hold_id,'LegalHoldReleased')) THEN
  RAISE EXCEPTION 'hold release requires its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER legal_hold_guard BEFORE INSERT OR UPDATE OR DELETE ON legal_holds FOR EACH ROW EXECUTE FUNCTION freightctl_legal_hold_guard();

CREATE FUNCTION freightctl_file_deletion_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE accepted timestamptz;pol retention_policies;busy text;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'deletion records are never removed' USING ERRCODE='23514';END IF;
 IF TG_OP='UPDATE' THEN
  IF (NEW.tenant_id,NEW.partner_id,NEW.file_id,NEW.reason,NEW.policy_revision,NEW.objects,NEW.actor_id,NEW.requested_event_id) IS DISTINCT FROM
     (OLD.tenant_id,OLD.partner_id,OLD.file_id,OLD.reason,OLD.policy_revision,OLD.objects,OLD.actor_id,OLD.requested_event_id)
   OR OLD.state<>'removing' OR NEW.state<>'deleted' THEN
   RAISE EXCEPTION 'a deletion may only complete once' USING ERRCODE='23514';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.resource_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.completed_event_id,NEW.file_id,'FileBytesDeleted')
   AND e.actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid) THEN
   RAISE EXCEPTION 'deletion completion requires its exact event' USING ERRCODE='23514';
  END IF;
  IF NOT freightctl_retention_authority(NEW.tenant_id,NEW.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid,ARRAY['admin','manage_paths']) THEN
   RAISE EXCEPTION 'root admin and manage_paths required' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.state<>'removing' OR NEW.completed_event_id IS NOT NULL OR NOT freightctl_retention_authority(NEW.tenant_id,NEW.partner_id,NEW.actor_id,ARRAY['admin','manage_paths']) THEN
  RAISE EXCEPTION 'root admin and manage_paths required' USING ERRCODE='42501';
 END IF;
 IF NOT freightctl_retention_reader_safe() THEN RAISE EXCEPTION 'retention reader is not isolated' USING ERRCODE='42501';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':retention',0));
 IF EXISTS(SELECT 1 FROM legal_holds h WHERE (h.tenant_id,h.partner_id,h.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND h.released_event_id IS NULL) THEN
  RAISE EXCEPTION 'legal hold active' USING ERRCODE='23514';
 END IF;
 SELECT e.happened_at INTO accepted FROM files f JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(f.tenant_id,f.partner_id,f.accepted_event_id)
  WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id);
 SELECT * INTO pol FROM retention_policies WHERE (tenant_id,partner_id)=(NEW.tenant_id,NEW.partner_id) ORDER BY revision DESC LIMIT 1;
 IF NEW.policy_revision IS DISTINCT FROM pol.revision THEN RAISE EXCEPTION 'retention policy changed' USING ERRCODE='23514';END IF;
 IF accepted IS NULL OR accepted+coalesce(pol.minimum_seconds,0)*interval '1 second'>clock_timestamp() THEN
  RAISE EXCEPTION 'minimum retention not reached' USING ERRCODE='23514';
 END IF;
 IF NEW.reason='retention_expired' AND (pol.expire_after_seconds IS NULL OR accepted+pol.expire_after_seconds*interval '1 second'>clock_timestamp()) THEN
  RAISE EXCEPTION 'retention period not expired' USING ERRCODE='23514';
 END IF;
 busy:=freightctl_file_in_use(NEW.tenant_id,NEW.partner_id,NEW.file_id);
 IF busy IS NOT NULL THEN RAISE EXCEPTION 'file in use: %',busy USING ERRCODE='23514';END IF;
 IF NEW.objects IS DISTINCT FROM freightctl_file_objects(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
  RAISE EXCEPTION 'deletion must name every object holding the content' USING ERRCODE='23514';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.resource_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.requested_event_id,NEW.actor_id,NEW.file_id,'FileDeletionStarted')
  AND e.payload->>'reason'=NEW.reason AND (e.payload->>'object_count')::bigint=jsonb_array_length(NEW.objects)
  AND e.payload->>'objects_sha256'=encode(sha256(convert_to(NEW.objects::text,'UTF8')),'hex')) THEN
  RAISE EXCEPTION 'deletion requires its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER file_deletion_guard BEFORE INSERT OR UPDATE OR DELETE ON file_deletions FOR EACH ROW EXECUTE FUNCTION freightctl_file_deletion_guard();

CREATE FUNCTION freightctl_retention_command_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'retention receipts are immutable' USING ERRCODE='23514';END IF;
 IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id)
  AND e.kind IN ('RetentionPolicyChanged','LegalHoldPlaced','LegalHoldReleased','FileDeletionStarted','FileBytesDeleted')
  AND e.payload->>'request_key'=NEW.request_key AND e.payload->>'request_hash'=NEW.request_hash) THEN
  RAISE EXCEPTION 'retention receipt requires its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER retention_command_guard BEFORE INSERT OR UPDATE OR DELETE ON retention_commands FOR EACH ROW EXECUTE FUNCTION freightctl_retention_command_guard();

-- Once deletion starts, no new work may bind the file, and nothing may treat
-- its bytes as available.
CREATE FUNCTION freightctl_refuse_deleted_reference() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE f uuid;
BEGIN
 f:=(to_jsonb(NEW)->>TG_ARGV[0])::uuid;
 IF f IS NOT NULL AND EXISTS(SELECT 1 FROM file_deletions d WHERE (d.tenant_id,d.partner_id,d.file_id)=(NEW.tenant_id,NEW.partner_id,f)) THEN
  RAISE EXCEPTION 'file bytes deleted under retention' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER deleted_reference BEFORE INSERT ON namespace_entries FOR EACH ROW EXECUTE FUNCTION freightctl_refuse_deleted_reference('file_id');
CREATE TRIGGER deleted_reference_update BEFORE UPDATE OF file_id,deleted ON namespace_entries FOR EACH ROW WHEN (NOT NEW.deleted) EXECUTE FUNCTION freightctl_refuse_deleted_reference('file_id');
CREATE TRIGGER deleted_reference BEFORE INSERT ON delivery_intents FOR EACH ROW EXECUTE FUNCTION freightctl_refuse_deleted_reference('file_id');
CREATE TRIGGER deleted_reference BEFORE INSERT ON workflow_runs FOR EACH ROW EXECUTE FUNCTION freightctl_refuse_deleted_reference('file_id');
CREATE TRIGGER deleted_reference BEFORE INSERT ON artifact_exchanges FOR EACH ROW EXECUTE FUNCTION freightctl_refuse_deleted_reference('file_id');
CREATE TRIGGER deleted_reference BEFORE INSERT ON file_rechecks FOR EACH ROW EXECUTE FUNCTION freightctl_refuse_deleted_reference('source_file_id');
CREATE TRIGGER deleted_reference BEFORE INSERT ON record_projections FOR EACH ROW EXECUTE FUNCTION freightctl_refuse_deleted_reference('source_file_id');
CREATE TRIGGER deleted_reference BEFORE INSERT ON delivery_ciphertexts FOR EACH ROW EXECUTE FUNCTION freightctl_refuse_deleted_reference('source_file_id');
CREATE TRIGGER deleted_reference BEFORE INSERT ON as2_prepared_messages FOR EACH ROW EXECUTE FUNCTION freightctl_refuse_deleted_reference('file_id');
CREATE TRIGGER deleted_reference BEFORE INSERT ON workflow_collection_inputs FOR EACH ROW EXECUTE FUNCTION freightctl_refuse_deleted_reference('file_id');

CREATE OR REPLACE FUNCTION freightctl_file_available(t uuid,p uuid,f uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT (freightctl_file_available_default(t,p,f) OR freightctl_released_output_available(t,p,f))
  AND NOT EXISTS(SELECT 1 FROM file_deletions d WHERE (d.tenant_id,d.partner_id,d.file_id)=(t,p,f))
$$;
