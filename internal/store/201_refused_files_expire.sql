-- A file that failed its check stays: nobody can release it, but its bytes
-- use up storage until the policy's age limit for all files, which is made
-- for files somebody needs. A policy can now give refused files a shorter
-- limit of their own, like the bin beside the shelf that is emptied weekly.
-- The minimum period, legal holds and everything else that keeps a file
-- keep a refused one as well.
ALTER TABLE retention_policies ADD COLUMN expire_refused_after_seconds bigint;
ALTER TABLE retention_policies ADD CONSTRAINT retention_policies_refused_check CHECK(expire_refused_after_seconds IS NULL OR
 (expire_refused_after_seconds BETWEEN 3600 AND 315360000 AND expire_refused_after_seconds>=minimum_seconds AND expire_refused_after_seconds<=coalesce(expire_after_seconds,315360000)));

-- An account sees only its own checks, and whoever deletes files need not
-- see any. So the isolated reader answers this one question too, with yes or
-- no and never a row.
CREATE FUNCTION freightctl_file_refused(t uuid,p uuid,f uuid) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
BEGIN
 IF t IS DISTINCT FROM nullif(current_setting('freightctl.tenant_id',true),'')::uuid OR p IS DISTINCT FROM nullif(current_setting('freightctl.partner_id',true),'')::uuid THEN
  RAISE EXCEPTION 'retention scope mismatch' USING ERRCODE='42501';
 END IF;
 RETURN EXISTS(SELECT 1 FROM public.file_checks c WHERE (c.tenant_id,c.partner_id,c.file_id)=(t,p,f) AND c.state='rejected');
END $$;
GRANT CREATE ON SCHEMA public TO freightctl_retention_reader;
ALTER FUNCTION freightctl_file_refused(uuid,uuid,uuid) OWNER TO freightctl_retention_reader;
REVOKE CREATE ON SCHEMA public FROM freightctl_retention_reader;
REVOKE ALL ON FUNCTION freightctl_file_refused(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_file_refused(uuid,uuid,uuid) TO freightctl_runtime;

-- Migration 87's proof that the reader is isolated, with its third function.
CREATE OR REPLACE FUNCTION public.freightctl_retention_reader_safe()
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
 SELECT (SELECT count(*) FROM pg_proc f JOIN pg_roles r ON r.oid=f.proowner WHERE r.rolname='freightctl_retention_reader' AND f.prosecdef
  AND 'row_security=on'=ANY(f.proconfig) AND f.oid IN ('public.freightctl_file_in_use(uuid,uuid,uuid)'::regprocedure,'public.freightctl_file_objects(uuid,uuid,uuid)'::regprocedure,'public.freightctl_file_refused(uuid,uuid,uuid)'::regprocedure))=3
 AND (SELECT count(*) FROM pg_proc f JOIN pg_roles r ON r.oid=f.proowner WHERE r.rolname='freightctl_retention_reader')=3
 AND EXISTS(SELECT 1 FROM pg_roles r JOIN pg_proc f ON f.oid='public.freightctl_file_in_use(uuid,uuid,uuid)'::regprocedure AND f.proowner=r.oid
 WHERE r.rolname='freightctl_retention_reader' AND NOT(r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND f.prosecdef AND 'row_security=on'=ANY(f.proconfig) AND EXISTS(SELECT 1 FROM unnest(f.proconfig) c WHERE replace(c,' ','')='search_path=pg_catalog,public,pg_temp')
 AND NOT has_schema_privilege(r.oid,'public','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relowner=r.oid)
 AND NOT EXISTS(SELECT 1 FROM information_schema.role_table_grants g WHERE g.grantee='freightctl_retention_reader' AND g.privilege_type<>'SELECT')
 AND NOT has_table_privilege(r.oid,'credentials','SELECT') AND NOT has_column_privilege(r.oid,'credentials','token_hash','SELECT')
 AND NOT EXISTS(SELECT 1 FROM information_schema.column_privileges g WHERE g.grantee='freightctl_retention_reader' AND g.privilege_type<>'SELECT'))
$function$;

-- The policy guard, with the new limit in its exact event.
CREATE OR REPLACE FUNCTION public.freightctl_retention_policy_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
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
  AND (e.payload->>'expire_after_seconds') IS NOT DISTINCT FROM NEW.expire_after_seconds::text
  AND (e.payload->>'expire_refused_after_seconds') IS NOT DISTINCT FROM NEW.expire_refused_after_seconds::text) THEN
  RAISE EXCEPTION 'retention policy requires its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $function$;

-- The deletion guard: a file is due by either limit.
CREATE OR REPLACE FUNCTION public.freightctl_file_deletion_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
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
 IF NEW.reason='retention_expired' AND (pol.expire_after_seconds IS NULL OR accepted+pol.expire_after_seconds*interval '1 second'>clock_timestamp())
  AND (pol.expire_refused_after_seconds IS NULL OR accepted+pol.expire_refused_after_seconds*interval '1 second'>clock_timestamp() OR NOT freightctl_file_refused(NEW.tenant_id,NEW.partner_id,NEW.file_id)) THEN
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
END $function$;
