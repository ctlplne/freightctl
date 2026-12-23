-- One tenant's own storage limit.
--
-- All tenants of a server share its storage. The server's general rule
-- (--tenant-storage-percent) is the same for each of them, like a house where
-- every flat gets an equal part of the cellar. But one tenant pays for more
-- and another only tries the service out. So the operator can now give a
-- single tenant a limit of its own, which replaces the general rule for it.
--
-- Rows are only ever added: the newest one of a tenant counts, the older ones
-- say who set what and when. No row of the tenant's audit history could, since
-- each of those belongs to one of its accounts, and the operator has none.
-- A row without numbers says that the general rule applies again.
CREATE TABLE tenant_storage_limits (
 tenant_id uuid NOT NULL REFERENCES tenants(tenant_id),
 revision bigint NOT NULL CHECK(revision>=1),
 max_bytes bigint CHECK(max_bytes>=1),
 max_objects bigint CHECK(max_objects>=1),
 set_by text NOT NULL,
 set_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,revision)
);
ALTER TABLE tenant_storage_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_storage_limits FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON tenant_storage_limits USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid);
REVOKE ALL ON tenant_storage_limits FROM PUBLIC;
-- A tenant may see its own limit. Nothing a server does may change one.
GRANT SELECT ON tenant_storage_limits TO freightctl_runtime;

CREATE FUNCTION freightctl_tenant_storage_limit_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'storage limits are only ever added' USING ERRCODE='23514';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':storage-limit',0));
 IF NEW.revision<>(SELECT coalesce(max(revision),0)+1 FROM public.tenant_storage_limits WHERE tenant_id=NEW.tenant_id) THEN
  RAISE EXCEPTION 'a storage limit follows the one before it' USING ERRCODE='23514';
 END IF;
 NEW.set_by:=session_user;NEW.set_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER tenant_storage_limit_guard BEFORE INSERT OR UPDATE OR DELETE ON tenant_storage_limits FOR EACH ROW EXECUTE FUNCTION freightctl_tenant_storage_limit_guard();
CREATE TRIGGER tenant_storage_limit_kept BEFORE TRUNCATE ON tenant_storage_limits FOR EACH STATEMENT EXECUTE FUNCTION freightctl_tenant_storage_limit_guard();

-- A server stores files for every tenant, so it needs every tenant's limit,
-- while its role sees one tenant at a time. An isolated reader answers this
-- one question with tenant numbers and limits and can read nothing else: the
-- same arrangement as the drain reader (migration 173).
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='freightctl_limits_reader') THEN
  BEGIN CREATE ROLE freightctl_limits_reader NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;END;
 END IF;
 IF EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='freightctl_limits_reader' AND
  (r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR
   EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))) THEN
  RAISE EXCEPTION 'limits reader must be an isolated non-login role';
 END IF;
END $$;
GRANT USAGE ON SCHEMA public TO freightctl_limits_reader;
GRANT SELECT(tenant_id,revision,max_bytes,max_objects) ON tenant_storage_limits TO freightctl_limits_reader;
CREATE POLICY limits_reader ON tenant_storage_limits FOR SELECT TO freightctl_limits_reader USING(true);

CREATE FUNCTION freightctl_storage_limits() RETURNS TABLE(tenant uuid,most_bytes bigint,most_objects bigint) LANGUAGE sql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
 SELECT l.tenant_id,l.max_bytes,l.max_objects FROM (SELECT DISTINCT ON(tenant_id) tenant_id,max_bytes,max_objects FROM public.tenant_storage_limits ORDER BY tenant_id,revision DESC) l
 WHERE l.max_bytes IS NOT NULL OR l.max_objects IS NOT NULL ORDER BY 1
$$;
GRANT CREATE ON SCHEMA public TO freightctl_limits_reader;
ALTER FUNCTION freightctl_storage_limits() OWNER TO freightctl_limits_reader;
REVOKE CREATE ON SCHEMA public FROM freightctl_limits_reader;

-- Before a server relies on an isolated reader it asks whether that role is
-- still isolated. The two older proofs (migrations 87 and 173) looked for
-- rights to write in information_schema. But those views show a role only its
-- own grants, so a server that asked saw none, whatever the reader had been
-- given, and the proof could not fail. The catalog functions answer for any
-- role, whoever asks. Without a list the role may read any table, with one
-- only those.
CREATE FUNCTION freightctl_role_only_reads(reader name,readable name[]) RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_roles r ON r.rolname=reader WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p','v','m','f')
  AND (has_table_privilege(r.oid,c.oid,'DELETE,TRUNCATE,TRIGGER') OR has_any_column_privilege(r.oid,c.oid,'INSERT,UPDATE,REFERENCES')
   OR readable IS NOT NULL AND c.relname<>ALL(readable) AND has_any_column_privilege(r.oid,c.oid,'SELECT')))
$$;

CREATE FUNCTION freightctl_limits_reader_safe() RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT (SELECT count(*) FROM pg_proc f JOIN pg_roles r ON r.oid=f.proowner WHERE r.rolname='freightctl_limits_reader')=1
 AND EXISTS(SELECT 1 FROM pg_roles r JOIN pg_proc f ON f.oid='public.freightctl_storage_limits()'::regprocedure AND f.proowner=r.oid
 WHERE r.rolname='freightctl_limits_reader' AND NOT(r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND f.prosecdef AND 'row_security=on'=ANY(f.proconfig) AND EXISTS(SELECT 1 FROM unnest(f.proconfig) c WHERE replace(c,' ','')='search_path=pg_catalog,public,pg_temp')
 AND NOT has_schema_privilege(r.oid,'public','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relowner=r.oid)
 AND public.freightctl_role_only_reads(r.rolname,ARRAY['tenant_storage_limits']::name[]))
$$;
REVOKE ALL ON FUNCTION freightctl_storage_limits(),freightctl_limits_reader_safe(),freightctl_role_only_reads(name,name[]),freightctl_tenant_storage_limit_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_storage_limits(),freightctl_limits_reader_safe(),freightctl_role_only_reads(name,name[]) TO freightctl_runtime;

-- The two older proofs, asking the same way.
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
 AND NOT has_table_privilege(r.oid,'credentials','SELECT') AND NOT has_column_privilege(r.oid,'credentials','token_hash','SELECT')
 AND public.freightctl_role_only_reads(r.rolname,NULL))
$function$;
CREATE OR REPLACE FUNCTION public.freightctl_drain_reader_safe()
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
 SELECT (SELECT count(*) FROM pg_proc f JOIN pg_roles r ON r.oid=f.proowner WHERE r.rolname='freightctl_drain_reader')=1
 AND EXISTS(SELECT 1 FROM pg_roles r JOIN pg_proc f ON f.oid='public.freightctl_partner_drain(uuid,uuid)'::regprocedure AND f.proowner=r.oid
 WHERE r.rolname='freightctl_drain_reader' AND NOT(r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND f.prosecdef AND 'row_security=on'=ANY(f.proconfig) AND EXISTS(SELECT 1 FROM unnest(f.proconfig) c WHERE replace(c,' ','')='search_path=pg_catalog,public,pg_temp')
 AND NOT has_schema_privilege(r.oid,'public','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relowner=r.oid)
 AND NOT has_table_privilege(r.oid,'credentials','SELECT') AND NOT has_column_privilege(r.oid,'credentials','token_hash','SELECT')
 AND public.freightctl_role_only_reads(r.rolname,NULL))
$function$;
