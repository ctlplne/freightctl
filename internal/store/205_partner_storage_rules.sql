-- How much any one partner may store.
--
-- Migration 203 lets a tenant administrator limit a single partner. With
-- fifty partners that is fifty decisions, and the fifty-first partner comes
-- without any. So the tenant can now also have one rule for all of them, like
-- the line in the house rules that gives every flat two shelves of the
-- cellar. A partner with a limit of its own keeps that one instead, number by
-- number: whoever limited only its bytes left its files to the rule.
--
-- The rows are kept as in migration 203: only ever added, the newest one of a
-- tenant counts, one without numbers says that there is no rule any more, and
-- each comes with its event in the journal of the administrator's own
-- partner. The event is about the tenant, so that is the resource it names.
CREATE TABLE partner_storage_rules (
 tenant_id uuid NOT NULL,revision bigint NOT NULL CHECK(revision>=1),
 -- No larger than what every JSON reader keeps exact.
 max_bytes bigint CHECK(max_bytes BETWEEN 1 AND 9007199254740991),
 max_objects bigint CHECK(max_objects BETWEEN 1 AND 9007199254740991),
 partner_id uuid NOT NULL,actor_id uuid NOT NULL,event_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 set_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,revision),UNIQUE(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
ALTER TABLE partner_storage_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE partner_storage_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY directory ON partner_storage_rules TO freightctl_runtime
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND freightctl_tenant_manager(tenant_id))
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid AND freightctl_tenant_manager(tenant_id));
REVOKE ALL ON partner_storage_rules FROM PUBLIC;
GRANT SELECT,INSERT ON partner_storage_rules TO freightctl_runtime;

CREATE FUNCTION freightctl_partner_storage_rule_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'storage rules are only ever added' USING ERRCODE='23514';END IF;
 IF NOT public.freightctl_tenant_manager(NEW.tenant_id) THEN
  RAISE EXCEPTION 'the storage rule for all partners is set by a tenant administrator' USING ERRCODE='42501';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':partner-storage-rule',0));
 IF NEW.revision<>(SELECT coalesce(max(revision),0)+1 FROM public.partner_storage_rules WHERE tenant_id=NEW.tenant_id) THEN
  RAISE EXCEPTION 'a storage rule follows the one before it' USING ERRCODE='23514';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,'PartnerStorageRuleSet')
  AND e.resource_id::text=NEW.tenant_id::text AND e.payload=jsonb_build_object('revision',NEW.revision,
   'max_bytes',NEW.max_bytes,'max_objects',NEW.max_objects,'request_key',NEW.request_key,'request_hash',NEW.request_hash)) THEN
  RAISE EXCEPTION 'a storage rule requires its exact event' USING ERRCODE='23514';
 END IF;
 NEW.set_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER partner_storage_rule_guard BEFORE INSERT OR UPDATE OR DELETE ON partner_storage_rules FOR EACH ROW EXECUTE FUNCTION freightctl_partner_storage_rule_guard();
CREATE TRIGGER partner_storage_rule_kept BEFORE TRUNCATE ON partner_storage_rules FOR EACH STATEMENT EXECUTE FUNCTION freightctl_partner_storage_rule_guard();

CREATE FUNCTION freightctl_partner_storage_rule_event_complete() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.partner_storage_rules l WHERE (l.tenant_id,l.partner_id,l.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id)) THEN
  RAISE EXCEPTION 'a storage rule event requires its rule' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER partner_storage_rule_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='PartnerStorageRuleSet') EXECUTE FUNCTION freightctl_partner_storage_rule_event_complete();

-- The isolated reader of migration 202 answers this third question as well,
-- again with a function of its own, so that older servers keep the first two.
GRANT SELECT(tenant_id,revision,max_bytes,max_objects) ON partner_storage_rules TO freightctl_limits_reader;
CREATE POLICY limits_reader ON partner_storage_rules FOR SELECT TO freightctl_limits_reader USING(true);
CREATE FUNCTION freightctl_partner_storage_rules() RETURNS TABLE(tenant uuid,most_bytes bigint,most_objects bigint) LANGUAGE sql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
 SELECT l.tenant_id,l.max_bytes,l.max_objects FROM (SELECT DISTINCT ON(tenant_id) tenant_id,max_bytes,max_objects FROM public.partner_storage_rules ORDER BY tenant_id,revision DESC) l
 WHERE l.max_bytes IS NOT NULL OR l.max_objects IS NOT NULL ORDER BY 1
$$;
GRANT CREATE ON SCHEMA public TO freightctl_limits_reader;
ALTER FUNCTION freightctl_partner_storage_rules() OWNER TO freightctl_limits_reader;
REVOKE CREATE ON SCHEMA public FROM freightctl_limits_reader;

-- The proof that this reader is still isolated, now for its three functions.
CREATE OR REPLACE FUNCTION freightctl_limits_reader_safe() RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT (SELECT count(*) FROM pg_proc f JOIN pg_roles r ON r.oid=f.proowner WHERE r.rolname='freightctl_limits_reader')=3
 AND (SELECT count(*) FROM pg_proc f JOIN pg_roles r ON r.oid=f.proowner WHERE r.rolname='freightctl_limits_reader'
  AND f.oid IN ('public.freightctl_storage_limits()'::regprocedure,'public.freightctl_partner_storage_limits()'::regprocedure,'public.freightctl_partner_storage_rules()'::regprocedure)
  AND f.prosecdef AND 'row_security=on'=ANY(f.proconfig) AND EXISTS(SELECT 1 FROM unnest(f.proconfig) c WHERE replace(c,' ','')='search_path=pg_catalog,public,pg_temp'))=3
 AND EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='freightctl_limits_reader'
 AND NOT(r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
 AND NOT has_schema_privilege(r.oid,'public','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_class c WHERE c.relnamespace='public'::regnamespace AND c.relowner=r.oid)
 AND public.freightctl_role_only_reads(r.rolname,ARRAY['tenant_storage_limits','partner_storage_limits','partner_storage_rules']::name[]))
$$;
REVOKE ALL ON FUNCTION freightctl_partner_storage_rules(),freightctl_partner_storage_rule_guard(),freightctl_partner_storage_rule_event_complete() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_partner_storage_rules() TO freightctl_runtime;
