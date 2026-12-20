-- Every function freightctl defines now resolves names in one fixed order,
-- whatever search path the calling session set: PostgreSQL's own catalog
-- first, then freightctl's schema, and temporary objects last.
--
-- ELI5: a guard who checks a visitor against the master list in the office,
-- never against a list the visitor hands over. Before this, a guard trigger
-- such as freightctl_check_file_event read "events" through the session's
-- search path, so a session that could create a schema of its own (the
-- "$user" schema comes first by default) could put a look-alike ledger in
-- front of the real one and satisfy the guard with a forged entry (the
-- CVE-2018-1058 class). D207 took creation rights away from the runtime
-- role; this makes the guards themselves immune even if a role regains them.
--
-- pg_temp is named last on purpose: left out, PostgreSQL searches temporary
-- tables first. The same setting the twelve SECURITY DEFINER and other
-- functions already carry is applied to the rest; functions added by later
-- migrations must carry it too (TestEveryFunctionResolvesNamesInAFixedOrder).
DO $$
DECLARE
    f regprocedure;
BEGIN
    FOR f IN
        SELECT p.oid::regprocedure
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public' AND p.prokind IN ('f', 'p')
          AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
          AND NOT EXISTS (SELECT 1 FROM unnest(coalesce(p.proconfig, '{}')) c WHERE c LIKE 'search_path=%')
    LOOP
        EXECUTE format('ALTER ROUTINE %s SET search_path = pg_catalog, public, pg_temp', f);
    END LOOP;
END $$;
