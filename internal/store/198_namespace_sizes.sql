-- Migration 198: a partner's folder tree knows how many entries it has.
--
-- Every new file or folder may only be added while the partner has fewer
-- entries than its ceiling. To find out, the server counted all of them each
-- time. That made each upload slower with every file a partner kept, like a
-- librarian who counts all the books before shelving one more, and a ceiling
-- of 10,000 entries hid it.
--
-- Now one row per partner holds the number. PostgreSQL itself changes it in
-- the transaction that adds or removes entries, so the two cannot come apart,
-- whoever writes. Changes to one partner's folders already happen one after
-- another, so nobody waits for this row who did not wait before.
CREATE TABLE namespace_sizes (
 tenant_id uuid NOT NULL,partner_id uuid NOT NULL,active bigint NOT NULL CHECK(active>=0),
 PRIMARY KEY(tenant_id,partner_id),
 FOREIGN KEY(tenant_id,partner_id) REFERENCES partners(tenant_id,partner_id)
);
INSERT INTO namespace_sizes SELECT tenant_id,partner_id,count(*) FROM namespace_entries WHERE NOT deleted GROUP BY 1,2;
ALTER TABLE namespace_sizes ENABLE ROW LEVEL SECURITY;
ALTER TABLE namespace_sizes FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON namespace_sizes USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid);
REVOKE ALL ON namespace_sizes FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON namespace_sizes TO freightctl_runtime;

-- Only the trigger below may write the number, never a statement of its own.
CREATE FUNCTION freightctl_namespace_size_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF pg_trigger_depth()<2 THEN RAISE EXCEPTION 'the size of a folder tree follows its entries' USING ERRCODE='42501';END IF;
 IF TG_OP='UPDATE' AND (NEW.tenant_id,NEW.partner_id) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id) THEN RAISE EXCEPTION 'the size of a folder tree stays with its partner' USING ERRCODE='23514';END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER namespace_size_guard BEFORE INSERT OR UPDATE ON namespace_sizes FOR EACH ROW EXECUTE FUNCTION freightctl_namespace_size_guard();

CREATE FUNCTION freightctl_namespace_grew() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 INSERT INTO public.namespace_sizes AS s SELECT tenant_id,partner_id,count(*) FROM added WHERE NOT deleted GROUP BY 1,2
  ON CONFLICT(tenant_id,partner_id) DO UPDATE SET active=s.active+EXCLUDED.active;
 RETURN NULL;
END $$;
CREATE TRIGGER namespace_grew AFTER INSERT ON namespace_entries REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION freightctl_namespace_grew();

-- An entry is never erased, only marked as deleted, or taken into use again.
CREATE FUNCTION freightctl_namespace_changed() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE c record;
BEGIN
 FOR c IN SELECT tenant_id,partner_id,sum(n)::bigint AS n FROM (SELECT tenant_id,partner_id,1 AS n FROM after WHERE NOT deleted UNION ALL SELECT tenant_id,partner_id,-1 FROM before WHERE NOT deleted) d GROUP BY 1,2 HAVING sum(n)<>0 LOOP
  UPDATE public.namespace_sizes SET active=active+c.n WHERE (tenant_id,partner_id)=(c.tenant_id,c.partner_id);
  IF NOT FOUND THEN RAISE EXCEPTION 'a folder tree without a size' USING ERRCODE='23514';END IF;
 END LOOP;
 RETURN NULL;
END $$;
CREATE TRIGGER namespace_changed AFTER UPDATE ON namespace_entries REFERENCING OLD TABLE AS before NEW TABLE AS after FOR EACH STATEMENT EXECUTE FUNCTION freightctl_namespace_changed();
REVOKE ALL ON FUNCTION freightctl_namespace_size_guard(),freightctl_namespace_grew(),freightctl_namespace_changed() FROM PUBLIC;
