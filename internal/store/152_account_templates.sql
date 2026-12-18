-- Account templates: approved shapes for new accounts.
--
-- ELI5: a rubber stamp for new staff cards. An account manager carves a
-- stamp once: which folder the card opens (or a folder of its own inside
-- one, made for each new card), what the holder may do there, and how long
-- the card lasts. Every card made with the stamp comes out the same, so
-- nobody hand-types a permission list wrong on a busy day. A stamp grants
-- nothing by itself; making a card with it is still an account manager's
-- ordinary account creation, re-checked by the account guards. A retired
-- stamp makes no more cards; cards already made keep their own policy.

CREATE TABLE account_templates (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, template_id uuid NOT NULL,
 label text NOT NULL CHECK(char_length(label) BETWEEN 1 AND 64 AND label !~ '[[:cntrl:]]' AND btrim(label)=label),
 namespace_root text NOT NULL CHECK(left(namespace_root,1)='/' AND octet_length(namespace_root)<=768),
 home_folders boolean NOT NULL,
 permissions text[] NOT NULL CHECK(cardinality(permissions) BETWEEN 1 AND 64),
 lifetime_days integer CHECK(lifetime_days IS NULL OR lifetime_days BETWEEN 1 AND 3650),
 state text NOT NULL CHECK(state IN ('active','retired')),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_by uuid NOT NULL,
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,template_id),
 FOREIGN KEY(tenant_id,partner_id,changed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX account_templates_event ON account_templates(tenant_id,partner_id,changed_event_id);
CREATE UNIQUE INDEX account_templates_active_label ON account_templates(tenant_id,partner_id,lower(label)) WHERE state='active';

ALTER TABLE account_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_templates FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON account_templates USING (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid);
-- Templates describe who may get which access, so only account managers
-- read or change them.
CREATE POLICY account_template_manager ON account_templates AS RESTRICTIVE USING(freightctl_account_manager(tenant_id,partner_id)) WITH CHECK(freightctl_account_manager(tenant_id,partner_id));
REVOKE ALL ON account_templates FROM PUBLIC;
GRANT SELECT,INSERT ON account_templates TO freightctl_runtime;
GRANT UPDATE(label,namespace_root,home_folders,permissions,lifetime_days,state,revision,changed_by,changed_event_id) ON account_templates TO freightctl_runtime;

CREATE FUNCTION freightctl_account_template_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.template_id,'AccountTemplateChanged');
 IF e IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.changed_by IS DISTINCT FROM me
  OR ARRAY(SELECT jsonb_object_keys(e) ORDER BY 1)<>ARRAY['home_folders','label','lifetime_days','namespace_root','permissions','revision','state','template_id']::text[]
  OR e->>'template_id' IS DISTINCT FROM NEW.template_id::text OR e->>'label' IS DISTINCT FROM NEW.label OR e->>'namespace_root' IS DISTINCT FROM NEW.namespace_root
  OR e->'home_folders' IS DISTINCT FROM to_jsonb(NEW.home_folders) OR e->'permissions' IS DISTINCT FROM to_jsonb(NEW.permissions)
  OR e->'lifetime_days' IS DISTINCT FROM coalesce(to_jsonb(NEW.lifetime_days),'null'::jsonb)
  OR e->>'state' IS DISTINCT FROM NEW.state OR e->>'revision' IS DISTINCT FROM NEW.revision::text THEN
  RAISE EXCEPTION 'account template change requires an account manager and exact event proof' USING ERRCODE='42501';
 END IF;
 IF NEW.permissions<>ARRAY(SELECT DISTINCT unnest(NEW.permissions) ORDER BY 1) THEN
  RAISE EXCEPTION 'template permissions are sorted and distinct' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 OR NEW.state<>'active' THEN RAISE EXCEPTION 'a template starts active at revision 1' USING ERRCODE='23514';END IF;
 ELSIF NEW.template_id<>OLD.template_id OR NEW.revision<>OLD.revision+1 OR OLD.state<>'active' THEN
  RAISE EXCEPTION 'a template advances one revision at a time and a retired template stays retired' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_template_guard BEFORE INSERT OR UPDATE ON account_templates FOR EACH ROW EXECUTE FUNCTION freightctl_account_template_guard();
CREATE FUNCTION freightctl_account_template_kept() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'account templates are retired, never deleted' USING ERRCODE='23514';END $$;
CREATE TRIGGER account_template_kept BEFORE DELETE ON account_templates FOR EACH ROW EXECUTE FUNCTION freightctl_account_template_kept();
REVOKE ALL ON FUNCTION freightctl_account_template_guard(),freightctl_account_template_kept() FROM PUBLIC;
