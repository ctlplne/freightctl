-- Account templates may name an account group.
--
-- ELI5: the rubber stamp for new staff cards can now also say "and put
-- this person in the Finance group". Every account made from the template,
-- one at a time or by importing a list, joins that group in the same
-- transaction that makes it, with the group's own exact change event. A
-- template may name only an active group; if the group is retired later,
-- the template refuses to make accounts until it names another group or
-- none.

ALTER TABLE account_templates ADD COLUMN group_id uuid;
ALTER TABLE account_templates ADD CONSTRAINT account_templates_group FOREIGN KEY(tenant_id,partner_id,group_id) REFERENCES account_groups(tenant_id,partner_id,group_id);
GRANT UPDATE(group_id) ON account_templates TO freightctl_runtime;

-- The template guard now also binds the group to the exact event.
CREATE OR REPLACE FUNCTION freightctl_account_template_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.template_id,'AccountTemplateChanged');
 IF e IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.changed_by IS DISTINCT FROM me
  OR ARRAY(SELECT jsonb_object_keys(e) ORDER BY 1)<>ARRAY['group_id','home_folders','label','lifetime_days','namespace_root','permissions','revision','state','template_id']::text[]
  OR e->>'template_id' IS DISTINCT FROM NEW.template_id::text OR e->>'label' IS DISTINCT FROM NEW.label OR e->>'namespace_root' IS DISTINCT FROM NEW.namespace_root
  OR e->'home_folders' IS DISTINCT FROM to_jsonb(NEW.home_folders) OR e->'permissions' IS DISTINCT FROM to_jsonb(NEW.permissions)
  OR e->'lifetime_days' IS DISTINCT FROM coalesce(to_jsonb(NEW.lifetime_days),'null'::jsonb)
  OR e->>'state' IS DISTINCT FROM NEW.state OR e->>'revision' IS DISTINCT FROM NEW.revision::text
  OR e->>'group_id' IS DISTINCT FROM coalesce(NEW.group_id::text,'') THEN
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
