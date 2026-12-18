-- Account groups: named sets of a partner's accounts that a folder can name.
--
-- ELI5: a folder's mode is three locks, as on a Unix system: one for its
-- creator, one for "the group" and one for everyone else. Until now "the
-- group" meant every other account of the partner. A folder may now name
-- an account group: then the group lock opens only for that group's
-- members, and every other account gets the third, "everyone else" lock.
-- A folder that names no group keeps the old meaning exactly. New entries
-- take their folder's group, like a setgid directory, so files dropped into
-- a group's folder stay with that group. Groups are kept by account
-- managers; an account sees only the groups it belongs to.

DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='freightctl_group_reader') THEN
  BEGIN CREATE ROLE freightctl_group_reader NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;END;
 END IF;
 IF EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='freightctl_group_reader' AND
  (r.rolcanlogin OR r.rolinherit OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR
   EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))) THEN
  RAISE EXCEPTION 'group reader must be an isolated non-login role';
 END IF;
END $$;

CREATE TABLE account_groups (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, group_id uuid NOT NULL,
 label text NOT NULL CHECK(char_length(label) BETWEEN 1 AND 64 AND label !~ '[[:cntrl:]]' AND btrim(label)=label),
 members uuid[] NOT NULL CHECK(cardinality(members)<=1000 AND array_position(members,NULL) IS NULL),
 state text NOT NULL CHECK(state IN ('active','retired')),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_by uuid NOT NULL,
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,group_id),
 FOREIGN KEY(tenant_id,partner_id,changed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX account_groups_event ON account_groups(tenant_id,partner_id,changed_event_id);
CREATE UNIQUE INDEX account_groups_active_label ON account_groups(tenant_id,partner_id,lower(label)) WHERE state='active';
CREATE INDEX account_groups_members ON account_groups USING gin(members);

ALTER TABLE account_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON account_groups USING (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid);
-- The runtime reads a group only as an account manager or as one of its
-- members, and only account managers write. The isolated reader below is
-- not the runtime, so only the scope applies to it.
CREATE POLICY account_group_visible ON account_groups AS RESTRICTIVE FOR SELECT TO freightctl_runtime
 USING (freightctl_account_manager(tenant_id,partner_id) OR nullif(current_setting('freightctl.actor_id',true),'')::uuid=ANY(members));
CREATE POLICY account_group_insert ON account_groups AS RESTRICTIVE FOR INSERT TO freightctl_runtime WITH CHECK (freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY account_group_update ON account_groups AS RESTRICTIVE FOR UPDATE TO freightctl_runtime
 USING (freightctl_account_manager(tenant_id,partner_id)) WITH CHECK (freightctl_account_manager(tenant_id,partner_id));
REVOKE ALL ON account_groups FROM PUBLIC;
GRANT SELECT,INSERT ON account_groups TO freightctl_runtime;
GRANT UPDATE(label,members,state,revision,changed_by,changed_event_id) ON account_groups TO freightctl_runtime;

CREATE FUNCTION freightctl_account_group_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.group_id,'AccountGroupChanged');
 IF e IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.changed_by IS DISTINCT FROM me
  OR ARRAY(SELECT jsonb_object_keys(e) ORDER BY 1)<>ARRAY['group_id','label','members','revision','state']::text[]
  OR e->>'group_id' IS DISTINCT FROM NEW.group_id::text OR e->>'label' IS DISTINCT FROM NEW.label
  OR e->'members' IS DISTINCT FROM to_jsonb(NEW.members::text[])
  OR e->>'state' IS DISTINCT FROM NEW.state OR e->>'revision' IS DISTINCT FROM NEW.revision::text THEN
  RAISE EXCEPTION 'account group change requires an account manager and exact event proof' USING ERRCODE='42501';
 END IF;
 IF NEW.members<>ARRAY(SELECT DISTINCT unnest(NEW.members) ORDER BY 1) THEN
  RAISE EXCEPTION 'group members are sorted and distinct' USING ERRCODE='23514';
 END IF;
 IF EXISTS(SELECT 1 FROM unnest(NEW.members) m WHERE NOT EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,m))) THEN
  RAISE EXCEPTION 'group members are accounts of this partner' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 OR NEW.state<>'active' THEN RAISE EXCEPTION 'a group starts active at revision 1' USING ERRCODE='23514';END IF;
 ELSIF NEW.group_id<>OLD.group_id OR NEW.revision<>OLD.revision+1 OR OLD.state<>'active' THEN
  RAISE EXCEPTION 'a group advances one revision at a time and a retired group stays retired' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_group_guard BEFORE INSERT OR UPDATE ON account_groups FOR EACH ROW EXECUTE FUNCTION freightctl_account_group_guard();
CREATE FUNCTION freightctl_account_group_kept() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'account groups are retired, never deleted' USING ERRCODE='23514';END $$;
CREATE TRIGGER account_group_kept BEFORE DELETE ON account_groups FOR EACH ROW EXECUTE FUNCTION freightctl_account_group_kept();
REVOKE ALL ON FUNCTION freightctl_account_group_guard(),freightctl_account_group_kept() FROM PUBLIC;

-- Whether an account is a member of an active group in the caller's own
-- tenant and partner. It answers yes or no and returns no rows, so database
-- checks made on behalf of another account (an exchange recipient reading
-- whether its sender may read the source) see the same membership the
-- sender's own transaction sees.
CREATE FUNCTION freightctl_group_member(t uuid,p uuid,g uuid,a uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
 SELECT t IS NOT DISTINCT FROM nullif(current_setting('freightctl.tenant_id',true),'')::uuid
  AND p IS NOT DISTINCT FROM nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND EXISTS(SELECT 1 FROM public.account_groups x WHERE (x.tenant_id,x.partner_id,x.group_id)=(t,p,g) AND x.state='active' AND a=ANY(x.members))
$$;
GRANT USAGE ON SCHEMA public TO freightctl_group_reader;
GRANT SELECT(tenant_id,partner_id,group_id,members,state) ON account_groups TO freightctl_group_reader;
GRANT CREATE ON SCHEMA public TO freightctl_group_reader;
ALTER FUNCTION freightctl_group_member(uuid,uuid,uuid,uuid) OWNER TO freightctl_group_reader;
REVOKE CREATE ON SCHEMA public FROM freightctl_group_reader;
REVOKE ALL ON FUNCTION freightctl_group_member(uuid,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_group_member(uuid,uuid,uuid,uuid) TO freightctl_runtime;

-- A folder or file may name a group. A new entry takes its folder's group;
-- moving keeps an entry's own group; only an attribute change (setstat) may
-- change it, to an active group or to none, and every change names it in
-- the entry's exact journal event.
ALTER TABLE namespace_entries ADD COLUMN group_id uuid;
ALTER TABLE namespace_entries ADD CONSTRAINT namespace_entries_group FOREIGN KEY(tenant_id,partner_id,group_id) REFERENCES account_groups(tenant_id,partner_id,group_id);
GRANT UPDATE(group_id) ON namespace_entries TO freightctl_runtime;
CREATE FUNCTION freightctl_namespace_group_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;k text;parent_group uuid;
BEGIN
 SELECT payload,kind INTO e,k FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id);
 IF coalesce(e->>'group_id','') IS DISTINCT FROM coalesce(NEW.group_id::text,'') THEN
  RAISE EXCEPTION 'namespace group requires its exact journal event' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.parent_path<>'/' THEN
   SELECT group_id INTO parent_group FROM public.namespace_entries WHERE (tenant_id,partner_id,path)=(NEW.tenant_id,NEW.partner_id,NEW.parent_path) AND NOT deleted;
  END IF;
  IF NEW.group_id IS DISTINCT FROM parent_group THEN
   RAISE EXCEPTION 'a new entry takes its folder''s group' USING ERRCODE='23514';
  END IF;
 ELSIF NEW.group_id IS DISTINCT FROM OLD.group_id THEN
  IF k<>'PathAttrsChanged' OR NEW.deleted THEN
   RAISE EXCEPTION 'an entry''s group changes only with its attributes' USING ERRCODE='23514';
  END IF;
  -- Under row security the runtime sees a group only as an account
  -- manager or as a member, so this also refuses naming someone else's.
  IF NEW.group_id IS NOT NULL AND NOT EXISTS(
   SELECT 1 FROM public.account_groups g WHERE (g.tenant_id,g.partner_id,g.group_id)=(NEW.tenant_id,NEW.partner_id,NEW.group_id) AND g.state='active') THEN
   RAISE EXCEPTION 'an entry names only an active group it may see' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER namespace_group_guard BEFORE INSERT OR UPDATE ON namespace_entries FOR EACH ROW EXECUTE FUNCTION freightctl_namespace_group_guard();
REVOKE ALL ON FUNCTION freightctl_namespace_group_guard() FROM PUBLIC;

-- The independent SQL source check gives a grouped entry's group bits only
-- to members of its active group, and its other bits to everyone else, as
-- the Go namespace check does.
CREATE OR REPLACE FUNCTION freightctl_exchange_actor_source_readable(t uuid,p uuid,f uuid,a uuid) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
DECLARE c credentials;n namespace_entries;d namespace_entries;parent text;candidate_count integer;bits integer;depth integer;valid boolean;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM files WHERE (tenant_id,partner_id,file_id)=(t,p,f)) THEN RETURN false;END IF;
 SELECT * INTO c FROM credentials WHERE (tenant_id,partner_id,actor_id)=(t,p,a);
 IF c.actor_id IS NULL OR c.revoked_at IS NOT NULL OR c.expires_at<=clock_timestamp() OR NOT c.permissions @> ARRAY['read','deliver']::text[] THEN RETURN false;END IF;
 IF c.namespace_root='/' AND 'admin'=ANY(c.permissions) THEN RETURN true;END IF;
 IF c.namespace_root='/' AND EXISTS(SELECT 1 FROM files v JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(v.tenant_id,v.partner_id,v.accepted_event_id)
 WHERE (v.tenant_id,v.partner_id,v.file_id,e.actor_id)=(t,p,f,c.actor_id) AND NOT EXISTS(SELECT 1 FROM namespace_revisions r WHERE (r.tenant_id,r.partner_id,r.file_id)=(t,p,f))) THEN RETURN true;END IF;
 SELECT count(*) INTO candidate_count FROM (SELECT 1 FROM namespace_entries v WHERE (v.tenant_id,v.partner_id)=(t,p) AND NOT v.deleted
 AND EXISTS(SELECT 1 FROM namespace_revisions r WHERE (r.tenant_id,r.partner_id,r.entry_id,r.file_id)=(t,p,v.entry_id,f)) LIMIT 1001) candidates;
 IF candidate_count>1000 THEN RETURN false;END IF;
 FOR n IN SELECT * FROM namespace_entries v WHERE (v.tenant_id,v.partner_id)=(t,p) AND NOT v.deleted AND EXISTS(SELECT 1 FROM namespace_revisions r WHERE (r.tenant_id,r.partner_id,r.entry_id,r.file_id)=(t,p,v.entry_id,f)) ORDER BY v.path COLLATE "C" LIMIT 1000 LOOP
  IF c.namespace_root<>'/' AND n.path<>c.namespace_root AND left(n.path,length(c.namespace_root)+1)<>c.namespace_root||'/' THEN CONTINUE;END IF;
  bits:=CASE WHEN n.owner_actor_id=c.actor_id THEN (n.mode>>6)&7 WHEN n.group_id IS NOT NULL AND NOT public.freightctl_group_member(t,p,n.group_id,c.actor_id) THEN n.mode&7 ELSE (n.mode>>3)&7 END;
  IF NOT 'admin'=ANY(c.permissions) AND (bits&4)<>4 THEN CONTINUE;END IF;
  parent:=CASE WHEN n.path=c.namespace_root THEN c.namespace_root ELSE coalesce(nullif(regexp_replace(n.path,'/[^/]+$',''),''),'/') END;
  IF c.namespace_root<>'/' AND parent<>c.namespace_root AND left(parent,length(c.namespace_root)+1)<>c.namespace_root||'/' THEN parent:=c.namespace_root;END IF;
  depth:=0;valid:=true;
  LOOP
   depth:=depth+1;IF depth>512 THEN valid:=false;EXIT;END IF;
   IF parent='/' THEN EXIT;END IF;
   SELECT * INTO d FROM namespace_entries WHERE (tenant_id,partner_id,path)=(t,p,parent) AND NOT deleted;
   IF d.entry_id IS NULL OR d.kind<>'dir' THEN valid:=false;EXIT;END IF;
   bits:=CASE WHEN d.owner_actor_id=c.actor_id THEN (d.mode>>6)&7 WHEN d.group_id IS NOT NULL AND NOT public.freightctl_group_member(t,p,d.group_id,c.actor_id) THEN d.mode&7 ELSE (d.mode>>3)&7 END;
   IF NOT 'admin'=ANY(c.permissions) AND (bits&1)<>1 THEN valid:=false;EXIT;END IF;
   IF parent=c.namespace_root THEN EXIT;END IF;
   parent:=coalesce(nullif(regexp_replace(parent,'/[^/]+$',''),''),'/');
  END LOOP;
  IF valid THEN RETURN true;END IF;
 END LOOP;
 RETURN false;
END $$;
