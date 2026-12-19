-- Give a file or folder to another account (GOAL §5 journey 12, recovery
-- with ordinary tools).
--
-- Every entry has an owner: the account whose owner bits apply. Until now
-- the owner was fixed when the entry was made, so a file restored from an
-- estate belonged to whoever ran the restore, and its first owner, now an
-- account in the destination, lost the access its mode gave it. Like chown
-- on a Unix system, where only root may give a file away, an administrator
-- may now give an entry to another current account of the same partner.
-- It happens only as an attribute change (setstat), whose exact journal
-- event names the new owner, so the audit trail says who gave what to whom
-- and when; the previous owner is the one the entry's previous event names.
--
-- The first function is migration 4's journal guard with one change: the
-- owner may differ from the previous row only for an attribute change. The
-- second guard checks who may do it, independently of the Go code: the
-- event's actor is the session's account, holds admin now, and the new
-- owner has a current credential of this partner. The foreign key already
-- refuses an owner from another tenant or partner.
CREATE OR REPLACE FUNCTION freightctl_namespace_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE event_kind text;
BEGIN
    SELECT kind INTO event_kind FROM events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id);
    IF TG_OP='INSERT' AND (NEW.revision<>1 OR NEW.deleted OR event_kind<>CASE WHEN NEW.kind='file' THEN 'PathPublished' ELSE 'PathCreated' END) THEN
        RAISE EXCEPTION 'invalid namespace creation event' USING ERRCODE='23514';
    END IF;
    IF TG_OP='UPDATE' AND (NEW.entry_id<>OLD.entry_id OR (NEW.owner_actor_id<>OLD.owner_actor_id AND event_kind IS DISTINCT FROM 'PathAttrsChanged') OR NEW.revision<>OLD.revision+1) THEN
        RAISE EXCEPTION 'namespace revision or ownership changed without a valid transition' USING ERRCODE='23514';
    END IF;
    IF TG_OP='UPDATE' AND (OLD.deleted OR NEW.kind<>OLD.kind OR
        (event_kind='PathRemoved' AND (NOT NEW.deleted OR NEW.path<>OLD.path OR NEW.file_id IS DISTINCT FROM OLD.file_id OR NEW.mode<>OLD.mode OR NEW.modified_at<>OLD.modified_at)) OR
        (event_kind='PathMoved' AND (NEW.deleted OR NEW.file_id IS DISTINCT FROM OLD.file_id OR NEW.mode<>OLD.mode OR NEW.modified_at<>OLD.modified_at)) OR
        (event_kind='PathAttrsChanged' AND (NEW.deleted OR NEW.path<>OLD.path OR NEW.file_id IS DISTINCT FROM OLD.file_id)) OR
        (event_kind='PathPublished' AND (NEW.deleted OR NEW.path<>OLD.path OR NEW.kind<>'file')) OR
        event_kind NOT IN ('PathRemoved','PathMoved','PathAttrsChanged','PathPublished')) THEN
        RAISE EXCEPTION 'invalid namespace transition event' USING ERRCODE='23514';
    END IF;
    IF NEW.parent_path<>coalesce(nullif(regexp_replace(NEW.path,'/[^/]+$',''),''),'/') OR NOT EXISTS (
        SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
          AND e.resource_id=NEW.entry_id AND e.kind IN ('PathCreated','PathPublished','PathMoved','PathAttrsChanged','PathRemoved')
          AND e.payload->>'path'=NEW.path AND e.payload->>'kind'=NEW.kind
          AND e.payload->>'file_id'=coalesce(NEW.file_id::text,'')
          AND e.payload->>'owner_actor_id'=NEW.owner_actor_id::text
          AND e.payload->>'mode'=NEW.mode::text AND e.payload->>'revision'=NEW.revision::text
          AND e.payload->>'deleted'=NEW.deleted::text
          AND e.payload->>'modified_unix_us'=(extract(epoch FROM NEW.modified_at)*1000000)::bigint::text
    ) THEN
        RAISE EXCEPTION 'namespace projection requires its exact journal event' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION freightctl_namespace_owner_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 k text; author uuid; c public.credentials; o public.credentials;
BEGIN
 IF NEW.owner_actor_id=OLD.owner_actor_id THEN RETURN NEW; END IF;
 SELECT kind,actor_id INTO k,author FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id);
 SELECT * INTO c FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,actor);
 SELECT * INTO o FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.owner_actor_id);
 IF k IS DISTINCT FROM 'PathAttrsChanged' OR NEW.deleted OR actor IS NULL OR author IS DISTINCT FROM actor
  OR c.actor_id IS NULL OR c.revoked_at IS NOT NULL OR (c.expires_at IS NOT NULL AND c.expires_at<=clock_timestamp()) OR NOT ('admin'=ANY(c.permissions))
  OR o.actor_id IS NULL OR o.revoked_at IS NOT NULL OR (o.expires_at IS NOT NULL AND o.expires_at<=clock_timestamp()) THEN
  RAISE EXCEPTION 'only a current administrator gives an entry to another current account, with its attributes' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER namespace_owner_guard BEFORE UPDATE ON namespace_entries FOR EACH ROW EXECUTE FUNCTION freightctl_namespace_owner_guard();
REVOKE ALL ON FUNCTION freightctl_namespace_owner_guard() FROM PUBLIC;
