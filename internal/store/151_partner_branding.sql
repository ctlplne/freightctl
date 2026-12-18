-- A partner's branding for the pages its people and recipients see.
--
-- ELI5: the sign on the shop door. A partner's account manager chooses the
-- name shown at the top of its pages, a colour for their buttons, a short
-- welcome line and, if they like, a small logo. Share links, guest packages,
-- invitations, sign-up forms, secure forms and the signed-in workspace show
-- that sign, so a recipient can see whose door they are at. A sign grants
-- nothing: it is shown to anyone who holds a link into the partner, because
-- that is what a sign is for.
--
-- The logo is stored only after the application decoded and re-encoded it
-- as a plain PNG, so no hidden chunk or other format survives. The row keeps
-- its SHA-256, which the event also carries; the event never carries the
-- picture itself.

CREATE TABLE partner_branding (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL,
 display_name text NOT NULL CHECK(char_length(display_name) BETWEEN 1 AND 64 AND display_name !~ '[[:cntrl:]]' AND btrim(display_name)=display_name),
 accent text NOT NULL CHECK(accent ~ '^#[0-9a-f]{6}$'),
 message text NOT NULL CHECK(char_length(message)<=500 AND message !~ '[\x01-\x09\x0b-\x1f\x7f]'),
 logo bytea CHECK(logo IS NULL OR octet_length(logo) BETWEEN 8 AND 131072),
 logo_sha256 text CHECK(logo_sha256 ~ '^[0-9a-f]{64}$'),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_by uuid NOT NULL,
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id),
 FOREIGN KEY(tenant_id,partner_id,changed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((logo IS NULL)=(logo_sha256 IS NULL))
);
CREATE UNIQUE INDEX partner_branding_event ON partner_branding(tenant_id,partner_id,changed_event_id);

ALTER TABLE partner_branding ENABLE ROW LEVEL SECURITY;
ALTER TABLE partner_branding FORCE ROW LEVEL SECURITY;
-- Reading needs only the tenant and partner scope: public link pages show
-- the sign before anyone signs in. Writing needs an account manager.
CREATE POLICY scope ON partner_branding USING (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid);
CREATE POLICY partner_branding_writer ON partner_branding AS RESTRICTIVE FOR INSERT WITH CHECK(freightctl_account_manager(tenant_id,partner_id));
CREATE POLICY partner_branding_updater ON partner_branding AS RESTRICTIVE FOR UPDATE USING(freightctl_account_manager(tenant_id,partner_id)) WITH CHECK(freightctl_account_manager(tenant_id,partner_id));
REVOKE ALL ON partner_branding FROM PUBLIC;
GRANT SELECT,INSERT ON partner_branding TO freightctl_runtime;
GRANT UPDATE(display_name,accent,message,logo,logo_sha256,revision,changed_by,changed_event_id) ON partner_branding TO freightctl_runtime;

-- Every version of the sign is written by an account manager with an exact
-- PartnerBrandingChanged event, one revision at a time; the logo's digest
-- must be the digest of the stored picture.
CREATE FUNCTION freightctl_partner_branding_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;me uuid;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.partner_id,'PartnerBrandingChanged');
 IF e IS NULL OR NOT public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.changed_by IS DISTINCT FROM me
  OR ARRAY(SELECT jsonb_object_keys(e) ORDER BY 1)<>ARRAY['accent','display_name','logo_sha256','message','revision']::text[]
  OR e->>'display_name' IS DISTINCT FROM NEW.display_name OR e->>'accent' IS DISTINCT FROM NEW.accent OR e->>'message' IS DISTINCT FROM NEW.message
  OR e->'logo_sha256' IS DISTINCT FROM coalesce(to_jsonb(NEW.logo_sha256),'null'::jsonb) OR e->>'revision' IS DISTINCT FROM NEW.revision::text
  OR NEW.logo_sha256 IS DISTINCT FROM (CASE WHEN NEW.logo IS NULL THEN NULL ELSE encode(sha256(NEW.logo),'hex') END) THEN
  RAISE EXCEPTION 'partner branding requires an account manager and exact event proof' USING ERRCODE='42501';
 END IF;
 IF (TG_OP='INSERT' AND NEW.revision<>1) OR (TG_OP='UPDATE' AND (NEW.revision<>OLD.revision+1 OR (NEW.tenant_id,NEW.partner_id)<>(OLD.tenant_id,OLD.partner_id))) THEN
  RAISE EXCEPTION 'partner branding advances one revision at a time' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER partner_branding_guard BEFORE INSERT OR UPDATE ON partner_branding FOR EACH ROW EXECUTE FUNCTION freightctl_partner_branding_guard();
CREATE FUNCTION freightctl_partner_branding_kept() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'partner branding is replaced, never deleted' USING ERRCODE='23514';END $$;
CREATE TRIGGER partner_branding_kept BEFORE DELETE ON partner_branding FOR EACH ROW EXECUTE FUNCTION freightctl_partner_branding_kept();
REVOKE ALL ON FUNCTION freightctl_partner_branding_guard(),freightctl_partner_branding_kept() FROM PUBLIC;
