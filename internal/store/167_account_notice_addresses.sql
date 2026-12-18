-- Where an account's stop notice goes (R009).
--
-- ELI5: the unused-accounts rule stops an account nobody signed in with for
-- N days. Its managers see the date, but the person behind the account may
-- not. An account may now carry one mail address for that notice, set by an
-- account manager or by the account itself, like writing a forwarding
-- address on its folder. Every change is written down with its event, and
-- the event records only the address's SHA-256, so the journal never holds
-- the address itself. Clearing keeps the row and its revision with no
-- address, so a later change still names the revision it replaces.

CREATE TABLE account_notice_addresses (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 address text CHECK(address IS NULL OR (octet_length(address)<=254 AND address ~ '^[^@<>[:space:][:cntrl:]]{1,64}@[a-z0-9.-]{1,253}$')),
 revision bigint NOT NULL CHECK(revision>=1),
 changed_by uuid NOT NULL,
 changed_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_by) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,changed_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE UNIQUE INDEX account_notice_addresses_event ON account_notice_addresses(tenant_id,partner_id,changed_event_id);

ALTER TABLE account_notice_addresses ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_notice_addresses FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON account_notice_addresses USING (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('freightctl.tenant_id', true), '')::uuid AND partner_id = nullif(current_setting('freightctl.partner_id', true), '')::uuid);
-- The runtime reads and writes an address only as an account manager or as
-- the account it belongs to.
CREATE POLICY account_notice_own ON account_notice_addresses AS RESTRICTIVE FOR ALL TO freightctl_runtime
 USING (freightctl_account_manager(tenant_id,partner_id) OR actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK (freightctl_account_manager(tenant_id,partner_id) OR actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON account_notice_addresses FROM PUBLIC;
GRANT SELECT,INSERT ON account_notice_addresses TO freightctl_runtime;
GRANT UPDATE(address,revision,changed_by,changed_event_id) ON account_notice_addresses TO freightctl_runtime;

-- Each row change must carry its exact event, made by the same account in
-- the same transaction: the account, the address's SHA-256 (or null once
-- cleared) and the new revision, one more than before.
CREATE FUNCTION freightctl_account_notice_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;me uuid;want text;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 -- Kept out of the IF below: PL/pgSQL reads an IF condition up to its
 -- first THEN, so a CASE inside it would end the condition early.
 want:=CASE WHEN NEW.address IS NULL THEN NULL ELSE encode(sha256(convert_to(NEW.address,'UTF8')),'hex') END;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,me,NEW.actor_id,'AccountNoticeAddressChanged');
 IF e IS NULL OR NEW.changed_by IS DISTINCT FROM me OR NOT (public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id) OR NEW.actor_id=me)
  OR ARRAY(SELECT jsonb_object_keys(e) ORDER BY 1)<>ARRAY['account_id','address_sha256','revision']::text[]
  OR e->>'account_id' IS DISTINCT FROM NEW.actor_id::text OR e->>'revision' IS DISTINCT FROM NEW.revision::text
  OR e->>'address_sha256' IS DISTINCT FROM want
  OR (TG_OP='INSERT' AND NEW.revision<>1) OR (TG_OP='UPDATE' AND (NEW.revision<>OLD.revision+1 OR NEW.actor_id<>OLD.actor_id)) THEN
  RAISE EXCEPTION 'account notice address change requires its account or an account manager and exact event proof' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER account_notice_guard BEFORE INSERT OR UPDATE ON account_notice_addresses FOR EACH ROW EXECUTE FUNCTION freightctl_account_notice_guard();
