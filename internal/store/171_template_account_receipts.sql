-- Template account receipts: what an account made from a template was made
-- from. The account's own receipt (account_commands) is bound field for
-- field to its AccountChanged event, so it cannot also say which template
-- revision was used, which home folder was made or which group was joined.
-- This row says so, in the same transaction, keyed like the account
-- receipt. Think of a coat check that also writes on the ticket which rack
-- the coat came from: handing the same ticket in again gets the same coat
-- and the same note, and a ticket for another rack is refused rather than
-- answered as if it matched.
CREATE TABLE template_account_receipts (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 -- SHA-256 of the template request's meaning: template, revision,
 -- account ID and label (not the credential; see account_templates.go).
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 template_id uuid NOT NULL, template_revision bigint NOT NULL CHECK(template_revision>=1),
 home_folder text CHECK(home_folder ~ '^/' AND octet_length(home_folder)<=4096 AND home_folder !~ '[[:cntrl:]]'),
 group_id uuid,
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id,request_key) REFERENCES account_commands(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,template_id) REFERENCES account_templates(tenant_id,partner_id,template_id),
 FOREIGN KEY(tenant_id,partner_id,group_id) REFERENCES account_groups(tenant_id,partner_id,group_id)
);
ALTER TABLE template_account_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE template_account_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON template_account_receipts USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON template_account_receipts FROM PUBLIC;
GRANT SELECT,INSERT ON template_account_receipts TO freightctl_runtime;

CREATE FUNCTION freightctl_template_account_receipt_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'template account receipts are kept as written' USING ERRCODE='23514';
END $$;
CREATE TRIGGER template_account_receipt_guard BEFORE UPDATE OR DELETE ON template_account_receipts
 FOR EACH ROW EXECUTE FUNCTION freightctl_template_account_receipt_guard();
REVOKE ALL ON FUNCTION freightctl_template_account_receipt_guard() FROM PUBLIC;
