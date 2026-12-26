-- A retry can arrive long after the key was used or removed. Keep the two
-- fields that can change and read the rest from the immutable key identity.
CREATE TABLE ssh_key_commands (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 request_hash text NOT NULL CHECK(request_hash ~ '^[0-9a-f]{64}$'),
 key_id uuid NOT NULL, event_id uuid NOT NULL, last_used_at timestamptz,
 PRIMARY KEY(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,key_id) REFERENCES ssh_keys(tenant_id,partner_id,key_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
ALTER TABLE ssh_key_commands ENABLE ROW LEVEL SECURITY;
ALTER TABLE ssh_key_commands FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON ssh_key_commands USING (
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND
 partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid AND
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
);
REVOKE ALL ON ssh_key_commands FROM PUBLIC;
GRANT SELECT,INSERT ON ssh_key_commands TO freightctl_runtime;

-- Even an already completed operation must refer to the current projection
-- when the receipt is first written. Only the caller can read it afterwards.
CREATE FUNCTION freightctl_ssh_key_receipt_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM public.ssh_keys k
  WHERE (k.tenant_id,k.partner_id,k.key_id,k.changed_event_id) =
        (NEW.tenant_id,NEW.partner_id,NEW.key_id,NEW.event_id)
    AND k.last_used_at IS NOT DISTINCT FROM NEW.last_used_at
    AND public.freightctl_may_keep_keys(k.tenant_id,k.partner_id,k.actor_id)
 ) THEN
  RAISE EXCEPTION 'SSH key receipt requires the exact key and event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER ssh_key_receipt_guard BEFORE INSERT ON ssh_key_commands
 FOR EACH ROW EXECUTE FUNCTION freightctl_ssh_key_receipt_guard();
REVOKE ALL ON FUNCTION freightctl_ssh_key_receipt_guard() FROM PUBLIC;
