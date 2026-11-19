-- The authenticated MIME capture is a sealed custody object. The row and both
-- events commit with the delivery transition, so proof cannot outlive its link.
CREATE TABLE as2_receipt_captures (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 delivery_id uuid NOT NULL, captured_revision bigint NOT NULL CHECK(captured_revision>1),
 fence bigint NOT NULL CHECK(fence>0),
 definition_hash text NOT NULL CHECK(definition_hash ~ '^[0-9a-f]{64}$'),
 object_id uuid NOT NULL,
 size_bytes bigint NOT NULL CHECK(size_bytes BETWEEN 1 AND 135172),
 sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 signer_certificate_der bytea NOT NULL CHECK(octet_length(signer_certificate_der) BETWEEN 1 AND 16384),
 signer_certificate_sha256 text NOT NULL CHECK(signer_certificate_sha256=encode(sha256(signer_certificate_der),'hex')),
 verified_at timestamptz NOT NULL,
 transition_event_id uuid NOT NULL, captured_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,delivery_id),
 UNIQUE(tenant_id,partner_id,object_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,delivery_id) REFERENCES delivery_intents(tenant_id,partner_id,delivery_id),
 FOREIGN KEY(tenant_id,partner_id,transition_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,captured_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
ALTER TABLE as2_receipt_captures ENABLE ROW LEVEL SECURITY;
ALTER TABLE as2_receipt_captures FORCE ROW LEVEL SECURITY;
CREATE POLICY as2_receipt_scope ON as2_receipt_captures USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY as2_receipt_identity ON as2_receipt_captures AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
   (as2_receipt_captures.tenant_id,as2_receipt_captures.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
   AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
   AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())));
REVOKE ALL ON as2_receipt_captures FROM PUBLIC;
GRANT SELECT,INSERT ON as2_receipt_captures TO freightctl_runtime;

CREATE FUNCTION freightctl_as2_receipt_capture_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d delivery_intents%ROWTYPE; captured events%ROWTYPE; transitioned events%ROWTYPE;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'AS2 receipt capture is immutable' USING ERRCODE='23514'; END IF;
 SELECT * INTO d FROM delivery_intents WHERE (tenant_id,partner_id,delivery_id,actor_id)=
  (NEW.tenant_id,NEW.partner_id,NEW.delivery_id,NEW.actor_id);
 SELECT * INTO transitioned FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
  (NEW.tenant_id,NEW.partner_id,NEW.transition_event_id,NEW.actor_id,NEW.delivery_id,'DeliveryTransitioned');
 SELECT * INTO captured FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
  (NEW.tenant_id,NEW.partner_id,NEW.captured_event_id,NEW.actor_id,NEW.delivery_id,'AS2ReceiptCaptured');
 IF d.delivery_id IS NULL OR d.definition->>'schema_version' IS DISTINCT FROM '4'
  OR d.state NOT IN ('succeeded','ambiguous') OR d.changed_event_id IS DISTINCT FROM NEW.transition_event_id
  OR (d.revision,d.fence,d.definition_hash) IS DISTINCT FROM (NEW.captured_revision,NEW.fence,NEW.definition_hash)
  OR NOT freightctl_as2_mdn_observation(d.definition->'as2',d.observation,d.state='succeeded')
  OR d.definition->'as2'->>'receipt_signer_certificate_sha256' IS DISTINCT FROM NEW.signer_certificate_sha256
  OR transitioned.event_id IS NULL OR transitioned.payload->'observation' IS DISTINCT FROM d.observation
  OR captured.event_id IS NULL OR NEW.verified_at>transitioned.happened_at OR transitioned.happened_at>captured.happened_at
  OR (captured.payload->>'verified_at')::timestamptz IS DISTINCT FROM NEW.verified_at
  OR captured.payload-'verified_at' IS DISTINCT FROM jsonb_build_object(
    'delivery_id',NEW.delivery_id,'captured_revision',NEW.captured_revision,'fence',NEW.fence,'definition_hash',NEW.definition_hash,
    'object_id',NEW.object_id,'size_bytes',NEW.size_bytes,'sha256',NEW.sha256,
    'signer_certificate_sha256',NEW.signer_certificate_sha256,'transition_event_id',NEW.transition_event_id)
 THEN RAISE EXCEPTION 'AS2 capture must match the exact signed receipt transition and event' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER as2_receipt_capture_guard BEFORE INSERT OR UPDATE OR DELETE ON as2_receipt_captures
 FOR EACH ROW EXECUTE FUNCTION freightctl_as2_receipt_capture_guard();

CREATE FUNCTION freightctl_as2_receipt_capture_required() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM as2_receipt_captures a WHERE (a.tenant_id,a.partner_id,a.actor_id,a.delivery_id,a.transition_event_id)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id,NEW.changed_event_id))
 THEN RAISE EXCEPTION 'AS2 signed receipt transition requires retained capture' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER as2_receipt_capture_required AFTER UPDATE ON delivery_intents DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(OLD.state='publishing' AND NEW.definition->>'schema_version'='4'
  AND NEW.state IN ('succeeded','ambiguous') AND NEW.observation->>'code'='as2_signed_mdn_observed')
 EXECUTE FUNCTION freightctl_as2_receipt_capture_required();

CREATE FUNCTION freightctl_as2_receipt_capture_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM as2_receipt_captures a WHERE (a.tenant_id,a.partner_id,a.actor_id,a.delivery_id,a.captured_event_id)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id,NEW.event_id))
 THEN RAISE EXCEPTION 'AS2 receipt capture event requires its matching record' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER as2_receipt_capture_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(NEW.kind='AS2ReceiptCaptured') EXECUTE FUNCTION freightctl_as2_receipt_capture_event_complete();
REVOKE ALL ON FUNCTION freightctl_as2_receipt_capture_guard(),freightctl_as2_receipt_capture_required(),
 freightctl_as2_receipt_capture_event_complete() FROM PUBLIC;
