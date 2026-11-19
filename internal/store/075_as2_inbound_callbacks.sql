-- Both modes share the original message and ciphertext uniqueness fences.
-- Asynchronous acceptance records the file first and leaves signing to its job.
ALTER TABLE as2_inbound_messages
 ALTER COLUMN object_id DROP NOT NULL,
 ALTER COLUMN size_bytes DROP NOT NULL,
 ALTER COLUMN sha256 DROP NOT NULL;

CREATE OR REPLACE FUNCTION freightctl_as2_inbound_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE f files%ROWTYPE; original jsonb; accepted jsonb; b jsonb; m jsonb; held boolean; asynchronous boolean;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'AS2 inbound receipt is immutable' USING ERRCODE='23514'; END IF;
 b:=NEW.evidence->'binding';m:=NEW.evidence->'receipt';
 asynchronous:=coalesce(b->>'profile'='as2-https-authenticated-encrypted-async-mdn-v1',false);
 SELECT * INTO f FROM files WHERE (tenant_id,partner_id,file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id);
 SELECT payload INTO original FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,f.accepted_event_id,NEW.actor_id,NEW.file_id,'FileAccepted');
 SELECT payload INTO accepted FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.file_id,'AS2InboundAccepted');
 held:=f.policy<>'integrity-only-v1';
 PERFORM freightctl_authority_read_lock(NEW.tenant_id,NEW.partner_id);
 IF NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
  AND c.namespace_root='/' AND c.authority_revision::text=b->>'authority_revision' AND 'write'=ANY(c.permissions)
  AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))
 THEN RAISE EXCEPTION 'AS2 inbound requires current scoped write authority' USING ERRCODE='42501'; END IF;
 IF f.file_id IS NULL OR accepted IS DISTINCT FROM NEW.evidence OR original IS NULL OR original->'as2_receive' IS DISTINCT FROM b
  OR original->>'storage_id' IS DISTINCT FROM b->>'storage_id' OR original->>'request_key' IS DISTINCT FROM NEW.request_key
  OR NOT EXISTS(SELECT 1 FROM idempotency i WHERE (i.tenant_id,i.partner_id,i.actor_id,i.file_id,i.request_key,i.request_hash)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id,NEW.request_key,original->>'request_hash'))
  OR NEW.evidence-ARRAY['binding','file','held','receipt']<>'{}'::jsonb
  OR NEW.evidence->'file' IS DISTINCT FROM jsonb_build_object('id',f.file_id,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id)
  OR NEW.evidence->'held' IS DISTINCT FROM to_jsonb(held)
  OR (asynchronous AND (
       coalesce(b->>'callback_route_sha256','') !~ '^[0-9a-f]{64}$'
       OR NEW.object_id IS NOT NULL OR NEW.size_bytes IS NOT NULL OR NEW.sha256 IS NOT NULL
       OR NEW.evidence ? 'receipt'))
  OR (NOT asynchronous AND (b->>'profile' IS DISTINCT FROM 'as2-https-authenticated-encrypted-sync-mdn-v1'
       OR b ? 'callback_route_sha256' OR NEW.object_id IS NULL OR NEW.size_bytes IS NULL OR NEW.sha256 IS NULL))
  OR (b-ARRAY['profile','as2_from','as2_to','request_date','message_id_sha256','request_sha256','envelope_sha256','signed_entity_sha256',
    'sender_certificate_sha256','recipient_certificate_sha256','receipt_certificate_sha256','virtual_path','storage_id','authority_revision','callback_route_sha256'])<>'{}'::jsonb
  OR coalesce(b->>'request_date','') !~ '^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$'
  OR coalesce(b->>'message_id_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(b->>'request_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(b->>'signed_entity_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(b->>'envelope_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(b->>'sender_certificate_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(b->>'recipient_certificate_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(b->>'receipt_certificate_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(b->>'as2_from','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
  OR coalesce(b->>'as2_to','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
  OR b->>'as2_from'=b->>'as2_to'
  OR NEW.request_key IS DISTINCT FROM 'as2-in-'||encode(sha256(convert_to(b->>'as2_from','UTF8')||decode('00','hex')||
       convert_to(b->>'as2_to','UTF8')||decode('00','hex')||convert_to(b->>'message_id_sha256','UTF8')),'hex')
  OR (NOT asynchronous AND (m IS DISTINCT FROM jsonb_build_object('object_id',NEW.object_id,'size_bytes',NEW.size_bytes,'sha256',NEW.sha256,
    'date',m->>'date','content_type',m->>'content_type')
  OR coalesce(m->>'date','') !~ '^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$'
  OR coalesce(m->>'content_type','') !~ '^multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="freightctl-as2-[0-9a-f-]{36}"$'))
  OR (held AND NOT EXISTS(SELECT 1 FROM file_checks c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND c.state='held'
      AND c.binding->'target'->>'path'=b->>'virtual_path' AND c.binding->>'storage_id'=b->>'storage_id'))
  OR (NOT held AND NOT EXISTS(SELECT 1 FROM namespace_entries n WHERE (n.tenant_id,n.partner_id,n.owner_actor_id,n.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND n.path=b->>'virtual_path' AND NOT n.deleted))
 THEN RAISE EXCEPTION 'AS2 inbound receipt must match exact custody, publication decision and journal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TABLE as2_inbound_callbacks (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 file_id uuid NOT NULL, request_key text NOT NULL,
 original_message_id text NOT NULL CHECK(octet_length(original_message_id) BETWEEN 3 AND 255),
 state text NOT NULL CHECK(state IN ('awaiting_ack','ready','publishing','acknowledged','ambiguous','cancelled')),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 4),
 lease_owner uuid, lease_until timestamptz,
 receipt jsonb CHECK(jsonb_typeof(receipt)='object' AND octet_length(receipt::text)<=1024),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES as2_inbound_messages(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,request_key) REFERENCES as2_inbound_messages(tenant_id,partner_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='publishing')=(lease_owner IS NOT NULL) AND (lease_owner IS NULL)=(lease_until IS NULL)),
 CHECK((state IN ('publishing','acknowledged','ambiguous'))=(receipt IS NOT NULL))
);
CREATE UNIQUE INDEX as2_inbound_callback_object_once
 ON as2_inbound_callbacks(tenant_id,partner_id,(receipt->>'object_id')) WHERE receipt IS NOT NULL;
CREATE INDEX as2_inbound_callback_open
 ON as2_inbound_callbacks(tenant_id,partner_id,actor_id) WHERE state IN ('awaiting_ack','ready','publishing');
ALTER TABLE as2_inbound_callbacks ENABLE ROW LEVEL SECURITY;
ALTER TABLE as2_inbound_callbacks FORCE ROW LEVEL SECURITY;
CREATE POLICY as2_inbound_callback_scope ON as2_inbound_callbacks USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY as2_inbound_callback_identity ON as2_inbound_callbacks AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
  (as2_inbound_callbacks.tenant_id,as2_inbound_callbacks.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
  AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())));
REVOKE ALL ON as2_inbound_callbacks FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON as2_inbound_callbacks TO freightctl_runtime;

CREATE FUNCTION freightctl_as2_inbound_callback_slot(tenant uuid,partner uuid,actor uuid) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended(tenant::text||':'||partner::text||':'||actor::text||':as2-callback-capacity',0));
 RETURN (SELECT count(*) FROM as2_inbound_callbacks q WHERE
   (q.tenant_id,q.partner_id,q.actor_id)=(tenant,partner,actor)
   AND q.state IN ('awaiting_ack','ready','publishing'))<256;
END $$;
REVOKE ALL ON FUNCTION freightctl_as2_inbound_callback_slot(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_as2_inbound_callback_slot(uuid,uuid,uuid) TO freightctl_runtime;

CREATE FUNCTION freightctl_as2_inbound_callback_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE b jsonb; e jsonb; proof jsonb; m jsonb;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'AS2 callback intent cannot be deleted' USING ERRCODE='23514'; END IF;
 SELECT evidence->'binding' INTO b FROM as2_inbound_messages WHERE
  (tenant_id,partner_id,actor_id,file_id,request_key)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id,NEW.request_key);
 PERFORM freightctl_authority_read_lock(NEW.tenant_id,NEW.partner_id);
 IF b->>'profile' IS DISTINCT FROM 'as2-https-authenticated-encrypted-async-mdn-v1'
  OR NEW.actor_id IS DISTINCT FROM nullif(current_setting('freightctl.actor_id',true),'')::uuid
  OR NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
   AND c.namespace_root='/' AND c.authority_revision::text=b->>'authority_revision'
   AND c.permissions @> ARRAY['write','deliver'] AND c.revoked_at IS NULL
   AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))
 THEN RAISE EXCEPTION 'AS2 callback requires exact acceptance and current write and delivery authority' USING ERRCODE='42501'; END IF;
 IF TG_OP='INSERT' THEN
  IF NOT freightctl_as2_inbound_callback_slot(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
  THEN RAISE EXCEPTION 'AS2 callback queue is full' USING ERRCODE='54000'; END IF;
  IF NEW.state<>'awaiting_ack' OR NEW.revision<>1 OR
   b->>'message_id_sha256' IS DISTINCT FROM encode(sha256(convert_to(
    CASE WHEN left(NEW.original_message_id,1)='<' AND right(NEW.original_message_id,1)='>'
      THEN substr(NEW.original_message_id,2,length(NEW.original_message_id)-2)
      ELSE NEW.original_message_id END,'UTF8')),'hex')
  THEN RAISE EXCEPTION 'AS2 callback must start before acknowledgement for the exact original message' USING ERRCODE='23514'; END IF;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id,NEW.request_key,NEW.original_message_id)
     IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.file_id,OLD.request_key,OLD.original_message_id)
   OR NEW.revision<>OLD.revision+1
   OR NOT ( (OLD.state='awaiting_ack' AND NEW.state IN ('ready','cancelled'))
     OR (OLD.state='ready' AND NEW.state='cancelled')
     OR (OLD.state='ready' AND NEW.state='publishing' AND NEW.lease_until>clock_timestamp()
          AND NEW.lease_until<=clock_timestamp()+interval '31 seconds')
     OR (OLD.state='publishing' AND (NEW.state='ambiguous' OR
          (NEW.state='acknowledged' AND OLD.lease_until>clock_timestamp())) AND NEW.receipt IS NOT DISTINCT FROM OLD.receipt))
  THEN RAISE EXCEPTION 'invalid fenced AS2 callback transition' USING ERRCODE='23514'; END IF;
 END IF;
 m:=NEW.receipt;
 IF m IS NOT NULL AND (m IS DISTINCT FROM jsonb_build_object('object_id',m->>'object_id','size_bytes',(m->>'size_bytes')::bigint,
      'sha256',m->>'sha256','date',m->>'date','content_type',m->>'content_type')
    OR NOT coalesce((m->>'size_bytes')::bigint BETWEEN 1 AND 131072,false)
    OR coalesce(m->>'object_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    OR m->>'object_id'=NEW.file_id::text
    OR coalesce(m->>'sha256','') !~ '^[0-9a-f]{64}$'
    OR coalesce(m->>'date','') !~ '^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$'
    OR coalesce(m->>'content_type','') !~ '^multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="freightctl-as2-[0-9a-f-]{36}"$')
 THEN RAISE EXCEPTION 'AS2 publication requires exact sealed signed receipt metadata' USING ERRCODE='23514'; END IF;
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,actor_id,resource_id,event_id,kind)=
  (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id,NEW.event_id,'AS2InboundCallbackChanged');
 proof:=jsonb_strip_nulls(jsonb_build_object('file_id',NEW.file_id,'request_key',NEW.request_key,'state',NEW.state,
  'revision',NEW.revision,'receipt',m,'lease_owner',NEW.lease_owner,'callback_route_sha256',b->>'callback_route_sha256'));
 IF e-'lease_until' IS DISTINCT FROM proof OR (e->>'lease_until')::timestamptz IS DISTINCT FROM NEW.lease_until
 THEN RAISE EXCEPTION 'AS2 callback transition requires its matching journal event' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER as2_inbound_callback_guard BEFORE INSERT OR UPDATE OR DELETE ON as2_inbound_callbacks
 FOR EACH ROW EXECUTE FUNCTION freightctl_as2_inbound_callback_guard();

CREATE FUNCTION freightctl_as2_inbound_callback_required() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM as2_inbound_callbacks q WHERE (q.tenant_id,q.partner_id,q.actor_id,q.file_id,q.request_key)=
    (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id,NEW.request_key))
 THEN RAISE EXCEPTION 'AS2 asynchronous acceptance requires its callback intent' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER as2_inbound_callback_required AFTER INSERT ON as2_inbound_messages DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(NEW.evidence->'binding'->>'profile'='as2-https-authenticated-encrypted-async-mdn-v1')
 EXECUTE FUNCTION freightctl_as2_inbound_callback_required();

CREATE FUNCTION freightctl_as2_inbound_callback_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM as2_inbound_callbacks q WHERE (q.tenant_id,q.partner_id,q.actor_id,q.file_id,q.event_id)=
    (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id,NEW.event_id))
 THEN RAISE EXCEPTION 'AS2 callback event requires its matching transition' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER as2_inbound_callback_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(NEW.kind='AS2InboundCallbackChanged') EXECUTE FUNCTION freightctl_as2_inbound_callback_event_complete();
REVOKE ALL ON FUNCTION freightctl_as2_inbound_callback_guard(),freightctl_as2_inbound_callback_required(),
 freightctl_as2_inbound_callback_event_complete() FROM PUBLIC;
