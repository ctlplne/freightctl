-- Rejections share the same authenticated Message-ID and envelope fences
-- as accepted AS2 messages. A rejected payload has an outcome UUID and
-- sealed receipt but no file, namespace revision or file acceptance event.
ALTER TABLE as2_inbound_messages
 ALTER COLUMN file_id DROP NOT NULL,
 ADD COLUMN rejection_id uuid,
 ADD CONSTRAINT as2_inbound_one_outcome CHECK((file_id IS NULL)<>(rejection_id IS NULL)),
 ADD UNIQUE(tenant_id,partner_id,rejection_id);

CREATE FUNCTION freightctl_as2_inbound_invalid_binding(b jsonb,request_key text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT jsonb_typeof(b) IS DISTINCT FROM 'object' OR
  (b-ARRAY['profile','as2_from','as2_to','request_date','message_id_sha256','request_sha256','envelope_sha256','signed_entity_sha256',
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
  OR request_key IS DISTINCT FROM 'as2-in-'||encode(sha256(convert_to(b->>'as2_from','UTF8')||decode('00','hex')||
       convert_to(b->>'as2_to','UTF8')||decode('00','hex')||convert_to(b->>'message_id_sha256','UTF8')),'hex')
$$;
REVOKE ALL ON FUNCTION freightctl_as2_inbound_invalid_binding(jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_as2_inbound_invalid_binding(jsonb,text) TO freightctl_runtime;

CREATE FUNCTION freightctl_as2_inbound_invalid_inline_receipt(m jsonb,object_id uuid,size_bytes bigint,digest text)
 RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT object_id IS NULL OR size_bytes IS NULL OR digest IS NULL OR
  m IS DISTINCT FROM jsonb_build_object('object_id',object_id,'size_bytes',size_bytes,'sha256',digest,
    'date',m->>'date','content_type',m->>'content_type')
  OR coalesce(m->>'date','') !~ '^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$'
  OR coalesce(m->>'content_type','') !~ '^multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="freightctl-as2-[0-9a-f-]{36}"$'
$$;
REVOKE ALL ON FUNCTION freightctl_as2_inbound_invalid_inline_receipt(jsonb,uuid,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_as2_inbound_invalid_inline_receipt(jsonb,uuid,bigint,text) TO freightctl_runtime;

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
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,coalesce(NEW.file_id,NEW.rejection_id),
   CASE WHEN NEW.rejection_id IS NULL THEN 'AS2InboundAccepted' ELSE 'AS2InboundRejected' END);
 held:=f.policy<>'integrity-only-v1';
 PERFORM freightctl_authority_read_lock(NEW.tenant_id,NEW.partner_id);
 IF NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
  AND c.namespace_root='/' AND c.authority_revision::text=b->>'authority_revision' AND 'write'=ANY(c.permissions)
  AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))
 THEN RAISE EXCEPTION 'AS2 inbound requires current scoped write authority' USING ERRCODE='42501'; END IF;
 IF freightctl_as2_inbound_invalid_binding(b,NEW.request_key) THEN
  RAISE EXCEPTION 'AS2 inbound requires its exact authenticated message binding' USING ERRCODE='23514';
 END IF;
 IF NEW.rejection_id IS NOT NULL THEN
  IF accepted IS DISTINCT FROM NEW.evidence OR NEW.evidence-ARRAY['binding','held','receipt','rejection']<>'{}'::jsonb
   OR NEW.evidence->'held' IS DISTINCT FROM 'false'::jsonb
   OR NEW.evidence->'rejection' IS DISTINCT FROM jsonb_build_object('id',NEW.rejection_id,'error_code','unexpected-processing-error')
   OR b->>'profile' IS DISTINCT FROM 'as2-https-authenticated-encrypted-sync-mdn-v1' OR b ? 'callback_route_sha256'
   OR coalesce(b->>'storage_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
   OR right(b->>'virtual_path',length(NEW.request_key)+5) IS DISTINCT FROM '/'||NEW.request_key||'.bin'
   OR NEW.object_id=NEW.rejection_id OR freightctl_as2_inbound_invalid_inline_receipt(m,NEW.object_id,NEW.size_bytes,NEW.sha256)
  THEN RAISE EXCEPTION 'AS2 inbound rejection requires its exact signed receipt and journal' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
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
  OR (NOT asynchronous AND freightctl_as2_inbound_invalid_inline_receipt(m,NEW.object_id,NEW.size_bytes,NEW.sha256))
  OR (held AND NOT EXISTS(SELECT 1 FROM file_checks c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND c.state='held'
      AND c.binding->'target'->>'path'=b->>'virtual_path' AND c.binding->>'storage_id'=b->>'storage_id'))
  OR (NOT held AND NOT EXISTS(SELECT 1 FROM namespace_entries n WHERE (n.tenant_id,n.partner_id,n.owner_actor_id,n.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND n.path=b->>'virtual_path' AND NOT n.deleted))
 THEN RAISE EXCEPTION 'AS2 inbound receipt must match exact custody, publication decision and journal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;

CREATE FUNCTION freightctl_as2_inbound_rejection_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM as2_inbound_messages r WHERE (r.tenant_id,r.partner_id,r.actor_id,r.event_id,r.rejection_id)=
    (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.event_id,NEW.resource_id))
 THEN RAISE EXCEPTION 'AS2 inbound rejection requires its matching receipt' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER as2_inbound_rejection_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(NEW.kind='AS2InboundRejected') EXECUTE FUNCTION freightctl_as2_inbound_rejection_complete();
REVOKE ALL ON FUNCTION freightctl_as2_inbound_rejection_complete() FROM PUBLIC;
