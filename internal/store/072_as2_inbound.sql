CREATE TABLE as2_inbound_messages (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^as2-in-[0-9a-f]{64}$'),
 file_id uuid NOT NULL, object_id uuid NOT NULL CHECK(object_id<>file_id),
 size_bytes bigint NOT NULL CHECK(size_bytes BETWEEN 1 AND 131072),
 sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=8192),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,request_key),
 UNIQUE(tenant_id,partner_id,file_id),
 UNIQUE(tenant_id,partner_id,object_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
-- AS2 signs the MIME, while HTTP carries the Message-ID. Re-labelling the
-- same ciphertext may not create another acceptance through this route.
CREATE UNIQUE INDEX as2_inbound_envelope_once ON as2_inbound_messages
 (tenant_id,partner_id,(evidence->'binding'->>'envelope_sha256'));
ALTER TABLE as2_inbound_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE as2_inbound_messages FORCE ROW LEVEL SECURITY;
CREATE POLICY as2_inbound_scope ON as2_inbound_messages USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY as2_inbound_identity ON as2_inbound_messages AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
  (as2_inbound_messages.tenant_id,as2_inbound_messages.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
  AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())));
REVOKE ALL ON as2_inbound_messages FROM PUBLIC;
GRANT SELECT,INSERT ON as2_inbound_messages TO freightctl_runtime;

CREATE FUNCTION freightctl_as2_inbound_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE f files%ROWTYPE; original jsonb; accepted jsonb; b jsonb; m jsonb; held boolean;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'AS2 inbound receipt is immutable' USING ERRCODE='23514'; END IF;
 b:=NEW.evidence->'binding';m:=NEW.evidence->'receipt';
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
  OR b->>'profile' IS DISTINCT FROM 'as2-https-authenticated-encrypted-sync-mdn-v1'
  OR (b-ARRAY['profile','as2_from','as2_to','request_date','message_id_sha256','request_sha256','envelope_sha256','signed_entity_sha256',
    'sender_certificate_sha256','recipient_certificate_sha256','receipt_certificate_sha256','virtual_path','storage_id','authority_revision'])<>'{}'::jsonb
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
  OR m IS DISTINCT FROM jsonb_build_object('object_id',NEW.object_id,'size_bytes',NEW.size_bytes,'sha256',NEW.sha256,
    'date',m->>'date','content_type',m->>'content_type')
  OR coalesce(m->>'date','') !~ '^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$'
  OR coalesce(m->>'content_type','') !~ '^multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="freightctl-as2-[0-9a-f-]{36}"$'
  OR (held AND NOT EXISTS(SELECT 1 FROM file_checks c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND c.state='held'
      AND c.binding->'target'->>'path'=b->>'virtual_path' AND c.binding->>'storage_id'=b->>'storage_id'))
  OR (NOT held AND NOT EXISTS(SELECT 1 FROM namespace_entries n WHERE (n.tenant_id,n.partner_id,n.owner_actor_id,n.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND n.path=b->>'virtual_path' AND NOT n.deleted))
 THEN RAISE EXCEPTION 'AS2 inbound receipt must match exact custody, publication decision and journal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER as2_inbound_guard BEFORE INSERT OR UPDATE OR DELETE ON as2_inbound_messages
 FOR EACH ROW EXECUTE FUNCTION freightctl_as2_inbound_guard();

CREATE FUNCTION freightctl_as2_inbound_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM as2_inbound_messages r JOIN files f USING(tenant_id,partner_id,file_id)
  WHERE (r.tenant_id,r.partner_id,r.actor_id,r.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id)
  AND ((NEW.kind='FileAccepted' AND f.accepted_event_id=NEW.event_id)
    OR (NEW.kind='AS2InboundAccepted' AND r.event_id=NEW.event_id)))
 THEN RAISE EXCEPTION 'AS2 inbound acceptance requires file and receipt in the same transaction' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER as2_inbound_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='AS2InboundAccepted' OR (NEW.kind='FileAccepted' AND NEW.payload ? 'as2_receive'))
 EXECUTE FUNCTION freightctl_as2_inbound_complete();
REVOKE ALL ON FUNCTION freightctl_as2_inbound_guard(),freightctl_as2_inbound_complete() FROM PUBLIC;
