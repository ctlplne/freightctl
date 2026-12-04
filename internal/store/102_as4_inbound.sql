-- AS4 receive (P-AS4-RECEIVE). A partner's access point pushes one signed
-- user message with one attachment; freightctl keeps the attachment as an
-- ordinary accepted file and answers with a receipt signed by its own
-- pinned key that repeats the sender's signed references.
--
-- Like a post office counter: the parcel is logged once by its tracking
-- number (sender, recipient and message id); every time the courier comes
-- back with the same parcel, the clerk stamps another slip for that visit
-- but never logs a second parcel. as4_inbound_messages is the log (one row
-- per message, written with the file in the same transaction);
-- as4_inbound_receipts holds every signed slip (one row per answered
-- transmission, the first written with the message).

CREATE TABLE as4_inbound_messages (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^as4-in-[0-9a-f]{64}$'),
 file_id uuid NOT NULL,
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=8192),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,request_key),
 UNIQUE(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE TABLE as4_inbound_receipts (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL,
 receipt_id text NOT NULL CHECK(receipt_id ~ '^r-[A-Za-z0-9_-]{22}@freightctl\.invalid$'),
 sequence integer NOT NULL CHECK(sequence BETWEEN 1 AND 32),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=8192),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,receipt_id),
 UNIQUE(tenant_id,partner_id,request_key,sequence),
 FOREIGN KEY(tenant_id,partner_id,request_key) REFERENCES as4_inbound_messages(tenant_id,partner_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
ALTER TABLE as4_inbound_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE as4_inbound_messages FORCE ROW LEVEL SECURITY;
ALTER TABLE as4_inbound_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE as4_inbound_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY as4_inbound_scope ON as4_inbound_messages USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY as4_inbound_identity ON as4_inbound_messages AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
  (as4_inbound_messages.tenant_id,as4_inbound_messages.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
  AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())));
CREATE POLICY as4_receipt_scope ON as4_inbound_receipts USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY as4_receipt_identity ON as4_inbound_receipts AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
  (as4_inbound_receipts.tenant_id,as4_inbound_receipts.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
  AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())));
REVOKE ALL ON as4_inbound_messages, as4_inbound_receipts FROM PUBLIC;
GRANT SELECT,INSERT ON as4_inbound_messages, as4_inbound_receipts TO freightctl_runtime;

CREATE FUNCTION freightctl_as4_inbound_token(v text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(v,'') ~ '^[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,254}$'
$$;

-- The current write authority the binding was made under, at the
-- serialised authority read lock.
CREATE FUNCTION freightctl_as4_inbound_authority(tenant uuid, partner uuid, actor uuid, revision text) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
 PERFORM freightctl_authority_read_lock(tenant,partner);
 RETURN EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(tenant,partner,actor)
  AND c.namespace_root='/' AND c.authority_revision::text=revision AND 'write'=ANY(c.permissions)
  AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()));
END $$;

CREATE FUNCTION freightctl_as4_inbound_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE f files%ROWTYPE; original jsonb; accepted jsonb; b jsonb; held boolean;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'AS4 inbound message is immutable' USING ERRCODE='23514'; END IF;
 b:=NEW.evidence->'binding';
 SELECT * INTO f FROM files WHERE (tenant_id,partner_id,file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id);
 SELECT payload INTO original FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,f.accepted_event_id,NEW.actor_id,NEW.file_id,'FileAccepted');
 SELECT payload INTO accepted FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.file_id,'AS4InboundAccepted');
 held:=f.policy<>'integrity-only-v1';
 IF NOT freightctl_as4_inbound_authority(NEW.tenant_id,NEW.partner_id,NEW.actor_id,b->>'authority_revision')
 THEN RAISE EXCEPTION 'AS4 inbound requires current scoped write authority' USING ERRCODE='42501'; END IF;
 IF f.file_id IS NULL OR accepted IS DISTINCT FROM NEW.evidence OR original IS NULL OR original->'as4_receive' IS DISTINCT FROM b
  OR original->>'storage_id' IS DISTINCT FROM b->>'storage_id' OR original->>'request_key' IS DISTINCT FROM NEW.request_key
  OR NOT EXISTS(SELECT 1 FROM idempotency i WHERE (i.tenant_id,i.partner_id,i.actor_id,i.file_id,i.request_key,i.request_hash)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id,NEW.request_key,original->>'request_hash'))
  OR NEW.evidence-ARRAY['binding','file','held']<>'{}'::jsonb
  OR NEW.evidence->'file' IS DISTINCT FROM jsonb_build_object('id',f.file_id,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id)
  OR NEW.evidence->'held' IS DISTINCT FROM to_jsonb(held)
  OR f.size_bytes<1
  OR b->>'profile' IS DISTINCT FROM 'freightctl-as4-receive-push-signed-nrr-v1'
  OR (b-ARRAY['profile','from_party_id','from_role','to_party_id','to_role','agreement','service','service_type','action',
    'conversation_id','message_id','payload_mime_type','payload_sha256','sender_certificate_sha256','receipt_certificate_sha256',
    'virtual_path','storage_id','authority_revision'])<>'{}'::jsonb
  OR NOT (freightctl_as4_inbound_token(b->>'from_party_id') AND freightctl_as4_inbound_token(b->>'from_role')
   AND freightctl_as4_inbound_token(b->>'to_party_id') AND freightctl_as4_inbound_token(b->>'to_role')
   AND freightctl_as4_inbound_token(b->>'agreement') AND freightctl_as4_inbound_token(b->>'service')
   AND freightctl_as4_inbound_token(b->>'service_type') AND freightctl_as4_inbound_token(b->>'action')
   AND freightctl_as4_inbound_token(b->>'conversation_id') AND freightctl_as4_inbound_token(b->>'message_id'))
  OR b->>'from_party_id'=b->>'to_party_id'
  OR coalesce(b->>'payload_mime_type','') !~ '^[a-z0-9][a-z0-9!#$&^_.+-]{0,62}/[a-z0-9][a-z0-9!#$&^_.+-]{0,62}$'
  OR b->>'payload_sha256' IS DISTINCT FROM f.sha256
  OR coalesce(b->>'sender_certificate_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(b->>'receipt_certificate_sha256','') !~ '^[0-9a-f]{64}$'
  OR b->>'sender_certificate_sha256'=b->>'receipt_certificate_sha256'
  OR NEW.request_key IS DISTINCT FROM 'as4-in-'||encode(sha256(convert_to(b->>'from_party_id','UTF8')||decode('00','hex')||
       convert_to(b->>'to_party_id','UTF8')||decode('00','hex')||
       convert_to(encode(sha256(convert_to(b->>'message_id','UTF8')),'hex'),'UTF8')),'hex')
  OR (held AND NOT EXISTS(SELECT 1 FROM file_checks c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND c.state='held'
      AND c.binding->'target'->>'path'=b->>'virtual_path' AND c.binding->>'storage_id'=b->>'storage_id'))
  OR (NOT held AND NOT EXISTS(SELECT 1 FROM namespace_entries n WHERE (n.tenant_id,n.partner_id,n.owner_actor_id,n.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND n.path=b->>'virtual_path' AND NOT n.deleted))
 THEN RAISE EXCEPTION 'AS4 inbound message must match exact custody, publication decision and journal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER as4_inbound_guard BEFORE INSERT OR UPDATE OR DELETE ON as4_inbound_messages
 FOR EACH ROW EXECUTE FUNCTION freightctl_as4_inbound_guard();

-- A receipt repeats exactly the three signed references of one
-- transmission (eb:Messaging, the SOAP Body, the attachment) and the
-- attachment reference carries the accepted file's SHA-256. The first
-- receipt is the acceptance; later ones answer resends of the same message.
CREATE FUNCTION freightctl_as4_receipt_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE m as4_inbound_messages%ROWTYPE; b jsonb; e jsonb; refs jsonb; signed jsonb; prior integer;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'AS4 receipt is immutable' USING ERRCODE='23514'; END IF;
 SELECT * INTO m FROM as4_inbound_messages WHERE (tenant_id,partner_id,request_key,actor_id)=
  (NEW.tenant_id,NEW.partner_id,NEW.request_key,NEW.actor_id);
 b:=m.evidence->'binding'; e:=NEW.evidence; refs:=e->'references';
 SELECT payload INTO signed FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,m.file_id,'AS4ReceiptSigned');
 SELECT count(*) INTO prior FROM as4_inbound_receipts r WHERE (r.tenant_id,r.partner_id,r.request_key)=(NEW.tenant_id,NEW.partner_id,NEW.request_key);
 IF m.request_key IS NULL OR NOT freightctl_as4_inbound_authority(NEW.tenant_id,NEW.partner_id,NEW.actor_id,e->>'authority_revision')
 THEN RAISE EXCEPTION 'AS4 receipt requires the message and current scoped write authority' USING ERRCODE='42501'; END IF;
 IF signed IS DISTINCT FROM e
  OR e-ARRAY['receipt_message_id','timestamp','ref_to_message_id','references','envelope_sha256','receipt_sha256',
    'receipt_certificate_sha256','duplicate','authority_revision']<>'{}'::jsonb
  OR e->>'receipt_message_id' IS DISTINCT FROM NEW.receipt_id
  OR NEW.sequence<>prior+1
  OR e->'duplicate' IS DISTINCT FROM to_jsonb(NEW.sequence>1)
  OR coalesce(e->>'timestamp','') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$'
  OR e->>'ref_to_message_id' IS DISTINCT FROM b->>'message_id'
  OR e->>'receipt_certificate_sha256' IS DISTINCT FROM b->>'receipt_certificate_sha256'
  OR coalesce(e->>'envelope_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(e->>'receipt_sha256','') !~ '^[0-9a-f]{64}$'
  OR jsonb_typeof(refs) IS DISTINCT FROM 'array' OR jsonb_array_length(refs)<>3
  OR EXISTS(SELECT 1 FROM jsonb_array_elements(refs) r WHERE jsonb_typeof(r)<>'object' OR r-ARRAY['uri','digest']<>'{}'::jsonb
     OR coalesce(r->>'digest','') !~ '^[A-Za-z0-9+/]{43}=$')
  OR coalesce(refs->0->>'uri','') !~ '^#[A-Za-z_][A-Za-z0-9._-]{0,127}$'
  OR coalesce(refs->1->>'uri','') !~ '^#[A-Za-z_][A-Za-z0-9._-]{0,127}$'
  OR refs->0->>'uri'=refs->1->>'uri'
  OR coalesce(refs->2->>'uri','') !~ '^cid:[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,254}$'
  OR refs->2->>'digest' IS DISTINCT FROM encode(decode(b->>'payload_sha256','hex'),'base64')
 THEN RAISE EXCEPTION 'AS4 receipt must repeat the signed references of the accepted message' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER as4_receipt_guard BEFORE INSERT OR UPDATE OR DELETE ON as4_inbound_receipts
 FOR EACH ROW EXECUTE FUNCTION freightctl_as4_receipt_guard();

CREATE FUNCTION freightctl_as4_inbound_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.kind='AS4ReceiptSigned' THEN
  IF NOT EXISTS(SELECT 1 FROM as4_inbound_receipts r WHERE (r.tenant_id,r.partner_id,r.actor_id,r.event_id)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.event_id))
  THEN RAISE EXCEPTION 'AS4 receipt event requires its receipt row' USING ERRCODE='23514'; END IF;
  RETURN NULL;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM as4_inbound_messages m JOIN files f USING(tenant_id,partner_id,file_id)
  JOIN as4_inbound_receipts r ON (r.tenant_id,r.partner_id,r.request_key,r.sequence)=(m.tenant_id,m.partner_id,m.request_key,1)
  WHERE (m.tenant_id,m.partner_id,m.actor_id,m.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id)
  AND ((NEW.kind='FileAccepted' AND f.accepted_event_id=NEW.event_id)
    OR (NEW.kind='AS4InboundAccepted' AND m.event_id=NEW.event_id)))
 THEN RAISE EXCEPTION 'AS4 inbound acceptance requires file, message and first receipt in the same transaction' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER as4_inbound_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind IN ('AS4InboundAccepted','AS4ReceiptSigned') OR (NEW.kind='FileAccepted' AND NEW.payload ? 'as4_receive'))
 EXECUTE FUNCTION freightctl_as4_inbound_complete();
REVOKE ALL ON FUNCTION freightctl_as4_inbound_token(text),freightctl_as4_inbound_authority(uuid,uuid,uuid,text),
 freightctl_as4_inbound_guard(),freightctl_as4_receipt_guard(),freightctl_as4_inbound_complete() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_as4_inbound_token(text),freightctl_as4_inbound_authority(uuid,uuid,uuid,text) TO freightctl_runtime;
