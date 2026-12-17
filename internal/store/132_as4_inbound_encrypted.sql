-- Migration 131 -> 132: AS4 receive of encrypted payloads.
--
-- eDelivery AS4 (WS-Security SwA 1.1, XML Encryption 1.1): the sender
-- signs the payload, then encrypts it with a fresh AES-GCM key sent under
-- RSA-OAEP to the receiver's certificate. freightctl checks the signature,
-- decrypts with its pinned key and keeps the plaintext, whose digest the
-- signature covers. The binding names the cipher and the decrypting
-- certificate.

CREATE OR REPLACE FUNCTION freightctl_as4_inbound_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
  OR coalesce(b->>'profile','') NOT IN ('freightctl-as4-receive-push-signed-nrr-v1','freightctl-as4-receive-push-signed-gzip-nrr-v1','freightctl-as4-receive-pull-signed-nrr-v1','freightctl-as4-receive-pull-signed-gzip-nrr-v1')
  -- A pulled message names the channel it was pulled from; a pushed one names none.
  OR (b->>'profile' IN ('freightctl-as4-receive-pull-signed-nrr-v1','freightctl-as4-receive-pull-signed-gzip-nrr-v1')) IS DISTINCT FROM (b ? 'mpc')
  OR (b ? 'mpc' AND (jsonb_typeof(b->'mpc') IS DISTINCT FROM 'string' OR NOT freightctl_as4_inbound_token(b->>'mpc')))
  OR (b-ARRAY['profile','from_party_id','from_role','to_party_id','to_role','agreement','service','service_type','action',
    'conversation_id','message_id','payload_mime_type','payload_sha256','sender_certificate_sha256','receipt_certificate_sha256',
    'virtual_path','storage_id','authority_revision','compression_type','stored_sha256','mpc',
    'payload_encryption','payload_decryption_certificate_sha256'])<>'{}'::jsonb
  -- An encrypted payload (pushed only) names its content cipher and the
  -- receiver certificate it was decrypted with; the stored octets and the
  -- signed digest are the plaintext's.
  OR (b ? 'payload_encryption') IS DISTINCT FROM (b ? 'payload_decryption_certificate_sha256')
  OR (b ? 'payload_encryption' AND (b->>'payload_encryption' NOT IN ('aes128-gcm','aes256-gcm')
    OR coalesce(b->>'payload_decryption_certificate_sha256','') !~ '^[0-9a-f]{64}$' OR b ? 'mpc'
    OR b->>'payload_decryption_certificate_sha256' IN (b->>'sender_certificate_sha256',b->>'receipt_certificate_sha256')))
  OR (b->>'profile' IN ('freightctl-as4-receive-push-signed-nrr-v1','freightctl-as4-receive-pull-signed-nrr-v1') AND (b ? 'compression_type' OR b ? 'stored_sha256'))
  OR (b->>'profile' IN ('freightctl-as4-receive-push-signed-gzip-nrr-v1','freightctl-as4-receive-pull-signed-gzip-nrr-v1') AND (b->>'compression_type' IS DISTINCT FROM 'application/gzip'
    OR coalesce(b->>'payload_sha256','') !~ '^[0-9a-f]{64}$' OR b->>'stored_sha256' IS DISTINCT FROM f.sha256))
  OR NOT (freightctl_as4_inbound_token(b->>'from_party_id') AND freightctl_as4_inbound_token(b->>'from_role')
   AND freightctl_as4_inbound_token(b->>'to_party_id') AND freightctl_as4_inbound_token(b->>'to_role')
   AND freightctl_as4_inbound_token(b->>'agreement') AND freightctl_as4_inbound_token(b->>'service')
   AND freightctl_as4_inbound_token(b->>'service_type') AND freightctl_as4_inbound_token(b->>'action')
   AND freightctl_as4_inbound_token(b->>'conversation_id') AND freightctl_as4_inbound_token(b->>'message_id'))
  OR b->>'from_party_id'=b->>'to_party_id'
  OR coalesce(b->>'payload_mime_type','') !~ '^[a-z0-9][a-z0-9!#$&^_.+-]{0,62}/[a-z0-9][a-z0-9!#$&^_.+-]{0,62}$'
  OR (b->>'profile' IN ('freightctl-as4-receive-push-signed-nrr-v1','freightctl-as4-receive-pull-signed-nrr-v1') AND b->>'payload_sha256' IS DISTINCT FROM f.sha256)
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
