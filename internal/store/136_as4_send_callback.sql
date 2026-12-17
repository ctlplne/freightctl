-- Migration 135 -> 136: AS4 send with callback receipts.
--
-- A reviewed receiver contract may promise the signed receipt posted back
-- afterwards (signed-nrr-callback) instead of in the HTTP response: the
-- partner takes the message with an empty answer, the delivery waits as
-- as4_receipt_pending, and freightctl's AS4 receipt counter completes it
-- when a receipt signed by the pinned receiver certificate over exactly the
-- signed references arrives. Pushed messages only; receipts unchanged.

CREATE OR REPLACE FUNCTION freightctl_as4_delivery_definition(d jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb; dest jsonb; k jsonb; m jsonb; c jsonb; p jsonb; sealing boolean;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '12'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['as4','authority_revision','destination','directory','filename','namespace_root','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'as4';dest:=a->'destination';k:=a->'keys';m:=a->'message';c:=a->'receiver_contract';p:=a->'pull';
 sealing:=coalesce(c ? 'encrypted_to_certificate_sha256',false);
 -- Pushed to a pinned endpoint, or offered on a channel for one pinned
 -- puller to collect (migration 114): exactly one of the two.
 IF a ? 'pull' THEN
  IF NOT freightctl_as1_keys(a,ARRAY['keys','message','pull','receiver_contract'])
  OR NOT freightctl_as1_keys(p,ARRAY['mpc','puller_certificate_reference','puller_certificate_sha256'])
  OR NOT freightctl_as4_token(p->>'mpc') OR NOT freightctl_as4_reference(p->>'puller_certificate_reference')
  OR coalesce(p->>'puller_certificate_sha256','') !~ '^[0-9a-f]{64}$'
  -- The puller may be the partner's receipt signer, never freightctl's own key.
  OR p->>'puller_certificate_sha256' IS NOT DISTINCT FROM a->'keys'->>'signer_certificate_sha256'
  OR p->>'puller_certificate_reference' IN (a->'keys'->>'signer_key_reference',a->'keys'->>'signer_certificate_reference')
  THEN RETURN false;END IF;
  -- The rest is checked exactly as for a push.
  dest:=jsonb_build_object('address','127.0.0.1:1','ca_reference',p->>'puller_certificate_reference','ca_sha256',p->>'puller_certificate_sha256','path','/','server_name','pull.invalid');
 END IF;
 IF NOT (a ? 'pull' OR freightctl_as1_keys(a,ARRAY['destination','keys','message','receiver_contract']))
 OR NOT freightctl_as1_keys(dest,ARRAY['address','ca_reference','ca_sha256','path','server_name'])
 -- A numeric socket only: no name resolution decides where bytes go.
 OR coalesce(dest->>'address','') !~ '^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]{2,45}\]):[0-9]{1,5}$'
 -- The TLS identity: lower-case DNS labels, or an IP literal.
 OR octet_length(coalesce(dest->>'server_name',''))>253
 OR (coalesce(dest->>'server_name','') !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$' AND coalesce(dest->>'server_name','') !~ '^[0-9a-f:.]{2,45}$')
 OR coalesce(dest->>'path','') !~ '^/[A-Za-z0-9/._-]{0,255}$' OR dest->>'path' ~ '(^|/)\.\.?(/|$)' OR dest->>'path' ~ '//' OR (dest->>'path'<>'/' AND right(dest->>'path',1)='/')
 OR NOT freightctl_as4_reference(dest->>'ca_reference') OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$'
 OR NOT freightctl_as1_keys(k-ARRAY['encryption_certificate_reference','encryption_certificate_sha256'],ARRAY['receiver_certificate_reference','receiver_certificate_sha256','signer_certificate_reference','signer_certificate_sha256','signer_key_reference'])
 -- Encryption (migration 133): the partner certificate's reference and pin
 -- exactly when the contract names that pin; pushed only, distinct from
 -- the signer and CA, at most 64 MiB (AES-GCM is sealed whole).
 OR sealing IS DISTINCT FROM (k ? 'encryption_certificate_reference') OR sealing IS DISTINCT FROM (k ? 'encryption_certificate_sha256')
 OR (sealing AND (a ? 'pull' OR NOT freightctl_as4_reference(k->>'encryption_certificate_reference')
   OR k->>'encryption_certificate_sha256' IS DISTINCT FROM c->>'encrypted_to_certificate_sha256'
   OR coalesce(k->>'encryption_certificate_sha256','') !~ '^[0-9a-f]{64}$'
   OR k->>'encryption_certificate_sha256' IN (k->>'signer_certificate_sha256',dest->>'ca_sha256')
   OR k->>'encryption_certificate_reference' IN (k->>'signer_key_reference',k->>'signer_certificate_reference',dest->>'ca_reference')
   OR (d->'source'->>'size_bytes')::numeric>67108864))
 OR NOT freightctl_as4_reference(k->>'signer_key_reference') OR NOT freightctl_as4_reference(k->>'signer_certificate_reference') OR NOT freightctl_as4_reference(k->>'receiver_certificate_reference')
 OR k->>'signer_key_reference'=k->>'signer_certificate_reference'
 OR coalesce(k->>'signer_certificate_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(k->>'receiver_certificate_sha256','') !~ '^[0-9a-f]{64}$'
 OR k->>'signer_certificate_sha256'=k->>'receiver_certificate_sha256'
 OR NOT freightctl_as1_keys(m,ARRAY['action','agreement','conversation_id','from','message_id','payload_content_id','payload_mime_type','payload_sha256','payload_size','service','service_type','timestamp','to'])
 OR NOT freightctl_as1_keys(m->'from',ARRAY['party_id','role']) OR NOT freightctl_as1_keys(m->'to',ARRAY['party_id','role'])
 OR NOT freightctl_as4_token(m->'from'->>'party_id') OR NOT freightctl_as4_token(m->'from'->>'role')
 OR NOT freightctl_as4_token(m->'to'->>'party_id') OR NOT freightctl_as4_token(m->'to'->>'role')
 OR m->'from'->>'party_id'=m->'to'->>'party_id'
 OR NOT freightctl_as4_token(m->>'agreement') OR NOT freightctl_as4_token(m->>'service') OR NOT freightctl_as4_token(m->>'service_type')
 OR NOT freightctl_as4_token(m->>'action') OR NOT freightctl_as4_token(m->>'conversation_id')
 OR coalesce(m->>'message_id','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@freightctl\.invalid$'
 OR coalesce(m->>'payload_content_id','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@freightctl\.invalid$'
 OR m->>'message_id'=m->>'payload_content_id'
 OR coalesce(m->>'timestamp','') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$'
 OR coalesce(m->>'payload_mime_type','') !~ '^[a-z0-9][a-z0-9!#$&^_.+-]{0,62}/[a-z0-9][a-z0-9!#$&^_.+-]{0,62}$'
 -- The message carries exactly the accepted bytes.
 OR m->'payload_sha256' IS DISTINCT FROM d->'source'->'sha256' OR m->'payload_size' IS DISTINCT FROM d->'source'->'size_bytes'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c-'encrypted_to_certificate_sha256' IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','receipt',c->>'receipt','duplicates','duplicate-elimination','payload',c->>'payload')
 -- The signed receipt in the HTTP response, or posted back afterwards
 -- (callback, migration 136) for a pushed message only.
 OR c->>'receipt' NOT IN ('signed-nrr-response','signed-nrr-callback')
 OR (c->>'receipt'='signed-nrr-callback' AND a ? 'pull')
 -- Exact octets, or one gzip member the receiver decompresses to exactly them.
 OR c->>'payload' NOT IN ('octet-stream-exact-bytes','gzip-decompressed-exact-bytes') THEN RETURN false;END IF;
 IF (regexp_replace(dest->>'address','^.*:',''))::integer NOT BETWEEN 1 AND 65535 OR regexp_replace(dest->>'address','^.*:','') ~ '^0' THEN RETURN false;END IF;
 PERFORM (m->>'timestamp')::timestamptz;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression OR invalid_datetime_format OR datetime_field_overflow THEN RETURN false;
END $$;
