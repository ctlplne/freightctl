-- Migration 111 -> 112: AS4 push with payload compression.
--
-- A reviewed receiver contract may now promise "gzip-decompressed-exact-bytes":
-- freightctl sends the accepted bytes as one gzip member (an application/gzip
-- part with the signed CompressionType property) and the receiver hands its
-- operator exactly the accepted bytes after decompressing. The definition
-- still binds the message to the accepted SHA-256 and size; the success
-- receipt additionally names the compressed member's SHA-256 and size, and
-- the signed attachment reference must be that digest. Nothing else about
-- the AS4 profile changes, and the reviewed effect already carries the
-- contract, so approvers see the compression.

CREATE OR REPLACE FUNCTION freightctl_as4_delivery_definition(d jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb; dest jsonb; k jsonb; m jsonb; c jsonb;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '12'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['as4','authority_revision','destination','directory','filename','namespace_root','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'as4';dest:=a->'destination';k:=a->'keys';m:=a->'message';c:=a->'receiver_contract';
 IF NOT freightctl_as1_keys(a,ARRAY['destination','keys','message','receiver_contract'])
 OR NOT freightctl_as1_keys(dest,ARRAY['address','ca_reference','ca_sha256','path','server_name'])
 -- A numeric socket only: no name resolution decides where bytes go.
 OR coalesce(dest->>'address','') !~ '^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]{2,45}\]):[0-9]{1,5}$'
 -- The TLS identity: lower-case DNS labels, or an IP literal.
 OR octet_length(coalesce(dest->>'server_name',''))>253
 OR (coalesce(dest->>'server_name','') !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$' AND coalesce(dest->>'server_name','') !~ '^[0-9a-f:.]{2,45}$')
 OR coalesce(dest->>'path','') !~ '^/[A-Za-z0-9/._-]{0,255}$' OR dest->>'path' ~ '(^|/)\.\.?(/|$)' OR dest->>'path' ~ '//' OR (dest->>'path'<>'/' AND right(dest->>'path',1)='/')
 OR NOT freightctl_as4_reference(dest->>'ca_reference') OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$'
 OR NOT freightctl_as1_keys(k,ARRAY['receiver_certificate_reference','receiver_certificate_sha256','signer_certificate_reference','signer_certificate_sha256','signer_key_reference'])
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
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','receipt','signed-nrr-response','duplicates','duplicate-elimination','payload',c->>'payload')
 -- Exact octets, or one gzip member the receiver decompresses to exactly them.
 OR c->>'payload' NOT IN ('octet-stream-exact-bytes','gzip-decompressed-exact-bytes') THEN RETURN false;END IF;
 IF (regexp_replace(dest->>'address','^.*:',''))::integer NOT BETWEEN 1 AND 65535 OR regexp_replace(dest->>'address','^.*:','') ~ '^0' THEN RETURN false;END IF;
 PERFORM (m->>'timestamp')::timestamptz;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression OR invalid_datetime_format OR datetime_field_overflow THEN RETURN false;
END $$;
CREATE OR REPLACE FUNCTION freightctl_as4_receipt(d jsonb,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE r jsonb:=o->'non_repudiation_references';gz boolean:=d->'as4'->'receiver_contract'->>'payload' IS NOT DISTINCT FROM 'gzip-decompressed-exact-bytes';
BEGIN
 RETURN CASE WHEN gz THEN freightctl_as1_keys(o,ARRAY['business_acceptance','code','compressed_sha256','compressed_size_bytes','message_id','non_repudiation_references','path','protocol','receipt_message_id','receipt_sha256','receiver_certificate_sha256','reconciled','server_name','sha256','size_bytes'])
   AND coalesce(o->>'compressed_sha256','') ~ '^[0-9a-f]{64}$' AND jsonb_typeof(o->'compressed_size_bytes') IS NOT DISTINCT FROM 'number' AND (o->>'compressed_size_bytes')::bigint>=20
   ELSE freightctl_as1_keys(o,ARRAY['business_acceptance','code','message_id','non_repudiation_references','path','protocol','receipt_message_id','receipt_sha256','receiver_certificate_sha256','reconciled','server_name','sha256','size_bytes']) END
  AND o->>'code' IS NOT DISTINCT FROM 'as4_receipt_verified' AND o->>'protocol' IS NOT DISTINCT FROM 'as4'
  AND o->>'server_name' IS NOT DISTINCT FROM d->'as4'->'destination'->>'server_name'
  AND o->>'path' IS NOT DISTINCT FROM d->'as4'->'destination'->>'path'
  AND o->>'message_id' IS NOT DISTINCT FROM d->'as4'->'message'->>'message_id'
  AND jsonb_typeof(o->'receipt_message_id') IS NOT DISTINCT FROM 'string' AND octet_length(o->>'receipt_message_id') BETWEEN 1 AND 255
  AND o->>'receipt_message_id' !~ '[[:cntrl:]]' AND o->>'receipt_message_id'<>o->>'message_id'
  AND coalesce(o->>'receipt_sha256','') ~ '^[0-9a-f]{64}$'
  AND o->>'receiver_certificate_sha256' IS NOT DISTINCT FROM d->'as4'->'keys'->>'receiver_certificate_sha256'
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean'
  AND jsonb_typeof(r) IS NOT DISTINCT FROM 'array' AND jsonb_array_length(r)=3
  AND freightctl_as1_keys(r->0,ARRAY['digest','uri']) AND r->0->>'uri'='#freightctl-messaging' AND r->0->>'digest' ~ '^[A-Za-z0-9+/]{43}=$'
  AND freightctl_as1_keys(r->1,ARRAY['digest','uri']) AND r->1->>'uri'='#freightctl-body' AND r->1->>'digest' ~ '^[A-Za-z0-9+/]{43}=$'
  AND freightctl_as1_keys(r->2,ARRAY['digest','uri']) AND r->2->>'uri' IS NOT DISTINCT FROM 'cid:'||(d->'as4'->'message'->>'payload_content_id')
  -- The signed attachment is the accepted bytes, or under the gzip contract
  -- the one gzip member this receipt names.
  AND r->2->>'digest' IS NOT DISTINCT FROM encode(decode(CASE WHEN gz THEN o->>'compressed_sha256' ELSE d->'source'->>'sha256' END,'hex'),'base64')
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
