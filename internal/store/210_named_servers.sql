-- Every partner's server may be named.
--
-- Schema 207 lets freightctl reach a server by its DNS name. The code did so for
-- every protocol, but nine of these definitions still took a number only. So
-- nobody could send to S3, Azure, Google Cloud Storage or SharePoint, whose
-- addresses change and are published as names only, nor to a named partner over
-- SMB, AS4, OFTP2 or PeSIT. Now all of them ask freightctl_peer_address, which
-- judges the same list of examples as the code does.
--
-- ELI5: the porter learned to read street names, but some of the doors kept the
-- old sign "house numbers only".
CREATE OR REPLACE FUNCTION public.freightctl_as1_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE a jsonb; dest jsonb; c jsonb; ref text; dir text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '6'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['as1','authority_revision','destination','directory','filename','namespace_root','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'as1';dest:=a->'destination';c:=a->'receiver_contract';dir:=a->>'receipt_directory';
 IF NOT freightctl_as1_keys(a,ARRAY['destination','from','to','signer_certificate_reference','signer_certificate_sha256','signer_key_reference','recipient_certificate_reference','recipient_certificate_sha256','receipt_signer_certificate_reference','receipt_signer_certificate_sha256','envelope_profile','receipt_directory','receiver_contract','signed_entity_sha256'])
 OR NOT freightctl_as1_keys(dest,ARRAY['address','server_name','ca_reference','ca_sha256'])
 OR NOT freightctl_peer_address(dest->>'address')
 OR coalesce(dest->>'server_name','') !~ '^[A-Za-z0-9.:-]{1,253}$'
 -- Our From local part is the mail drop route that files the receipt.
 OR jsonb_typeof(a->'from') IS DISTINCT FROM 'string' OR octet_length(a->>'from')>254 OR a->>'from' !~ '^[a-z0-9][a-z0-9._-]{0,63}@[a-z0-9]([a-z0-9.-]*[a-z0-9])?$'
 OR jsonb_typeof(a->'to') IS DISTINCT FROM 'string' OR octet_length(a->>'to')>254 OR a->>'to' !~ '^[A-Za-z0-9._%+-]{1,64}@[a-z0-9]([a-z0-9.-]*[a-z0-9])?$'
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(a->>'signer_certificate_sha256','') !~ '^[0-9a-f]{64}$'
 OR coalesce(a->>'recipient_certificate_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(a->>'receipt_signer_certificate_sha256','') !~ '^[0-9a-f]{64}$'
 OR coalesce(a->>'signed_entity_sha256','') !~ '^[0-9a-f]{64}$'
 OR jsonb_typeof(a->'envelope_profile') IS DISTINCT FROM 'string' OR a->>'envelope_profile' NOT IN ('','cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1')
 OR jsonb_typeof(a->'receipt_directory') IS DISTINCT FROM 'string' OR left(dir,1)<>'/' OR dir='/' OR octet_length(dir)>512 OR dir ~ '[[:cntrl:]]'
 OR dir ~ '(^|/)\.\.?(/|$)' OR dir ~ '//' OR right(dir,1)='/' OR dir ~ '(^|/)\.freightctl(/|$)'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','acceptance','smtp-250-queued','receipt','signed-mdn-sha256') THEN RETURN false;END IF;
 FOREACH ref IN ARRAY ARRAY[dest->>'ca_reference',a->>'signer_certificate_reference',a->>'signer_key_reference',a->>'recipient_certificate_reference',a->>'receipt_signer_certificate_reference'] LOOP
  IF ref IS NULL OR left(ref,1)<>'/' OR octet_length(ref)>1024 OR ref ~ '[[:cntrl:]]' OR ref ~ '(^|/)\.\.?(/|$)' OR ref ~ '//' OR (ref<>'/' AND right(ref,1)='/') THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_as4_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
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
 OR NOT freightctl_peer_address(dest->>'address')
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
 PERFORM (m->>'timestamp')::timestamptz;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression OR invalid_datetime_format OR datetime_field_overflow THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_azure_blob_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE a jsonb; dest jsonb; c jsonb; ref text; segment text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '9'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','azure_blob','destination','directory','filename','namespace_root','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'azure_blob';dest:=a->'destination';c:=a->'receiver_contract';
 IF NOT freightctl_as1_keys(a,ARRAY['destination','prefix','receiver_contract'])
 OR NOT freightctl_as1_keys(dest,ARRAY['account','address','ca_reference','ca_sha256','container','sas_reference','sas_sha256','server_name'])
 OR NOT freightctl_peer_address(dest->>'address')
 OR coalesce(dest->>'account','') !~ '^[a-z0-9]{3,24}$'
 -- The TLS identity names the account: <account>.blob.<domain>.
 OR coalesce(dest->>'server_name','') !~ '^[a-z0-9.-]{1,253}$' OR left(dest->>'server_name',octet_length(dest->>'account')+6) IS DISTINCT FROM (dest->>'account')||'.blob.'
 OR octet_length(dest->>'server_name')<=octet_length(dest->>'account')+6
 OR coalesce(dest->>'container','') !~ '^[a-z0-9]([a-z0-9]|-[a-z0-9]){2,62}$'
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'sas_sha256','') !~ '^[0-9a-f]{64}$'
 -- The granted prefix: plain segments, no "." or "..", nothing to encode.
 OR jsonb_typeof(a->'prefix') IS DISTINCT FROM 'string' OR octet_length(a->>'prefix')>512 OR a->>'prefix' !~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','visibility','put-block-list','overwrite','if-none-match','duplicates','blob-names-delivery-id','receipt','metadata-and-full-readback') THEN RETURN false;END IF;
 FOREACH segment IN ARRAY string_to_array(a->>'prefix','/') LOOP
  IF segment IN ('.','..') OR octet_length(segment)>255 THEN RETURN false;END IF;
 END LOOP;
 FOREACH ref IN ARRAY ARRAY[dest->>'ca_reference',dest->>'sas_reference'] LOOP
  IF ref IS NULL OR left(ref,1)<>'/' OR octet_length(ref)>1024 OR ref ~ '[[:cntrl:]]' OR ref ~ '(^|/)\.\.?(/|$)' OR ref ~ '//' OR (ref<>'/' AND right(ref,1)='/') THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_gcs_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE g jsonb; dest jsonb; c jsonb; ref text; segment text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '10'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','destination','directory','filename','gcs','namespace_root','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 g:=d->'gcs';dest:=g->'destination';c:=g->'receiver_contract';
 IF NOT freightctl_as1_keys(g,ARRAY['destination','prefix','receiver_contract'])
 OR NOT freightctl_as1_keys(dest,ARRAY['address','bucket','ca_reference','ca_sha256','key_reference','key_sha256','server_name','service_account'])
 OR NOT freightctl_peer_address(dest->>'address')
 -- The TLS identity is a DNS name, never an address.
 OR coalesce(dest->>'server_name','') !~ '^[a-z0-9.-]{1,253}$' OR dest->>'server_name' ~ '^[0-9.]+$'
 -- Bucket names: Cloud Storage's rules, never an address or a Google name.
 OR coalesce(dest->>'bucket','') !~ '^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$' OR dest->>'bucket' LIKE '%..%'
 OR dest->>'bucket' ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' OR left(dest->>'bucket',4)='goog' OR dest->>'bucket' LIKE '%google%'
 OR coalesce(dest->>'service_account','') !~ '^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$'
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'key_sha256','') !~ '^[0-9a-f]{64}$'
 -- The granted prefix: plain segments, no "." or "..", nothing to encode.
 OR jsonb_typeof(g->'prefix') IS DISTINCT FROM 'string' OR octet_length(g->>'prefix')>512 OR g->>'prefix' !~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','visibility','resumable-finalize','overwrite','if-generation-match-0','duplicates','object-names-delivery-id','receipt','generation-and-full-readback') THEN RETURN false;END IF;
 FOREACH segment IN ARRAY string_to_array(g->>'prefix','/') LOOP
  IF segment IN ('.','..') OR octet_length(segment)>255 THEN RETURN false;END IF;
 END LOOP;
 FOREACH ref IN ARRAY ARRAY[dest->>'ca_reference',dest->>'key_reference'] LOOP
  IF ref IS NULL OR left(ref,1)<>'/' OR octet_length(ref)>1024 OR ref ~ '[[:cntrl:]]' OR ref ~ '(^|/)\.\.?(/|$)' OR ref ~ '//' OR (ref<>'/' AND right(ref,1)='/') THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_graph_drive_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE a jsonb; dest jsonb; c jsonb; segment text; peer text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '15'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','destination','directory','filename','graph_drive','namespace_root','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'graph_drive';dest:=a->'destination';c:=a->'receiver_contract';
 IF NOT freightctl_as1_keys(a,ARRAY['destination','folder','receiver_contract'])
 OR NOT freightctl_as1_keys(dest,ARRAY['address','ca_reference','ca_sha256','client_id','content_address','content_server_name','credential_reference','credential_sha256','drive_id','server_name','tenant_id','token_address','token_server_name'])
 OR coalesce(dest->>'tenant_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
 OR coalesce(dest->>'client_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
 OR coalesce(dest->>'drive_id','') !~ '^[A-Za-z0-9!_-]{1,128}$'
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'credential_sha256','') !~ '^[0-9a-f]{64}$'
 OR NOT freightctl_as4_reference(dest->>'ca_reference') OR NOT freightctl_as4_reference(dest->>'credential_reference') OR dest->>'ca_reference'=dest->>'credential_reference'
 -- The granted folder: plain segments, no "." or "..", nothing to encode.
 OR jsonb_typeof(a->'folder') IS DISTINCT FROM 'string' OR octet_length(a->>'folder')>400 OR a->>'folder' !~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','visibility','deferred-commit-session','overwrite','conflict-fail',
   'duplicates','item-names-delivery-id','receipt','quickxor-and-full-readback') THEN RETURN false;END IF;
 -- Numeric sockets only: no name resolution decides where bytes or the
 -- application's assertion go. Each server name is a DNS name.
 FOREACH peer IN ARRAY ARRAY['','token_','content_'] LOOP
  IF NOT freightctl_peer_address(dest->>(peer||'address'))
  OR octet_length(coalesce(dest->>(peer||'server_name'),''))>253
  OR coalesce(dest->>(peer||'server_name'),'') !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
  OR dest->>(peer||'server_name') ~ '^[0-9.]+$' THEN RETURN false;END IF;
 END LOOP;
 FOREACH segment IN ARRAY string_to_array(a->>'folder','/') LOOP
  IF segment IN ('.','..') OR octet_length(segment)>255 THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_jetstream_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE j jsonb; dest jsonb; c jsonb; ref text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '5'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR ARRAY(SELECT jsonb_object_keys(d-'dispatch_approval_policy') ORDER BY 1) IS DISTINCT FROM ARRAY['authority_revision','destination','directory','filename','jetstream','namespace_root','schema_version','source','storage_id']::text[]
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.'
 OR jsonb_typeof(d->'jetstream') IS DISTINCT FROM 'object' THEN RETURN false;END IF;
 j:=d->'jetstream';dest:=j->'destination';c:=j->'receiver_contract';
 IF ARRAY(SELECT jsonb_object_keys(j) ORDER BY 1) IS DISTINCT FROM ARRAY['destination','receiver_contract','stream','subject']::text[]
 OR jsonb_typeof(dest) IS DISTINCT FROM 'object'
 OR ARRAY(SELECT jsonb_object_keys(dest) ORDER BY 1) IS DISTINCT FROM ARRAY['address','ca_reference','ca_sha256','password_reference','password_sha256','server_name','user']::text[]
 OR NOT freightctl_peer_address(dest->>'address')
 OR coalesce(dest->>'server_name','') !~ '^[A-Za-z0-9.:-]{1,253}$'
 OR coalesce(dest->>'user','') !~ '^[A-Za-z0-9._@-]+$' OR octet_length(dest->>'user')>256
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'password_sha256','') !~ '^[0-9a-f]{64}$'
 OR jsonb_typeof(j->'stream') IS DISTINCT FROM 'string' OR j->>'stream' !~ '^[A-Za-z0-9_-]{1,64}$'
 -- An exact subject prefix: no wildcards, at most 14 tokens, room for the
 -- appended delivery identifier within NATS's 255-byte subject budget.
 OR jsonb_typeof(j->'subject') IS DISTINCT FROM 'string' OR octet_length(j->>'subject')>200 OR j->>'subject' !~ '^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){0,13}$'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','acknowledgement','jetstream-puback','duplicates','nats-msg-id-window','receipt','stream-last-by-subject') THEN RETURN false;END IF;
 FOREACH ref IN ARRAY ARRAY[dest->>'ca_reference',dest->>'password_reference'] LOOP
  IF ref IS NULL OR left(ref,1)<>'/' OR octet_length(ref)>1024 OR ref ~ '[[:cntrl:]]' OR ref ~ '(^|/)\.\.?(/|$)' OR ref ~ '//' OR (ref<>'/' AND right(ref,1)='/') THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_oftp2_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE a jsonb; dest jsonb; c jsonb; signing boolean; sealing boolean; proving boolean;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '13'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','destination','directory','filename','namespace_root','oftp2','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'oftp2';dest:=a->'destination';c:=a->'receiver_contract';signing:=coalesce(c ? 'signed_by_certificate_sha256',false);sealing:=coalesce(c ? 'encrypted_to_certificate_sha256',false);proving:=coalesce(c ? 'authenticated_by_certificate_sha256',false);
 IF NOT freightctl_as1_keys(a-ARRAY['file_signing_certificate_reference','file_signing_key_reference','file_encryption_certificate_reference','authentication_certificate_reference','authentication_key_reference'],ARRAY['cipher_suite','dataset','date','description','destination','eerp_certificate_reference','eerp_certificate_sha256','partner_code','receiver_contract','station_code','station_password_reference','time'])
 -- Signing: both references exactly when the contract names the signer
 -- certificate, distinct from every other reference and pin. A signed
 -- file may also be compressed (signed first, RFC 5024 6.1).
 OR signing IS DISTINCT FROM (a ? 'file_signing_certificate_reference') OR signing IS DISTINCT FROM (a ? 'file_signing_key_reference')
 OR (signing AND (NOT freightctl_as4_reference(a->>'file_signing_certificate_reference') OR NOT freightctl_as4_reference(a->>'file_signing_key_reference')
   OR a->>'file_signing_certificate_reference'=a->>'file_signing_key_reference'
   OR a->>'file_signing_certificate_reference' IN (a->>'station_password_reference',a->>'eerp_certificate_reference',dest->>'ca_reference')
   OR a->>'file_signing_key_reference' IN (a->>'station_password_reference',a->>'eerp_certificate_reference',dest->>'ca_reference')
   OR coalesce(c->>'signed_by_certificate_sha256','') !~ '^[0-9a-f]{64}$'
   OR c->>'signed_by_certificate_sha256' IN (a->>'eerp_certificate_sha256',dest->>'ca_sha256')))
 -- Encryption: the partner certificate's reference exactly when the
 -- contract names its pin, distinct from the other references and from the
 -- CA and signer pins (it may be the EERP certificate: one partner key may
 -- both sign EERPs and decrypt files); AES suites 04 and 06 only.
 OR sealing IS DISTINCT FROM (a ? 'file_encryption_certificate_reference')
 OR (sealing AND (NOT freightctl_as4_reference(a->>'file_encryption_certificate_reference')
   OR a->>'file_encryption_certificate_reference' IN (a->>'station_password_reference',dest->>'ca_reference')
   OR a->>'file_encryption_certificate_reference' IN (coalesce(a->>'file_signing_certificate_reference',''),coalesce(a->>'file_signing_key_reference',''))
   OR coalesce(c->>'encrypted_to_certificate_sha256','') !~ '^[0-9a-f]{64}$'
   OR c->>'encrypted_to_certificate_sha256' IN (dest->>'ca_sha256',coalesce(c->>'signed_by_certificate_sha256',''))
   OR a->'cipher_suite' NOT IN ('4'::jsonb,'6'::jsonb)))
 -- Secure authentication: this station's certificate and key references
 -- exactly when the contract names the certificate's pin, distinct from
 -- the password, CA, EERP and encryption references (the signing identity
 -- may be reused); the pin is not the partner's, the CA's or the
 -- encryption pin.
 OR proving IS DISTINCT FROM (a ? 'authentication_certificate_reference') OR proving IS DISTINCT FROM (a ? 'authentication_key_reference')
 OR (proving AND (NOT freightctl_as4_reference(a->>'authentication_certificate_reference') OR NOT freightctl_as4_reference(a->>'authentication_key_reference')
   OR a->>'authentication_certificate_reference'=a->>'authentication_key_reference'
   OR a->>'authentication_certificate_reference' IN (a->>'station_password_reference',a->>'eerp_certificate_reference',dest->>'ca_reference',coalesce(a->>'file_encryption_certificate_reference',''))
   OR a->>'authentication_key_reference' IN (a->>'station_password_reference',a->>'eerp_certificate_reference',dest->>'ca_reference',coalesce(a->>'file_encryption_certificate_reference',''))
   OR coalesce(c->>'authenticated_by_certificate_sha256','') !~ '^[0-9a-f]{64}$'
   OR c->>'authenticated_by_certificate_sha256' IN (a->>'eerp_certificate_sha256',dest->>'ca_sha256',coalesce(c->>'encrypted_to_certificate_sha256',''))))
 OR NOT freightctl_as1_keys(dest,ARRAY['address','ca_reference','ca_sha256','server_name'])
 OR NOT freightctl_peer_address(dest->>'address')
 OR octet_length(coalesce(dest->>'server_name',''))>253
 OR (coalesce(dest->>'server_name','') !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$' AND coalesce(dest->>'server_name','') !~ '^[0-9a-f:.]{2,45}$')
 OR NOT freightctl_as4_reference(dest->>'ca_reference') OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$'
 OR NOT freightctl_as4_reference(a->>'station_password_reference') OR NOT freightctl_as4_reference(a->>'eerp_certificate_reference')
 OR a->>'station_password_reference' IN (a->>'eerp_certificate_reference',dest->>'ca_reference') OR a->>'eerp_certificate_reference'=dest->>'ca_reference'
 OR coalesce(a->>'eerp_certificate_sha256','') !~ '^[0-9a-f]{64}$' OR a->>'eerp_certificate_sha256'=dest->>'ca_sha256'
 OR NOT freightctl_oftp2_code(a->>'station_code',25) OR NOT freightctl_oftp2_code(a->>'partner_code',25) OR a->>'station_code'=a->>'partner_code'
 OR NOT freightctl_oftp2_code(a->>'dataset',26)
 OR jsonb_typeof(a->'description') IS DISTINCT FROM 'string' OR a->>'description' !~ '^[ -~]{0,64}$'
 OR jsonb_typeof(a->'cipher_suite') IS DISTINCT FROM 'number' OR a->'cipher_suite' NOT IN ('3'::jsonb,'4'::jsonb,'5'::jsonb,'6'::jsonb)
 -- The virtual file's fixed identity: CCYYMMDD and HHMMSScccc.
 OR coalesce(a->>'date','') !~ '^[0-9]{8}$' OR coalesce(a->>'time','') !~ '^([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9][0-9]{4}$'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 -- Text and record files (migration 134): T, or F/V with the record
 -- length, never with file services.
 OR (c ? 'record_format' AND (c->>'record_format' NOT IN ('T','F','V') OR c->>'payload' IS DISTINCT FROM 'unstructured-exact-octets'
   OR c ? 'signed_by_certificate_sha256' OR c ? 'encrypted_to_certificate_sha256'))
 OR coalesce(c->>'record_format' IN ('F','V'),false) IS DISTINCT FROM (c ? 'record_length')
 OR (c ? 'record_length' AND NOT (jsonb_typeof(c->'record_length')='number' AND (c->>'record_length')::numeric BETWEEN 1 AND 65535))
 -- Routed through a clearing centre (migration 138): the final station's
 -- code, neither this station nor the session partner.
 OR (c ? 'routed_destination_code' AND (NOT freightctl_oftp2_code(c->>'routed_destination_code',25)
   OR c->>'routed_destination_code' IN (a->>'station_code',a->>'partner_code')))
 OR c-ARRAY['signed_by_certificate_sha256','encrypted_to_certificate_sha256','authenticated_by_certificate_sha256','record_format','record_length','routed_destination_code'] IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','response','signed-eerp','duplicates','virtual-file-identity','payload',c->>'payload')
 -- The accepted octets as sent, or ZLIB-compressed in a CMS envelope that
 -- the receiver promises to decompress to exactly them.
 OR c->>'payload' NOT IN ('unstructured-exact-octets','cms-zlib-decompressed-exact-octets') THEN RETURN false;END IF;
 PERFORM to_date(a->>'date','YYYYMMDD');
 IF to_char(to_date(a->>'date','YYYYMMDD'),'YYYYMMDD') IS DISTINCT FROM a->>'date' THEN RETURN false;END IF;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression OR invalid_datetime_format OR datetime_field_overflow THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_pesit_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE a jsonb; dest jsonb; c jsonb;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '14'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','destination','directory','filename','namespace_root','pesit','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'pesit';dest:=a->'destination';c:=a->'receiver_contract';
 IF NOT freightctl_as1_keys(a,ARRAY['created','destination','file_name','file_type','password_reference','receiver_contract','record_length','requester_id','server_id','transfer_id'])
 OR NOT freightctl_as1_keys(dest,ARRAY['address','ca_reference','ca_sha256','server_name'])
 OR NOT freightctl_peer_address(dest->>'address')
 OR octet_length(coalesce(dest->>'server_name',''))>253
 OR (coalesce(dest->>'server_name','') !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$' AND coalesce(dest->>'server_name','') !~ '^[0-9a-f:.]{2,45}$')
 OR NOT freightctl_as4_reference(dest->>'ca_reference') OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$'
 OR NOT freightctl_as4_reference(a->>'password_reference') OR a->>'password_reference'=dest->>'ca_reference'
 OR NOT freightctl_pesit_text(a->>'requester_id',24) OR NOT freightctl_pesit_text(a->>'server_id',24) OR a->>'requester_id'=a->>'server_id'
 -- A relative name of letters, digits and . _ - in segments.
 OR coalesce(a->>'file_name','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$' OR length(a->>'file_name')>76
 OR jsonb_typeof(a->'file_type') IS DISTINCT FROM 'number' OR (a->>'file_type')::numeric NOT BETWEEN 0 AND 65535 OR (a->>'file_type')::numeric<>trunc((a->>'file_type')::numeric)
 OR jsonb_typeof(a->'record_length') IS DISTINCT FROM 'number' OR (a->>'record_length')::numeric NOT BETWEEN 1 AND 65527 OR (a->>'record_length')::numeric<>trunc((a->>'record_length')::numeric)
 -- The transfer's fixed identity: its number and AAMMJJhhmmss stamp.
 OR jsonb_typeof(a->'transfer_id') IS DISTINCT FROM 'number' OR (a->>'transfer_id')::numeric NOT BETWEEN 1 AND 16777215 OR (a->>'transfer_id')::numeric<>trunc((a->>'transfer_id')::numeric)
 OR coalesce(a->>'created','') !~ '^[0-9]{6}([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]$'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','confirmation','ack-trans-end-counts',
   'duplicates','resend-same-name-same-bytes','payload','binary-exact-octets') THEN RETURN false;END IF;
 IF to_char(to_date(left(a->>'created',6),'YYMMDD'),'YYMMDD') IS DISTINCT FROM left(a->>'created',6) THEN RETURN false;END IF;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression OR invalid_datetime_format OR datetime_field_overflow THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_s3_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE s jsonb; dest jsonb; c jsonb; ref text; segment text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '8'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','destination','directory','filename','namespace_root','s3','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 s:=d->'s3';dest:=s->'destination';c:=s->'receiver_contract';
 IF NOT freightctl_as1_keys(s,ARRAY['destination','prefix','receiver_contract'])
 OR NOT freightctl_as1_keys(dest,ARRAY['access_key_id','address','bucket','ca_reference','ca_sha256','region','secret_key_reference','secret_key_sha256','server_name'])
 OR NOT freightctl_peer_address(dest->>'address')
 OR coalesce(dest->>'server_name','') !~ '^[a-z0-9.:-]{1,253}$'
 OR coalesce(dest->>'region','') !~ '^[a-z0-9][a-z0-9-]{0,31}$'
 OR coalesce(dest->>'bucket','') !~ '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$' OR dest->>'bucket' LIKE '%..%' OR dest->>'bucket' ~ '^[0-9]+(\.[0-9]+){3}$'
 OR coalesce(dest->>'access_key_id','') !~ '^[A-Za-z0-9._-]{3,128}$'
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'secret_key_sha256','') !~ '^[0-9a-f]{64}$'
 -- The granted prefix: plain segments, no "." or "..", nothing to encode.
 OR jsonb_typeof(s->'prefix') IS DISTINCT FROM 'string' OR octet_length(s->>'prefix')>512 OR s->>'prefix' !~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','visibility','complete-multipart-upload','overwrite','if-none-match','duplicates','key-names-delivery-id','receipt','metadata-and-full-readback') THEN RETURN false;END IF;
 FOREACH segment IN ARRAY string_to_array(s->>'prefix','/') LOOP
  IF segment IN ('.','..') OR octet_length(segment)>255 THEN RETURN false;END IF;
 END LOOP;
 FOREACH ref IN ARRAY ARRAY[dest->>'ca_reference',dest->>'secret_key_reference'] LOOP
  IF ref IS NULL OR left(ref,1)<>'/' OR octet_length(ref)>1024 OR ref ~ '[[:cntrl:]]' OR ref ~ '(^|/)\.\.?(/|$)' OR ref ~ '//' OR (ref<>'/' AND right(ref,1)='/') THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_smb_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE s jsonb; dest jsonb; c jsonb; ref text; segment text; parts text[];
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '11'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','destination','directory','filename','namespace_root','schema_version','smb','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR NOT freightctl_smb_name(d->>'filename') THEN RETURN false;END IF;
 s:=d->'smb';dest:=s->'destination';c:=s->'receiver_contract';
 IF NOT freightctl_as1_keys(s,ARRAY['destination','folder','receiver_contract'])
 OR NOT freightctl_as1_keys(dest,ARRAY['address','domain','password_reference','password_sha256','server_name','share','user'])
 OR NOT freightctl_peer_address(dest->>'address')
 -- The server name is the SPN host the NTLM sign-in names, never an address.
 OR coalesce(dest->>'server_name','') !~ '^[a-z0-9.-]{1,253}$' OR dest->>'server_name' ~ '^[0-9.]+$'
 OR coalesce(dest->>'share','') !~ '^[A-Za-z0-9._$-]{1,80}$' OR lower(dest->>'share')='ipc$'
 OR jsonb_typeof(dest->'domain') IS DISTINCT FROM 'string' OR dest->>'domain' !~ '^[A-Za-z0-9._-]{0,255}$'
 OR coalesce(dest->>'user','') !~ '^[A-Za-z0-9._-]{1,104}$'
 OR coalesce(dest->>'password_sha256','') !~ '^[0-9a-f]{64}$'
 -- The granted folder: "" for the share root, or 1 to 16 plain names.
 OR jsonb_typeof(s->'folder') IS DISTINCT FROM 'string' OR octet_length(s->>'folder')>1024
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','visibility','hidden-partial-then-rename','overwrite','rename-no-replace','duplicates','file-names-delivery-id','receipt','full-readback') THEN RETURN false;END IF;
 IF s->>'folder'<>'' THEN
  parts:=string_to_array(s->>'folder','/');
  IF cardinality(parts)>16 THEN RETURN false;END IF;
  FOREACH segment IN ARRAY parts LOOP
   IF NOT freightctl_smb_name(segment) THEN RETURN false;END IF;
  END LOOP;
 END IF;
 ref:=dest->>'password_reference';
 IF ref IS NULL OR left(ref,1)<>'/' OR octet_length(ref)>1024 OR ref ~ '[[:cntrl:]]' OR ref ~ '(^|/)\.\.?(/|$)' OR ref ~ '//' OR (ref<>'/' AND right(ref,1)='/') THEN RETURN false;END IF;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_graph_collection_connection(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE g jsonb; dest jsonb; segment text; peer text; ref text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '5'::jsonb
 OR ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1) IS DISTINCT FROM ARRAY['destination','directory','graph_drive','schema_version']::text[]
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR jsonb_typeof(d->'directory') IS DISTINCT FROM 'string' OR octet_length(d->>'directory')>401
 OR d->>'directory' !~ '^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$' THEN RETURN false;END IF;
 g:=d->'graph_drive';dest:=g->'destination';
 IF jsonb_typeof(g) IS DISTINCT FROM 'object' OR ARRAY(SELECT jsonb_object_keys(g) ORDER BY 1) IS DISTINCT FROM ARRAY['destination','schema_version']::text[]
 OR g->'schema_version' IS DISTINCT FROM '1'::jsonb OR jsonb_typeof(dest) IS DISTINCT FROM 'object'
 OR ARRAY(SELECT jsonb_object_keys(dest) ORDER BY 1) IS DISTINCT FROM ARRAY['address','ca_reference','ca_sha256','client_id','content_address','content_server_name','credential_reference','credential_sha256','drive_id','server_name','tenant_id','token_address','token_server_name']::text[]
 OR coalesce(dest->>'tenant_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
 OR coalesce(dest->>'client_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
 OR coalesce(dest->>'drive_id','') !~ '^[A-Za-z0-9!_-]{1,128}$'
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'credential_sha256','') !~ '^[0-9a-f]{64}$'
 OR dest->>'ca_reference'=dest->>'credential_reference' THEN RETURN false;END IF;
 FOREACH ref IN ARRAY ARRAY[dest->>'ca_reference',dest->>'credential_reference'] LOOP
  IF ref IS NULL OR left(ref,1)<>'/' OR octet_length(ref)>1024 OR ref ~ '[[:cntrl:]]' OR ref ~ '(^|/)\.\.?(/|$)' OR ref ~ '//' OR (ref<>'/' AND right(ref,1)='/') THEN RETURN false;END IF;
 END LOOP;
 FOREACH peer IN ARRAY ARRAY['','token_','content_'] LOOP
  IF NOT freightctl_peer_address(dest->>(peer||'address'))
  OR octet_length(coalesce(dest->>(peer||'server_name'),''))>253
  OR coalesce(dest->>(peer||'server_name'),'') !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
  OR dest->>(peer||'server_name') ~ '^[0-9.]+$' THEN RETURN false;END IF;
 END LOOP;
 FOREACH segment IN ARRAY string_to_array(substr(d->>'directory',2),'/') LOOP
  IF segment IN ('.','..') OR octet_length(segment)>255 THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression THEN RETURN false;
END $function$;

-- The old server of a migration may have a name as well. What was recorded in
-- another form before stays valid.
ALTER TABLE migration_waves DROP CONSTRAINT migration_waves_source_address_check,
 ADD CONSTRAINT migration_waves_source_address_check CHECK (freightctl_peer_address(source_address)
  OR source_address ~ '^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]{2,45}\]):[0-9]{1,5}$');
