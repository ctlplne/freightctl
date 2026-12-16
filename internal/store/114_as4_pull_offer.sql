-- Migration 113 -> 114: AS4 pull response (P-AS4-SEND).
--
-- An AS4 delivery may now be offered on a message partition channel for one
-- partner to collect with a PullRequest signed by a pinned certificate,
-- instead of being pushed to an endpoint. Like leaving a registered parcel
-- at our own counter for one named courier: the parcel, its seal and the
-- signed slip expected back are exactly those of a push; only the courier
-- comes to us. The definition names `pull` (channel, puller certificate
-- reference and pin) or `destination`, never both; the success receipt names
-- the channel instead of an endpoint; the reviewed effect names the channel
-- and the puller certificate under its own profile.

CREATE OR REPLACE FUNCTION freightctl_as4_delivery_definition(d jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb; dest jsonb; k jsonb; m jsonb; c jsonb; p jsonb;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '12'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['as4','authority_revision','destination','directory','filename','namespace_root','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'as4';dest:=a->'destination';k:=a->'keys';m:=a->'message';c:=a->'receiver_contract';p:=a->'pull';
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
 pulled boolean:=d->'as4' ? 'pull';
 base text[]:=CASE WHEN d->'as4' ? 'pull' THEN ARRAY['business_acceptance','code','message_id','mpc','non_repudiation_references','protocol','receipt_message_id','receipt_sha256','receiver_certificate_sha256','reconciled','sha256','size_bytes'] ELSE ARRAY['business_acceptance','code','message_id','non_repudiation_references','path','protocol','receipt_message_id','receipt_sha256','receiver_certificate_sha256','reconciled','server_name','sha256','size_bytes'] END;
BEGIN
 RETURN CASE WHEN gz THEN freightctl_as1_keys(o,base||ARRAY['compressed_sha256','compressed_size_bytes'])
   AND coalesce(o->>'compressed_sha256','') ~ '^[0-9a-f]{64}$' AND jsonb_typeof(o->'compressed_size_bytes') IS NOT DISTINCT FROM 'number' AND (o->>'compressed_size_bytes')::bigint>=20
   ELSE freightctl_as1_keys(o,base) END
  AND o->>'code' IS NOT DISTINCT FROM 'as4_receipt_verified' AND o->>'protocol' IS NOT DISTINCT FROM 'as4'
  AND (pulled AND o->>'mpc' IS NOT DISTINCT FROM d->'as4'->'pull'->>'mpc'
   OR NOT pulled AND o->>'server_name' IS NOT DISTINCT FROM d->'as4'->'destination'->>'server_name'
   AND o->>'path' IS NOT DISTINCT FROM d->'as4'->'destination'->>'path')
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
CREATE OR REPLACE FUNCTION freightctl_outbound_dispatch_expected_effect(original delivery_intents,recipient text) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE d jsonb:=original.definition;dest jsonb;expected jsonb;a jsonb;
BEGIN
 IF d->>'schema_version'='13' THEN
  a:=d->'oftp2';
  RETURN jsonb_build_object('protocol','oftp2','address',a->'destination'->>'address','user','','directory','','filename',d->>'filename','final_path',(a->>'dataset')||'|'||(a->>'date')||'|'||(a->>'time'),'host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'oftp2',jsonb_build_object('profile','freightctl-oftp2-send-tls-v1','server_name',a->'destination'->>'server_name','ca_sha256',a->'destination'->>'ca_sha256',
    'station_code',a->>'station_code','partner_code',a->>'partner_code',
    'station_password_reference_sha256',encode(sha256(convert_to(a->>'station_password_reference','UTF8')),'hex'),
    'dataset',a->>'dataset','date',a->>'date','time',a->>'time','description',a->>'description','cipher_suite',a->'cipher_suite',
    'eerp_certificate_sha256',a->>'eerp_certificate_sha256','receiver_contract',a->'receiver_contract'));
 END IF;
 IF d->>'schema_version'='12' THEN
  a:=d->'as4';
  RETURN jsonb_build_object('protocol','as4','address',coalesce(a->'destination'->>'address',''),'user','','directory','','filename',d->>'filename','final_path',a->'message'->>'message_id','host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'as4',jsonb_build_object('profile',CASE WHEN a ? 'pull' THEN 'freightctl-as4-pull-offer-signed-nrr-v1' ELSE 'freightctl-as4-push-signed-nrr-v1' END,
    'server_name',coalesce(a->'destination'->>'server_name',''),'path',coalesce(a->'destination'->>'path',''),'ca_sha256',coalesce(a->'destination'->>'ca_sha256',''),
    'from_party_id',a->'message'->'from'->>'party_id','from_role',a->'message'->'from'->>'role','to_party_id',a->'message'->'to'->>'party_id','to_role',a->'message'->'to'->>'role',
    'agreement',a->'message'->>'agreement','service',a->'message'->>'service','service_type',a->'message'->>'service_type','action',a->'message'->>'action',
    'payload_mime_type',a->'message'->>'payload_mime_type','signer_certificate_sha256',a->'keys'->>'signer_certificate_sha256',
    'receiver_certificate_sha256',a->'keys'->>'receiver_certificate_sha256','receiver_contract',a->'receiver_contract')
    ||CASE WHEN a ? 'pull' THEN jsonb_build_object('mpc',a->'pull'->>'mpc','puller_certificate_sha256',a->'pull'->>'puller_certificate_sha256') ELSE '{}'::jsonb END);
 END IF;
 IF d->>'schema_version'='11' THEN
  dest:=d->'smb'->'destination';
  RETURN jsonb_build_object('protocol','smb','address',dest->>'address','user',dest->>'user','directory','','filename',d->>'filename','final_path',freightctl_smb_final_path(d,original.delivery_id),'host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'smb',jsonb_build_object('profile','freightctl-smb3-encrypted-v1','server_name',dest->>'server_name','share',dest->>'share','domain',dest->>'domain',
    'password_reference_sha256',encode(sha256(convert_to(dest->>'password_reference','UTF8')),'hex'),'folder',d->'smb'->>'folder','receiver_contract',d->'smb'->'receiver_contract'));
 END IF;
 IF d->>'schema_version'='10' THEN
  dest:=d->'gcs'->'destination';
  RETURN jsonb_build_object('protocol','gcs','address',dest->>'address','user',dest->>'service_account','directory','','filename',d->>'filename','final_path',(d->'gcs'->>'prefix')||'/'||original.delivery_id::text||'-'||(d->>'filename'),'host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'gcs',jsonb_build_object('profile','freightctl-gcs-resumable-v1','server_name',dest->>'server_name','ca_sha256',dest->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(dest->>'ca_reference','UTF8')),'hex'),
    'key_reference_sha256',encode(sha256(convert_to(dest->>'key_reference','UTF8')),'hex'),'service_account',dest->>'service_account','bucket',dest->>'bucket','prefix',d->'gcs'->>'prefix','receiver_contract',d->'gcs'->'receiver_contract'));
 END IF;
 IF d->>'schema_version'='9' THEN
  dest:=d->'azure_blob'->'destination';
  RETURN jsonb_build_object('protocol','azure-blob','address',dest->>'address','user',dest->>'account','directory','','filename',d->>'filename','final_path',(d->'azure_blob'->>'prefix')||'/'||original.delivery_id::text||'-'||(d->>'filename'),'host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'azure_blob',jsonb_build_object('profile','freightctl-azure-blob-block-v1','server_name',dest->>'server_name','ca_sha256',dest->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(dest->>'ca_reference','UTF8')),'hex'),
    'sas_reference_sha256',encode(sha256(convert_to(dest->>'sas_reference','UTF8')),'hex'),'account',dest->>'account','container',dest->>'container','prefix',d->'azure_blob'->>'prefix','receiver_contract',d->'azure_blob'->'receiver_contract'));
 END IF;
 IF d->>'schema_version'='8' THEN
  dest:=d->'s3'->'destination';
  RETURN jsonb_build_object('protocol','s3','address',dest->>'address','user',dest->>'access_key_id','directory','','filename',d->>'filename','final_path',(d->'s3'->>'prefix')||'/'||original.delivery_id::text||'-'||(d->>'filename'),'host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   's3',jsonb_build_object('profile','freightctl-s3-multipart-v1','server_name',dest->>'server_name','ca_sha256',dest->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(dest->>'ca_reference','UTF8')),'hex'),
    'secret_key_reference_sha256',encode(sha256(convert_to(dest->>'secret_key_reference','UTF8')),'hex'),'region',dest->>'region','bucket',dest->>'bucket','prefix',d->'s3'->>'prefix','receiver_contract',d->'s3'->'receiver_contract'));
 END IF;
 IF d->>'schema_version'='7' THEN
  a:=d->'as3';dest:=a->'destination';
  RETURN jsonb_build_object('protocol','as3-ftps','address',dest->>'address','user',dest->>'user','directory',a->>'directory','filename',d->>'filename','final_path',rtrim(a->>'directory','/')||'/'||original.delivery_id::text||'.as3','host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'as3',jsonb_build_object('profile','freightctl-as3-ftps-signed-mdn-pull-v1','mode',dest->>'mode','server_name',dest->>'server_name','ca_sha256',dest->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(dest->>'ca_reference','UTF8')),'hex'),
    'password_reference_sha256',encode(sha256(convert_to(dest->>'password_reference','UTF8')),'hex'),
    'from',a->>'from','to',a->>'to','message_id','<'||original.delivery_id::text||'@freightctl.as3>','partner_route',a->>'partner_route',
    'receipt_path',freightctl_as3_receipt_path(a,'<'||original.delivery_id::text||'@freightctl.as3>'),
    'signer_certificate_sha256',a->>'signer_certificate_sha256','recipient_certificate_sha256',a->>'recipient_certificate_sha256',
    'receipt_signer_certificate_sha256',a->>'receipt_signer_certificate_sha256',
    'envelope_profile',CASE WHEN a->>'envelope_profile'='' THEN 'as2-authentically-enveloped-signed-mime-v1' ELSE a->>'envelope_profile' END,
    'signed_entity_sha256',a->>'signed_entity_sha256','receiver_contract',a->'receiver_contract'));
 END IF;
 IF d->>'schema_version'='6' THEN
  dest:=d->'as1'->'destination';
  RETURN jsonb_build_object('protocol','as1-smtps','address',dest->>'address','user','','directory','','filename',d->>'filename','final_path',d->'as1'->>'to','host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'as1',jsonb_build_object('profile','freightctl-as1-smtps-signed-mdn-v1','server_name',dest->>'server_name','ca_sha256',dest->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(dest->>'ca_reference','UTF8')),'hex'),
    'from',d->'as1'->>'from','to',d->'as1'->>'to','message_id','<'||original.delivery_id::text||'@'||split_part(d->'as1'->>'from','@',2)||'>',
    'signer_certificate_sha256',d->'as1'->>'signer_certificate_sha256','recipient_certificate_sha256',d->'as1'->>'recipient_certificate_sha256',
    'receipt_signer_certificate_sha256',d->'as1'->>'receipt_signer_certificate_sha256',
    'envelope_profile',CASE WHEN d->'as1'->>'envelope_profile'='' THEN 'as2-authentically-enveloped-signed-mime-v1' ELSE d->'as1'->>'envelope_profile' END,
    'signed_entity_sha256',d->'as1'->>'signed_entity_sha256','receipt_directory',d->'as1'->>'receipt_directory','receiver_contract',d->'as1'->'receiver_contract'));
 END IF;
 IF d->>'schema_version'='5' THEN
  dest:=d->'jetstream'->'destination';
  RETURN jsonb_build_object('protocol','nats-jetstream','address',dest->>'address','user',dest->>'user','directory','','filename',d->>'filename','final_path',(d->'jetstream'->>'subject')||'.'||original.delivery_id::text,'host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'jetstream',jsonb_build_object('profile','freightctl-jetstream-publish-v1','server_name',dest->>'server_name','ca_sha256',dest->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(dest->>'ca_reference','UTF8')),'hex'),'password_reference_sha256',encode(sha256(convert_to(dest->>'password_reference','UTF8')),'hex'),'stream',d->'jetstream'->>'stream','receiver_contract',d->'jetstream'->'receiver_contract'));
 END IF;
 IF d->>'schema_version'='4' THEN
  a:=d->'as2';dest:=a->'target';
  RETURN jsonb_build_object('protocol','as2','address',dest->>'address','user','','directory','','filename','','final_path',dest->>'path','host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'as2',jsonb_build_object('profile',a->>'profile','message',a->'message','as2_from',a->>'as2_from','as2_to',a->>'as2_to','server_name',dest->>'server_name','ca_sha256',dest->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(a->>'ca_reference','UTF8')),'hex'),
   'signer_certificate_sha256',a->>'signer_certificate_sha256','recipient_certificate_sha256',a->>'recipient_certificate_sha256','receipt_signer_certificate_sha256',a->>'receipt_signer_certificate_sha256','receipt_signer_reference_sha256',encode(sha256(convert_to(a->>'receipt_signer_certificate_reference','UTF8')),'hex'))
    || CASE WHEN a ? 'receipt_delivery_option' THEN jsonb_build_object('receipt_delivery_option',a->>'receipt_delivery_option') ELSE '{}'::jsonb END
    || CASE WHEN a ? 'receiver_contract' THEN jsonb_build_object('receiver_contract',a->'receiver_contract') ELSE '{}'::jsonb END
    || CASE WHEN a ? 'receipt_signer_rollover' THEN jsonb_build_object('receipt_signer_rollover',
     (a->'receipt_signer_rollover')-'successor_certificate_reference' ||
     jsonb_build_object('successor_reference_sha256',encode(sha256(convert_to(
      a->'receipt_signer_rollover'->>'successor_certificate_reference','UTF8')),'hex'))) ELSE '{}'::jsonb END);
 ELSIF d->>'schema_version'='3' THEN
  dest:=d->'dav'->'destination';
  expected:=jsonb_build_object('protocol','webdav','address',dest->>'address','user',coalesce(dest->>'user',''),'directory',d->>'directory','filename',d->>'filename','final_path',rtrim(d->>'directory','/')||'/'||original.delivery_id::text||'-'||(d->>'filename'),'host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'dav',jsonb_build_object('profile','freightctl-webdav-delivery-v1','authentication',CASE WHEN dest->>'authentication'='basic' THEN 'basic' ELSE 'bearer' END,'server_name',dest->>'server_name','ca_sha256',dest->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(dest->>'ca_reference','UTF8')),'hex'),'staging_path',rtrim(d->'dav'->>'staging_directory','/')||'/.freightctl-'||original.delivery_id::text||'.partial','receiver_contract',d->'dav'->'receiver_contract')
    || CASE WHEN dest->>'authentication'='basic' THEN jsonb_build_object('password_reference_sha256',encode(sha256(convert_to(dest->>'password_reference','UTF8')),'hex')) ELSE jsonb_build_object('token_reference_sha256',encode(sha256(convert_to(dest->>'token_reference','UTF8')),'hex')) END);
 ELSIF d->>'schema_version'='2' THEN
  dest:=d->'ftps'->'destination';
  expected:=jsonb_build_object('protocol','ftps','address',dest->>'address','user',dest->>'user','directory',d->>'directory','filename',d->>'filename','final_path',rtrim(d->>'directory','/')||'/'||original.delivery_id::text||'-'||(d->>'filename'),'host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint',recipient,
   'ftps',jsonb_build_object('mode',dest->>'mode','server_name',dest->>'server_name','ca_sha256',dest->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(dest->>'ca_reference','UTF8')),'hex'),'password_reference_sha256',encode(sha256(convert_to(dest->>'password_reference','UTF8')),'hex'),'staging_path',rtrim(d->'ftps'->>'staging_directory','/')||'/.freightctl-'||original.delivery_id::text||'.partial','receiver_contract',d->'ftps'->'receiver_contract'));
 ELSE
  expected:=jsonb_build_object('protocol','sftp','address',d->'destination'->>'address','user',d->'destination'->>'user','directory',d->>'directory','filename',d->>'filename','final_path',rtrim(d->>'directory','/')||'/'||original.delivery_id::text||'-'||(d->>'filename'),'host_fingerprint',d->'destination'->'host'->>'Fingerprint','key_fingerprint',d->'destination'->>'key_fingerprint','key_reference_sha256',encode(sha256(convert_to(d->'destination'->>'key_reference','UTF8')),'hex'),'recipient_fingerprint',recipient);
 END IF;
 IF d ? 'encryption' THEN expected:=expected||jsonb_build_object('encryption',d->'encryption');END IF;
 IF d ? 'workflow_binding' THEN expected:=expected||jsonb_build_object('workflow_binding',d->'workflow_binding');END IF;
 RETURN expected;
END $$;
