-- Schema7 sends one accepted file as one AS3 (RFC 4823) message: signed
-- with our pinned key, encrypted to the partner's pinned certificate, stored
-- with STOR on the partner's FTPS server (TLS 1.3, pinned CA, protected
-- password reference), and completed only by the partner's signed SHA-256
-- receipt, collected from the folder the partner's route names. Existing
-- SFTP/FTPS/DAV/AS2/JetStream/AS1 meanings, custody, event, approval,
-- lease/fence and RLS guards remain enforced.

-- The receipt folder a freightctl AS3 route names: the first 24 hex of
-- SHA-256(route + LF + Message-ID), inside the partner's folder.
CREATE FUNCTION freightctl_as3_receipt_path(a jsonb,id text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
 SELECT rtrim(a->>'directory','/')||'/as3-'||left(encode(sha256(convert_to((a->>'partner_route')||chr(10)||id,'UTF8')),'hex'),24)||'/as3-mdn.mime'
$$;
REVOKE ALL ON FUNCTION freightctl_as3_receipt_path(jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_as3_receipt_path(jsonb,text) TO freightctl_runtime;

CREATE FUNCTION freightctl_as3_delivery_definition(d jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb; dest jsonb; c jsonb; ref text; dir text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '7'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['as3','authority_revision','destination','directory','filename','namespace_root','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'as3';dest:=a->'destination';c:=a->'receiver_contract';dir:=a->>'directory';
 IF NOT freightctl_as1_keys(a,ARRAY['destination','directory','partner_route','from','to','signer_certificate_reference','signer_certificate_sha256','signer_key_reference','recipient_certificate_reference','recipient_certificate_sha256','receipt_signer_certificate_reference','receipt_signer_certificate_sha256','envelope_profile','receiver_contract','signed_entity_sha256'])
 OR NOT freightctl_as1_keys(dest,ARRAY['address','server_name','mode','user','ca_reference','ca_sha256','password_reference','password_sha256'])
 OR coalesce(dest->>'mode','') NOT IN ('explicit','implicit')
 -- The FTPS client dials loopback IP literals only.
 OR coalesce(dest->>'address','') !~ '^(127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|\[::1\]):[0-9]{1,5}$'
 OR coalesce(dest->>'server_name','') !~ '^[A-Za-z0-9.:-]{1,253}$'
 OR jsonb_typeof(dest->'user') IS DISTINCT FROM 'string' OR octet_length(dest->>'user') NOT BETWEEN 1 AND 256 OR dest->>'user' ~ '[[:cntrl:]]'
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'password_sha256','') !~ '^[0-9a-f]{64}$'
 OR jsonb_typeof(a->'partner_route') IS DISTINCT FROM 'string' OR a->>'partner_route' !~ '^[a-z0-9][a-z0-9._-]{0,63}$'
 -- AS3 names: exact, unquoted atom text, 1-128 characters.
 OR jsonb_typeof(a->'from') IS DISTINCT FROM 'string' OR a->>'from' !~ '^[A-Za-z0-9!#$%&''*+./=?^_`{|}~-]{1,128}$'
 OR jsonb_typeof(a->'to') IS DISTINCT FROM 'string' OR a->>'to' !~ '^[A-Za-z0-9!#$%&''*+./=?^_`{|}~-]{1,128}$'
 OR coalesce(a->>'signer_certificate_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(a->>'recipient_certificate_sha256','') !~ '^[0-9a-f]{64}$'
 OR coalesce(a->>'receipt_signer_certificate_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(a->>'signed_entity_sha256','') !~ '^[0-9a-f]{64}$'
 OR jsonb_typeof(a->'envelope_profile') IS DISTINCT FROM 'string' OR a->>'envelope_profile' NOT IN ('','cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1')
 -- The partner's folder may be its account root: a partner account confined
 -- to its route folder sees that folder as "/".
 OR jsonb_typeof(a->'directory') IS DISTINCT FROM 'string' OR left(dir,1)<>'/' OR octet_length(dir)>512 OR dir ~ '[[:cntrl:]]'
 OR dir ~ '(^|/)\.\.?(/|$)' OR dir ~ '//' OR (dir<>'/' AND right(dir,1)='/') OR dir ~ '(^|/)\.freightctl(/|$)'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','acceptance','ftp-226-stored','receipt','signed-mdn-sha256-pull') THEN RETURN false;END IF;
 IF (regexp_replace(dest->>'address','^.*:',''))::integer NOT BETWEEN 1 AND 65535 THEN RETURN false;END IF;
 FOREACH ref IN ARRAY ARRAY[dest->>'ca_reference',dest->>'password_reference',a->>'signer_certificate_reference',a->>'signer_key_reference',a->>'recipient_certificate_reference',a->>'receipt_signer_certificate_reference'] LOOP
  IF ref IS NULL OR left(ref,1)<>'/' OR octet_length(ref)>1024 OR ref ~ '[[:cntrl:]]' OR ref ~ '(^|/)\.\.?(/|$)' OR ref ~ '//' OR (ref<>'/' AND right(ref,1)='/') THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION freightctl_as3_delivery_definition(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_as3_delivery_definition(jsonb) TO freightctl_runtime;

-- A success receipt is the partner's verified "processed" MDN for exactly
-- this message, collected from the receipt folder its route names: its
-- Message-ID, the signed entity's SHA-256 as the MIC, and the pinned
-- partner receipt certificate. It never claims business acceptance or that
-- the partner's system kept the file.
CREATE FUNCTION freightctl_as3_receipt(d jsonb,delivery uuid,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE m jsonb:=o->'mdn'; a jsonb:=d->'as3'; id text:='<'||delivery::text||'@freightctl.as3>';
BEGIN
 RETURN freightctl_as1_keys(o,ARRAY['code','protocol','message_id','size_bytes','sha256','signed_entity_sha256','receipt_path','mdn','mdn_capture_sha256'])
  AND o->>'code' IS NOT DISTINCT FROM 'as3_signed_mdn_observed' AND o->>'protocol' IS NOT DISTINCT FROM 'as3-ftps'
  AND o->>'message_id' IS NOT DISTINCT FROM id AND o->>'receipt_path' IS NOT DISTINCT FROM freightctl_as3_receipt_path(a,id)
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND o->>'signed_entity_sha256' IS NOT DISTINCT FROM a->>'signed_entity_sha256'
  AND coalesce(o->>'mdn_capture_sha256','') ~ '^[0-9a-f]{64}$'
  AND freightctl_as1_keys(m,ARRAY['profile','disposition','original_message_id_sha256','content_mic_sha256','content_mic_status','signer_certificate_sha256','signed_report_sha256','signature_sha256','receiver_durability','business_acceptance'])
  AND m->>'profile' IS NOT DISTINCT FROM 'as2-signed-disposition-sha256-v1' AND m->>'disposition' IS NOT DISTINCT FROM 'processed'
  AND m->>'original_message_id_sha256' IS NOT DISTINCT FROM encode(sha256(convert_to(id,'UTF8')),'hex')
  AND m->>'content_mic_sha256' IS NOT DISTINCT FROM a->>'signed_entity_sha256' AND m->>'content_mic_status' IS NOT DISTINCT FROM 'matched'
  AND m->>'signer_certificate_sha256' IS NOT DISTINCT FROM a->>'receipt_signer_certificate_sha256'
  AND coalesce(m->>'signed_report_sha256','') ~ '^[0-9a-f]{64}$' AND coalesce(m->>'signature_sha256','') ~ '^[0-9a-f]{64}$'
  AND m->>'receiver_durability' IS NOT DISTINCT FROM 'unknown' AND m->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION freightctl_as3_receipt(jsonb,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_as3_receipt(jsonb,uuid,jsonb) TO freightctl_runtime;

CREATE OR REPLACE FUNCTION freightctl_ftps_delivery_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d jsonb:=NEW.definition;f jsonb;dest jsonb;c jsonb;
BEGIN
 IF d->>'schema_version'='7' THEN
  IF NOT freightctl_as3_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact AS3 delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'AS3 delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'AS3 send requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"as3_store_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'AS3 STOR requires a committed store intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_as3_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'AS3 success requires the partner''s exact signed receipt' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'as3' THEN RAISE EXCEPTION 'AS3 authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='6' THEN
  IF NOT freightctl_as1_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact AS1 delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'AS1 delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'AS1 send requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"as1_send_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'AS1 message content requires a committed send intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_as1_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'AS1 success requires the partner''s exact signed receipt' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'as1' THEN RAISE EXCEPTION 'AS1 authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='5' THEN
  IF NOT freightctl_jetstream_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact JetStream delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'JetStream delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'JetStream publish requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"jetstream_publish_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'JetStream wire effect requires a committed publish intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_jetstream_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'JetStream success requires the exact stored-message receipt' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'jetstream' THEN RAISE EXCEPTION 'JetStream authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='4' THEN
  IF NOT freightctl_as2_delivery_definition(NEW) THEN RAISE EXCEPTION 'invalid exact AS2 delivery definition or authority' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'AS2 send requires current source release' USING ERRCODE='42501';
  END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"as2_post_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'AS2 wire effect requires committed POST intent' USING ERRCODE='23514';
  END IF;
  IF NEW.state='succeeded' AND (NOT freightctl_as2_mdn_observation(d->'as2',NEW.observation,true)
   OR NOT coalesce(
    (OLD.state='publishing' AND d->'as2'->>'profile'='freightctl-as2-https-sync-mdn-v1' AND NOT (NEW.observation ? 'callback_request_sha256')) OR
    (OLD.state='ambiguous' AND freightctl_as2_callback_observation(d->'as2',OLD.observation,NEW.observation,true)),
    false)) THEN
   RAISE EXCEPTION 'AS2 success requires a bound positive signed MDN after publication' USING ERRCODE='23514';
  END IF;
  IF NEW.state='ambiguous' AND NEW.observation->>'code'='as2_signed_mdn_observed' AND
   NOT coalesce(
    (OLD.state='publishing' AND d->'as2'->>'profile'='freightctl-as2-https-sync-mdn-v1'
     AND NOT (NEW.observation ? 'callback_request_sha256')
     AND freightctl_as2_mdn_observation(d->'as2',NEW.observation,false)) OR
    (OLD.state='ambiguous' AND freightctl_as2_callback_observation(d->'as2',OLD.observation,NEW.observation,false)),
    false) THEN
   RAISE EXCEPTION 'AS2 negative observation requires a bound signed MDN after publication' USING ERRCODE='23514';
  END IF;
  IF NEW.observation->>'code'='as2_async_receipt_pending' AND (
    OLD.state IS DISTINCT FROM 'publishing' OR NEW.state IS DISTINCT FROM 'ambiguous'
    OR d->'as2'->>'profile' NOT IN ('freightctl-as2-https-async-mdn-v1',
      'freightctl-as2-https-async-mdn-canonical-crlf-v1')
    OR NEW.observation IS DISTINCT FROM '{"code":"as2_async_receipt_pending"}'::jsonb)
  THEN RAISE EXCEPTION 'AS2 transport acknowledgement requires an approved asynchronous request' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'as2' THEN RAISE EXCEPTION 'AS2 authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='3' THEN
  IF NOT freightctl_dav_delivery_definition(d) THEN RAISE EXCEPTION 'invalid distinct DAV delivery contract' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'DAV delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'dav' THEN RAISE EXCEPTION 'DAV authority cannot enter a legacy delivery' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='1' AND NOT d ? 'ftps' THEN RETURN NEW;END IF;
 IF d->>'schema_version' IS DISTINCT FROM '2' THEN RAISE EXCEPTION 'unsupported delivery protocol definition' USING ERRCODE='23514';END IF;
 f:=d->'ftps';dest:=f->'destination';c:=f->'receiver_contract';
 IF ARRAY(SELECT jsonb_object_keys(d-'dispatch_approval_policy'-'workflow_binding'-'encryption') ORDER BY 1) IS DISTINCT FROM ARRAY['authority_revision','destination','directory','filename','ftps','namespace_root','schema_version','source','storage_id']::text[]
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR ARRAY(SELECT jsonb_object_keys(f) ORDER BY 1) IS DISTINCT FROM ARRAY['destination','receiver_contract','staging_directory']::text[]
 OR ARRAY(SELECT jsonb_object_keys(dest) ORDER BY 1) IS DISTINCT FROM ARRAY['address','ca_reference','ca_sha256','mode','password_reference','password_sha256','server_name','user']::text[]
 OR coalesce(dest->>'mode','') NOT IN ('explicit','implicit')
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'password_sha256','') !~ '^[0-9a-f]{64}$'
 OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','staging_visibility','receiver-private','rename','may-replace','duplicates','receiver-deduplicates-delivery-id','receipt','exact-readback')
 OR coalesce(f->>'staging_directory','')='' OR coalesce(d->>'directory','')='' OR f->>'staging_directory'=d->>'directory'
 THEN RAISE EXCEPTION 'invalid distinct FTPS receiver contract' USING ERRCODE='23514';END IF;
 IF d ? 'encryption' AND (NOT d ? 'workflow_binding'
 OR jsonb_typeof(d->'encryption') IS DISTINCT FROM 'object'
 OR d->'encryption' IS DISTINCT FROM jsonb_build_object('key',d->'encryption'->'key','profile',d->'encryption'->>'profile')
 OR d->'encryption'->'key' IS DISTINCT FROM jsonb_build_object('id',d->'encryption'->'key'->>'id','version',(d->'encryption'->'key'->>'version')::integer,'hash',d->'encryption'->'key'->>'hash')
 OR coalesce(d->'encryption'->>'profile','') NOT IN ('seipd-v1-aes256','seipd-v2-aes256-ocb')
 OR coalesce(d->'encryption'->'key'->>'hash','') !~ '^[0-9a-f]{64}$'
 OR coalesce((d->'encryption'->'key'->>'version')::integer,0)<1
 OR coalesce(d->'encryption'->'key'->>'id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') THEN
  RAISE EXCEPTION 'FTPS encryption requires exact workflow recipient policy' USING ERRCODE='23514';END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION freightctl_outbound_dispatch_expected_effect(original delivery_intents,recipient text) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE d jsonb:=original.definition;dest jsonb;expected jsonb;a jsonb;
BEGIN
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

CREATE OR REPLACE FUNCTION freightctl_outbound_dispatch_review_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;d jsonb;a uuid;original delivery_intents%ROWTYPE;expected jsonb;recipient text;pending integer;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'outbound dispatch reviews cannot be deleted' USING ERRCODE='23514';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':accounts',0));
 IF TG_OP='UPDATE' THEN PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':outbound-dispatch-policy',0));END IF;
 a:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;d:=NEW.definition;
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,a,NEW.review_id,'OutboundDispatchReviewChanged');
 IF e IS NULL OR e->>'id' IS DISTINCT FROM NEW.review_id::text OR e->>'author_id' IS DISTINCT FROM NEW.actor_id::text OR e->>'reviewer_id' IS DISTINCT FROM NEW.reviewer_id::text OR e->>'delivery_id' IS DISTINCT FROM NEW.delivery_id::text OR e->'definition' IS DISTINCT FROM d OR e->>'definition_hash' IS DISTINCT FROM NEW.definition_hash OR e->>'state' IS DISTINCT FROM NEW.state OR e->>'revision' IS DISTINCT FROM NEW.revision::text OR (e->>'created_at')::timestamptz IS DISTINCT FROM NEW.created_at THEN RAISE EXCEPTION 'outbound review requires exact immutable journal record' USING ERRCODE='23514';END IF;
 IF TG_OP='INSERT' THEN
  SELECT count(*) INTO pending FROM outbound_dispatch_reviews WHERE tenant_id=NEW.tenant_id AND partner_id=NEW.partner_id AND actor_id=NEW.actor_id AND state='pending';IF pending>=128 THEN RAISE EXCEPTION 'outbound review admission full' USING ERRCODE='23514';END IF;
  IF a<>NEW.actor_id OR NEW.state<>'pending' OR NEW.revision<>1 OR NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,a) AND c.namespace_root='/' AND c.permissions @> ARRAY['read','deliver']::text[] AND c.authority_revision::text=d->>'authority_revision' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) THEN RAISE EXCEPTION 'dispatch review starts with authorized owner proposal' USING ERRCODE='42501';END IF;
  IF ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1) IS DISTINCT FROM ARRAY['attempt_limit','author_id','authority_revision','delivery_hash','delivery_id','delivery_revision','effect','namespace_root','policy','reviewer_authority_revision','reviewer_id','schema_version','source','storage_id']::text[] OR coalesce(d->>'schema_version','') NOT IN ('1','2','3','4','5','6','7') OR d->>'attempt_limit' IS DISTINCT FROM '8' OR d->>'namespace_root' IS DISTINCT FROM '/' OR d->>'author_id' IS DISTINCT FROM NEW.actor_id::text OR d->>'reviewer_id' IS DISTINCT FROM NEW.reviewer_id::text OR d->>'delivery_id' IS DISTINCT FROM NEW.delivery_id::text OR d->'policy' IS DISTINCT FROM freightctl_outbound_dispatch_policy_binding(NEW.tenant_id,NEW.partner_id) OR d->'policy'->>'mode' IS DISTINCT FROM 'independent' OR d->'policy'->>'revision' IS DISTINCT FROM NEW.policy_revision::text THEN RAISE EXCEPTION 'invalid exact dispatch review binding' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.reviewer_id) AND c.namespace_root='/' AND c.permissions @> ARRAY['inspect','workflow_approve']::text[] AND c.authority_revision::text=d->>'reviewer_authority_revision' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) THEN RAISE EXCEPTION 'dispatch reviewer lacks current authority' USING ERRCODE='42501';END IF;
  SELECT * INTO original FROM delivery_intents WHERE (tenant_id,partner_id,actor_id,delivery_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id);
  IF d->>'schema_version' IS DISTINCT FROM original.definition->>'schema_version' THEN RAISE EXCEPTION 'dispatch schema must equal exact intent' USING ERRCODE='23514';END IF;
  IF original.delivery_id IS NULL OR original.state NOT IN ('draft','queued') OR original.attempts<>0 OR original.fence<>0 OR original.lease_owner IS NOT NULL OR original.revision::text IS DISTINCT FROM d->>'delivery_revision' OR original.definition_hash IS DISTINCT FROM d->>'delivery_hash' OR original.definition->'source' IS DISTINCT FROM d->'source' OR original.definition->>'storage_id' IS DISTINCT FROM d->>'storage_id' OR original.definition->>'authority_revision' IS DISTINCT FROM d->>'authority_revision' OR original.definition->>'namespace_root' IS DISTINCT FROM d->>'namespace_root' OR original.definition->'dispatch_approval_policy' IS DISTINCT FROM d->'policy' OR EXISTS(SELECT 1 FROM delivery_ciphertexts WHERE (tenant_id,partner_id,actor_id,delivery_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id)) OR NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,original.file_id) THEN RAISE EXCEPTION 'review requires exact untouched authorized delivery' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,original.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'dispatch source must equal accepted file' USING ERRCODE='23514';END IF;
  recipient:='';IF original.definition ? 'encryption' THEN SELECT definition->>'fingerprint' INTO recipient FROM pgp_keys WHERE (tenant_id,partner_id,key_id,version)=(NEW.tenant_id,NEW.partner_id,(original.definition->'encryption'->'key'->>'id')::uuid,(original.definition->'encryption'->'key'->>'version')::integer) AND state='active' AND definition_hash=original.definition->'encryption'->'key'->>'hash' AND (valid_until IS NULL OR valid_until>clock_timestamp());IF recipient IS NULL THEN RAISE EXCEPTION 'dispatch recipient changed' USING ERRCODE='23514';END IF;END IF;
  expected:=freightctl_outbound_dispatch_expected_effect(original,recipient);
  IF d->'effect' IS DISTINCT FROM expected THEN RAISE EXCEPTION 'dispatch effects must equal exact intent' USING ERRCODE='23514';END IF;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.review_id,NEW.reviewer_id,NEW.delivery_id,NEW.definition,NEW.definition_hash,NEW.created_at,NEW.policy_revision) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.review_id,OLD.reviewer_id,OLD.delivery_id,OLD.definition,OLD.definition_hash,OLD.created_at,OLD.policy_revision) OR NEW.revision<>OLD.revision+1 THEN RAISE EXCEPTION 'dispatch review identity is immutable' USING ERRCODE='23514';END IF;
  IF NEW.state='withdrawn' AND OLD.state IN ('pending','approved') THEN IF a<>NEW.actor_id AND a<>NEW.reviewer_id THEN RAISE EXCEPTION 'only owner or named reviewer can withdraw' USING ERRCODE='42501';END IF;
  ELSIF NEW.state IN ('approved','rejected') AND OLD.state='pending' THEN
   IF a<>NEW.reviewer_id OR a=NEW.actor_id OR d->'policy' IS DISTINCT FROM freightctl_outbound_dispatch_policy_binding(NEW.tenant_id,NEW.partner_id) OR NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,a) AND c.authority_revision::text=d->>'reviewer_authority_revision' AND c.permissions @> ARRAY['inspect','workflow_approve']::text[] AND c.namespace_root='/' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) THEN RAISE EXCEPTION 'approval requires exact current independent dispatch reviewer' USING ERRCODE='42501';END IF;
   IF NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND c.authority_revision::text=d->>'authority_revision' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) THEN RAISE EXCEPTION 'dispatch author authority changed' USING ERRCODE='42501';END IF;
  ELSE RAISE EXCEPTION 'invalid dispatch review transition' USING ERRCODE='23514';END IF;
 END IF;RETURN NEW;
END $$;
