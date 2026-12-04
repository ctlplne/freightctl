-- Schema13 sends one accepted file as one unstructured virtual file to one
-- partner OFTP2 station (RFC 5024) over TLS 1.3 and accepts success only
-- with the partner's end-to-end response (EERP), signed by its pinned
-- certificate over the suite's hash of exactly the accepted octets. The
-- virtual file's dataset name, date and time stamp are fixed in the
-- definition, so every attempt offers the same virtual file; the receiver
-- contract promises duplicate detection by that identity, so a resend is
-- refused as a duplicate and never delivered twice. Neither OFTP password
-- is pinned here: the station password is read by reference only. Existing
-- SFTP/FTPS/DAV/AS2/JetStream/AS1/AS3/S3/Azure Blob/Cloud Storage/SMB/AS4
-- meanings, custody, event, approval, lease/fence and RLS guards remain
-- enforced.

-- An OFTP String: upper-case letters, digits and / - . & ( ), no space.
CREATE FUNCTION freightctl_oftp2_code(v text,width integer) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT v IS NOT NULL AND octet_length(v) BETWEEN 1 AND width AND v ~ '^[A-Z0-9/.&()-]+$'
$$;
REVOKE ALL ON FUNCTION freightctl_oftp2_code(text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_oftp2_code(text,integer) TO freightctl_runtime;

CREATE FUNCTION freightctl_oftp2_delivery_definition(d jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb; dest jsonb; c jsonb;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '13'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','destination','directory','filename','namespace_root','oftp2','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'oftp2';dest:=a->'destination';c:=a->'receiver_contract';
 IF NOT freightctl_as1_keys(a,ARRAY['cipher_suite','dataset','date','description','destination','eerp_certificate_reference','eerp_certificate_sha256','partner_code','receiver_contract','station_code','station_password_reference','time'])
 OR NOT freightctl_as1_keys(dest,ARRAY['address','ca_reference','ca_sha256','server_name'])
 -- A numeric socket only: no name resolution decides where bytes go.
 OR coalesce(dest->>'address','') !~ '^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]{2,45}\]):[0-9]{1,5}$'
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
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','response','signed-eerp','duplicates','virtual-file-identity','payload','unstructured-exact-octets') THEN RETURN false;END IF;
 IF (regexp_replace(dest->>'address','^.*:',''))::integer NOT BETWEEN 1 AND 65535 OR regexp_replace(dest->>'address','^.*:','') ~ '^0' THEN RETURN false;END IF;
 PERFORM to_date(a->>'date','YYYYMMDD');
 IF to_char(to_date(a->>'date','YYYYMMDD'),'YYYYMMDD') IS DISTINCT FROM a->>'date' THEN RETURN false;END IF;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression OR invalid_datetime_format OR datetime_field_overflow THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION freightctl_oftp2_delivery_definition(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_oftp2_delivery_definition(jsonb) TO freightctl_runtime;

-- A success receipt names the exact partner, virtual file and octets, and
-- the hash the signed EERP carried: for suites 03 and 04 the SHA-256 of the
-- accepted octets, for 05 and 06 a SHA-512. It never claims business
-- acceptance; only reconciliation can find the file already held.
CREATE FUNCTION freightctl_oftp2_receipt(d jsonb,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb:=d->'oftp2';
BEGIN
 RETURN freightctl_as1_keys(o,ARRAY['business_acceptance','cipher_suite','code','dataset','date','eerp_certificate_sha256','eerp_sha256','file_hash','held_before_resend','partner_code','protocol','reconciled','server_name','sha256','size_bytes','station_code','time'])
  AND o->>'code' IS NOT DISTINCT FROM 'oftp2_eerp_verified' AND o->>'protocol' IS NOT DISTINCT FROM 'oftp2'
  AND o->>'server_name' IS NOT DISTINCT FROM a->'destination'->>'server_name'
  AND o->>'station_code' IS NOT DISTINCT FROM a->>'station_code' AND o->>'partner_code' IS NOT DISTINCT FROM a->>'partner_code'
  AND o->>'dataset' IS NOT DISTINCT FROM a->>'dataset' AND o->>'date' IS NOT DISTINCT FROM a->>'date' AND o->>'time' IS NOT DISTINCT FROM a->>'time'
  AND o->'cipher_suite' IS NOT DISTINCT FROM a->'cipher_suite'
  AND o->>'eerp_certificate_sha256' IS NOT DISTINCT FROM a->>'eerp_certificate_sha256'
  AND coalesce(o->>'eerp_sha256','') ~ '^[0-9a-f]{64}$'
  AND CASE WHEN a->'cipher_suite' IN ('3'::jsonb,'4'::jsonb) THEN o->>'file_hash' IS NOT DISTINCT FROM d->'source'->>'sha256'
   ELSE coalesce(o->>'file_hash','') ~ '^[0-9a-f]{128}$' END
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'held_before_resend') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled'='true'::jsonb OR o->'held_before_resend'='false'::jsonb)
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION freightctl_oftp2_receipt(jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_oftp2_receipt(jsonb,jsonb) TO freightctl_runtime;

CREATE OR REPLACE FUNCTION freightctl_ftps_delivery_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d jsonb:=NEW.definition;f jsonb;dest jsonb;c jsonb;
BEGIN
 IF d->>'schema_version'='13' THEN
  IF NOT freightctl_oftp2_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact OFTP2 delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'OFTP2 delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'OFTP2 send requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"oftp2_send_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'OFTP2 send requires a committed send intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_oftp2_receipt(d,NEW.observation) THEN
   RAISE EXCEPTION 'OFTP2 success requires the exact signed EERP' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'oftp2' THEN RAISE EXCEPTION 'OFTP2 authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='12' THEN
  IF NOT freightctl_as4_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact AS4 delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'AS4 delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'AS4 send requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"as4_send_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'AS4 send requires a committed send intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_as4_receipt(d,NEW.observation) THEN
   RAISE EXCEPTION 'AS4 success requires the exact signed receipt' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'as4' THEN RAISE EXCEPTION 'AS4 authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='11' THEN
  IF NOT freightctl_smb_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact SMB delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'SMB delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'SMB upload requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"smb_rename_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'SMB rename requires a committed rename intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_smb_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'SMB success requires the exact file receipt' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'smb' THEN RAISE EXCEPTION 'SMB authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='10' THEN
  IF NOT freightctl_gcs_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact Cloud Storage delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'Cloud Storage delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'Cloud Storage upload requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"gcs_finalize_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'Cloud Storage finalization requires a committed finalize intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_gcs_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'Cloud Storage success requires the exact object receipt' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'gcs' THEN RAISE EXCEPTION 'Cloud Storage authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='9' THEN
  IF NOT freightctl_azure_blob_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact Azure Blob delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'Azure Blob delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'Azure Blob upload requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"azure_commit_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'Azure Blob commit requires a committed commit intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_azure_blob_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'Azure Blob success requires the exact blob receipt' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'azure_blob' THEN RAISE EXCEPTION 'Azure Blob authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='8' THEN
  IF NOT freightctl_s3_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact S3 delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'S3 delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'S3 upload requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"s3_complete_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'S3 completion requires a committed complete intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_s3_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'S3 success requires the exact object receipt' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 's3' THEN RAISE EXCEPTION 'S3 authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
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
  RETURN jsonb_build_object('protocol','as4','address',a->'destination'->>'address','user','','directory','','filename',d->>'filename','final_path',a->'message'->>'message_id','host_fingerprint','','key_fingerprint','','key_reference_sha256','','recipient_fingerprint','',
   'as4',jsonb_build_object('profile','freightctl-as4-push-signed-nrr-v1','server_name',a->'destination'->>'server_name','path',a->'destination'->>'path','ca_sha256',a->'destination'->>'ca_sha256',
    'from_party_id',a->'message'->'from'->>'party_id','from_role',a->'message'->'from'->>'role','to_party_id',a->'message'->'to'->>'party_id','to_role',a->'message'->'to'->>'role',
    'agreement',a->'message'->>'agreement','service',a->'message'->>'service','service_type',a->'message'->>'service_type','action',a->'message'->>'action',
    'payload_mime_type',a->'message'->>'payload_mime_type','signer_certificate_sha256',a->'keys'->>'signer_certificate_sha256',
    'receiver_certificate_sha256',a->'keys'->>'receiver_certificate_sha256','receiver_contract',a->'receiver_contract'));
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
  IF ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1) IS DISTINCT FROM ARRAY['attempt_limit','author_id','authority_revision','delivery_hash','delivery_id','delivery_revision','effect','namespace_root','policy','reviewer_authority_revision','reviewer_id','schema_version','source','storage_id']::text[] OR coalesce(d->>'schema_version','') NOT IN ('1','2','3','4','5','6','7','8','9','10','11','12','13') OR d->>'attempt_limit' IS DISTINCT FROM '8' OR d->>'namespace_root' IS DISTINCT FROM '/' OR d->>'author_id' IS DISTINCT FROM NEW.actor_id::text OR d->>'reviewer_id' IS DISTINCT FROM NEW.reviewer_id::text OR d->>'delivery_id' IS DISTINCT FROM NEW.delivery_id::text OR d->'policy' IS DISTINCT FROM freightctl_outbound_dispatch_policy_binding(NEW.tenant_id,NEW.partner_id) OR d->'policy'->>'mode' IS DISTINCT FROM 'independent' OR d->'policy'->>'revision' IS DISTINCT FROM NEW.policy_revision::text THEN RAISE EXCEPTION 'invalid exact dispatch review binding' USING ERRCODE='23514';END IF;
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

-- A partner station hands over end-to-end responses (EERP, NERP) per
-- partner, oldest first, in whichever session freightctl next calls, not
-- per delivery: a session that sends one file may first receive the
-- responses for others. Each response for this station from the session's
-- partner is kept here, with its event, before freightctl acknowledges it
-- with RTR, so acknowledging never loses it, and a delivery whose response
-- arrived in another delivery's session finds it here.
--
-- Like the post room of a shipping office: every signed delivery
-- confirmation that comes back is logged with the consignment it names
-- before the courier is signed off, whichever van brought it.
CREATE TABLE oftp_outbound_responses (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 response_sha256 text NOT NULL CHECK(response_sha256 ~ '^[0-9a-f]{64}$'),
 response bytea NOT NULL CHECK(octet_length(response) BETWEEN 2 AND 65535),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=1024),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,response_sha256),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE INDEX oftp_outbound_responses_file ON oftp_outbound_responses(tenant_id,partner_id,
 (evidence->>'station_code'),(evidence->>'partner_code'),(evidence->>'dataset'),(evidence->>'date'),(evidence->>'time'));
ALTER TABLE oftp_outbound_responses ENABLE ROW LEVEL SECURITY;
ALTER TABLE oftp_outbound_responses FORCE ROW LEVEL SECURITY;
CREATE POLICY oftp_outbound_response_scope ON oftp_outbound_responses USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON oftp_outbound_responses FROM PUBLIC;
GRANT SELECT,INSERT ON oftp_outbound_responses TO freightctl_runtime;

-- A kept response is immutable, is exactly the octets it names, carries
-- its command letter, and was received in a session of an OFTP2 delivery
-- to this partner from this station; its event is written with it.
CREATE FUNCTION freightctl_oftp_outbound_response_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb:=NEW.evidence; a jsonb; received jsonb;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'OFTP outbound response is immutable' USING ERRCODE='23514'; END IF;
 SELECT d.definition->'oftp2' INTO a FROM delivery_intents d WHERE (d.tenant_id,d.partner_id,d.delivery_id)=
  (NEW.tenant_id,NEW.partner_id,CASE WHEN coalesce(e->>'session_delivery_id','') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN (e->>'session_delivery_id')::uuid END)
  AND d.definition->'schema_version'='13'::jsonb;
 SELECT payload INTO received FROM events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=
  (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,'OFTPOutboundResponseReceived')
  AND resource_id::text=e->>'session_delivery_id';
 IF a IS NULL OR received IS DISTINCT FROM e
  OR e-ARRAY['command','station_code','partner_code','dataset','date','time','response_sha256','session_delivery_id']<>'{}'::jsonb
  OR e->>'response_sha256' IS DISTINCT FROM NEW.response_sha256
  OR NEW.response_sha256 IS DISTINCT FROM encode(sha256(NEW.response),'hex')
  OR NOT ((e->>'command'='EERP' AND get_byte(NEW.response,0)=69) OR (e->>'command'='NERP' AND get_byte(NEW.response,0)=78))
  OR e->>'station_code' IS DISTINCT FROM a->>'station_code' OR e->>'partner_code' IS DISTINCT FROM a->>'partner_code'
  OR NOT freightctl_oftp_string(e->>'dataset',26) OR e->>'dataset'=''
  OR coalesce(e->>'date','') !~ '^[0-9]{8}$'
  OR coalesce(e->>'time','') !~ '^([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9][0-9]{4}$'
 THEN RAISE EXCEPTION 'OFTP outbound response must be the exact octets a partner sent this station' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER oftp_outbound_response_guard BEFORE INSERT OR UPDATE OR DELETE ON oftp_outbound_responses
 FOR EACH ROW EXECUTE FUNCTION freightctl_oftp_outbound_response_guard();
CREATE FUNCTION freightctl_oftp_outbound_response_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM oftp_outbound_responses r WHERE (r.tenant_id,r.partner_id,r.actor_id,r.event_id)=
  (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.event_id))
 THEN RAISE EXCEPTION 'OFTP outbound response event requires its response row' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER oftp_outbound_response_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='OFTPOutboundResponseReceived') EXECUTE FUNCTION freightctl_oftp_outbound_response_complete();
REVOKE ALL ON FUNCTION freightctl_oftp_outbound_response_guard(),freightctl_oftp_outbound_response_complete() FROM PUBLIC;
