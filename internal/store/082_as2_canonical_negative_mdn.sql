-- Explicitly approved asynchronous receipt compatibility for a stock peer.
-- The legacy exact profile remains unchanged; the signed observation is
-- tied to the immutable delivery profile and the callback guard.
CREATE OR REPLACE FUNCTION freightctl_as2_delivery_definition(i delivery_intents) RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$
DECLARE d jsonb:=i.definition;a jsonb;m jsonb;original as2_prepared_messages%ROWTYPE;prep jsonb;r jsonb;
BEGIN
 a:=d->'as2';m:=a->'message';
 IF ARRAY(SELECT jsonb_object_keys(d-'dispatch_approval_policy') ORDER BY 1)
  IS DISTINCT FROM ARRAY['as2','authority_revision','destination','directory','filename','namespace_root','schema_version','source','storage_id']::text[]
  OR d->'schema_version' IS DISTINCT FROM '4'::jsonb OR d->>'namespace_root' IS DISTINCT FROM '/'
  OR d->'directory' IS DISTINCT FROM '""'::jsonb OR d->'filename' IS DISTINCT FROM '""'::jsonb
  OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
  OR jsonb_typeof(a) IS DISTINCT FROM 'object' OR jsonb_typeof(m) IS DISTINCT FROM 'object'
  OR ARRAY(SELECT jsonb_object_keys(a-'receipt_delivery_option'-'receiver_contract'-'receipt_signer_rollover') ORDER BY 1)
   IS DISTINCT FROM ARRAY['as2_from','as2_to','ca_reference','message','profile','receipt_signer_certificate_reference','receipt_signer_certificate_sha256','recipient_certificate_sha256','signer_certificate_sha256','target']::text[]
  OR (a ? 'receiver_contract' AND (a->>'profile' IS DISTINCT FROM 'freightctl-as2-https-sync-mdn-v1'
   OR NOT freightctl_as2_replay_contract(a->'receiver_contract')))
  OR (a ? 'receipt_signer_rollover' AND NOT freightctl_as2_valid_receipt_rollover(
       a->'receipt_signer_rollover',a->>'receipt_signer_certificate_sha256'))
  OR NOT coalesce(CASE a->>'profile'
    WHEN 'freightctl-as2-https-sync-mdn-v1' THEN NOT (a ? 'receipt_delivery_option')
    WHEN 'freightctl-as2-https-async-mdn-v1' THEN jsonb_typeof(a->'receipt_delivery_option')='string'
      AND freightctl_as2_receipt_url(a->>'receipt_delivery_option')
    WHEN 'freightctl-as2-https-async-mdn-canonical-crlf-v1' THEN jsonb_typeof(a->'receipt_delivery_option')='string'
      AND freightctl_as2_receipt_url(a->>'receipt_delivery_option')
    ELSE false END,false)
  OR jsonb_typeof(a->'ca_reference') IS DISTINCT FROM 'string' OR coalesce(octet_length(a->>'ca_reference'),0) NOT BETWEEN 1 AND 1024
  OR jsonb_typeof(a->'receipt_signer_certificate_reference') IS DISTINCT FROM 'string' OR coalesce(octet_length(a->>'receipt_signer_certificate_reference'),0) NOT BETWEEN 1 AND 1024
  OR coalesce(a->>'receipt_signer_certificate_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(m->>'prepared_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
 THEN RETURN false; END IF;
 PERFORM freightctl_authority_read_lock(i.tenant_id,i.partner_id);
 SELECT * INTO original FROM as2_prepared_messages WHERE (tenant_id,partner_id,actor_id,prepared_id)=
  (i.tenant_id,i.partner_id,i.actor_id,(m->>'prepared_id')::uuid);
 IF NOT FOUND THEN RETURN false;END IF;
 prep:=original.definition_wire::jsonb;r:=prep->'request';
 RETURN (i.file_id,i.actor_id)=(original.file_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
  AND d->'source' IS NOT DISTINCT FROM prep->'source'
  AND d->>'storage_id' IS NOT DISTINCT FROM original.storage_id::text
  AND d->>'authority_revision' IS NOT DISTINCT FROM prep->>'authority_revision'
  AND a->'target' IS NOT DISTINCT FROM r->'target'
  AND a->'as2_from' IS NOT DISTINCT FROM r->'as2_from'
  AND a->'as2_to' IS NOT DISTINCT FROM r->'as2_to'
  AND a->'signer_certificate_sha256' IS NOT DISTINCT FROM r->'signer_certificate_sha256'
  AND a->'recipient_certificate_sha256' IS NOT DISTINCT FROM r->'recipient_certificate_sha256'
  AND m IS NOT DISTINCT FROM (jsonb_build_object('prepared_id',original.prepared_id,'preparation_sha256',original.definition_hash,
   'message_id',original.evidence->>'message_id','date',original.evidence->>'date','signed_entity_sha256',original.evidence->>'signed_entity_sha256',
   'envelope_sha256',original.sha256,'envelope_size_bytes',original.size_bytes)
   || CASE WHEN r ? 'envelope_profile' THEN jsonb_build_object('envelope_profile',r->'envelope_profile') ELSE '{}'::jsonb END)
  AND EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(i.tenant_id,i.partner_id,i.actor_id)
   AND c.namespace_root='/' AND c.authority_revision::text=prep->>'authority_revision'
   AND c.permissions @> ARRAY['read','deliver','admin','connections_manage']::text[]
   AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()));
END $$;

CREATE OR REPLACE FUNCTION freightctl_as2_mdn_observation(a jsonb,o jsonb,positive boolean) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(o->>'code'='as2_signed_mdn_observed'
  AND o->'prepared_id'=a->'message'->'prepared_id' AND o->'envelope_sha256'=a->'message'->'envelope_sha256'
  AND jsonb_typeof(o->'mdn')='object'
  AND o-ARRAY['code','prepared_id','envelope_sha256','mdn','callback_request_sha256']='{}'::jsonb
  AND (NOT (o ? 'callback_request_sha256') OR (jsonb_typeof(o->'callback_request_sha256')='string' AND o->>'callback_request_sha256'~'^[0-9a-f]{64}$'))
  AND (o->'mdn')-ARRAY['profile','disposition','original_message_id_sha256','content_mic_sha256','content_mic_status','error_code','signer_certificate_sha256','signed_report_sha256','signature_sha256','receiver_durability','business_acceptance']='{}'::jsonb
  AND o->'mdn'->>'profile'=CASE a->>'profile'
    WHEN 'freightctl-as2-https-async-mdn-canonical-crlf-v1' THEN 'as2-signed-disposition-canonical-crlf-v1'
    ELSE 'as2-signed-disposition-sha256-v1' END
  AND o->'mdn'->>'original_message_id_sha256'=encode(sha256(convert_to(a->'message'->>'message_id','UTF8')),'hex')
  AND (o->'mdn'->'signer_certificate_sha256'=a->'receipt_signer_certificate_sha256'
   OR o->'mdn'->'signer_certificate_sha256'=a->'receipt_signer_rollover'->'successor_certificate_sha256')
  AND o->'mdn'->>'signed_report_sha256'~'^[0-9a-f]{64}$' AND o->'mdn'->>'signature_sha256'~'^[0-9a-f]{64}$'
  AND o->'mdn'->>'receiver_durability'='unknown' AND o->'mdn'->>'business_acceptance'='unknown'
  AND CASE WHEN positive THEN
   o->'mdn'->>'disposition'='processed' AND o->'mdn'->>'content_mic_status'='matched'
   AND o->'mdn'->'content_mic_sha256'=a->'message'->'signed_entity_sha256' AND NOT ((o->'mdn') ? 'error_code')
  ELSE
   o->'mdn'->>'disposition' IN ('processed/warning','processed/error','failed')
   AND coalesce(o->'mdn'->>'error_code','') IN ('','authentication-failed','decompression-failed','decryption-failed','insufficient-message-security','integrity-check-failed','unexpected-processing-error')
   AND ((o->'mdn'->>'content_mic_status'='absent' AND NOT ((o->'mdn') ? 'content_mic_sha256'))
     OR (o->'mdn'->>'content_mic_status'='matched' AND o->'mdn'->'content_mic_sha256'=a->'message'->'signed_entity_sha256'))
  END,false)
$$;

CREATE OR REPLACE FUNCTION freightctl_ftps_delivery_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d jsonb:=NEW.definition;f jsonb;dest jsonb;c jsonb;
BEGIN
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
