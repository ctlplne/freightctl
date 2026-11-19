-- A signed positive MDN delivered on a separate connection may resolve an
-- already ambiguous AS2 attempt. Its request digest joins the exact signed
-- receipt observation. The existing custody capture remains mandatory.
CREATE OR REPLACE FUNCTION freightctl_as2_mdn_observation(a jsonb,o jsonb,positive boolean) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(o->>'code'='as2_signed_mdn_observed'
  AND o->'prepared_id'=a->'message'->'prepared_id' AND o->'envelope_sha256'=a->'message'->'envelope_sha256'
  AND jsonb_typeof(o->'mdn')='object'
  AND o-ARRAY['code','prepared_id','envelope_sha256','mdn','callback_request_sha256']='{}'::jsonb
  AND (NOT (o ? 'callback_request_sha256') OR (positive
    AND jsonb_typeof(o->'callback_request_sha256')='string' AND o->>'callback_request_sha256'~'^[0-9a-f]{64}$'))
  AND (o->'mdn')-ARRAY['profile','disposition','original_message_id_sha256','content_mic_sha256','content_mic_status','error_code','signer_certificate_sha256','signed_report_sha256','signature_sha256','receiver_durability','business_acceptance']='{}'::jsonb
  AND o->'mdn'->>'profile'='as2-signed-disposition-sha256-v1'
  AND o->'mdn'->>'original_message_id_sha256'=encode(sha256(convert_to(a->'message'->>'message_id','UTF8')),'hex')
  AND o->'mdn'->'signer_certificate_sha256'=a->'receipt_signer_certificate_sha256'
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
    (OLD.state='publishing' AND NOT (NEW.observation ? 'callback_request_sha256')) OR
    (OLD.state='ambiguous' AND NEW.observation ? 'callback_request_sha256' AND OLD.observation->>'code' IN
      ('as2_http_reply_unconfirmed','as2_signed_mdn_unconfirmed','as2_receipt_retention_unavailable','worker_lost_during_publication')),
    false)) THEN
   RAISE EXCEPTION 'AS2 success requires a bound positive signed MDN after publication' USING ERRCODE='23514';
  END IF;
  IF NEW.state='ambiguous' AND NEW.observation->>'code'='as2_signed_mdn_observed' AND
   (OLD.state<>'publishing' OR NOT freightctl_as2_mdn_observation(d->'as2',NEW.observation,false)) THEN
   RAISE EXCEPTION 'AS2 negative observation requires a bound signed MDN after publication' USING ERRCODE='23514';
  END IF;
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

DROP TRIGGER as2_receipt_capture_required ON delivery_intents;
CREATE CONSTRAINT TRIGGER as2_receipt_capture_required AFTER UPDATE ON delivery_intents DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(OLD.state IN ('publishing','ambiguous') AND NEW.definition->>'schema_version'='4'
  AND NEW.state IN ('succeeded','ambiguous') AND NEW.observation->>'code'='as2_signed_mdn_observed')
 EXECUTE FUNCTION freightctl_as2_receipt_capture_required();
