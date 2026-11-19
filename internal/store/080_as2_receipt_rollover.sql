-- A reviewed AS2 delivery can accept one scheduled successor for inline or
-- separate receipts. A committed capture stores its actual leaf and time.
CREATE FUNCTION freightctl_as2_valid_receipt_rollover(r jsonb, primary_pin text)
 RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE start_at text:=r->>'accept_from'; stop_at text:=r->>'previous_verify_until';
        format text:='YYYY-MM-DD"T"HH24:MI:SS"Z"';
BEGIN
 IF NOT coalesce(jsonb_typeof(r)='object'
  AND jsonb_typeof(r->'successor_certificate_reference')='string'
  AND octet_length(r->>'successor_certificate_reference') BETWEEN 1 AND 1024
  AND left(r->>'successor_certificate_reference',1)='/'
  AND jsonb_typeof(r->'successor_certificate_sha256')='string'
  AND r->>'successor_certificate_sha256'~'^[0-9a-f]{64}$'
  AND r->>'successor_certificate_sha256'<>primary_pin
  AND jsonb_typeof(r->'accept_from')='string' AND jsonb_typeof(r->'previous_verify_until')='string'
  AND start_at~'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
  AND stop_at~'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
  AND start_at<>'0001-01-01T00:00:00Z'
  AND r-ARRAY['successor_certificate_reference','successor_certificate_sha256','accept_from','previous_verify_until']='{}'::jsonb,false) THEN
  RETURN false;
 END IF;
 RETURN start_at=to_char(start_at::timestamptz AT TIME ZONE 'UTC',format)
  AND stop_at=to_char(stop_at::timestamptz AT TIME ZONE 'UTC',format)
  AND start_at::timestamptz<=stop_at::timestamptz;
EXCEPTION WHEN invalid_datetime_format OR datetime_field_overflow THEN RETURN false;
END $$;

CREATE FUNCTION freightctl_as2_receipt_signer_allowed(a jsonb,pin text,checked_at timestamptz)
 RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(CASE WHEN NOT a ? 'receipt_signer_rollover' THEN pin=a->>'receipt_signer_certificate_sha256'
  WHEN pin=a->>'receipt_signer_certificate_sha256'
   THEN checked_at<(a->'receipt_signer_rollover'->>'previous_verify_until')::timestamptz
  WHEN pin=a->'receipt_signer_rollover'->>'successor_certificate_sha256'
   THEN checked_at>=(a->'receipt_signer_rollover'->>'accept_from')::timestamptz
  ELSE false END,false)
$$;
REVOKE ALL ON FUNCTION freightctl_as2_valid_receipt_rollover(jsonb,text),
 freightctl_as2_receipt_signer_allowed(jsonb,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_as2_valid_receipt_rollover(jsonb,text),
 freightctl_as2_receipt_signer_allowed(jsonb,text,timestamptz) TO freightctl_runtime;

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
  AND m IS NOT DISTINCT FROM jsonb_build_object('prepared_id',original.prepared_id,'preparation_sha256',original.definition_hash,
   'message_id',original.evidence->>'message_id','date',original.evidence->>'date','signed_entity_sha256',original.evidence->>'signed_entity_sha256',
   'envelope_sha256',original.sha256,'envelope_size_bytes',original.size_bytes)
  AND EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(i.tenant_id,i.partner_id,i.actor_id)
   AND c.namespace_root='/' AND c.authority_revision::text=prep->>'authority_revision'
   AND c.permissions @> ARRAY['read','deliver','admin','connections_manage']::text[]
   AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()));
END $$;

CREATE OR REPLACE FUNCTION freightctl_outbound_dispatch_expected_effect(original delivery_intents,recipient text) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE d jsonb:=original.definition;dest jsonb;expected jsonb;a jsonb;
BEGIN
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

CREATE OR REPLACE FUNCTION freightctl_as2_mdn_observation(a jsonb,o jsonb,positive boolean) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(o->>'code'='as2_signed_mdn_observed'
  AND o->'prepared_id'=a->'message'->'prepared_id' AND o->'envelope_sha256'=a->'message'->'envelope_sha256'
  AND jsonb_typeof(o->'mdn')='object'
  AND o-ARRAY['code','prepared_id','envelope_sha256','mdn','callback_request_sha256']='{}'::jsonb
  AND (NOT (o ? 'callback_request_sha256') OR (jsonb_typeof(o->'callback_request_sha256')='string' AND o->>'callback_request_sha256'~'^[0-9a-f]{64}$'))
  AND (o->'mdn')-ARRAY['profile','disposition','original_message_id_sha256','content_mic_sha256','content_mic_status','error_code','signer_certificate_sha256','signed_report_sha256','signature_sha256','receiver_durability','business_acceptance']='{}'::jsonb
  AND o->'mdn'->>'profile'='as2-signed-disposition-sha256-v1'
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

CREATE OR REPLACE FUNCTION freightctl_as2_receipt_capture_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d delivery_intents%ROWTYPE; captured events%ROWTYPE; transitioned events%ROWTYPE;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'AS2 receipt capture is immutable' USING ERRCODE='23514'; END IF;
 SELECT * INTO d FROM delivery_intents WHERE (tenant_id,partner_id,delivery_id,actor_id)=
  (NEW.tenant_id,NEW.partner_id,NEW.delivery_id,NEW.actor_id);
 SELECT * INTO transitioned FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
  (NEW.tenant_id,NEW.partner_id,NEW.transition_event_id,NEW.actor_id,NEW.delivery_id,'DeliveryTransitioned');
 SELECT * INTO captured FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
  (NEW.tenant_id,NEW.partner_id,NEW.captured_event_id,NEW.actor_id,NEW.delivery_id,'AS2ReceiptCaptured');
 IF d.delivery_id IS NULL OR d.definition->>'schema_version' IS DISTINCT FROM '4'
  OR d.state NOT IN ('succeeded','ambiguous') OR d.changed_event_id IS DISTINCT FROM NEW.transition_event_id
  OR (d.revision,d.fence,d.definition_hash) IS DISTINCT FROM (NEW.captured_revision,NEW.fence,NEW.definition_hash)
  OR NOT freightctl_as2_mdn_observation(d.definition->'as2',d.observation,d.state='succeeded')
  OR d.observation->'mdn'->>'signer_certificate_sha256' IS DISTINCT FROM NEW.signer_certificate_sha256
  OR NOT freightctl_as2_receipt_signer_allowed(d.definition->'as2',NEW.signer_certificate_sha256,NEW.verified_at)
  OR (d.definition->'as2' ? 'receipt_signer_rollover' AND
   (NEW.verified_at<transaction_timestamp() OR
    NOT freightctl_as2_receipt_signer_allowed(d.definition->'as2',NEW.signer_certificate_sha256,clock_timestamp())))
  OR transitioned.event_id IS NULL OR transitioned.payload->'observation' IS DISTINCT FROM d.observation
  OR captured.event_id IS NULL OR NEW.verified_at>transitioned.happened_at OR transitioned.happened_at>captured.happened_at
  OR (captured.payload->>'verified_at')::timestamptz IS DISTINCT FROM NEW.verified_at
  OR captured.payload-'verified_at' IS DISTINCT FROM jsonb_build_object(
    'delivery_id',NEW.delivery_id,'captured_revision',NEW.captured_revision,'fence',NEW.fence,'definition_hash',NEW.definition_hash,
    'object_id',NEW.object_id,'size_bytes',NEW.size_bytes,'sha256',NEW.sha256,
    'signer_certificate_sha256',NEW.signer_certificate_sha256,'transition_event_id',NEW.transition_event_id)
 THEN RAISE EXCEPTION 'AS2 capture must match the exact signed receipt transition and event' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
