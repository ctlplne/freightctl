-- An explicit outbound CMS envelope choice travels with the sealed bytes.
-- Existing definitions omit it and keep the authenticated profile.
CREATE OR REPLACE FUNCTION freightctl_as2_prepared_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d jsonb; p jsonb; f files%ROWTYPE;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'AS2 preparation is immutable' USING ERRCODE='23514'; END IF;
 PERFORM freightctl_authority_read_lock(NEW.tenant_id,NEW.partner_id);
 d:=NEW.definition_wire::jsonb;
 SELECT payload INTO p FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.prepared_id,'AS2MessagePrepared');
 SELECT * INTO f FROM files WHERE (tenant_id,partner_id,file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id);
 IF NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND c.namespace_root='/'
   AND c.authority_revision::text=d->>'authority_revision'
   AND c.permissions @> ARRAY['read','deliver','admin','connections_manage']::text[]
   AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))
  OR NOT freightctl_exchange_actor_source_readable(NEW.tenant_id,NEW.partner_id,NEW.file_id,NEW.actor_id)
  OR NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id)
 THEN RAISE EXCEPTION 'AS2 preparation requires current exact source authority' USING ERRCODE='42501'; END IF;
 IF p IS DISTINCT FROM jsonb_build_object('request_key',NEW.request_key,'preparation',NEW.evidence)
  OR d->>'schema_version' IS DISTINCT FROM '1'
  OR d->>'storage_id' IS DISTINCT FROM NEW.storage_id::text
  OR (d - ARRAY['schema_version','request','source','storage_id','authority_revision'])<>'{}'::jsonb
  OR jsonb_typeof(d->'request') IS DISTINCT FROM 'object'
  OR d->'request'->>'schema_version' IS DISTINCT FROM '1'
  OR d->'request'->>'file_id' IS DISTINCT FROM NEW.file_id::text
  OR ((d->'request') - ARRAY['schema_version','file_id','as2_from','as2_to','media_type','target','signer_certificate_sha256','recipient_certificate_sha256','envelope_profile'])<>'{}'::jsonb
  OR (d->'request' ? 'envelope_profile' AND d->'request'->'envelope_profile'
   IS DISTINCT FROM '"cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1"'::jsonb)
  OR jsonb_typeof(d->'request'->'target') IS DISTINCT FROM 'object'
  OR ((d->'request'->'target') - ARRAY['address','server_name','path','ca_sha256'])<>'{}'::jsonb
  OR f.file_id IS NULL OR d->'source' IS DISTINCT FROM jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,
       'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)
  OR (NEW.evidence - ARRAY['id','definition','definition_sha256','message_id','date','signed_entity_sha256','envelope_sha256','envelope_size_bytes'])<>'{}'::jsonb
  OR NEW.evidence->'definition' IS DISTINCT FROM d
  OR NEW.evidence->>'definition_sha256' IS DISTINCT FROM NEW.definition_hash
  OR NEW.evidence->>'id' IS DISTINCT FROM NEW.prepared_id::text
  OR NEW.evidence->>'message_id' IS DISTINCT FROM ('<'||NEW.prepared_id::text||'@freightctl.invalid>')
  OR NEW.evidence->>'envelope_size_bytes' IS DISTINCT FROM NEW.size_bytes::text
  OR NEW.evidence->>'envelope_sha256' IS DISTINCT FROM NEW.sha256
  OR coalesce(NEW.evidence->>'signed_entity_sha256','') !~ '^[0-9a-f]{64}$'
  OR coalesce(NEW.evidence->>'date','') !~ '^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$'
 THEN RAISE EXCEPTION 'AS2 preparation requires its exact immutable enrollment and journal record' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;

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
  AND m IS NOT DISTINCT FROM (jsonb_build_object('prepared_id',original.prepared_id,'preparation_sha256',original.definition_hash,
   'message_id',original.evidence->>'message_id','date',original.evidence->>'date','signed_entity_sha256',original.evidence->>'signed_entity_sha256',
   'envelope_sha256',original.sha256,'envelope_size_bytes',original.size_bytes)
   || CASE WHEN r ? 'envelope_profile' THEN jsonb_build_object('envelope_profile',r->'envelope_profile') ELSE '{}'::jsonb END)
  AND EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(i.tenant_id,i.partner_id,i.actor_id)
   AND c.namespace_root='/' AND c.authority_revision::text=prep->>'authority_revision'
   AND c.permissions @> ARRAY['read','deliver','admin','connections_manage']::text[]
   AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()));
END $$;
