-- Reserved-name reconciliation for Microsoft Graph drives and SMB shares
-- (D190, after migration 156 did the same for S3, Azure Blob and Cloud
-- Storage).
--
-- ELI5: a OneDrive/SharePoint or SMB delivery writes to a name that carries
-- its own delivery ID. After a database restore the record can forget an
-- upload the receiver kept. The worker may now record what the receiver
-- shows instead of uploading again: it enters publishing labelled
-- reserved_destination_already_published (nothing is committed or
-- renamed), and from that label the only success PostgreSQL accepts is the
-- exact receipt marked reconciled. Everything else in migration 156's
-- guard is unchanged.

CREATE OR REPLACE FUNCTION freightctl_ftps_delivery_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d jsonb:=NEW.definition;f jsonb;dest jsonb;c jsonb;
BEGIN
 IF d->>'schema_version'='15' THEN
  IF NOT freightctl_graph_drive_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact Microsoft Graph drive delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'Microsoft Graph drive delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'Microsoft Graph drive upload requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"graph_commit_intent_committed"}'::jsonb AND NEW.observation IS DISTINCT FROM '{"code":"reserved_destination_already_published"}'::jsonb THEN
   RAISE EXCEPTION 'Microsoft Graph drive commit requires a committed commit intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_graph_drive_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'Microsoft Graph drive success requires the exact item receipt' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND OLD.observation='{"code":"reserved_destination_already_published"}'::jsonb AND NEW.observation->'reconciled' IS DISTINCT FROM 'true'::jsonb THEN
   RAISE EXCEPTION 'an object already at its reserved name is recorded only as reconciled' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'graph_drive' THEN RAISE EXCEPTION 'Microsoft Graph drive authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='14' THEN
  IF NOT freightctl_pesit_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact PeSIT delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'PeSIT delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'PeSIT send requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"pesit_send_intent_committed"}'::jsonb THEN
   RAISE EXCEPTION 'PeSIT send requires a committed send intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_pesit_receipt(d,NEW.observation) THEN
   RAISE EXCEPTION 'PeSIT success requires the partner''s confirmed end of transfer' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'pesit' THEN RAISE EXCEPTION 'PeSIT authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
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
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"smb_rename_intent_committed"}'::jsonb AND NEW.observation IS DISTINCT FROM '{"code":"reserved_destination_already_published"}'::jsonb THEN
   RAISE EXCEPTION 'SMB rename requires a committed rename intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_smb_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'SMB success requires the exact file receipt' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND OLD.observation='{"code":"reserved_destination_already_published"}'::jsonb AND NEW.observation->'reconciled' IS DISTINCT FROM 'true'::jsonb THEN
   RAISE EXCEPTION 'an object already at its reserved name is recorded only as reconciled' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'smb' THEN RAISE EXCEPTION 'SMB authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='10' THEN
  IF NOT freightctl_gcs_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact Cloud Storage delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'Cloud Storage delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'Cloud Storage upload requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"gcs_finalize_intent_committed"}'::jsonb AND NEW.observation IS DISTINCT FROM '{"code":"reserved_destination_already_published"}'::jsonb THEN
   RAISE EXCEPTION 'Cloud Storage finalization requires a committed finalize intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_gcs_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'Cloud Storage success requires the exact object receipt' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND OLD.observation='{"code":"reserved_destination_already_published"}'::jsonb AND NEW.observation->'reconciled' IS DISTINCT FROM 'true'::jsonb THEN
   RAISE EXCEPTION 'an object already at its reserved name is recorded only as reconciled' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'gcs' THEN RAISE EXCEPTION 'Cloud Storage authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='9' THEN
  IF NOT freightctl_azure_blob_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact Azure Blob delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'Azure Blob delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'Azure Blob upload requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"azure_commit_intent_committed"}'::jsonb AND NEW.observation IS DISTINCT FROM '{"code":"reserved_destination_already_published"}'::jsonb THEN
   RAISE EXCEPTION 'Azure Blob commit requires a committed commit intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_azure_blob_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'Azure Blob success requires the exact blob receipt' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND OLD.observation='{"code":"reserved_destination_already_published"}'::jsonb AND NEW.observation->'reconciled' IS DISTINCT FROM 'true'::jsonb THEN
   RAISE EXCEPTION 'an object already at its reserved name is recorded only as reconciled' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 IF d ? 'azure_blob' THEN RAISE EXCEPTION 'Azure Blob authority cannot enter another delivery protocol' USING ERRCODE='23514';END IF;
 IF d->>'schema_version'='8' THEN
  IF NOT freightctl_s3_delivery_definition(d) THEN RAISE EXCEPTION 'invalid exact S3 delivery definition' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'S3 delivery source must equal exact accepted custody' USING ERRCODE='23514';END IF;
  IF NEW.state IN ('staging','publishing','succeeded') AND NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id) THEN
   RAISE EXCEPTION 'S3 upload requires current source release' USING ERRCODE='42501';END IF;
  IF NEW.state='publishing' AND NEW.observation IS DISTINCT FROM '{"code":"s3_complete_intent_committed"}'::jsonb AND NEW.observation IS DISTINCT FROM '{"code":"reserved_destination_already_published"}'::jsonb THEN
   RAISE EXCEPTION 'S3 completion requires a committed complete intent' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND NOT freightctl_s3_receipt(d,NEW.delivery_id,NEW.observation) THEN
   RAISE EXCEPTION 'S3 success requires the exact object receipt' USING ERRCODE='23514';END IF;
  IF NEW.state='succeeded' AND OLD.observation='{"code":"reserved_destination_already_published"}'::jsonb AND NEW.observation->'reconciled' IS DISTINCT FROM 'true'::jsonb THEN
   RAISE EXCEPTION 'an object already at its reserved name is recorded only as reconciled' USING ERRCODE='23514';END IF;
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
