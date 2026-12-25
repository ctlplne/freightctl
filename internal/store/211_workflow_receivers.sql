-- A workflow sends over S3, Azure Blob Storage, Google Cloud Storage, SharePoint,
-- SMB, WebDAV and JetStream, too.
--
-- A single delivery could do all that already. A workflow, and with it every
-- schedule, knew SFTP and FTPS only, so whoever wanted a file in a bucket every
-- night had to create each delivery anew.
--
-- A registered connection may now hold the receiving end of any of these
-- protocols, under "send": exactly the part of a delivery's definition that is
-- the same for every file. The rules for that part exist, one function for each
-- protocol. They are asked here, and not written a second time.
--
-- ELI5: until now the standing orders of the post office knew two carriers. Now
-- they know all of them, and each parcel still follows its carrier's own rules.

-- The delivery that a connection would make: its receiving end, and stand-ins
-- for what belongs to one file only.
CREATE FUNCTION freightctl_receiver_delivery(c jsonb,filename text) RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT jsonb_build_object('schema_version',CASE k WHEN 'dav' THEN 3 WHEN 'jetstream' THEN 5 WHEN 's3' THEN 8 WHEN 'azure_blob' THEN 9 WHEN 'gcs' THEN 10 WHEN 'smb' THEN 11 WHEN 'graph_drive' THEN 15 END,'source','{}'::jsonb,'storage_id','','namespace_root','/','authority_revision',1,
  'destination',c->'destination','directory',c->'directory','filename',filename)||(c->'send')
 FROM jsonb_object_keys(CASE WHEN jsonb_typeof(c->'send')='object' THEN c->'send' ELSE '{}'::jsonb END) k LIMIT 1
$$;

CREATE FUNCTION freightctl_sending_connection(d jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE made jsonb;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '6'::jsonb OR NOT freightctl_as1_keys(d,ARRAY['destination','directory','schema_version','send'])
 OR jsonb_typeof(d->'send') IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(d->'send'))<>1 THEN RETURN false;END IF;
 made:=freightctl_receiver_delivery(d,'file');
 RETURN coalesce(CASE made->>'schema_version' WHEN '3' THEN freightctl_dav_delivery_definition(made) WHEN '5' THEN freightctl_jetstream_delivery_definition(made) WHEN '8' THEN freightctl_s3_delivery_definition(made) WHEN '9' THEN freightctl_azure_blob_delivery_definition(made) WHEN '10' THEN freightctl_gcs_delivery_definition(made) WHEN '11' THEN freightctl_smb_delivery_definition(made) WHEN '15' THEN freightctl_graph_drive_delivery_definition(made) END,false);
END $$;

-- The kind of the workflow step that sends over a connection; NULL if files are
-- only collected from it.
CREATE FUNCTION freightctl_connection_step_kind(c jsonb) RETURNS text LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT CASE WHEN c->>'schema_version'='1' AND NOT c ? 'ftps' THEN 'sftp.deliver' WHEN c->>'schema_version'='2' AND c ? 'ftps' THEN 'ftps.deliver'
  WHEN c->>'schema_version'='6' THEN (SELECT CASE k WHEN 'dav' THEN 'webdav' WHEN 'jetstream' THEN 'nats-jetstream' WHEN 's3' THEN 's3' WHEN 'azure_blob' THEN 'azure-blob' WHEN 'gcs' THEN 'gcs' WHEN 'smb' THEN 'smb' WHEN 'graph_drive' THEN 'msgraph-drive' END||'.deliver' FROM jsonb_object_keys(c->'send') k LIMIT 1) END
$$;
CREATE FUNCTION freightctl_step_kind(k text) RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT coalesce(k IN ('sftp.deliver','ftps.deliver','webdav.deliver','nats-jetstream.deliver','s3.deliver','azure-blob.deliver','gcs.deliver','smb.deliver','msgraph-drive.deliver'),false)
$$;

-- A delivery to any of them may belong to a step of a run, and its reviewer sees
-- to which.
ALTER FUNCTION freightctl_outbound_dispatch_expected_effect(delivery_intents,text) RENAME TO freightctl_delivery_effect;
CREATE FUNCTION freightctl_outbound_dispatch_expected_effect(original delivery_intents,recipient text) RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT freightctl_delivery_effect(original,recipient)||CASE WHEN original.definition ? 'workflow_binding' THEN jsonb_build_object('workflow_binding',original.definition->'workflow_binding') ELSE '{}'::jsonb END
$$;
-- What any delivery over a connection does. It has no ID yet; its place is marked.
CREATE FUNCTION freightctl_receiver_effect(c jsonb,filename text) RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT replace(freightctl_delivery_effect(jsonb_populate_record(NULL::delivery_intents,jsonb_build_object('delivery_id','00000000-0000-0000-0000-000000000000','definition',freightctl_receiver_delivery(c,filename))),'')::text,
  '00000000-0000-0000-0000-000000000000','<delivery UUID>')::jsonb
$$;

ALTER TABLE connection_revisions ADD CONSTRAINT sending_connection_shape CHECK (CASE WHEN definition ? 'send' OR definition->>'schema_version'='6' THEN freightctl_sending_connection(definition) ELSE true END);
CREATE OR REPLACE FUNCTION public.freightctl_ftps_connection_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE d jsonb:=NEW.definition;f jsonb;dest jsonb;c jsonb;
BEGIN
 IF freightctl_sending_connection(d) THEN RETURN NEW;END IF;
 -- Only the exact read-only local shape may enter the existing connection registry.
 IF freightctl_graph_collection_connection(d) THEN RETURN NEW;END IF;
 IF freightctl_dav_collection_connection(d) THEN RETURN NEW;END IF;
 IF freightctl_local_collection_connection(d) THEN RETURN NEW;END IF;
 IF d->>'schema_version'='1' AND NOT d ? 'ftps' THEN RETURN NEW;END IF;
 IF d->>'schema_version' IS DISTINCT FROM '2' THEN RAISE EXCEPTION 'unsupported delivery protocol definition' USING ERRCODE='23514';END IF;
 f:=d->'ftps';dest:=f->'destination';c:=f->'receiver_contract';
 IF ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1) IS DISTINCT FROM ARRAY['destination','directory','ftps','schema_version']::text[]
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR ARRAY(SELECT jsonb_object_keys(f) ORDER BY 1) IS DISTINCT FROM ARRAY['destination','receiver_contract','staging_directory']::text[]
 OR ARRAY(SELECT jsonb_object_keys(dest) ORDER BY 1) IS DISTINCT FROM ARRAY['address','ca_reference','ca_sha256','mode','password_reference','password_sha256','server_name','user']::text[]
 OR coalesce(dest->>'mode','') NOT IN ('explicit','implicit')
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'password_sha256','') !~ '^[0-9a-f]{64}$'
 OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','staging_visibility','receiver-private','rename','may-replace','duplicates','receiver-deduplicates-delivery-id','receipt','exact-readback')
 OR coalesce(f->>'staging_directory','')='' OR coalesce(d->>'directory','')='' OR f->>'staging_directory'=d->>'directory'
 THEN RAISE EXCEPTION 'invalid distinct FTPS receiver contract' USING ERRCODE='23514';END IF;
 RETURN NEW;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_ftps_delivery_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE d jsonb:=NEW.definition;f jsonb;dest jsonb;c jsonb;
BEGIN
 IF d->>'schema_version'='15' THEN
  IF NOT freightctl_graph_drive_delivery_definition(d-'workflow_binding') THEN RAISE EXCEPTION 'invalid exact Microsoft Graph drive delivery definition' USING ERRCODE='23514';END IF;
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
  IF NOT freightctl_smb_delivery_definition(d-'workflow_binding') THEN RAISE EXCEPTION 'invalid exact SMB delivery definition' USING ERRCODE='23514';END IF;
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
  IF NOT freightctl_gcs_delivery_definition(d-'workflow_binding') THEN RAISE EXCEPTION 'invalid exact Cloud Storage delivery definition' USING ERRCODE='23514';END IF;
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
  IF NOT freightctl_azure_blob_delivery_definition(d-'workflow_binding') THEN RAISE EXCEPTION 'invalid exact Azure Blob delivery definition' USING ERRCODE='23514';END IF;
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
  IF NOT freightctl_s3_delivery_definition(d-'workflow_binding') THEN RAISE EXCEPTION 'invalid exact S3 delivery definition' USING ERRCODE='23514';END IF;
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
  IF NOT freightctl_jetstream_delivery_definition(d-'workflow_binding') THEN RAISE EXCEPTION 'invalid exact JetStream delivery definition' USING ERRCODE='23514';END IF;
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
  IF NOT freightctl_dav_delivery_definition(d-'workflow_binding') THEN RAISE EXCEPTION 'invalid distinct DAV delivery contract' USING ERRCODE='23514';END IF;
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
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_workflow_binding_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
BEGIN
 IF NEW.definition ? 'workflow_binding' AND NOT EXISTS(
  SELECT 1 FROM workflow_steps s JOIN workflow_runs r USING(tenant_id,partner_id,run_id) JOIN workflow_revisions w ON (w.tenant_id,w.partner_id,w.workflow_id,w.version)=(r.tenant_id,r.partner_id,r.workflow_id,r.workflow_version) JOIN connection_revisions c ON (c.tenant_id,c.partner_id,c.connection_id,c.version)=(s.tenant_id,s.partner_id,s.connection_id,s.connection_version)
  WHERE (s.tenant_id,s.partner_id,s.actor_id,s.delivery_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id)
  AND NEW.definition->'workflow_binding'=jsonb_build_object('workflow_id',r.workflow_id::text,'workflow_version',r.workflow_version,'workflow_hash',r.workflow_hash,'run_id',r.run_id::text,'step_id',s.step_id,'connection_id',s.connection_id::text,'connection_version',s.connection_version,'connection_hash',s.connection_hash)
  AND NEW.definition->'source'=r.source AND NEW.file_id=r.file_id AND NEW.definition->>'storage_id'=r.storage_id::text AND NEW.definition->>'namespace_root'=r.namespace_root AND NEW.definition->>'authority_revision'=r.authority_revision::text
  AND freightctl_planned_step(w.definition,r.execution_plan,s.ordinal)->>'kind'=freightctl_connection_step_kind(c.definition)
  AND ((NEW.definition->>'schema_version'='1' AND c.definition->>'schema_version'='1' AND NOT NEW.definition ? 'ftps' AND NOT c.definition ? 'ftps')
   OR (NEW.definition->>'schema_version'='2' AND c.definition->>'schema_version'='2' AND NEW.definition->'ftps'=c.definition->'ftps')
   -- Everything that the connection says about the receiving end, and nothing else.
   OR (c.definition->>'schema_version'='6' AND NEW.definition-ARRAY['source','storage_id','namespace_root','authority_revision','workflow_binding','dispatch_approval_policy']
    =freightctl_receiver_delivery(c.definition,NEW.definition->>'filename')-ARRAY['source','storage_id','namespace_root','authority_revision']))
  AND NEW.definition->'destination'=c.definition->'destination' AND NEW.definition->>'directory'=c.definition->>'directory' AND NEW.definition->>'filename'=freightctl_planned_step(w.definition,r.execution_plan,s.ordinal)->>'filename' AND c.definition_hash=s.connection_hash) THEN
  RAISE EXCEPTION 'delivery requires exact workflow run, step, source and connection bindings' USING ERRCODE='23514';END IF;
 RETURN NEW;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_workflow_step_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE e jsonb; planned jsonb;configured jsonb;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM delivery_intents d WHERE (d.tenant_id,d.partner_id,d.actor_id,d.delivery_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id) AND d.definition ? 'workflow_binding') THEN RAISE EXCEPTION 'workflow step requires a bound delivery' USING ERRCODE='23514';END IF;
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.created_event_id) AND actor_id=NEW.actor_id AND resource_id=NEW.run_id AND kind='WorkflowStepBound';
 SELECT freightctl_planned_step(w.definition,r.execution_plan,NEW.ordinal) INTO planned FROM workflow_runs r JOIN workflow_revisions w ON (w.tenant_id,w.partner_id,w.workflow_id,w.version)=(r.tenant_id,r.partner_id,r.workflow_id,r.workflow_version) WHERE (r.tenant_id,r.partner_id,r.run_id,r.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.run_id,NEW.actor_id);
 SELECT definition INTO configured FROM connection_revisions WHERE (tenant_id,partner_id,connection_id,version,definition_hash)=(NEW.tenant_id,NEW.partner_id,NEW.connection_id,NEW.connection_version,NEW.connection_hash);
 IF freightctl_connection_step_kind(configured) IS DISTINCT FROM planned->>'kind' OR e IS NULL OR e->>'run_id' IS DISTINCT FROM NEW.run_id::text OR e->>'step_id' IS DISTINCT FROM NEW.step_id OR e->>'ordinal' IS DISTINCT FROM NEW.ordinal::text OR e->>'delivery_id' IS DISTINCT FROM NEW.delivery_id::text OR e->>'connection_id' IS DISTINCT FROM NEW.connection_id::text OR e->>'connection_version' IS DISTINCT FROM NEW.connection_version::text OR e->>'connection_hash' IS DISTINCT FROM NEW.connection_hash OR planned->>'id' IS DISTINCT FROM NEW.step_id OR NOT freightctl_step_kind(planned->>'kind') OR planned->'connection'->>'id' IS DISTINCT FROM NEW.connection_id::text OR planned->'connection'->>'version' IS DISTINCT FROM NEW.connection_version::text OR planned->'connection'->>'hash' IS DISTINCT FROM NEW.connection_hash THEN
  RAISE EXCEPTION 'step must match its exact workflow and binding event' USING ERRCODE='23514';END IF;
 RETURN NEW;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_program_compile(d jsonb, facts jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE catalog jsonb:='{}';item jsonb;key text;stat jsonb;result jsonb;f jsonb;s jsonb;
BEGIN
 IF d->'schema_version' IS DISTINCT FROM '2'::jsonb OR jsonb_typeof(d->'program') IS DISTINCT FROM 'object' OR (d->'program')-'nodes'<>'{}'::jsonb OR jsonb_typeof(d->'program'->'nodes') IS DISTINCT FROM 'array' OR jsonb_array_length(d->'program'->'nodes')<1 OR jsonb_typeof(d->'steps') IS DISTINCT FROM 'array' OR jsonb_array_length(d->'steps')>16 OR jsonb_typeof(facts) IS DISTINCT FROM 'object' OR facts-ARRAY['file','source']<>'{}'::jsonb THEN RETURN NULL;END IF;
 FOR item IN SELECT value FROM jsonb_array_elements(d->'steps') LOOP
  key:=item->>'id';IF NOT freightctl_step_kind(item->>'kind') OR key IS NULL OR key !~ '^[a-z][a-z0-9_]{0,63}$' OR catalog ? key THEN RETURN NULL;END IF;catalog:=catalog||jsonb_build_object(key,true);
 END LOOP;
 f:=facts->'file';IF EXISTS(SELECT 1 FROM unnest(ARRAY['id','accepted_event_id','sha256','policy']) k WHERE jsonb_typeof(f->k) IS DISTINCT FROM 'string') THEN RETURN NULL;END IF;IF jsonb_typeof(f) IS DISTINCT FROM 'object' OR ARRAY(SELECT jsonb_object_keys(f) ORDER BY 1) IS DISTINCT FROM ARRAY['accepted_event_id','id','policy','sha256','size_bytes']::text[] OR jsonb_typeof(f->'size_bytes') IS DISTINCT FROM 'number' OR f->>'size_bytes' !~ '^(0|[1-9][0-9]*)$' OR (f->>'size_bytes')::numeric>1073741824 OR f->>'id' !~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' OR f->>'accepted_event_id' !~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' OR f->>'sha256' !~ '^[0-9a-f]{64}$' OR freightctl_program_text(f->'policy') IS NOT TRUE THEN RETURN NULL;END IF;
 IF d ? 'source' THEN
  s:=facts->'source';IF EXISTS(SELECT 1 FROM unnest(ARRAY['collection_id','manifest_hash','name','batch_id']) k WHERE jsonb_typeof(s->k) IS DISTINCT FROM 'string') THEN RETURN NULL;END IF;IF jsonb_typeof(s) IS DISTINCT FROM 'object' OR ARRAY(SELECT jsonb_object_keys(s) ORDER BY 1) IS DISTINCT FROM ARRAY['batch_id','collection_id','file_count','index','manifest_hash','name']::text[] OR s->>'collection_id' !~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' OR s->>'batch_id' !~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' OR s->>'manifest_hash' !~ '^[0-9a-f]{64}$' OR s->>'name' !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(s->>'name',11)='.ready.json' OR jsonb_typeof(s->'file_count') IS DISTINCT FROM 'number' OR jsonb_typeof(s->'index') IS DISTINCT FROM 'number' OR s->>'file_count' !~ '^[1-9][0-9]*$' OR s->>'index' !~ '^(0|[1-9][0-9]*)$' OR (s->>'file_count')::integer>(d->'source'->>'max_files')::integer OR (s->>'index')::integer>=(s->>'file_count')::integer OR (f->>'size_bytes')::bigint>(d->'source'->>'max_file_bytes')::bigint THEN RETURN NULL;END IF;
 ELSIF facts ? 'source' THEN RETURN NULL;END IF;
 stat:=freightctl_program_nodes_cost(d->'program'->'nodes',catalog,d ? 'source','{}');IF stat IS NULL THEN RETURN NULL;END IF;
 result:=freightctl_program_nodes(d->'program'->'nodes',facts,'{}');IF result IS NULL OR (jsonb_array_length(result->'selected_steps')=0 AND NOT(result ? 'local_reason')) THEN RETURN NULL;END IF;
 result:=jsonb_build_object('schema_version',1,'facts',facts)||result;IF octet_length(result::text)>32768 THEN RETURN NULL;END IF;RETURN result;
EXCEPTION WHEN OTHERS THEN RETURN NULL;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_schedule_effects_current_default(t uuid, p uuid, a uuid, d jsonb)
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
 SELECT EXISTS(SELECT 1 FROM workflow_revisions w WHERE (w.tenant_id,w.partner_id,w.actor_id,w.workflow_id,w.version,w.definition_hash,w.state,w.approval_authority)=(t,p,a,(d->'workflow'->>'id')::uuid,(d->'workflow'->>'version')::integer,d->'workflow'->>'hash','approved',(d->>'authority_revision')::bigint)
 AND jsonb_array_length(d->'effects')=jsonb_array_length(w.definition->'steps') AND NOT EXISTS(
 SELECT 1 FROM jsonb_array_elements(w.definition->'steps') WITH ORDINALITY step(value,ordinal)
 LEFT JOIN connection_revisions c ON (c.tenant_id,c.partner_id,c.actor_id,c.connection_id,c.version)=(t,p,a,(step.value->'connection'->>'id')::uuid,(step.value->'connection'->>'version')::integer)
 LEFT JOIN pgp_keys k ON (k.tenant_id,k.partner_id,k.key_id,k.version)=(t,p,(step.value->'encryption'->'key'->>'id')::uuid,(step.value->'encryption'->'key'->>'version')::integer)
 WHERE c.connection_id IS NULL OR c.state<>'active' OR c.definition_hash IS DISTINCT FROM step.value->'connection'->>'hash'
 OR (step.value->>'kind'=freightctl_connection_step_kind(c.definition)) IS NOT TRUE
 OR d->'effects'->(step.ordinal::integer-1) IS DISTINCT FROM jsonb_strip_nulls(jsonb_build_object('step_id',step.value->>'id','connection',step.value->'connection',
 'address',freightctl_collection_connection_view(c)->>'address','directory',c.definition->>'directory','final_name_pattern','<delivery UUID>-'||(step.value->>'filename'),'host_fingerprint',freightctl_collection_connection_view(c)->>'host_fingerprint',
 'encryption',step.value->'encryption','recipient_fingerprint',CASE WHEN step.value ? 'encryption' THEN k.definition->>'fingerprint' ELSE NULL END,'encryption_fingerprint',CASE WHEN step.value ? 'encryption' THEN k.definition->'recipient'->>'encryption_fingerprint' ELSE NULL END,
 'protocol',CASE WHEN step.value->>'kind'='ftps.deliver' THEN 'ftps' ELSE NULL END,'user',CASE WHEN step.value->>'kind'='ftps.deliver' THEN c.definition->'ftps'->'destination'->>'user' ELSE NULL END,'ftps',CASE WHEN step.value->>'kind'='ftps.deliver' THEN freightctl_collection_connection_view(c)->'ftps' ELSE NULL END)
 ||CASE WHEN c.definition->>'schema_version'='6' THEN jsonb_build_object('protocol',freightctl_collection_connection_view(c)->>'protocol','user',nullif(freightctl_collection_connection_view(c)->>'user',''),'receiver',freightctl_receiver_effect(c.definition,step.value->>'filename')) ELSE '{}'::jsonb END)))
$function$;
CREATE OR REPLACE FUNCTION public.freightctl_collection_connection_view(c connection_revisions)
 RETURNS jsonb
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
 SELECT CASE WHEN c.definition->>'schema_version'='1' AND NOT c.definition ? 'ftps' AND NOT c.definition ? 'local' AND NOT c.definition ? 'dav' THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',c.definition->'destination'->>'address','user',c.definition->'destination'->>'user','directory',c.definition->>'directory','host_fingerprint',c.definition->'destination'->'host'->>'Fingerprint','key_fingerprint',c.definition->'destination'->>'key_fingerprint')
 WHEN c.definition->>'schema_version'='2' AND c.definition ? 'ftps' AND NOT c.definition ? 'local' AND NOT c.definition ? 'dav' THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',c.definition->'ftps'->'destination'->>'address','user',c.definition->'ftps'->'destination'->>'user','directory',c.definition->>'directory','host_fingerprint','','key_fingerprint','','protocol','ftps',
 'ftps',jsonb_build_object('mode',c.definition->'ftps'->'destination'->>'mode','server_name',c.definition->'ftps'->'destination'->>'server_name','ca_sha256',c.definition->'ftps'->'destination'->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(c.definition->'ftps'->'destination'->>'ca_reference','UTF8')),'hex'),'password_reference_sha256',encode(sha256(convert_to(c.definition->'ftps'->'destination'->>'password_reference','UTF8')),'hex'),'staging_directory',c.definition->'ftps'->>'staging_directory','receiver_contract',c.definition->'ftps'->'receiver_contract'))
 WHEN NOT c.definition ? 'dav' AND freightctl_local_collection_connection(c.definition) THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address','','user','','directory','/','host_fingerprint','','key_fingerprint','','protocol','local',
 'local',jsonb_build_object('profile','freightctl-local-collection-source-v1','root_reference_sha256',encode(sha256(convert_to(c.definition->'local'->>'root_reference','UTF8')),'hex'),'configuration_sha256',c.definition->'local'->>'configuration_sha256','root_fingerprint',c.definition->'local'->>'root_fingerprint','read_only',true))
 WHEN c.definition->'dav'->>'schema_version'='2' AND freightctl_dav_collection_connection(c.definition) THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',c.definition->'dav'->'destination'->>'address','user',c.definition->'dav'->'destination'->>'user','directory',c.definition->>'directory','host_fingerprint','','key_fingerprint','','protocol','webdav',
 'dav',jsonb_build_object('profile','freightctl-webdav-basic-collection-source-v1','server_name',c.definition->'dav'->'destination'->>'server_name','ca_sha256',c.definition->'dav'->'destination'->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(c.definition->'dav'->'destination'->>'ca_reference','UTF8')),'hex'),'read_only',true,'authentication','basic','password_reference_sha256',encode(sha256(convert_to(c.definition->'dav'->'destination'->>'password_reference','UTF8')),'hex')))
 WHEN freightctl_bearer_dav_collection_connection(c.definition) THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',c.definition->'dav'->'destination'->>'address','user','','directory',c.definition->>'directory','host_fingerprint','','key_fingerprint','','protocol','webdav',
 'dav',jsonb_build_object('profile','freightctl-webdav-collection-source-v1','server_name',c.definition->'dav'->'destination'->>'server_name','ca_sha256',c.definition->'dav'->'destination'->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(c.definition->'dav'->'destination'->>'ca_reference','UTF8')),'hex'),'token_reference_sha256',encode(sha256(convert_to(c.definition->'dav'->'destination'->>'token_reference','UTF8')),'hex'),'read_only',true))
 WHEN freightctl_sending_connection(c.definition) THEN
 (SELECT jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',e->>'address','user',e->>'user','directory',c.definition->>'directory','host_fingerprint','','key_fingerprint','','protocol',e->>'protocol','send',e) FROM freightctl_receiver_effect(c.definition,'<filename>') e)
 WHEN freightctl_graph_collection_connection(c.definition) THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',c.definition->'graph_drive'->'destination'->>'address','user',c.definition->'graph_drive'->'destination'->>'client_id','directory',c.definition->>'directory','host_fingerprint','','key_fingerprint','','protocol','msgraph-drive',
 'graph_drive',jsonb_build_object('profile','freightctl-msgraph-drive-collection-source-v1','server_name',c.definition->'graph_drive'->'destination'->>'server_name',
  'token_address',c.definition->'graph_drive'->'destination'->>'token_address','token_server_name',c.definition->'graph_drive'->'destination'->>'token_server_name',
  'content_address',c.definition->'graph_drive'->'destination'->>'content_address','content_server_name',c.definition->'graph_drive'->'destination'->>'content_server_name',
  'ca_sha256',c.definition->'graph_drive'->'destination'->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(c.definition->'graph_drive'->'destination'->>'ca_reference','UTF8')),'hex'),
  'credential_reference_sha256',encode(sha256(convert_to(c.definition->'graph_drive'->'destination'->>'credential_reference','UTF8')),'hex'),'credential_sha256',c.definition->'graph_drive'->'destination'->>'credential_sha256',
  'tenant_id',c.definition->'graph_drive'->'destination'->>'tenant_id','client_id',c.definition->'graph_drive'->'destination'->>'client_id','drive_id',c.definition->'graph_drive'->'destination'->>'drive_id','read_only',true)) END
$function$;
-- Whether a delivery only learns that its file is there already, or that its
-- receipt came. That sends nothing. Over AS4, OFTP2 and PeSIT the question is a
-- second transfer, and everything that a transfer needs is asked for it.
CREATE FUNCTION freightctl_only_looked(before text,after text,definition jsonb,observation jsonb) RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT coalesce(before='ambiguous' AND after='succeeded' AND definition->>'schema_version' NOT IN ('12','13','14') AND coalesce(observation->>'reconciled','true')='true',false)
$$;
CREATE OR REPLACE FUNCTION public.freightctl_collection_effect_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE run_id uuid;
BEGIN
 IF TG_TABLE_NAME='delivery_intents' THEN
  IF NEW.state NOT IN ('staging','publishing','succeeded') OR (TG_OP='UPDATE' AND freightctl_only_looked(OLD.state,NEW.state,NEW.definition,NEW.observation)) THEN RETURN NEW;END IF;
  run_id:=(NEW.definition->'workflow_binding'->>'run_id')::uuid;
 ELSE SELECT (d.definition->'workflow_binding'->>'run_id')::uuid INTO run_id FROM delivery_intents d WHERE (d.tenant_id,d.partner_id,d.delivery_id)=(NEW.tenant_id,NEW.partner_id,NEW.delivery_id);END IF;
 IF run_id IS NOT NULL AND NOT freightctl_collected_run_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,run_id) THEN RAISE EXCEPTION 'collection source authority or execution cutoff changed' USING ERRCODE='23514';END IF;
 RETURN NEW;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_schedule_effect_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE run_id uuid;
BEGIN
 IF TG_TABLE_NAME='delivery_ciphertexts' THEN SELECT (definition->'workflow_binding'->>'run_id')::uuid INTO run_id FROM delivery_intents WHERE (tenant_id,partner_id,delivery_id)=(NEW.tenant_id,NEW.partner_id,NEW.delivery_id);
 ELSE
  run_id:=(NEW.definition->'workflow_binding'->>'run_id')::uuid;
  IF NEW.state NOT IN ('staging','publishing','succeeded') THEN RETURN NEW;END IF;
  IF TG_OP='UPDATE' AND freightctl_only_looked(OLD.state,NEW.state,NEW.definition,NEW.observation) THEN RETURN NEW;END IF;
 END IF;
 IF run_id IS NOT NULL AND NOT freightctl_scheduled_run_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,run_id) THEN RAISE EXCEPTION 'current schedule and execution deadline required' USING ERRCODE='23514';END IF;RETURN NEW;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_outbound_dispatch_effect_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE policy jsonb;
BEGIN
 IF TG_OP='INSERT' THEN
  PERFORM pg_advisory_xact_lock_shared(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':outbound-dispatch-policy',0));policy:=freightctl_outbound_dispatch_policy_binding(NEW.tenant_id,NEW.partner_id);
  IF coalesce(NEW.definition->'dispatch_approval_policy','{"revision":0,"mode":"author"}'::jsonb) IS DISTINCT FROM policy THEN RAISE EXCEPTION 'delivery must bind current dispatch policy' USING ERRCODE='23514';END IF;
 ELSIF NEW.state IN ('staging','publishing','succeeded') THEN
  -- Looking whether an uncertain file has arrived sends nothing, so it needs no
  -- consent that still holds.
  IF freightctl_only_looked(OLD.state,NEW.state,NEW.definition,NEW.observation) THEN RETURN NEW;END IF;
  IF NOT freightctl_outbound_dispatch_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id) THEN RAISE EXCEPTION 'current outbound dispatch approval required' USING ERRCODE='23514';END IF;
  IF NEW.fence>coalesce(freightctl_outbound_dispatch_attempts(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id),NEW.fence) THEN RAISE EXCEPTION 'the dispatch approval covers no further attempt' USING ERRCODE='23514';END IF;
 END IF;RETURN NEW;
END $function$;

REVOKE ALL ON FUNCTION freightctl_receiver_delivery(jsonb,text),freightctl_sending_connection(jsonb),freightctl_connection_step_kind(jsonb),freightctl_step_kind(text),freightctl_outbound_dispatch_expected_effect(delivery_intents,text),freightctl_receiver_effect(jsonb,text),freightctl_only_looked(text,text,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_receiver_delivery(jsonb,text),freightctl_sending_connection(jsonb),freightctl_connection_step_kind(jsonb),freightctl_step_kind(text),freightctl_outbound_dispatch_expected_effect(delivery_intents,text),freightctl_receiver_effect(jsonb,text),freightctl_only_looked(text,text,jsonb,jsonb) TO freightctl_runtime;
GRANT EXECUTE ON FUNCTION freightctl_receiver_delivery(jsonb,text),freightctl_sending_connection(jsonb) TO freightctl_connection_writer;
