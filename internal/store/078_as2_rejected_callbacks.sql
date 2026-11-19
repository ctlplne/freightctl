-- Callback leases follow the authenticated outcome. Accepted file UUIDs and
-- prior journal payloads remain valid. Rejections carry their own UUIDs and
-- queue a receipt without introducing a file or a pathname into custody.
ALTER TABLE as2_inbound_messages
 ADD COLUMN outcome_id uuid GENERATED ALWAYS AS (coalesce(file_id,rejection_id)) STORED,
 ADD CONSTRAINT as2_inbound_outcome_key UNIQUE(tenant_id,partner_id,outcome_id);

ALTER TABLE as2_inbound_callbacks DROP CONSTRAINT as2_inbound_callbacks_tenant_id_partner_id_file_id_fkey;
ALTER TABLE as2_inbound_callbacks RENAME COLUMN file_id TO outcome_id;
ALTER TABLE as2_inbound_callbacks ADD CONSTRAINT as2_inbound_callback_outcome_fk
 FOREIGN KEY(tenant_id,partner_id,outcome_id) REFERENCES as2_inbound_messages(tenant_id,partner_id,outcome_id);

CREATE OR REPLACE FUNCTION freightctl_as2_inbound_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE f files%ROWTYPE; original jsonb; accepted jsonb; b jsonb; m jsonb; held boolean; asynchronous boolean;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'AS2 inbound receipt is immutable' USING ERRCODE='23514'; END IF;
 b:=NEW.evidence->'binding';m:=NEW.evidence->'receipt';
 asynchronous:=coalesce(b->>'profile'='as2-https-authenticated-encrypted-async-mdn-v1',false);
 SELECT * INTO f FROM files WHERE (tenant_id,partner_id,file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id);
 SELECT payload INTO original FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,f.accepted_event_id,NEW.actor_id,NEW.file_id,'FileAccepted');
 SELECT payload INTO accepted FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,coalesce(NEW.file_id,NEW.rejection_id),
   CASE WHEN NEW.rejection_id IS NULL THEN 'AS2InboundAccepted' ELSE 'AS2InboundRejected' END);
 held:=f.policy<>'integrity-only-v1';
 PERFORM freightctl_authority_read_lock(NEW.tenant_id,NEW.partner_id);
 IF NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
  AND c.namespace_root='/' AND c.authority_revision::text=b->>'authority_revision' AND 'write'=ANY(c.permissions)
  AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))
 THEN RAISE EXCEPTION 'AS2 inbound requires current scoped write authority' USING ERRCODE='42501'; END IF;
 IF freightctl_as2_inbound_invalid_binding(b,NEW.request_key) THEN
  RAISE EXCEPTION 'AS2 inbound requires its exact authenticated message binding' USING ERRCODE='23514';
 END IF;
 IF (asynchronous AND (
       coalesce(b->>'callback_route_sha256','') !~ '^[0-9a-f]{64}$'
       OR NEW.object_id IS NOT NULL OR NEW.size_bytes IS NOT NULL OR NEW.sha256 IS NOT NULL
       OR NEW.evidence ? 'receipt'))
  OR (NOT asynchronous AND (b->>'profile' IS DISTINCT FROM 'as2-https-authenticated-encrypted-sync-mdn-v1'
       OR b ? 'callback_route_sha256' OR freightctl_as2_inbound_invalid_inline_receipt(m,NEW.object_id,NEW.size_bytes,NEW.sha256)))
 THEN RAISE EXCEPTION 'AS2 inbound response differs from its receipt mode' USING ERRCODE='23514'; END IF;
 IF NEW.rejection_id IS NOT NULL THEN
  IF accepted IS DISTINCT FROM NEW.evidence OR NEW.evidence-ARRAY['binding','held','receipt','rejection']<>'{}'::jsonb
   OR NEW.evidence->'held' IS DISTINCT FROM 'false'::jsonb
   OR NEW.evidence->'rejection' IS DISTINCT FROM jsonb_build_object('id',NEW.rejection_id,'error_code','unexpected-processing-error')
   OR coalesce(b->>'storage_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
   OR right(b->>'virtual_path',length(NEW.request_key)+5) IS DISTINCT FROM '/'||NEW.request_key||'.bin'
   OR NEW.object_id=NEW.rejection_id
  THEN RAISE EXCEPTION 'AS2 inbound rejection requires its exact signed receipt and journal' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF f.file_id IS NULL OR accepted IS DISTINCT FROM NEW.evidence OR original IS NULL OR original->'as2_receive' IS DISTINCT FROM b
  OR original->>'storage_id' IS DISTINCT FROM b->>'storage_id' OR original->>'request_key' IS DISTINCT FROM NEW.request_key
  OR NOT EXISTS(SELECT 1 FROM idempotency i WHERE (i.tenant_id,i.partner_id,i.actor_id,i.file_id,i.request_key,i.request_hash)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id,NEW.request_key,original->>'request_hash'))
  OR NEW.evidence-ARRAY['binding','file','held','receipt']<>'{}'::jsonb
  OR NEW.evidence->'file' IS DISTINCT FROM jsonb_build_object('id',f.file_id,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id)
  OR NEW.evidence->'held' IS DISTINCT FROM to_jsonb(held)
  OR (held AND NOT EXISTS(SELECT 1 FROM file_checks c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND c.state='held'
      AND c.binding->'target'->>'path'=b->>'virtual_path' AND c.binding->>'storage_id'=b->>'storage_id'))
  OR (NOT held AND NOT EXISTS(SELECT 1 FROM namespace_entries n WHERE (n.tenant_id,n.partner_id,n.owner_actor_id,n.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND n.path=b->>'virtual_path' AND NOT n.deleted))
 THEN RAISE EXCEPTION 'AS2 inbound receipt must match exact custody, publication decision and journal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION freightctl_as2_inbound_callback_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE b jsonb; e jsonb; proof jsonb; m jsonb; source_file uuid; rejected uuid;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'AS2 callback intent cannot be deleted' USING ERRCODE='23514'; END IF;
 SELECT i.evidence->'binding',i.file_id,i.rejection_id INTO b,source_file,rejected FROM as2_inbound_messages i WHERE
  (i.tenant_id,i.partner_id,i.actor_id,i.outcome_id,i.request_key)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.outcome_id,NEW.request_key);
 PERFORM freightctl_authority_read_lock(NEW.tenant_id,NEW.partner_id);
 IF b->>'profile' IS DISTINCT FROM 'as2-https-authenticated-encrypted-async-mdn-v1'
  OR NEW.actor_id IS DISTINCT FROM nullif(current_setting('freightctl.actor_id',true),'')::uuid
  OR NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
   AND c.namespace_root='/' AND c.authority_revision::text=b->>'authority_revision'
   AND c.permissions @> ARRAY['write','deliver'] AND c.revoked_at IS NULL
   AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))
 THEN RAISE EXCEPTION 'AS2 callback requires its exact inbound outcome and current write and delivery authority' USING ERRCODE='42501'; END IF;
 IF TG_OP='INSERT' THEN
  IF NOT freightctl_as2_inbound_callback_slot(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
  THEN RAISE EXCEPTION 'AS2 callback queue is full' USING ERRCODE='54000'; END IF;
  IF NEW.state<>'awaiting_ack' OR NEW.revision<>1 OR
   b->>'message_id_sha256' IS DISTINCT FROM encode(sha256(convert_to(
    CASE WHEN left(NEW.original_message_id,1)='<' AND right(NEW.original_message_id,1)='>'
      THEN substr(NEW.original_message_id,2,length(NEW.original_message_id)-2)
      ELSE NEW.original_message_id END,'UTF8')),'hex')
  THEN RAISE EXCEPTION 'AS2 callback must start before acknowledgement for the exact original message' USING ERRCODE='23514'; END IF;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.outcome_id,NEW.request_key,NEW.original_message_id)
     IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.outcome_id,OLD.request_key,OLD.original_message_id)
   OR NEW.revision<>OLD.revision+1
   OR NOT ( (OLD.state='awaiting_ack' AND NEW.state IN ('ready','cancelled'))
     OR (OLD.state='ready' AND NEW.state='cancelled')
     OR (OLD.state='ready' AND NEW.state='publishing' AND NEW.lease_until>clock_timestamp()
          AND NEW.lease_until<=clock_timestamp()+interval '31 seconds')
     OR (OLD.state='publishing' AND (NEW.state='ambiguous' OR
          (NEW.state='acknowledged' AND OLD.lease_until>clock_timestamp())) AND NEW.receipt IS NOT DISTINCT FROM OLD.receipt))
  THEN RAISE EXCEPTION 'invalid fenced AS2 callback transition' USING ERRCODE='23514'; END IF;
 END IF;
 m:=NEW.receipt;
 IF m IS NOT NULL AND (m IS DISTINCT FROM jsonb_build_object('object_id',m->>'object_id','size_bytes',(m->>'size_bytes')::bigint,
      'sha256',m->>'sha256','date',m->>'date','content_type',m->>'content_type')
    OR NOT coalesce((m->>'size_bytes')::bigint BETWEEN 1 AND 131072,false)
    OR coalesce(m->>'object_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    OR m->>'object_id'=NEW.outcome_id::text
    OR coalesce(m->>'sha256','') !~ '^[0-9a-f]{64}$'
    OR coalesce(m->>'date','') !~ '^[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT$'
    OR coalesce(m->>'content_type','') !~ '^multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="freightctl-as2-[0-9a-f-]{36}"$')
 THEN RAISE EXCEPTION 'AS2 publication requires exact sealed signed receipt metadata' USING ERRCODE='23514'; END IF;
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,actor_id,resource_id,event_id,kind)=
  (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.outcome_id,NEW.event_id,'AS2InboundCallbackChanged');
 proof:=jsonb_strip_nulls(jsonb_build_object('file_id',source_file,'rejection_id',rejected,'request_key',NEW.request_key,'state',NEW.state,
  'revision',NEW.revision,'receipt',m,'lease_owner',NEW.lease_owner,'callback_route_sha256',b->>'callback_route_sha256'));
 IF e-'lease_until' IS DISTINCT FROM proof OR (e->>'lease_until')::timestamptz IS DISTINCT FROM NEW.lease_until
 THEN RAISE EXCEPTION 'AS2 callback transition requires its matching journal event' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION freightctl_as2_inbound_callback_required() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM as2_inbound_callbacks q WHERE (q.tenant_id,q.partner_id,q.actor_id,q.outcome_id,q.request_key)=
    (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.outcome_id,NEW.request_key))
 THEN RAISE EXCEPTION 'AS2 asynchronous outcome requires its callback intent' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE OR REPLACE FUNCTION freightctl_as2_inbound_callback_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM as2_inbound_callbacks q WHERE (q.tenant_id,q.partner_id,q.actor_id,q.outcome_id,q.event_id)=
    (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id,NEW.event_id))
 THEN RAISE EXCEPTION 'AS2 callback event requires its matching transition' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
