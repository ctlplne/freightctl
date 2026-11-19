CREATE TABLE as2_prepared_messages (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL, prepared_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^[A-Za-z0-9._:-]{1,128}$'),
 definition_wire text NOT NULL CHECK(octet_length(definition_wire) BETWEEN 1 AND 4096 AND jsonb_typeof(definition_wire::jsonb)='object'),
 definition_hash text NOT NULL CHECK(definition_hash=encode(sha256(convert_to(definition_wire,'UTF8')),'hex')),
 file_id uuid NOT NULL, storage_id uuid NOT NULL,
 size_bytes bigint NOT NULL CHECK(size_bytes BETWEEN 1 AND 8536064),
 sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=8192),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,prepared_id),
 UNIQUE(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
ALTER TABLE as2_prepared_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE as2_prepared_messages FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON as2_prepared_messages USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY as2_prepared_identity ON as2_prepared_messages AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
   (as2_prepared_messages.tenant_id,as2_prepared_messages.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
   AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
   AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())));
REVOKE ALL ON as2_prepared_messages FROM PUBLIC;
GRANT SELECT,INSERT ON as2_prepared_messages TO freightctl_runtime;

CREATE FUNCTION freightctl_as2_prepared_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
  OR ((d->'request') - ARRAY['schema_version','file_id','as2_from','as2_to','media_type','target','signer_certificate_sha256','recipient_certificate_sha256'])<>'{}'::jsonb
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
CREATE TRIGGER as2_prepared_guard BEFORE INSERT OR UPDATE OR DELETE ON as2_prepared_messages
 FOR EACH ROW EXECUTE FUNCTION freightctl_as2_prepared_guard();

CREATE FUNCTION freightctl_as2_prepared_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM as2_prepared_messages a WHERE (a.tenant_id,a.partner_id,a.prepared_id,a.actor_id,a.event_id)=
   (NEW.tenant_id,NEW.partner_id,NEW.resource_id,NEW.actor_id,NEW.event_id))
 THEN RAISE EXCEPTION 'AS2 preparation event requires its matching record' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER as2_prepared_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(NEW.kind='AS2MessagePrepared') EXECUTE FUNCTION freightctl_as2_prepared_complete();
REVOKE ALL ON FUNCTION freightctl_as2_prepared_guard(),freightctl_as2_prepared_complete() FROM PUBLIC;
