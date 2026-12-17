-- PeSIT reads served (P-PESIT-SEND, server role): a partner reads a file
-- from its outbox folder on freightctl's PeSIT server. Once its
-- end-of-transfer counts match what was sent, the collection is recorded
-- here with its event, before the partner hears ACK(TRANS.END) 0.
--
-- Like the counter's collection book: the partner signs for exactly this
-- parcel (file revision, bytes, records) under its transfer number, once.
CREATE TABLE pesit_outbound_collections (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^pesit-out-[0-9a-f]{64}$'),
 file_id uuid NOT NULL,
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=4096),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE INDEX pesit_outbound_collections_file ON pesit_outbound_collections(tenant_id,partner_id,file_id);
ALTER TABLE pesit_outbound_collections ENABLE ROW LEVEL SECURITY;
ALTER TABLE pesit_outbound_collections FORCE ROW LEVEL SECURITY;
CREATE POLICY pesit_collection_scope ON pesit_outbound_collections USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY pesit_collection_identity ON pesit_outbound_collections AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
  (pesit_outbound_collections.tenant_id,pesit_outbound_collections.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
  AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())));
REVOKE ALL ON pesit_outbound_collections FROM PUBLIC;
GRANT SELECT,INSERT ON pesit_outbound_collections TO freightctl_runtime;

CREATE FUNCTION freightctl_pesit_collection_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE f files%ROWTYPE; e jsonb; c jsonb; transfer bigint; records bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'PeSIT collection is immutable' USING ERRCODE='23514'; END IF;
 c:=NEW.evidence;
 SELECT * INTO f FROM files WHERE (tenant_id,partner_id,file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id);
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.file_id,'PeSITFileCollected');
 IF NOT EXISTS(SELECT 1 FROM credentials cr WHERE (cr.tenant_id,cr.partner_id,cr.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
   AND cr.namespace_root='/' AND 'read'=ANY(cr.permissions) AND cr.authority_revision::text=c->>'authority_revision'
   AND cr.revoked_at IS NULL AND (cr.expires_at IS NULL OR cr.expires_at>clock_timestamp()))
 THEN RAISE EXCEPTION 'PeSIT collection requires current read authority' USING ERRCODE='42501'; END IF;
 transfer:=CASE WHEN jsonb_typeof(c->'transfer_id')='number' THEN (c->>'transfer_id')::bigint END;
 records:=CASE WHEN jsonb_typeof(c->'records')='number' THEN (c->>'records')::bigint END;
 IF f.file_id IS NULL OR e IS DISTINCT FROM c
  OR (c-ARRAY['profile','server_id','requester_id','file_name','file_type','transfer_id','created','virtual_path','file_id','size_bytes','sha256','records','authority_revision'])<>'{}'::jsonb
  OR c->>'profile' IS DISTINCT FROM 'freightctl-pesit-serve-read-tls-v1'
  OR NOT (freightctl_pesit_text(c->>'server_id',24) AND freightctl_pesit_text(c->>'requester_id',24)) OR c->>'server_id'=c->>'requester_id'
  OR coalesce(c->>'file_name','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,75}$'
  OR jsonb_typeof(c->'file_type') IS DISTINCT FROM 'number' OR (c->>'file_type')::numeric NOT BETWEEN 0 AND 65535
  OR transfer IS NULL OR transfer NOT BETWEEN 1 AND 16777215
  OR coalesce(c->>'created','') !~ '^[0-9]{12}$'
  OR c->>'file_id' IS DISTINCT FROM f.file_id::text OR c->'size_bytes' IS DISTINCT FROM to_jsonb(f.size_bytes) OR c->>'sha256' IS DISTINCT FROM f.sha256
  OR records IS NULL OR records<1 OR records>f.size_bytes
  OR NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,NEW.file_id)
  OR NOT EXISTS(SELECT 1 FROM namespace_entries n WHERE (n.tenant_id,n.partner_id,n.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id)
      AND n.path=c->>'virtual_path' AND NOT n.deleted)
  OR NEW.request_key IS DISTINCT FROM 'pesit-out-'||encode(sha256(convert_to(c->>'requester_id','UTF8')||decode('00','hex')||
       convert_to(c->>'server_id','UTF8')||decode('00','hex')||convert_to(c->>'file_name','UTF8')||decode('00','hex')||
       convert_to(c->>'transfer_id','UTF8')||decode('00','hex')||convert_to(c->>'created','UTF8')),'hex')
 THEN RAISE EXCEPTION 'PeSIT collection must name the exact published file revision and journal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER pesit_collection_guard BEFORE INSERT OR UPDATE OR DELETE ON pesit_outbound_collections
 FOR EACH ROW EXECUTE FUNCTION freightctl_pesit_collection_guard();
CREATE FUNCTION freightctl_pesit_collection_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pesit_outbound_collections c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.event_id))
 THEN RAISE EXCEPTION 'PeSIT collection event requires its record in the same transaction' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER pesit_collection_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='PeSITFileCollected') EXECUTE FUNCTION freightctl_pesit_collection_complete();
REVOKE ALL ON FUNCTION freightctl_pesit_collection_guard(),freightctl_pesit_collection_complete() FROM PUBLIC;
