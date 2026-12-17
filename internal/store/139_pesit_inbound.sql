-- PeSIT receive (P-PESIT-RECEIVE). A partner's PeSIT requester ("hors
-- SIT" profile, version E) connects over TLS 1.3, introduces itself with
-- its identifier and password, and writes files; freightctl keeps each one
-- as an ordinary accepted file. The requester hears "received" (the
-- acknowledgement of the end of transfer with diagnostic 0) only after the
-- file, its publication or hold, and this record commit together.
--
-- Like a goods-in log: each delivery is written once under its delivery
-- note (who sent it, to whom, the file name, the sender's transfer number
-- and creation stamp), in the same transaction as the file, so a resent
-- transfer can never leave a second copy.

CREATE TABLE pesit_inbound_files (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^pesit-in-[0-9a-f]{64}$'),
 file_id uuid NOT NULL,
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=8192),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,request_key),
 UNIQUE(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE INDEX pesit_inbound_files_actor ON pesit_inbound_files(tenant_id,partner_id,actor_id,request_key);
ALTER TABLE pesit_inbound_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE pesit_inbound_files FORCE ROW LEVEL SECURITY;
CREATE POLICY pesit_inbound_scope ON pesit_inbound_files USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY pesit_inbound_identity ON pesit_inbound_files AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
  (pesit_inbound_files.tenant_id,pesit_inbound_files.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
  AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())));
REVOKE ALL ON pesit_inbound_files FROM PUBLIC;
GRANT SELECT,INSERT ON pesit_inbound_files TO freightctl_runtime;

-- A PeSIT identifier (requester, server) or file name: printable ASCII,
-- no leading or trailing space, within the PI's width.
CREATE FUNCTION freightctl_pesit_text(v text, width integer) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(v,'') ~ '^[!-~]([ -~]*[!-~])?$' AND length(v)<=width
$$;

CREATE FUNCTION freightctl_pesit_inbound_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE f files%ROWTYPE; original jsonb; accepted jsonb; b jsonb; held boolean; length integer; transfer bigint; articles bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'PeSIT inbound file is immutable' USING ERRCODE='23514'; END IF;
 b:=NEW.evidence->'binding';
 SELECT * INTO f FROM files WHERE (tenant_id,partner_id,file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id);
 SELECT payload INTO original FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,f.accepted_event_id,NEW.actor_id,NEW.file_id,'FileAccepted');
 SELECT payload INTO accepted FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.file_id,'PeSITInboundAccepted');
 held:=f.policy<>'integrity-only-v1';
 IF NOT freightctl_as4_inbound_authority(NEW.tenant_id,NEW.partner_id,NEW.actor_id,b->>'authority_revision')
 THEN RAISE EXCEPTION 'PeSIT inbound requires current scoped write authority' USING ERRCODE='42501'; END IF;
 length:=CASE WHEN jsonb_typeof(b->'article_length')='number' THEN (b->>'article_length')::integer END;
 transfer:=CASE WHEN jsonb_typeof(b->'transfer_id')='number' THEN (b->>'transfer_id')::bigint END;
 articles:=CASE WHEN jsonb_typeof(b->'articles')='number' THEN (b->>'articles')::bigint END;
 IF f.file_id IS NULL OR accepted IS DISTINCT FROM NEW.evidence OR original IS NULL OR original->'pesit_receive' IS DISTINCT FROM b
  OR original->>'storage_id' IS DISTINCT FROM b->>'storage_id' OR original->>'request_key' IS DISTINCT FROM NEW.request_key
  OR NOT EXISTS(SELECT 1 FROM idempotency i WHERE (i.tenant_id,i.partner_id,i.actor_id,i.file_id,i.request_key,i.request_hash)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id,NEW.request_key,original->>'request_hash'))
  OR NEW.evidence-ARRAY['binding','file','held']<>'{}'::jsonb
  OR NEW.evidence->'file' IS DISTINCT FROM jsonb_build_object('id',f.file_id,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id)
  OR NEW.evidence->'held' IS DISTINCT FROM to_jsonb(held)
  OR f.size_bytes<1
  OR b->>'profile' IS DISTINCT FROM 'freightctl-pesit-receive-tls-v1'
  OR (b-ARRAY['profile','server_id','requester_id','file_name','file_type','transfer_id','created','data_code',
    'article_format','article_length','articles','payload_sha256','virtual_path','storage_id','authority_revision'])<>'{}'::jsonb
  OR NOT (freightctl_pesit_text(b->>'server_id',24) AND freightctl_pesit_text(b->>'requester_id',24))
  OR b->>'server_id'=b->>'requester_id'
  OR coalesce(b->>'file_name','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,75}$'
  OR jsonb_typeof(b->'file_type') IS DISTINCT FROM 'number' OR (b->>'file_type')::numeric NOT BETWEEN 0 AND 65535
  OR transfer IS NULL OR transfer NOT BETWEEN 1 AND 16777215
  OR coalesce(b->>'created','x') !~ '^([0-9]{12})?$'
  OR b->'data_code' IS DISTINCT FROM '2'::jsonb
  OR b->>'article_format' NOT IN ('fixed','variable')
  OR length IS NULL OR length NOT BETWEEN 1 AND 65535
  OR articles IS NULL OR articles<1 OR articles>f.size_bytes
  OR b->>'payload_sha256' IS DISTINCT FROM f.sha256
  OR NEW.request_key IS DISTINCT FROM 'pesit-in-'||encode(sha256(convert_to(b->>'requester_id','UTF8')||decode('00','hex')||
       convert_to(b->>'server_id','UTF8')||decode('00','hex')||convert_to(b->>'file_name','UTF8')||decode('00','hex')||
       convert_to(b->>'transfer_id','UTF8')||decode('00','hex')||convert_to(b->>'created','UTF8')),'hex')
  OR (held AND NOT EXISTS(SELECT 1 FROM file_checks c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND c.state='held'
      AND c.binding->'target'->>'path'=b->>'virtual_path' AND c.binding->>'storage_id'=b->>'storage_id'))
  OR (NOT held AND NOT EXISTS(SELECT 1 FROM namespace_entries n WHERE (n.tenant_id,n.partner_id,n.owner_actor_id,n.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND n.path=b->>'virtual_path' AND NOT n.deleted))
 THEN RAISE EXCEPTION 'PeSIT inbound file must match exact custody, publication decision and journal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER pesit_inbound_guard BEFORE INSERT OR UPDATE OR DELETE ON pesit_inbound_files
 FOR EACH ROW EXECUTE FUNCTION freightctl_pesit_inbound_guard();

CREATE FUNCTION freightctl_pesit_inbound_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pesit_inbound_files m JOIN files f USING(tenant_id,partner_id,file_id)
  WHERE (m.tenant_id,m.partner_id,m.actor_id,m.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id)
  AND ((NEW.kind='FileAccepted' AND f.accepted_event_id=NEW.event_id)
    OR (NEW.kind='PeSITInboundAccepted' AND m.event_id=NEW.event_id)))
 THEN RAISE EXCEPTION 'PeSIT inbound acceptance requires file and record in the same transaction' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER pesit_inbound_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='PeSITInboundAccepted' OR (NEW.kind='FileAccepted' AND NEW.payload ? 'pesit_receive'))
 EXECUTE FUNCTION freightctl_pesit_inbound_complete();
REVOKE ALL ON FUNCTION freightctl_pesit_text(text,integer),freightctl_pesit_inbound_guard(),freightctl_pesit_inbound_complete() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_pesit_text(text,integer) TO freightctl_runtime;
