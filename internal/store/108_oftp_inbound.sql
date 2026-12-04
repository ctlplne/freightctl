-- OFTP2 receive (P-OFTP2-RECEIVE). A trading partner's ODETTE FTP 2.0
-- station opens a TLS session, identifies itself with its SSID code and
-- password, and sends virtual files; freightctl keeps each one as an
-- ordinary accepted file and, when the partner hands over the turn,
-- answers with an end-to-end response (EERP), signed with freightctl's
-- pinned key when the partner asked for a signed one.
--
-- Like a goods-in dock: each delivery is logged once by its delivery note
-- (who sent it, to whom, the dataset name and the sender's date and time
-- stamp), written with the file in the same transaction, before the
-- driver gets the "received in good order" stamp (EFPA). The signed
-- delivery confirmation (EERP) goes back later, maybe in another session;
-- oftp_inbound_responses records that the partner acknowledged it (RTR),
-- so it is sent until it is acknowledged and never after.

CREATE TABLE oftp_inbound_files (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^oftp-in-[0-9a-f]{64}$'),
 file_id uuid NOT NULL,
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=8192),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,request_key),
 UNIQUE(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE INDEX oftp_inbound_files_actor ON oftp_inbound_files(tenant_id,partner_id,actor_id,request_key);
CREATE TABLE oftp_inbound_responses (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL,
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=4096),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,request_key) REFERENCES oftp_inbound_files(tenant_id,partner_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
ALTER TABLE oftp_inbound_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE oftp_inbound_files FORCE ROW LEVEL SECURITY;
ALTER TABLE oftp_inbound_responses ENABLE ROW LEVEL SECURITY;
ALTER TABLE oftp_inbound_responses FORCE ROW LEVEL SECURITY;
CREATE POLICY oftp_inbound_scope ON oftp_inbound_files USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY oftp_inbound_identity ON oftp_inbound_files AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
  (oftp_inbound_files.tenant_id,oftp_inbound_files.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
  AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())));
CREATE POLICY oftp_response_scope ON oftp_inbound_responses USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
CREATE POLICY oftp_response_identity ON oftp_inbound_responses AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
  (oftp_inbound_responses.tenant_id,oftp_inbound_responses.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
  AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())));
REVOKE ALL ON oftp_inbound_files, oftp_inbound_responses FROM PUBLIC;
GRANT SELECT,INSERT ON oftp_inbound_files, oftp_inbound_responses TO freightctl_runtime;

-- An OFTP identification code or dataset name: upper-case letters,
-- digits and / - . & ( ), no spaces (RFC 5024 section 5.2, String).
CREATE FUNCTION freightctl_oftp_string(v text, width integer) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(v,'') ~ '^[A-Z0-9/.&()-]+$' AND length(v)<=width
$$;

CREATE FUNCTION freightctl_oftp_inbound_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE f files%ROWTYPE; original jsonb; accepted jsonb; b jsonb; held boolean; suite integer; signed boolean;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'OFTP inbound file is immutable' USING ERRCODE='23514'; END IF;
 b:=NEW.evidence->'binding';
 SELECT * INTO f FROM files WHERE (tenant_id,partner_id,file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id);
 SELECT payload INTO original FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,f.accepted_event_id,NEW.actor_id,NEW.file_id,'FileAccepted');
 SELECT payload INTO accepted FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.file_id,'OFTPInboundAccepted');
 held:=f.policy<>'integrity-only-v1';
 -- The same authority check AS4 receive uses: current scoped write
 -- authority at the serialised authority read lock.
 IF NOT freightctl_as4_inbound_authority(NEW.tenant_id,NEW.partner_id,NEW.actor_id,b->>'authority_revision')
 THEN RAISE EXCEPTION 'OFTP inbound requires current scoped write authority' USING ERRCODE='42501'; END IF;
 suite:=CASE WHEN jsonb_typeof(b->'cipher_suite')='number' THEN (b->>'cipher_suite')::integer END;
 signed:=CASE WHEN jsonb_typeof(b->'signed_eerp')='boolean' THEN (b->>'signed_eerp')::boolean END;
 IF f.file_id IS NULL OR accepted IS DISTINCT FROM NEW.evidence OR original IS NULL OR original->'oftp_receive' IS DISTINCT FROM b
  OR original->>'storage_id' IS DISTINCT FROM b->>'storage_id' OR original->>'request_key' IS DISTINCT FROM NEW.request_key
  OR NOT EXISTS(SELECT 1 FROM idempotency i WHERE (i.tenant_id,i.partner_id,i.actor_id,i.file_id,i.request_key,i.request_hash)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id,NEW.request_key,original->>'request_hash'))
  OR NEW.evidence-ARRAY['binding','file','held']<>'{}'::jsonb
  OR NEW.evidence->'file' IS DISTINCT FROM jsonb_build_object('id',f.file_id,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id)
  OR NEW.evidence->'held' IS DISTINCT FROM to_jsonb(held)
  OR f.size_bytes<1
  OR b->>'profile' IS DISTINCT FROM 'freightctl-oftp2-receive-tls-v1'
  OR (b-ARRAY['profile','station_code','partner_code','originator','destination','dataset','date','time','user_data',
    'format','description','cipher_suite','signed_eerp','payload_sha256','file_hash','eerp_certificate_sha256',
    'virtual_path','storage_id','authority_revision'])<>'{}'::jsonb
  OR NOT (freightctl_oftp_string(b->>'station_code',25) AND freightctl_oftp_string(b->>'partner_code',25)
   AND freightctl_oftp_string(b->>'originator',25) AND freightctl_oftp_string(b->>'destination',25)
   AND freightctl_oftp_string(b->>'dataset',26))
  OR b->>'station_code'=b->>'partner_code'
  -- First profile: the partner sends its own files straight to this station.
  OR b->>'originator' IS DISTINCT FROM b->>'partner_code' OR b->>'destination' IS DISTINCT FROM b->>'station_code'
  OR coalesce(b->>'date','') !~ '^[0-9]{4}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])$'
  OR coalesce(b->>'time','') !~ '^([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9][0-9]{4}$'
  OR NOT (b->>'user_data'='' OR freightctl_oftp_string(b->>'user_data',8))
  OR b->>'format' NOT IN ('U','T')
  OR jsonb_typeof(b->'description') IS DISTINCT FROM 'string' OR octet_length(b->>'description')>999
  OR b->>'description' ~ '[[:cntrl:]]'
  OR suite IS NULL OR suite NOT BETWEEN 0 AND 99 OR signed IS NULL
  OR b->>'payload_sha256' IS DISTINCT FROM f.sha256
  OR (signed AND NOT ((suite IN (3,4) AND coalesce(b->>'file_hash','') ~ '^[0-9a-f]{64}$' AND b->>'file_hash'=f.sha256)
                   OR (suite IN (5,6) AND coalesce(b->>'file_hash','') ~ '^[0-9a-f]{128}$')))
  OR (signed AND coalesce(b->>'eerp_certificate_sha256','') !~ '^[0-9a-f]{64}$')
  OR (NOT signed AND (b->>'file_hash' IS DISTINCT FROM '' OR b->>'eerp_certificate_sha256' IS DISTINCT FROM ''))
  OR NEW.request_key IS DISTINCT FROM 'oftp-in-'||encode(sha256(convert_to(b->>'originator','UTF8')||decode('00','hex')||
       convert_to(b->>'destination','UTF8')||decode('00','hex')||convert_to(b->>'dataset','UTF8')||decode('00','hex')||
       convert_to(b->>'date','UTF8')||decode('00','hex')||convert_to(b->>'time','UTF8')),'hex')
  OR (held AND NOT EXISTS(SELECT 1 FROM file_checks c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND c.state='held'
      AND c.binding->'target'->>'path'=b->>'virtual_path' AND c.binding->>'storage_id'=b->>'storage_id'))
  OR (NOT held AND NOT EXISTS(SELECT 1 FROM namespace_entries n WHERE (n.tenant_id,n.partner_id,n.owner_actor_id,n.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND n.path=b->>'virtual_path' AND NOT n.deleted))
 THEN RAISE EXCEPTION 'OFTP inbound file must match exact custody, publication decision and journal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER oftp_inbound_guard BEFORE INSERT OR UPDATE OR DELETE ON oftp_inbound_files
 FOR EACH ROW EXECUTE FUNCTION freightctl_oftp_inbound_guard();

-- A delivered response names the end-to-end response the partner
-- acknowledged with RTR: an EERP, signed exactly when the partner asked
-- for a signed one, by the certificate pinned when the file was accepted.
CREATE FUNCTION freightctl_oftp_response_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE m oftp_inbound_files%ROWTYPE; b jsonb; e jsonb; delivered jsonb;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'OFTP response is immutable' USING ERRCODE='23514'; END IF;
 SELECT * INTO m FROM oftp_inbound_files WHERE (tenant_id,partner_id,request_key,actor_id)=
  (NEW.tenant_id,NEW.partner_id,NEW.request_key,NEW.actor_id);
 b:=m.evidence->'binding'; e:=NEW.evidence;
 SELECT payload INTO delivered FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,m.file_id,'OFTPResponseDelivered');
 IF m.request_key IS NULL OR NOT freightctl_as4_inbound_authority(NEW.tenant_id,NEW.partner_id,NEW.actor_id,e->>'authority_revision')
 THEN RAISE EXCEPTION 'OFTP response requires the file and current scoped write authority' USING ERRCODE='42501'; END IF;
 IF delivered IS DISTINCT FROM e
  OR e-ARRAY['command','response_sha256','signed','eerp_certificate_sha256','session_partner_code','authority_revision']<>'{}'::jsonb
  OR e->>'command' IS DISTINCT FROM 'EERP'
  OR coalesce(e->>'response_sha256','') !~ '^[0-9a-f]{64}$'
  OR e->'signed' IS DISTINCT FROM b->'signed_eerp'
  OR e->>'eerp_certificate_sha256' IS DISTINCT FROM b->>'eerp_certificate_sha256'
  OR e->>'session_partner_code' IS DISTINCT FROM b->>'partner_code'
 THEN RAISE EXCEPTION 'OFTP response must be the end-to-end response owed for the accepted file' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER oftp_response_guard BEFORE INSERT OR UPDATE OR DELETE ON oftp_inbound_responses
 FOR EACH ROW EXECUTE FUNCTION freightctl_oftp_response_guard();

CREATE FUNCTION freightctl_oftp_inbound_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.kind='OFTPResponseDelivered' THEN
  IF NOT EXISTS(SELECT 1 FROM oftp_inbound_responses r WHERE (r.tenant_id,r.partner_id,r.actor_id,r.event_id)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.event_id))
  THEN RAISE EXCEPTION 'OFTP response event requires its response row' USING ERRCODE='23514'; END IF;
  RETURN NULL;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM oftp_inbound_files m JOIN files f USING(tenant_id,partner_id,file_id)
  WHERE (m.tenant_id,m.partner_id,m.actor_id,m.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id)
  AND ((NEW.kind='FileAccepted' AND f.accepted_event_id=NEW.event_id)
    OR (NEW.kind='OFTPInboundAccepted' AND m.event_id=NEW.event_id)))
 THEN RAISE EXCEPTION 'OFTP inbound acceptance requires file and record in the same transaction' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER oftp_inbound_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind IN ('OFTPInboundAccepted','OFTPResponseDelivered') OR (NEW.kind='FileAccepted' AND NEW.payload ? 'oftp_receive'))
 EXECUTE FUNCTION freightctl_oftp_inbound_complete();
REVOKE ALL ON FUNCTION freightctl_oftp_string(text,integer),freightctl_oftp_inbound_guard(),freightctl_oftp_response_guard(),
 freightctl_oftp_inbound_complete() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_oftp_string(text,integer) TO freightctl_runtime;
