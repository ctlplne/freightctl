-- PeSIT messages (P-PESIT-SEND receipt semantics): a partner may send
-- freightctl's PeSIT server a message about a file, such as the end-to-end
-- acknowledgement stock Waarp Gateway sends after it has processed a file
-- freightctl delivered (file type 0, the delivery's transfer number and
-- file name). Each is recorded here with its event before the partner
-- hears ACK(MSG) 0. The text is untrusted partner data: kept as its
-- SHA-256 and at most 2,048 printable characters.
--
-- Like the counter's letter tray: each note is logged once, as it came.
CREATE TABLE pesit_messages (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key ~ '^pesit-msg-[0-9a-f]{64}$'),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=8192),
 event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
CREATE INDEX pesit_messages_transfer ON pesit_messages(tenant_id,partner_id,((evidence->>'transfer_id')),((evidence->>'file_name')));
ALTER TABLE pesit_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE pesit_messages FORCE ROW LEVEL SECURITY;
CREATE POLICY pesit_message_scope ON pesit_messages USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON pesit_messages FROM PUBLIC;
GRANT SELECT,INSERT ON pesit_messages TO freightctl_runtime;

CREATE FUNCTION freightctl_pesit_message_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb; m jsonb; transfer bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'PeSIT message is immutable' USING ERRCODE='23514'; END IF;
 m:=NEW.evidence;
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.actor_id,'PeSITMessageReceived');
 IF NOT freightctl_as4_inbound_authority(NEW.tenant_id,NEW.partner_id,NEW.actor_id,m->>'authority_revision')
 THEN RAISE EXCEPTION 'PeSIT message requires current scoped write authority' USING ERRCODE='42501'; END IF;
 transfer:=CASE WHEN jsonb_typeof(m->'transfer_id')='number' THEN (m->>'transfer_id')::bigint END;
 IF e IS DISTINCT FROM m
  OR (m-ARRAY['profile','requester_id','server_id','file_name','file_type','transfer_id','created','text_sha256','text_bytes','text','text_truncated','authority_revision'])<>'{}'::jsonb
  OR m->>'profile' IS DISTINCT FROM 'freightctl-pesit-message-tls-v1'
  OR NOT (freightctl_pesit_text(m->>'requester_id',24) AND freightctl_pesit_text(m->>'server_id',24)) OR m->>'requester_id'=m->>'server_id'
  OR jsonb_typeof(m->'file_name') IS DISTINCT FROM 'string' OR length(m->>'file_name')>76 OR m->>'file_name' ~ '[^ -~]'
  OR jsonb_typeof(m->'file_type') IS DISTINCT FROM 'number' OR (m->>'file_type')::numeric NOT BETWEEN 0 AND 65535
  OR transfer IS NULL OR transfer NOT BETWEEN 0 AND 16777215
  OR coalesce(m->>'created','x') !~ '^([0-9]{12})?$'
  OR coalesce(m->>'text_sha256','') !~ '^[0-9a-f]{64}$'
  OR jsonb_typeof(m->'text_bytes') IS DISTINCT FROM 'number' OR (m->>'text_bytes')::numeric NOT BETWEEN 0 AND 65536
  OR jsonb_typeof(m->'text') IS DISTINCT FROM 'string' OR length(m->>'text')>2048 OR m->>'text' ~ '[^ -~]'
  OR jsonb_typeof(m->'text_truncated') IS DISTINCT FROM 'boolean'
  OR NEW.request_key IS DISTINCT FROM 'pesit-msg-'||encode(sha256(convert_to(m->>'requester_id','UTF8')||decode('00','hex')||
       convert_to(m->>'server_id','UTF8')||decode('00','hex')||convert_to(m->>'file_name','UTF8')||decode('00','hex')||
       convert_to(m->>'transfer_id','UTF8')||decode('00','hex')||convert_to(m->>'created','UTF8')||decode('00','hex')||
       convert_to(m->>'text_sha256','UTF8')),'hex')
 THEN RAISE EXCEPTION 'PeSIT message must match its journal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER pesit_message_guard BEFORE INSERT OR UPDATE OR DELETE ON pesit_messages
 FOR EACH ROW EXECUTE FUNCTION freightctl_pesit_message_guard();
CREATE FUNCTION freightctl_pesit_message_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pesit_messages m WHERE (m.tenant_id,m.partner_id,m.actor_id,m.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.event_id))
 THEN RAISE EXCEPTION 'PeSIT message event requires its record in the same transaction' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER pesit_message_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='PeSITMessageReceived') EXECUTE FUNCTION freightctl_pesit_message_complete();
REVOKE ALL ON FUNCTION freightctl_pesit_message_guard(),freightctl_pesit_message_complete() FROM PUBLIC;
