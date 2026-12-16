-- Migration 123 -> 124: OFTP2 end-to-end responses follow intake checks.
--
-- An EERP tells the partner its file reached its destination. A file held
-- for intake checks has not, so nothing is owed while it is held; once its
-- check is released the EERP is owed, and once it is rejected a NERP
-- (reason 34, file processing failed) is owed instead. Like a parcel held
-- at customs: the sender hears "delivered" only after it is cleared, and
-- "refused" if it is turned back, never both and never early.
CREATE OR REPLACE FUNCTION freightctl_oftp_response_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE m oftp_inbound_files%ROWTYPE; b jsonb; e jsonb; delivered jsonb; held boolean; checked text; owed text;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'OFTP response is immutable' USING ERRCODE='23514'; END IF;
 SELECT * INTO m FROM oftp_inbound_files WHERE (tenant_id,partner_id,request_key,actor_id)=
  (NEW.tenant_id,NEW.partner_id,NEW.request_key,NEW.actor_id);
 b:=m.evidence->'binding'; e:=NEW.evidence;
 held:=m.evidence->'held'='true'::jsonb;
 SELECT c.state INTO checked FROM file_checks c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.file_id)=(m.tenant_id,m.partner_id,m.actor_id,m.file_id);
 owed:=CASE WHEN held AND checked='rejected' THEN 'NERP' ELSE 'EERP' END;
 SELECT payload INTO delivered FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,m.file_id,'OFTPResponseDelivered');
 IF m.request_key IS NULL OR NOT freightctl_as4_inbound_authority(NEW.tenant_id,NEW.partner_id,NEW.actor_id,e->>'authority_revision')
 THEN RAISE EXCEPTION 'OFTP response requires the file and current scoped write authority' USING ERRCODE='42501'; END IF;
 IF delivered IS DISTINCT FROM e
  OR e-ARRAY['command','response_sha256','signed','eerp_certificate_sha256','session_partner_code','authority_revision']<>'{}'::jsonb
  -- A held file owes nothing until its check is released (an EERP: it
  -- reached its destination) or rejected (a NERP: it never will).
  OR (held AND coalesce(checked,'') NOT IN ('released','rejected'))
  OR e->>'command' IS DISTINCT FROM owed
  OR coalesce(e->>'response_sha256','') !~ '^[0-9a-f]{64}$'
  OR e->'signed' IS DISTINCT FROM b->'signed_eerp'
  OR e->>'eerp_certificate_sha256' IS DISTINCT FROM b->>'eerp_certificate_sha256'
  OR e->>'session_partner_code' IS DISTINCT FROM b->>'partner_code'
 THEN RAISE EXCEPTION 'OFTP response must be the end-to-end response owed for the accepted file' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
