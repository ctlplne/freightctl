-- Migration 136 -> 137: OFTP2 files routed through a clearing centre.
--
-- A partner may route files from other originating stations (a clearing
-- centre or VAN): SFIDORIG then differs from the session partner's code.
-- The record says so (routed) and keeps both codes; the EERP goes back to
-- the originator through the partner, as before. Which originators a
-- partner may route is the listener's configuration, checked in Go.

CREATE OR REPLACE FUNCTION freightctl_oftp_inbound_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE compressed boolean; signedfile boolean; encryptedfile boolean; layered boolean; signs boolean; encrypts boolean; compresses boolean; services integer; enveloped boolean; f files%ROWTYPE; original jsonb; accepted jsonb; b jsonb; held boolean; suite integer; signed boolean;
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
 compressed:=coalesce(b->>'profile','')='freightctl-oftp2-receive-tls-cms-zlib-v1';
 signedfile:=coalesce(b->>'profile','')='freightctl-oftp2-receive-tls-cms-signed-v1';
 encryptedfile:=coalesce(b->>'profile','')='freightctl-oftp2-receive-tls-cms-enveloped-v1';
 layered:=coalesce(b->>'profile','')='freightctl-oftp2-receive-tls-cms-layered-v1';
 enveloped:=compressed OR signedfile OR encryptedfile OR layered;
 signs:=coalesce(b->>'file_security','') IN ('cms-signed','cms-signed-encrypted');
 encrypts:=coalesce(b->>'file_security','') IN ('cms-encrypted','cms-signed-encrypted');
 compresses:=coalesce(b->>'file_compression','')='cms-zlib';
 services:=signs::integer+encrypts::integer+compresses::integer;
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
  OR coalesce(b->>'profile','') NOT IN ('freightctl-oftp2-receive-tls-v1','freightctl-oftp2-receive-tls-cms-zlib-v1','freightctl-oftp2-receive-tls-cms-signed-v1','freightctl-oftp2-receive-tls-cms-enveloped-v1','freightctl-oftp2-receive-tls-cms-layered-v1')
  OR (b-ARRAY['profile','station_code','partner_code','originator','destination','dataset','date','time','user_data',
    'format','description','cipher_suite','signed_eerp','payload_sha256','file_hash','eerp_certificate_sha256',
    'virtual_path','storage_id','authority_revision','file_compression','transmitted_size_bytes','transmitted_sha256',
    'file_security','file_signer_certificate_sha256','file_decryption_certificate_sha256','record_length','routed'])<>'{}'::jsonb
  -- F and V files name their announced longest record; U and T files name
  -- none. Enveloped F and V files keep their records inside the envelope.
  OR (b->>'format' IN ('F','V')) IS DISTINCT FROM (b ? 'record_length')
  OR (b ? 'record_length' AND NOT (jsonb_typeof(b->'record_length')='number' AND (b->>'record_length')::numeric BETWEEN 1 AND 65535))
  -- The compressed profile names its file service and the envelope as it
  -- travelled; the first profile names neither.
  OR (enveloped AND NOT (jsonb_typeof(b->'transmitted_size_bytes')='number'
       AND (b->>'transmitted_size_bytes')::numeric>=1 AND coalesce(b->>'transmitted_sha256','') ~ '^[0-9a-f]{64}$'))
  OR (NOT enveloped AND (b ? 'transmitted_size_bytes' OR b ? 'transmitted_sha256'))
  -- Each profile names exactly its file services; the layered profile two
  -- or three of them (RFC 5024 6.1: signed, compressed, encrypted). A
  -- signed layer names the partner certificate pinned when the signature
  -- verified; an encrypted layer this station's certificate it was
  -- decrypted with.
  OR (b ? 'file_compression' AND NOT compresses)
  OR (b ? 'file_security' AND NOT (signs OR encrypts))
  OR (NOT enveloped AND (compresses OR signs OR encrypts))
  OR (compressed AND NOT (compresses AND services=1))
  OR (signedfile AND NOT (b->>'file_security'='cms-signed' AND services=1))
  OR (encryptedfile AND NOT (b->>'file_security'='cms-encrypted' AND services=1))
  OR (layered AND services<2)
  OR (signs AND coalesce(b->>'file_signer_certificate_sha256','') !~ '^[0-9a-f]{64}$')
  OR (NOT signs AND b ? 'file_signer_certificate_sha256')
  OR (encrypts AND coalesce(b->>'file_decryption_certificate_sha256','') !~ '^[0-9a-f]{64}$')
  OR (NOT encrypts AND b ? 'file_decryption_certificate_sha256')
  OR NOT (freightctl_oftp_string(b->>'station_code',25) AND freightctl_oftp_string(b->>'partner_code',25)
   AND freightctl_oftp_string(b->>'originator',25) AND freightctl_oftp_string(b->>'destination',25)
   AND freightctl_oftp_string(b->>'dataset',26))
  OR b->>'station_code'=b->>'partner_code'
  -- First profile: the partner sends its own files straight to this station.
  -- A file the session partner routed from another originating station
  -- (clearing centre, migration 137) says so; any other file is the
  -- partner's own.
  OR (b ? 'routed' AND b->'routed' IS DISTINCT FROM 'true'::jsonb)
  OR (b->>'originator' IS DISTINCT FROM b->>'partner_code') IS DISTINCT FROM (b ? 'routed')
  OR b->>'originator'=b->>'station_code' OR b->>'destination' IS DISTINCT FROM b->>'station_code'
  OR coalesce(b->>'date','') !~ '^[0-9]{4}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])$'
  OR coalesce(b->>'time','') !~ '^([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9][0-9]{4}$'
  OR NOT (b->>'user_data'='' OR freightctl_oftp_string(b->>'user_data',8))
  OR coalesce(b->>'format','') NOT IN ('U','T','F','V')
  OR jsonb_typeof(b->'description') IS DISTINCT FROM 'string' OR octet_length(b->>'description')>999
  OR b->>'description' ~ '[[:cntrl:]]'
  OR suite IS NULL OR suite NOT BETWEEN 0 AND 99 OR signed IS NULL
  OR b->>'payload_sha256' IS DISTINCT FROM f.sha256
  OR (signed AND NOT ((suite IN (3,4) AND coalesce(b->>'file_hash','') ~ '^[0-9a-f]{64}$'
                        AND (b->>'file_hash'=CASE WHEN enveloped THEN b->>'transmitted_sha256' ELSE f.sha256 END
                             -- A plain V file's EERP hashes its record data alone
                             -- (custody keeps each record behind its length).
                             OR (b->>'format'='V' AND NOT enveloped)))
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
