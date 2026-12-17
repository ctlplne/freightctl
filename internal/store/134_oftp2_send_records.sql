-- Migration 133 -> 134: OFTP2 send of text and record files.
--
-- A reviewed receiver contract may name record_format T (text), or F or V
-- with record_length: the accepted file is then sent record by record
-- (F records stored back to back, V records each behind a 2-octet length,
-- RFC 5024 6.5), each ending with the end-of-record flag, and EFIDRCNT is
-- the exact record count. Text and record files travel without file
-- services. For variable records the signed EERP carries the hash of the
-- record data alone (what was transmitted, without the 2-octet lengths
-- custody keeps), on send and on receipt; the guards then check that hash
-- by shape, and freightctl checks its value in Go.

CREATE OR REPLACE FUNCTION freightctl_oftp2_delivery_definition(d jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb; dest jsonb; c jsonb; signing boolean; sealing boolean; proving boolean;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '13'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','destination','directory','filename','namespace_root','oftp2','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'oftp2';dest:=a->'destination';c:=a->'receiver_contract';signing:=coalesce(c ? 'signed_by_certificate_sha256',false);sealing:=coalesce(c ? 'encrypted_to_certificate_sha256',false);proving:=coalesce(c ? 'authenticated_by_certificate_sha256',false);
 IF NOT freightctl_as1_keys(a-ARRAY['file_signing_certificate_reference','file_signing_key_reference','file_encryption_certificate_reference','authentication_certificate_reference','authentication_key_reference'],ARRAY['cipher_suite','dataset','date','description','destination','eerp_certificate_reference','eerp_certificate_sha256','partner_code','receiver_contract','station_code','station_password_reference','time'])
 -- Signing: both references exactly when the contract names the signer
 -- certificate, distinct from every other reference and pin. A signed
 -- file may also be compressed (signed first, RFC 5024 6.1).
 OR signing IS DISTINCT FROM (a ? 'file_signing_certificate_reference') OR signing IS DISTINCT FROM (a ? 'file_signing_key_reference')
 OR (signing AND (NOT freightctl_as4_reference(a->>'file_signing_certificate_reference') OR NOT freightctl_as4_reference(a->>'file_signing_key_reference')
   OR a->>'file_signing_certificate_reference'=a->>'file_signing_key_reference'
   OR a->>'file_signing_certificate_reference' IN (a->>'station_password_reference',a->>'eerp_certificate_reference',dest->>'ca_reference')
   OR a->>'file_signing_key_reference' IN (a->>'station_password_reference',a->>'eerp_certificate_reference',dest->>'ca_reference')
   OR coalesce(c->>'signed_by_certificate_sha256','') !~ '^[0-9a-f]{64}$'
   OR c->>'signed_by_certificate_sha256' IN (a->>'eerp_certificate_sha256',dest->>'ca_sha256')))
 -- Encryption: the partner certificate's reference exactly when the
 -- contract names its pin, distinct from the other references and from the
 -- CA and signer pins (it may be the EERP certificate: one partner key may
 -- both sign EERPs and decrypt files); AES suites 04 and 06 only.
 OR sealing IS DISTINCT FROM (a ? 'file_encryption_certificate_reference')
 OR (sealing AND (NOT freightctl_as4_reference(a->>'file_encryption_certificate_reference')
   OR a->>'file_encryption_certificate_reference' IN (a->>'station_password_reference',dest->>'ca_reference')
   OR a->>'file_encryption_certificate_reference' IN (coalesce(a->>'file_signing_certificate_reference',''),coalesce(a->>'file_signing_key_reference',''))
   OR coalesce(c->>'encrypted_to_certificate_sha256','') !~ '^[0-9a-f]{64}$'
   OR c->>'encrypted_to_certificate_sha256' IN (dest->>'ca_sha256',coalesce(c->>'signed_by_certificate_sha256',''))
   OR a->'cipher_suite' NOT IN ('4'::jsonb,'6'::jsonb)))
 -- Secure authentication: this station's certificate and key references
 -- exactly when the contract names the certificate's pin, distinct from
 -- the password, CA, EERP and encryption references (the signing identity
 -- may be reused); the pin is not the partner's, the CA's or the
 -- encryption pin.
 OR proving IS DISTINCT FROM (a ? 'authentication_certificate_reference') OR proving IS DISTINCT FROM (a ? 'authentication_key_reference')
 OR (proving AND (NOT freightctl_as4_reference(a->>'authentication_certificate_reference') OR NOT freightctl_as4_reference(a->>'authentication_key_reference')
   OR a->>'authentication_certificate_reference'=a->>'authentication_key_reference'
   OR a->>'authentication_certificate_reference' IN (a->>'station_password_reference',a->>'eerp_certificate_reference',dest->>'ca_reference',coalesce(a->>'file_encryption_certificate_reference',''))
   OR a->>'authentication_key_reference' IN (a->>'station_password_reference',a->>'eerp_certificate_reference',dest->>'ca_reference',coalesce(a->>'file_encryption_certificate_reference',''))
   OR coalesce(c->>'authenticated_by_certificate_sha256','') !~ '^[0-9a-f]{64}$'
   OR c->>'authenticated_by_certificate_sha256' IN (a->>'eerp_certificate_sha256',dest->>'ca_sha256',coalesce(c->>'encrypted_to_certificate_sha256',''))))
 OR NOT freightctl_as1_keys(dest,ARRAY['address','ca_reference','ca_sha256','server_name'])
 -- A numeric socket only: no name resolution decides where bytes go.
 OR coalesce(dest->>'address','') !~ '^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]{2,45}\]):[0-9]{1,5}$'
 OR octet_length(coalesce(dest->>'server_name',''))>253
 OR (coalesce(dest->>'server_name','') !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$' AND coalesce(dest->>'server_name','') !~ '^[0-9a-f:.]{2,45}$')
 OR NOT freightctl_as4_reference(dest->>'ca_reference') OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$'
 OR NOT freightctl_as4_reference(a->>'station_password_reference') OR NOT freightctl_as4_reference(a->>'eerp_certificate_reference')
 OR a->>'station_password_reference' IN (a->>'eerp_certificate_reference',dest->>'ca_reference') OR a->>'eerp_certificate_reference'=dest->>'ca_reference'
 OR coalesce(a->>'eerp_certificate_sha256','') !~ '^[0-9a-f]{64}$' OR a->>'eerp_certificate_sha256'=dest->>'ca_sha256'
 OR NOT freightctl_oftp2_code(a->>'station_code',25) OR NOT freightctl_oftp2_code(a->>'partner_code',25) OR a->>'station_code'=a->>'partner_code'
 OR NOT freightctl_oftp2_code(a->>'dataset',26)
 OR jsonb_typeof(a->'description') IS DISTINCT FROM 'string' OR a->>'description' !~ '^[ -~]{0,64}$'
 OR jsonb_typeof(a->'cipher_suite') IS DISTINCT FROM 'number' OR a->'cipher_suite' NOT IN ('3'::jsonb,'4'::jsonb,'5'::jsonb,'6'::jsonb)
 -- The virtual file's fixed identity: CCYYMMDD and HHMMSScccc.
 OR coalesce(a->>'date','') !~ '^[0-9]{8}$' OR coalesce(a->>'time','') !~ '^([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9][0-9]{4}$'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 -- Text and record files (migration 134): T, or F/V with the record
 -- length, never with file services.
 OR (c ? 'record_format' AND (c->>'record_format' NOT IN ('T','F','V') OR c->>'payload' IS DISTINCT FROM 'unstructured-exact-octets'
   OR c ? 'signed_by_certificate_sha256' OR c ? 'encrypted_to_certificate_sha256'))
 OR coalesce(c->>'record_format' IN ('F','V'),false) IS DISTINCT FROM (c ? 'record_length')
 OR (c ? 'record_length' AND NOT (jsonb_typeof(c->'record_length')='number' AND (c->>'record_length')::numeric BETWEEN 1 AND 65535))
 OR c-ARRAY['signed_by_certificate_sha256','encrypted_to_certificate_sha256','authenticated_by_certificate_sha256','record_format','record_length'] IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','response','signed-eerp','duplicates','virtual-file-identity','payload',c->>'payload')
 -- The accepted octets as sent, or ZLIB-compressed in a CMS envelope that
 -- the receiver promises to decompress to exactly them.
 OR c->>'payload' NOT IN ('unstructured-exact-octets','cms-zlib-decompressed-exact-octets') THEN RETURN false;END IF;
 IF (regexp_replace(dest->>'address','^.*:',''))::integer NOT BETWEEN 1 AND 65535 OR regexp_replace(dest->>'address','^.*:','') ~ '^0' THEN RETURN false;END IF;
 PERFORM to_date(a->>'date','YYYYMMDD');
 IF to_char(to_date(a->>'date','YYYYMMDD'),'YYYYMMDD') IS DISTINCT FROM a->>'date' THEN RETURN false;END IF;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression OR invalid_datetime_format OR datetime_field_overflow THEN RETURN false;
END $$;

CREATE OR REPLACE FUNCTION freightctl_oftp2_receipt(d jsonb,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb:=d->'oftp2';packed boolean:=d->'oftp2'->'receiver_contract'->>'payload' IS NOT DISTINCT FROM 'cms-zlib-decompressed-exact-octets';sealed boolean:=coalesce(d->'oftp2'->'receiver_contract' ? 'signed_by_certificate_sha256',false);locked boolean:=coalesce(d->'oftp2'->'receiver_contract' ? 'encrypted_to_certificate_sha256',false);
BEGIN
 RETURN CASE WHEN locked THEN freightctl_as1_keys(o,ARRAY['business_acceptance','cipher_suite','code','dataset','date','eerp_certificate_sha256','eerp_sha256','encrypted_sha256','encrypted_size_bytes','file_hash','held_before_resend','partner_code','protocol','reconciled','server_name','sha256','size_bytes','station_code','time'])
   AND coalesce(o->>'encrypted_sha256','') ~ '^[0-9a-f]{64}$' AND jsonb_typeof(o->'encrypted_size_bytes')='number' AND (o->>'encrypted_size_bytes')::numeric>=1
  WHEN packed THEN freightctl_as1_keys(o,ARRAY['business_acceptance','cipher_suite','code','compressed_sha256','compressed_size_bytes','dataset','date','eerp_certificate_sha256','eerp_sha256','file_hash','held_before_resend','partner_code','protocol','reconciled','server_name','sha256','size_bytes','station_code','time'])
   AND coalesce(o->>'compressed_sha256','') ~ '^[0-9a-f]{64}$' AND jsonb_typeof(o->'compressed_size_bytes')='number' AND (o->>'compressed_size_bytes')::numeric>=1
  WHEN sealed THEN freightctl_as1_keys(o,ARRAY['business_acceptance','cipher_suite','code','dataset','date','eerp_certificate_sha256','eerp_sha256','file_hash','held_before_resend','partner_code','protocol','reconciled','server_name','sha256','signed_sha256','signed_size_bytes','size_bytes','station_code','time'])
   AND coalesce(o->>'signed_sha256','') ~ '^[0-9a-f]{64}$' AND jsonb_typeof(o->'signed_size_bytes')='number' AND (o->>'signed_size_bytes')::numeric>(o->>'size_bytes')::numeric
  ELSE freightctl_as1_keys(o,ARRAY['business_acceptance','cipher_suite','code','dataset','date','eerp_certificate_sha256','eerp_sha256','file_hash','held_before_resend','partner_code','protocol','reconciled','server_name','sha256','size_bytes','station_code','time']) END
  AND o->>'code' IS NOT DISTINCT FROM 'oftp2_eerp_verified' AND o->>'protocol' IS NOT DISTINCT FROM 'oftp2'
  AND o->>'server_name' IS NOT DISTINCT FROM a->'destination'->>'server_name'
  AND o->>'station_code' IS NOT DISTINCT FROM a->>'station_code' AND o->>'partner_code' IS NOT DISTINCT FROM a->>'partner_code'
  AND o->>'dataset' IS NOT DISTINCT FROM a->>'dataset' AND o->>'date' IS NOT DISTINCT FROM a->>'date' AND o->>'time' IS NOT DISTINCT FROM a->>'time'
  AND o->'cipher_suite' IS NOT DISTINCT FROM a->'cipher_suite'
  AND o->>'eerp_certificate_sha256' IS NOT DISTINCT FROM a->>'eerp_certificate_sha256'
  AND coalesce(o->>'eerp_sha256','') ~ '^[0-9a-f]{64}$'
  -- Variable records: the EERP hashes the record data alone, which is not
  -- the accepted file (that keeps each record's 2-octet length); the
  -- Go sender checks it against the records it measured (migration 134).
  AND CASE WHEN a->'receiver_contract'->>'record_format' IS NOT DISTINCT FROM 'V' THEN coalesce(o->>'file_hash','') ~ (CASE WHEN a->'cipher_suite' IN ('3'::jsonb,'4'::jsonb) THEN '^[0-9a-f]{64}$' ELSE '^[0-9a-f]{128}$' END)
   WHEN a->'cipher_suite' IN ('3'::jsonb,'4'::jsonb) THEN o->>'file_hash' IS NOT DISTINCT FROM CASE WHEN locked THEN o->>'encrypted_sha256' WHEN packed THEN o->>'compressed_sha256' WHEN sealed THEN o->>'signed_sha256' ELSE d->'source'->>'sha256' END
   ELSE coalesce(o->>'file_hash','') ~ '^[0-9a-f]{128}$' END
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'held_before_resend') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled'='true'::jsonb OR o->'held_before_resend'='false'::jsonb)
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;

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
    'file_security','file_signer_certificate_sha256','file_decryption_certificate_sha256','record_length'])<>'{}'::jsonb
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
  OR b->>'originator' IS DISTINCT FROM b->>'partner_code' OR b->>'destination' IS DISTINCT FROM b->>'station_code'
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
