-- Migration 129 -> 130: OFTP2 send of encrypted virtual files.
--
-- RFC 5024 6.3: an encrypted virtual file is a CMS EnvelopedData to the
-- partner's certificate, the outermost layer after signing and compression
-- (6.1). Its content key is random, so the envelope differs every time it
-- is built. freightctl therefore seals it once per delivery, before any
-- connection, as its own custody object: every attempt, restart and
-- reconciliation sends exactly those octets, and the signed EERP must hash
-- exactly them. Like locking the parcel in a box once and keeping the box,
-- instead of repacking it for every courier.

CREATE TABLE oftp2_prepared_files (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL, delivery_id uuid NOT NULL,
 object_id uuid NOT NULL, storage_id uuid NOT NULL,
 size_bytes bigint NOT NULL CHECK(size_bytes>0), sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 source_file_id uuid NOT NULL, source_sha256 text NOT NULL CHECK(source_sha256 ~ '^[0-9a-f]{64}$'),
 definition_hash text NOT NULL CHECK(definition_hash ~ '^[0-9a-f]{64}$'),
 recipient_certificate_sha256 text NOT NULL CHECK(recipient_certificate_sha256 ~ '^[0-9a-f]{64}$'),
 prepared_fence bigint NOT NULL CHECK(prepared_fence>0), prepared_owner uuid NOT NULL, prepared_event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,delivery_id), UNIQUE(tenant_id,partner_id,object_id),
 FOREIGN KEY(tenant_id,partner_id,delivery_id) REFERENCES delivery_intents(tenant_id,partner_id,delivery_id),
 FOREIGN KEY(tenant_id,partner_id,source_file_id) REFERENCES files(tenant_id,partner_id,file_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,prepared_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
ALTER TABLE oftp2_prepared_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE oftp2_prepared_files FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON oftp2_prepared_files USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
 AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
-- The retention reader sees every actor's prepared files when it asks
-- which custody objects hold a file's content (migration 087).
CREATE POLICY oftp2_prepared_identity ON oftp2_prepared_files AS RESTRICTIVE FOR SELECT USING(
 actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
 OR EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=
   (oftp2_prepared_files.tenant_id,oftp2_prepared_files.partner_id,nullif(current_setting('freightctl.actor_id',true),'')::uuid)
   AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions) AND c.revoked_at IS NULL
   AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))
 OR current_user='freightctl_retention_reader');
REVOKE ALL ON oftp2_prepared_files FROM PUBLIC;
GRANT SELECT,INSERT ON oftp2_prepared_files TO freightctl_runtime;
GRANT SELECT ON oftp2_prepared_files TO freightctl_retention_reader;

CREATE FUNCTION freightctl_oftp2_prepared_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p jsonb; d delivery_intents;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'OFTP2 prepared file is immutable' USING ERRCODE='23514'; END IF;
 SELECT payload INTO p FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.prepared_event_id,NEW.actor_id,NEW.delivery_id,'OFTP2FilePrepared');
 SELECT * INTO d FROM delivery_intents WHERE (tenant_id,partner_id,delivery_id,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.delivery_id,NEW.actor_id);
 IF p IS NULL OR p IS DISTINCT FROM jsonb_build_object('delivery_id',NEW.delivery_id::text,'object_id',NEW.object_id::text,
    'storage_id',NEW.storage_id::text,'size_bytes',NEW.size_bytes,'sha256',NEW.sha256,'source_file_id',NEW.source_file_id::text,
    'source_sha256',NEW.source_sha256,'definition_hash',NEW.definition_hash,'recipient_certificate_sha256',NEW.recipient_certificate_sha256,
    'prepared_fence',NEW.prepared_fence,'prepared_owner',NEW.prepared_owner::text)
  -- Prepared under the live lease, before anything is published, for
  -- exactly this delivery's accepted file and encryption contract.
  OR d.delivery_id IS NULL OR d.state<>'staging' OR d.lease_owner IS DISTINCT FROM NEW.prepared_owner OR d.fence<>NEW.prepared_fence
  OR d.lease_until<=clock_timestamp() OR d.file_id<>NEW.source_file_id OR d.definition_hash<>NEW.definition_hash
  OR d.definition->'source'->>'sha256' IS DISTINCT FROM NEW.source_sha256 OR d.definition->>'storage_id' IS DISTINCT FROM NEW.storage_id::text
  OR d.definition->'oftp2'->'receiver_contract'->>'encrypted_to_certificate_sha256' IS DISTINCT FROM NEW.recipient_certificate_sha256
  -- The envelope adds a signature and certificate, the recipient block and
  -- at most 16 octets of padding: never more than 256 KiB.
  OR NEW.size_bytes>(d.definition->'source'->>'size_bytes')::bigint+262144
 THEN RAISE EXCEPTION 'OFTP2 prepared file must match its exact event, delivery and lease' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER oftp2_prepared_guard BEFORE INSERT OR UPDATE OR DELETE ON oftp2_prepared_files FOR EACH ROW EXECUTE FUNCTION freightctl_oftp2_prepared_guard();
CREATE TRIGGER deleted_reference BEFORE INSERT ON oftp2_prepared_files FOR EACH ROW EXECUTE FUNCTION freightctl_refuse_deleted_reference('source_file_id');

-- An encrypted OFTP2 send publishes only its sealed envelope, and succeeds
-- only with a receipt naming exactly that envelope.
CREATE FUNCTION freightctl_oftp2_encrypted_delivery_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.definition->'oftp2'->'receiver_contract' ? 'encrypted_to_certificate_sha256' AND NEW.state IN ('publishing','succeeded')
  AND NOT EXISTS(SELECT 1 FROM oftp2_prepared_files o WHERE (o.tenant_id,o.partner_id,o.actor_id,o.delivery_id,o.definition_hash,o.source_file_id,o.source_sha256)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id,NEW.definition_hash,NEW.file_id,NEW.definition->'source'->>'sha256')
   AND (NEW.state<>'succeeded' OR (NEW.observation->>'encrypted_sha256'=o.sha256 AND NEW.observation->>'encrypted_size_bytes'=o.size_bytes::text)))
 THEN RAISE EXCEPTION 'encrypted OFTP2 publication requires its exact sealed envelope' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE CONSTRAINT TRIGGER oftp2_encrypted_delivery_guard AFTER INSERT OR UPDATE ON delivery_intents DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW EXECUTE FUNCTION freightctl_oftp2_encrypted_delivery_guard();
REVOKE ALL ON FUNCTION freightctl_oftp2_prepared_guard(),freightctl_oftp2_encrypted_delivery_guard() FROM PUBLIC;

-- Retention counts the sealed envelope as a copy of the file's content.
CREATE OR REPLACE FUNCTION freightctl_file_objects(t uuid,p uuid,f uuid) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
DECLARE out jsonb;
BEGIN
 IF t IS DISTINCT FROM nullif(current_setting('freightctl.tenant_id',true),'')::uuid OR p IS DISTINCT FROM nullif(current_setting('freightctl.partner_id',true),'')::uuid THEN
  RAISE EXCEPTION 'retention scope mismatch' USING ERRCODE='42501';
 END IF;
 SELECT coalesce(jsonb_agg(jsonb_build_object('class',x.class,'object_id',x.id,'size_bytes',x.size,'sha256',x.digest) ORDER BY x.class,x.id),'[]'::jsonb) INTO out FROM (
  SELECT 'file' class,v.file_id::text id,v.size_bytes size,v.sha256 digest FROM public.files v WHERE (v.tenant_id,v.partner_id,v.file_id)=(t,p,f)
  UNION ALL SELECT 'checkpoint',c.object_id::text,c.size_bytes,c.sha256 FROM public.upload_chunks c JOIN public.upload_sessions s ON (s.tenant_id,s.partner_id,s.upload_id)=(c.tenant_id,c.partner_id,c.upload_id)
   WHERE (s.tenant_id,s.partner_id,s.file_id)=(t,p,f)
  UNION ALL SELECT 'ciphertext',d.object_id::text,d.size_bytes,d.sha256 FROM public.delivery_ciphertexts d WHERE (d.tenant_id,d.partner_id,d.source_file_id)=(t,p,f)
  UNION ALL SELECT 'ciphertext',m.prepared_id::text,m.size_bytes,m.sha256 FROM public.as2_prepared_messages m WHERE (m.tenant_id,m.partner_id,m.file_id)=(t,p,f)
  UNION ALL SELECT 'ciphertext',o.object_id::text,o.size_bytes,o.sha256 FROM public.oftp2_prepared_files o WHERE (o.tenant_id,o.partner_id,o.source_file_id)=(t,p,f)
 ) x;
 RETURN out;
END $$;

CREATE OR REPLACE FUNCTION freightctl_oftp2_delivery_definition(d jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb; dest jsonb; c jsonb; signing boolean; sealing boolean;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '13'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','destination','directory','filename','namespace_root','oftp2','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'oftp2';dest:=a->'destination';c:=a->'receiver_contract';signing:=coalesce(c ? 'signed_by_certificate_sha256',false);sealing:=coalesce(c ? 'encrypted_to_certificate_sha256',false);
 IF NOT freightctl_as1_keys(a-ARRAY['file_signing_certificate_reference','file_signing_key_reference','file_encryption_certificate_reference'],ARRAY['cipher_suite','dataset','date','description','destination','eerp_certificate_reference','eerp_certificate_sha256','partner_code','receiver_contract','station_code','station_password_reference','time'])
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
 OR c-ARRAY['signed_by_certificate_sha256','encrypted_to_certificate_sha256'] IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','response','signed-eerp','duplicates','virtual-file-identity','payload',c->>'payload')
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
  AND CASE WHEN a->'cipher_suite' IN ('3'::jsonb,'4'::jsonb) THEN o->>'file_hash' IS NOT DISTINCT FROM CASE WHEN locked THEN o->>'encrypted_sha256' WHEN packed THEN o->>'compressed_sha256' WHEN sealed THEN o->>'signed_sha256' ELSE d->'source'->>'sha256' END
   ELSE coalesce(o->>'file_hash','') ~ '^[0-9a-f]{128}$' END
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'held_before_resend') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled'='true'::jsonb OR o->'held_before_resend'='false'::jsonb)
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
