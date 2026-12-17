-- Migration 137 -> 138: OFTP2 send through a clearing centre.
--
-- A reviewed receiver contract may name routed_destination_code: the
-- session partner routes the virtual file to that final station (SFIDDEST),
-- whose signed EERP comes back through the partner and proves delivery.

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
 -- Routed through a clearing centre (migration 138): the final station's
 -- code, neither this station nor the session partner.
 OR (c ? 'routed_destination_code' AND (NOT freightctl_oftp2_code(c->>'routed_destination_code',25)
   OR c->>'routed_destination_code' IN (a->>'station_code',a->>'partner_code')))
 OR c-ARRAY['signed_by_certificate_sha256','encrypted_to_certificate_sha256','authenticated_by_certificate_sha256','record_format','record_length','routed_destination_code'] IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','response','signed-eerp','duplicates','virtual-file-identity','payload',c->>'payload')
 -- The accepted octets as sent, or ZLIB-compressed in a CMS envelope that
 -- the receiver promises to decompress to exactly them.
 OR c->>'payload' NOT IN ('unstructured-exact-octets','cms-zlib-decompressed-exact-octets') THEN RETURN false;END IF;
 IF (regexp_replace(dest->>'address','^.*:',''))::integer NOT BETWEEN 1 AND 65535 OR regexp_replace(dest->>'address','^.*:','') ~ '^0' THEN RETURN false;END IF;
 PERFORM to_date(a->>'date','YYYYMMDD');
 IF to_char(to_date(a->>'date','YYYYMMDD'),'YYYYMMDD') IS DISTINCT FROM a->>'date' THEN RETURN false;END IF;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression OR invalid_datetime_format OR datetime_field_overflow THEN RETURN false;
END $$;
