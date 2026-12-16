-- Migration 121 -> 122: OFTP2 send of signed virtual files.
--
-- A reviewed receiver contract may now name signed_by_certificate_sha256:
-- freightctl signs each file with that certificate's key as a DER CMS
-- SignedData carrying the file (RFC 5024 6.2, SFIDSEC 02, SFIDENV 1) and
-- the receiver verifies the signature. The definition then holds the
-- certificate and key references (never the key). The signed EERP hashes
-- the envelope as it travelled (5.3.13), so a success receipt names the
-- signed envelope's size and SHA-256. Like a letter sealed with the
-- company stamp the partner already knows.

CREATE OR REPLACE FUNCTION freightctl_oftp2_delivery_definition(d jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb; dest jsonb; c jsonb; signing boolean;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '13'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['authority_revision','destination','directory','filename','namespace_root','oftp2','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'oftp2';dest:=a->'destination';c:=a->'receiver_contract';signing:=coalesce(c ? 'signed_by_certificate_sha256',false);
 IF NOT freightctl_as1_keys(a-ARRAY['file_signing_certificate_reference','file_signing_key_reference'],ARRAY['cipher_suite','dataset','date','description','destination','eerp_certificate_reference','eerp_certificate_sha256','partner_code','receiver_contract','station_code','station_password_reference','time'])
 -- Signing: both references exactly when the contract names the signer
 -- certificate, distinct from every other reference and pin; a signed
 -- file is sent uncompressed.
 OR signing IS DISTINCT FROM (a ? 'file_signing_certificate_reference') OR signing IS DISTINCT FROM (a ? 'file_signing_key_reference')
 OR (signing AND (NOT freightctl_as4_reference(a->>'file_signing_certificate_reference') OR NOT freightctl_as4_reference(a->>'file_signing_key_reference')
   OR a->>'file_signing_certificate_reference'=a->>'file_signing_key_reference'
   OR a->>'file_signing_certificate_reference' IN (a->>'station_password_reference',a->>'eerp_certificate_reference',dest->>'ca_reference')
   OR a->>'file_signing_key_reference' IN (a->>'station_password_reference',a->>'eerp_certificate_reference',dest->>'ca_reference')
   OR coalesce(c->>'signed_by_certificate_sha256','') !~ '^[0-9a-f]{64}$'
   OR c->>'signed_by_certificate_sha256' IN (a->>'eerp_certificate_sha256',dest->>'ca_sha256')
   OR c->>'payload' IS DISTINCT FROM 'unstructured-exact-octets'))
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
 OR c-'signed_by_certificate_sha256' IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','response','signed-eerp','duplicates','virtual-file-identity','payload',c->>'payload')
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
DECLARE a jsonb:=d->'oftp2';packed boolean:=d->'oftp2'->'receiver_contract'->>'payload' IS NOT DISTINCT FROM 'cms-zlib-decompressed-exact-octets';sealed boolean:=coalesce(d->'oftp2'->'receiver_contract' ? 'signed_by_certificate_sha256',false);
BEGIN
 RETURN CASE WHEN packed THEN freightctl_as1_keys(o,ARRAY['business_acceptance','cipher_suite','code','compressed_sha256','compressed_size_bytes','dataset','date','eerp_certificate_sha256','eerp_sha256','file_hash','held_before_resend','partner_code','protocol','reconciled','server_name','sha256','size_bytes','station_code','time'])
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
  AND CASE WHEN a->'cipher_suite' IN ('3'::jsonb,'4'::jsonb) THEN o->>'file_hash' IS NOT DISTINCT FROM CASE WHEN packed THEN o->>'compressed_sha256' WHEN sealed THEN o->>'signed_sha256' ELSE d->'source'->>'sha256' END
   ELSE coalesce(o->>'file_hash','') ~ '^[0-9a-f]{128}$' END
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'held_before_resend') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled'='true'::jsonb OR o->'held_before_resend'='false'::jsonb)
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
