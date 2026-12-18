-- OFTP2 and PeSIT receiver certificate expiry (J06 beyond FTPS, WebDAV,
-- AS2, AS4 and JetStream).
--
-- ELI5: OFTP2 and PeSIT deliveries both open a TLS 1.3 session to the
-- partner, and the partner's server shows a certificate with an expiry
-- date. A successful delivery now writes that date down with its receipt
-- (the signed EERP for OFTP2, the confirmed transfer end for PeSIT), as the
-- other TLS protocols do, so Attention and the shipped alerts can warn
-- before deliveries start failing on an expired certificate. Each receipt
-- may carry one more field, receiver_certificate_not_after (a UTC time to
-- the second); every other rule of migrations 134 and 141 is unchanged.

CREATE OR REPLACE FUNCTION freightctl_oftp2_receipt(d jsonb,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb:=d->'oftp2';packed boolean:=d->'oftp2'->'receiver_contract'->>'payload' IS NOT DISTINCT FROM 'cms-zlib-decompressed-exact-octets';sealed boolean:=coalesce(d->'oftp2'->'receiver_contract' ? 'signed_by_certificate_sha256',false);locked boolean:=coalesce(d->'oftp2'->'receiver_contract' ? 'encrypted_to_certificate_sha256',false);
BEGIN
 RETURN CASE WHEN locked THEN freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['business_acceptance','cipher_suite','code','dataset','date','eerp_certificate_sha256','eerp_sha256','encrypted_sha256','encrypted_size_bytes','file_hash','held_before_resend','partner_code','protocol','reconciled','server_name','sha256','size_bytes','station_code','time'])
   AND coalesce(o->>'encrypted_sha256','') ~ '^[0-9a-f]{64}$' AND jsonb_typeof(o->'encrypted_size_bytes')='number' AND (o->>'encrypted_size_bytes')::numeric>=1
  WHEN packed THEN freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['business_acceptance','cipher_suite','code','compressed_sha256','compressed_size_bytes','dataset','date','eerp_certificate_sha256','eerp_sha256','file_hash','held_before_resend','partner_code','protocol','reconciled','server_name','sha256','size_bytes','station_code','time'])
   AND coalesce(o->>'compressed_sha256','') ~ '^[0-9a-f]{64}$' AND jsonb_typeof(o->'compressed_size_bytes')='number' AND (o->>'compressed_size_bytes')::numeric>=1
  WHEN sealed THEN freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['business_acceptance','cipher_suite','code','dataset','date','eerp_certificate_sha256','eerp_sha256','file_hash','held_before_resend','partner_code','protocol','reconciled','server_name','sha256','signed_sha256','signed_size_bytes','size_bytes','station_code','time'])
   AND coalesce(o->>'signed_sha256','') ~ '^[0-9a-f]{64}$' AND jsonb_typeof(o->'signed_size_bytes')='number' AND (o->>'signed_size_bytes')::numeric>(o->>'size_bytes')::numeric
  ELSE freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['business_acceptance','cipher_suite','code','dataset','date','eerp_certificate_sha256','eerp_sha256','file_hash','held_before_resend','partner_code','protocol','reconciled','server_name','sha256','size_bytes','station_code','time']) END
  -- When the partner's TLS certificate, as the sending session saw it,
  -- expires (migration 162).
  AND (NOT o ? 'receiver_certificate_not_after' OR (jsonb_typeof(o->'receiver_certificate_not_after') IS NOT DISTINCT FROM 'string'
   AND o->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'))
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

CREATE OR REPLACE FUNCTION freightctl_pesit_receipt(d jsonb,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb:=d->'pesit';
BEGIN
 RETURN freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['business_acceptance','code','created','file_name','protocol','reconciled','records','requester_id','resent','resumed_at_checkpoint','server_id','server_name','sha256','size_bytes','sync_points','transfer_id'])
  -- When the partner's TLS certificate, as the sending session saw it,
  -- expires (migration 162).
  AND (NOT o ? 'receiver_certificate_not_after' OR (jsonb_typeof(o->'receiver_certificate_not_after') IS NOT DISTINCT FROM 'string'
   AND o->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'))
  AND o->>'code' IS NOT DISTINCT FROM 'pesit_trans_end_confirmed' AND o->>'protocol' IS NOT DISTINCT FROM 'pesit'
  AND o->>'server_name' IS NOT DISTINCT FROM a->'destination'->>'server_name'
  AND o->>'requester_id' IS NOT DISTINCT FROM a->>'requester_id' AND o->>'server_id' IS NOT DISTINCT FROM a->>'server_id'
  AND o->>'file_name' IS NOT DISTINCT FROM a->>'file_name' AND o->'transfer_id' IS NOT DISTINCT FROM a->'transfer_id' AND o->>'created' IS NOT DISTINCT FROM a->>'created'
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'records') IS NOT DISTINCT FROM 'number' AND (o->>'records')::numeric>=1 AND (o->>'records')::numeric<=(d->'source'->>'size_bytes')::numeric
  AND jsonb_typeof(o->'sync_points') IS NOT DISTINCT FROM 'number' AND (o->>'sync_points')::numeric>=0
  AND jsonb_typeof(o->'resumed_at_checkpoint') IS NOT DISTINCT FROM 'number' AND (o->>'resumed_at_checkpoint')::numeric>=0
  AND (o->>'resumed_at_checkpoint')::numeric<=(o->>'sync_points')::numeric
  AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'resent') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled'='true'::jsonb OR o->'resent'='false'::jsonb)
  AND (o->'resent'='true'::jsonb OR o->'resumed_at_checkpoint'='0'::jsonb)
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
