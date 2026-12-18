-- AS4 receiver certificate expiry (J06 beyond FTPS, WebDAV and AS2).
--
-- ELI5: when freightctl pushes a message to a partner's AS4 endpoint over
-- HTTPS, the partner's server shows a certificate with an expiry date. A
-- delivery whose signed receipt comes back on that same reply now writes
-- the date down, as FTPS, WebDAV and synchronous AS2 deliveries do, so
-- Attention and the shipped alerts can warn before deliveries start
-- failing on an expired certificate. The receipt may carry one more field,
-- receiver_certificate_not_after (a UTC time to the second), only for a
-- pushed message; every other rule of the receipt (migration 114) is
-- unchanged.

CREATE OR REPLACE FUNCTION freightctl_as4_receipt(d jsonb,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE r jsonb:=o->'non_repudiation_references';gz boolean:=d->'as4'->'receiver_contract'->>'payload' IS NOT DISTINCT FROM 'gzip-decompressed-exact-bytes';
 pulled boolean:=d->'as4' ? 'pull';
 -- A pushed message's receipt may also say when the certificate the
 -- receiver's HTTPS endpoint presented expires; a pulled one reached no
 -- endpoint of the receiver, so it never may.
 seen text[]:=CASE WHEN NOT (d->'as4' ? 'pull') AND o ? 'receiver_certificate_not_after' THEN ARRAY['receiver_certificate_not_after'] ELSE ARRAY[]::text[] END;
 base text[]:=CASE WHEN d->'as4' ? 'pull' THEN ARRAY['business_acceptance','code','message_id','mpc','non_repudiation_references','protocol','receipt_message_id','receipt_sha256','receiver_certificate_sha256','reconciled','sha256','size_bytes'] ELSE ARRAY['business_acceptance','code','message_id','non_repudiation_references','path','protocol','receipt_message_id','receipt_sha256','receiver_certificate_sha256','reconciled','server_name','sha256','size_bytes'] END;
BEGIN
 RETURN CASE WHEN gz THEN freightctl_as1_keys(o,base||seen||ARRAY['compressed_sha256','compressed_size_bytes'])
   AND coalesce(o->>'compressed_sha256','') ~ '^[0-9a-f]{64}$' AND jsonb_typeof(o->'compressed_size_bytes') IS NOT DISTINCT FROM 'number' AND (o->>'compressed_size_bytes')::bigint>=20
   ELSE freightctl_as1_keys(o,base||seen) END
  AND (cardinality(seen)=0 OR (jsonb_typeof(o->'receiver_certificate_not_after') IS NOT DISTINCT FROM 'string'
   AND o->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'))
  AND o->>'code' IS NOT DISTINCT FROM 'as4_receipt_verified' AND o->>'protocol' IS NOT DISTINCT FROM 'as4'
  AND (pulled AND o->>'mpc' IS NOT DISTINCT FROM d->'as4'->'pull'->>'mpc'
   OR NOT pulled AND o->>'server_name' IS NOT DISTINCT FROM d->'as4'->'destination'->>'server_name'
   AND o->>'path' IS NOT DISTINCT FROM d->'as4'->'destination'->>'path')
  AND o->>'message_id' IS NOT DISTINCT FROM d->'as4'->'message'->>'message_id'
  AND jsonb_typeof(o->'receipt_message_id') IS NOT DISTINCT FROM 'string' AND octet_length(o->>'receipt_message_id') BETWEEN 1 AND 255
  AND o->>'receipt_message_id' !~ '[[:cntrl:]]' AND o->>'receipt_message_id'<>o->>'message_id'
  AND coalesce(o->>'receipt_sha256','') ~ '^[0-9a-f]{64}$'
  AND o->>'receiver_certificate_sha256' IS NOT DISTINCT FROM d->'as4'->'keys'->>'receiver_certificate_sha256'
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean'
  AND jsonb_typeof(r) IS NOT DISTINCT FROM 'array' AND jsonb_array_length(r)=3
  AND freightctl_as1_keys(r->0,ARRAY['digest','uri']) AND r->0->>'uri'='#freightctl-messaging' AND r->0->>'digest' ~ '^[A-Za-z0-9+/]{43}=$'
  AND freightctl_as1_keys(r->1,ARRAY['digest','uri']) AND r->1->>'uri'='#freightctl-body' AND r->1->>'digest' ~ '^[A-Za-z0-9+/]{43}=$'
  AND freightctl_as1_keys(r->2,ARRAY['digest','uri']) AND r->2->>'uri' IS NOT DISTINCT FROM 'cid:'||(d->'as4'->'message'->>'payload_content_id')
  -- The signed attachment is the accepted bytes, or under the gzip contract
  -- the one gzip member this receipt names.
  AND r->2->>'digest' IS NOT DISTINCT FROM encode(decode(CASE WHEN gz THEN o->>'compressed_sha256' ELSE d->'source'->>'sha256' END,'hex'),'base64')
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
