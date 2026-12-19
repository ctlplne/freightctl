-- AS1 receiver certificate expiry (J06 for AS1 destinations).
--
-- ELI5: an AS1 delivery hands the message to the partner's mail server over
-- TLS, and the partner's signed receipt comes back later by mail. The mail
-- server's certificate has an expiry date like any other; once it passes,
-- handoffs fail. The date seen at the handoff is now kept with the waiting
-- delivery and written down with the receipt, as every other TLS delivery
-- does, so Attention and the shipped alerts warn before it happens. Each
-- receipt may carry one more field, receiver_certificate_not_after (a UTC
-- time to the second); every other rule of migration 094 is unchanged.

CREATE OR REPLACE FUNCTION freightctl_as1_receipt(d jsonb,delivery uuid,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE m jsonb:=o->'mdn'; id text:='<'||delivery::text||'@'||split_part(d->'as1'->>'from','@',2)||'>';
BEGIN
 RETURN freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['code','protocol','message_id','size_bytes','sha256','signed_entity_sha256','mdn','mdn_capture_sha256'])
  -- When the certificate the partner's mail server presented at the
  -- handoff expires (migration 175).
  AND (NOT o ? 'receiver_certificate_not_after' OR (jsonb_typeof(o->'receiver_certificate_not_after') IS NOT DISTINCT FROM 'string'
   AND o->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'))
  AND o->>'code' IS NOT DISTINCT FROM 'as1_signed_mdn_observed' AND o->>'protocol' IS NOT DISTINCT FROM 'as1-smtps'
  AND o->>'message_id' IS NOT DISTINCT FROM id
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND o->>'signed_entity_sha256' IS NOT DISTINCT FROM d->'as1'->>'signed_entity_sha256'
  AND coalesce(o->>'mdn_capture_sha256','') ~ '^[0-9a-f]{64}$'
  AND freightctl_as1_keys(m,ARRAY['profile','disposition','original_message_id_sha256','content_mic_sha256','content_mic_status','signer_certificate_sha256','signed_report_sha256','signature_sha256','receiver_durability','business_acceptance'])
  AND m->>'profile' IS NOT DISTINCT FROM 'as2-signed-disposition-sha256-v1' AND m->>'disposition' IS NOT DISTINCT FROM 'processed'
  AND m->>'original_message_id_sha256' IS NOT DISTINCT FROM encode(sha256(convert_to(id,'UTF8')),'hex')
  AND m->>'content_mic_sha256' IS NOT DISTINCT FROM d->'as1'->>'signed_entity_sha256' AND m->>'content_mic_status' IS NOT DISTINCT FROM 'matched'
  AND m->>'signer_certificate_sha256' IS NOT DISTINCT FROM d->'as1'->>'receipt_signer_certificate_sha256'
  AND coalesce(m->>'signed_report_sha256','') ~ '^[0-9a-f]{64}$' AND coalesce(m->>'signature_sha256','') ~ '^[0-9a-f]{64}$'
  AND m->>'receiver_durability' IS NOT DISTINCT FROM 'unknown' AND m->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
