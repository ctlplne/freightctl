-- AS3 partner certificate expiry (J06: the last FTPS-based delivery).
--
-- ELI5: AS3 stores a signed message on the partner's FTPS server and reads
-- the partner's signed receipt back in the same session. The partner's
-- server shows a certificate with an expiry date; a successful AS3
-- delivery now writes that date down beside the receipt, as an FTPS
-- delivery does, so Attention and the shipped alerts can warn before
-- deliveries start failing on an expired certificate. The receipt may
-- carry one more field, receiver_certificate_not_after (a UTC time to the
-- second); every other rule of migration 095 is unchanged.

CREATE OR REPLACE FUNCTION freightctl_as3_receipt(d jsonb,delivery uuid,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE m jsonb:=o->'mdn'; a jsonb:=d->'as3'; id text:='<'||delivery::text||'@freightctl.as3>';
BEGIN
 RETURN freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['code','protocol','message_id','size_bytes','sha256','signed_entity_sha256','receipt_path','mdn','mdn_capture_sha256'])
  -- When the partner's FTPS certificate, as the sending session saw it,
  -- expires (migration 164).
  AND (NOT o ? 'receiver_certificate_not_after' OR (jsonb_typeof(o->'receiver_certificate_not_after') IS NOT DISTINCT FROM 'string'
   AND o->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'))
  AND o->>'code' IS NOT DISTINCT FROM 'as3_signed_mdn_observed' AND o->>'protocol' IS NOT DISTINCT FROM 'as3-ftps'
  AND o->>'message_id' IS NOT DISTINCT FROM id AND o->>'receipt_path' IS NOT DISTINCT FROM freightctl_as3_receipt_path(a,id)
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND o->>'signed_entity_sha256' IS NOT DISTINCT FROM a->>'signed_entity_sha256'
  AND coalesce(o->>'mdn_capture_sha256','') ~ '^[0-9a-f]{64}$'
  AND freightctl_as1_keys(m,ARRAY['profile','disposition','original_message_id_sha256','content_mic_sha256','content_mic_status','signer_certificate_sha256','signed_report_sha256','signature_sha256','receiver_durability','business_acceptance'])
  AND m->>'profile' IS NOT DISTINCT FROM 'as2-signed-disposition-sha256-v1' AND m->>'disposition' IS NOT DISTINCT FROM 'processed'
  AND m->>'original_message_id_sha256' IS NOT DISTINCT FROM encode(sha256(convert_to(id,'UTF8')),'hex')
  AND m->>'content_mic_sha256' IS NOT DISTINCT FROM a->>'signed_entity_sha256' AND m->>'content_mic_status' IS NOT DISTINCT FROM 'matched'
  AND m->>'signer_certificate_sha256' IS NOT DISTINCT FROM a->>'receipt_signer_certificate_sha256'
  AND coalesce(m->>'signed_report_sha256','') ~ '^[0-9a-f]{64}$' AND coalesce(m->>'signature_sha256','') ~ '^[0-9a-f]{64}$'
  AND m->>'receiver_durability' IS NOT DISTINCT FROM 'unknown' AND m->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
