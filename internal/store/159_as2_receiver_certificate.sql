-- AS2 receiver certificate expiry (J06 beyond FTPS and WebDAV).
--
-- ELI5: when freightctl posts a file to a partner's AS2 endpoint over
-- HTTPS, the partner's server shows a certificate with an expiry date. A
-- synchronous AS2 delivery now writes that date down with its signed
-- receipt, exactly as FTPS and WebDAV deliveries do, so Attention and the
-- shipped alerts can warn before deliveries start failing on an expired
-- certificate. The receipt may carry one more field,
-- receiver_certificate_not_after (a UTC time to the second); every other
-- rule of the MDN observation (migration 082) is unchanged.

CREATE OR REPLACE FUNCTION freightctl_as2_mdn_observation(a jsonb,o jsonb,positive boolean) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(o->>'code'='as2_signed_mdn_observed'
  AND o->'prepared_id'=a->'message'->'prepared_id' AND o->'envelope_sha256'=a->'message'->'envelope_sha256'
  AND jsonb_typeof(o->'mdn')='object'
  AND o-ARRAY['code','prepared_id','envelope_sha256','mdn','callback_request_sha256','receiver_certificate_not_after']='{}'::jsonb
  AND (NOT (o ? 'receiver_certificate_not_after') OR (jsonb_typeof(o->'receiver_certificate_not_after')='string'
   AND o->>'receiver_certificate_not_after'~'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'))
  AND (NOT (o ? 'callback_request_sha256') OR (jsonb_typeof(o->'callback_request_sha256')='string' AND o->>'callback_request_sha256'~'^[0-9a-f]{64}$'))
  AND (o->'mdn')-ARRAY['profile','disposition','original_message_id_sha256','content_mic_sha256','content_mic_status','error_code','signer_certificate_sha256','signed_report_sha256','signature_sha256','receiver_durability','business_acceptance']='{}'::jsonb
  AND o->'mdn'->>'profile'=CASE a->>'profile'
    WHEN 'freightctl-as2-https-async-mdn-canonical-crlf-v1' THEN 'as2-signed-disposition-canonical-crlf-v1'
    ELSE 'as2-signed-disposition-sha256-v1' END
  AND o->'mdn'->>'original_message_id_sha256'=encode(sha256(convert_to(a->'message'->>'message_id','UTF8')),'hex')
  AND (o->'mdn'->'signer_certificate_sha256'=a->'receipt_signer_certificate_sha256'
   OR o->'mdn'->'signer_certificate_sha256'=a->'receipt_signer_rollover'->'successor_certificate_sha256')
  AND o->'mdn'->>'signed_report_sha256'~'^[0-9a-f]{64}$' AND o->'mdn'->>'signature_sha256'~'^[0-9a-f]{64}$'
  AND o->'mdn'->>'receiver_durability'='unknown' AND o->'mdn'->>'business_acceptance'='unknown'
  AND CASE WHEN positive THEN
   o->'mdn'->>'disposition'='processed' AND o->'mdn'->>'content_mic_status'='matched'
   AND o->'mdn'->'content_mic_sha256'=a->'message'->'signed_entity_sha256' AND NOT ((o->'mdn') ? 'error_code')
  ELSE
   o->'mdn'->>'disposition' IN ('processed/warning','processed/error','failed')
   AND coalesce(o->'mdn'->>'error_code','') IN ('','authentication-failed','decompression-failed','decryption-failed','insufficient-message-security','integrity-check-failed','unexpected-processing-error')
   AND ((o->'mdn'->>'content_mic_status'='absent' AND NOT ((o->'mdn') ? 'content_mic_sha256'))
     OR (o->'mdn'->>'content_mic_status'='matched' AND o->'mdn'->'content_mic_sha256'=a->'message'->'signed_entity_sha256'))
  END,false)
$$;
