-- JetStream receiver certificate expiry (J06 beyond FTPS, WebDAV, AS2 and
-- AS4).
--
-- ELI5: when freightctl publishes a file to a partner's NATS server, the
-- server shows a TLS certificate with an expiry date. A successful
-- JetStream delivery now writes that date down with its stream receipt, as
-- FTPS, WebDAV, AS2 and AS4 deliveries do, so Attention and the shipped
-- alerts can warn before deliveries start failing on an expired
-- certificate. The receipt may carry one more field,
-- receiver_certificate_not_after (a UTC time to the second); every other
-- rule of the receipt (migration 093) is unchanged.

CREATE OR REPLACE FUNCTION freightctl_jetstream_receipt(d jsonb,delivery uuid,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
 RETURN jsonb_typeof(o) IS NOT DISTINCT FROM 'object'
  AND ARRAY(SELECT jsonb_object_keys(o - 'receiver_certificate_not_after') ORDER BY 1) IS NOT DISTINCT FROM ARRAY['business_acceptance','code','consumer_processing','duplicate_acknowledged','message_id','protocol','publish_acknowledged','readback_matched','reconciled','sequence','sha256','size_bytes','stream','subject']::text[]
  -- When the server certificate the publishing connection saw expires.
  AND (NOT o ? 'receiver_certificate_not_after' OR (jsonb_typeof(o->'receiver_certificate_not_after') IS NOT DISTINCT FROM 'string'
   AND o->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'))
  AND o->>'code' IS NOT DISTINCT FROM 'jetstream_stream_receipt_observed' AND o->>'protocol' IS NOT DISTINCT FROM 'nats-jetstream'
  AND o->>'stream' IS NOT DISTINCT FROM d->'jetstream'->>'stream'
  AND o->>'subject' IS NOT DISTINCT FROM (d->'jetstream'->>'subject')||'.'||delivery::text
  AND o->>'message_id' IS NOT DISTINCT FROM delivery::text
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'sequence') IS NOT DISTINCT FROM 'number' AND (o->>'sequence') ~ '^[1-9][0-9]{0,18}$'
  AND o->'readback_matched' IS NOT DISTINCT FROM 'true'::jsonb
  AND jsonb_typeof(o->'publish_acknowledged') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'duplicate_acknowledged') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled' IS DISTINCT FROM 'true'::jsonb OR (o->'publish_acknowledged' IS NOT DISTINCT FROM 'false'::jsonb AND o->'duplicate_acknowledged' IS NOT DISTINCT FROM 'false'::jsonb))
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown' AND o->>'consumer_processing' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
