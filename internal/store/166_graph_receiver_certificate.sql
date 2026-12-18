-- Microsoft Graph endpoint certificate expiry (J06 for OneDrive and
-- SharePoint destinations).
--
-- ELI5: a delivery to OneDrive or SharePoint talks HTTPS to the Graph API
-- host, whose certificate has an expiry date and is pinned by CA. A
-- successful upload now writes that date down with its receipt, as every
-- other TLS delivery does, so Attention and the shipped alerts can warn
-- before uploads start failing on an expired certificate. The receipt may
-- carry one more field, receiver_certificate_not_after (a UTC time to the
-- second); every other rule of migration 145 is unchanged. A receipt
-- reconciled by reading the item back records none.

CREATE OR REPLACE FUNCTION freightctl_graph_drive_receipt(d jsonb,delivery uuid,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE size bigint; chunks bigint;
BEGIN
 size:=(d->'source'->>'size_bytes')::bigint;
 chunks:=(size+10485759)/10485760;
 RETURN freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['business_acceptance','chunks','code','commit_acknowledged','drive_id','etag','item_id','item_path','protocol','quickxor','readback_matched','reconciled','sha256','size_bytes'])
  -- When the certificate the Graph API host presented to the upload
  -- expires (migration 166); never on a reconciled receipt.
  AND (NOT o ? 'receiver_certificate_not_after' OR (jsonb_typeof(o->'receiver_certificate_not_after') IS NOT DISTINCT FROM 'string'
   AND o->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
   AND o->'reconciled' IS NOT DISTINCT FROM 'false'::jsonb))
  AND o->>'code' IS NOT DISTINCT FROM 'msgraph_drive_integrity_observed' AND o->>'protocol' IS NOT DISTINCT FROM 'msgraph-drive'
  AND o->>'drive_id' IS NOT DISTINCT FROM d->'graph_drive'->'destination'->>'drive_id'
  AND o->>'item_path' IS NOT DISTINCT FROM (d->'graph_drive'->>'folder')||'/'||delivery::text||'-'||(d->>'filename')
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'item_id') IS NOT DISTINCT FROM 'string' AND o->>'item_id' ~ '^[!-~]+$' AND octet_length(o->>'item_id')<=256
  AND jsonb_typeof(o->'etag') IS NOT DISTINCT FROM 'string' AND o->>'etag' ~ '^[ -~]*$' AND octet_length(o->>'etag')<=256
  AND jsonb_typeof(o->'quickxor') IS NOT DISTINCT FROM 'string' AND o->>'quickxor' ~ '^[A-Za-z0-9+/]{27}=$'
  AND jsonb_typeof(o->'chunks') IS NOT DISTINCT FROM 'number' AND (o->>'chunks') ~ '^[0-9]{1,5}$' AND (o->>'chunks')::bigint=chunks
  AND o->'readback_matched' IS NOT DISTINCT FROM 'true'::jsonb
  AND jsonb_typeof(o->'commit_acknowledged') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled' IS DISTINCT FROM 'true'::jsonb OR o->'commit_acknowledged' IS NOT DISTINCT FROM 'false'::jsonb)
  AND (o->'reconciled' IS NOT DISTINCT FROM 'true'::jsonb OR o->'commit_acknowledged' IS NOT DISTINCT FROM 'true'::jsonb)
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION freightctl_graph_drive_receipt(jsonb,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_graph_drive_receipt(jsonb,uuid,jsonb) TO freightctl_runtime;
