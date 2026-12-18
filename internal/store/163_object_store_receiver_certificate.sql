-- Object store endpoint certificate expiry (J06 for S3, Azure Blob and
-- Cloud Storage destinations).
--
-- ELI5: a delivery to a self-hosted or private object store talks HTTPS to
-- an endpoint whose certificate has an expiry date and is pinned by CA. A
-- successful upload now writes that date down with its receipt, as every
-- other TLS delivery does, so Attention and the shipped alerts can warn
-- before uploads start failing on an expired certificate. Each receipt may
-- carry one more field, receiver_certificate_not_after (a UTC time to the
-- second); every other rule of migrations 097, 098 and 099 is unchanged.

CREATE OR REPLACE FUNCTION freightctl_s3_receipt(d jsonb,delivery uuid,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE size bigint; parts bigint;
BEGIN
 size:=(d->'source'->>'size_bytes')::bigint;
 parts:=CASE WHEN size=0 THEN 1 ELSE (size+8388607)/8388608 END;
 RETURN freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['bucket','business_acceptance','code','complete_acknowledged','etag','key','parts','parts_reused','protocol','readback_matched','reconciled','sha256','size_bytes','version_id'])
  -- When the certificate the endpoint presented to the upload expires
  -- (migration 163).
  AND (NOT o ? 'receiver_certificate_not_after' OR (jsonb_typeof(o->'receiver_certificate_not_after') IS NOT DISTINCT FROM 'string'
   AND o->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'))
  AND o->>'code' IS NOT DISTINCT FROM 's3_object_integrity_observed' AND o->>'protocol' IS NOT DISTINCT FROM 's3'
  AND o->>'bucket' IS NOT DISTINCT FROM d->'s3'->'destination'->>'bucket'
  AND o->>'key' IS NOT DISTINCT FROM (d->'s3'->>'prefix')||'/'||delivery::text||'-'||(d->>'filename')
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  -- PostgreSQL caps regex repetition at 255, so lengths are checked apart.
  AND jsonb_typeof(o->'etag') IS NOT DISTINCT FROM 'string' AND o->>'etag' ~ '^"[!#-~]+"$' AND octet_length(o->>'etag')<=1024
  AND jsonb_typeof(o->'version_id') IS NOT DISTINCT FROM 'string' AND o->>'version_id' ~ '^[!-~]*$' AND octet_length(o->>'version_id')<=1024
  AND jsonb_typeof(o->'parts') IS NOT DISTINCT FROM 'number' AND (o->>'parts') ~ '^[0-9]{1,5}$' AND (o->>'parts')::bigint=parts
  AND jsonb_typeof(o->'parts_reused') IS NOT DISTINCT FROM 'number' AND (o->>'parts_reused') ~ '^[0-9]{1,5}$' AND (o->>'parts_reused')::bigint<=parts
  AND o->'readback_matched' IS NOT DISTINCT FROM 'true'::jsonb
  AND jsonb_typeof(o->'complete_acknowledged') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled' IS DISTINCT FROM 'true'::jsonb OR (o->'complete_acknowledged' IS NOT DISTINCT FROM 'false'::jsonb AND o->'parts_reused' IS NOT DISTINCT FROM '0'::jsonb))
  AND (o->'reconciled' IS NOT DISTINCT FROM 'true'::jsonb OR o->'complete_acknowledged' IS NOT DISTINCT FROM 'true'::jsonb)
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;

CREATE OR REPLACE FUNCTION freightctl_azure_blob_receipt(d jsonb,delivery uuid,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE size bigint; blocks bigint;
BEGIN
 size:=(d->'source'->>'size_bytes')::bigint;
 blocks:=(size+8388607)/8388608;
 RETURN freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['account','blob','blocks','business_acceptance','code','commit_acknowledged','container','etag','protocol','readback_matched','reconciled','sha256','size_bytes','version_id'])
  -- When the certificate the endpoint presented to the upload expires
  -- (migration 163).
  AND (NOT o ? 'receiver_certificate_not_after' OR (jsonb_typeof(o->'receiver_certificate_not_after') IS NOT DISTINCT FROM 'string'
   AND o->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'))
  AND o->>'code' IS NOT DISTINCT FROM 'azure_blob_integrity_observed' AND o->>'protocol' IS NOT DISTINCT FROM 'azure-blob'
  AND o->>'account' IS NOT DISTINCT FROM d->'azure_blob'->'destination'->>'account'
  AND o->>'container' IS NOT DISTINCT FROM d->'azure_blob'->'destination'->>'container'
  AND o->>'blob' IS NOT DISTINCT FROM (d->'azure_blob'->>'prefix')||'/'||delivery::text||'-'||(d->>'filename')
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  -- PostgreSQL caps regex repetition at 255, so lengths are checked apart.
  AND jsonb_typeof(o->'etag') IS NOT DISTINCT FROM 'string' AND o->>'etag' ~ '^"[!#-~]+"$' AND octet_length(o->>'etag')<=1024
  AND jsonb_typeof(o->'version_id') IS NOT DISTINCT FROM 'string' AND o->>'version_id' ~ '^[!-~]*$' AND octet_length(o->>'version_id')<=1024
  AND jsonb_typeof(o->'blocks') IS NOT DISTINCT FROM 'number' AND (o->>'blocks') ~ '^[0-9]{1,5}$' AND (o->>'blocks')::bigint=blocks
  AND o->'readback_matched' IS NOT DISTINCT FROM 'true'::jsonb
  AND jsonb_typeof(o->'commit_acknowledged') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled' IS DISTINCT FROM 'true'::jsonb OR o->'commit_acknowledged' IS NOT DISTINCT FROM 'false'::jsonb)
  AND (o->'reconciled' IS NOT DISTINCT FROM 'true'::jsonb OR o->'commit_acknowledged' IS NOT DISTINCT FROM 'true'::jsonb)
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;

CREATE OR REPLACE FUNCTION freightctl_gcs_receipt(d jsonb,delivery uuid,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE size bigint; chunks bigint;
BEGIN
 size:=(d->'source'->>'size_bytes')::bigint;
 chunks:=greatest(1,(size+8388607)/8388608);
 RETURN freightctl_as1_keys(o - 'receiver_certificate_not_after',ARRAY['bucket','business_acceptance','chunks','code','finalize_acknowledged','generation','object','protocol','readback_matched','reconciled','sha256','size_bytes'])
  -- When the certificate the endpoint presented to the upload expires
  -- (migration 163).
  AND (NOT o ? 'receiver_certificate_not_after' OR (jsonb_typeof(o->'receiver_certificate_not_after') IS NOT DISTINCT FROM 'string'
   AND o->>'receiver_certificate_not_after' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'))
  AND o->>'code' IS NOT DISTINCT FROM 'gcs_object_integrity_observed' AND o->>'protocol' IS NOT DISTINCT FROM 'gcs'
  AND o->>'bucket' IS NOT DISTINCT FROM d->'gcs'->'destination'->>'bucket'
  AND o->>'object' IS NOT DISTINCT FROM (d->'gcs'->>'prefix')||'/'||delivery::text||'-'||(d->>'filename')
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'generation') IS NOT DISTINCT FROM 'string' AND o->>'generation' ~ '^[1-9][0-9]{0,19}$'
  AND jsonb_typeof(o->'chunks') IS NOT DISTINCT FROM 'number' AND (o->>'chunks') ~ '^[0-9]{1,5}$' AND (o->>'chunks')::bigint=chunks
  AND o->'readback_matched' IS NOT DISTINCT FROM 'true'::jsonb
  AND jsonb_typeof(o->'finalize_acknowledged') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled' IS DISTINCT FROM 'true'::jsonb OR o->'finalize_acknowledged' IS NOT DISTINCT FROM 'false'::jsonb)
  AND (o->'reconciled' IS NOT DISTINCT FROM 'true'::jsonb OR o->'finalize_acknowledged' IS NOT DISTINCT FROM 'true'::jsonb)
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
