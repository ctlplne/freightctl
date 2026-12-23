-- A Windows server writes the path of a secret or a socket as C:\keys\mail
-- or \\host\share\mail. Two rules knew only paths that begin with a slash,
-- so there no mail server's password and no clamd socket could be stored.
-- The application checks a path exactly, on the system that opens it; this
-- only keeps a relative one out, whose meaning depends on where a program
-- was started.
CREATE FUNCTION freightctl_absolute_reference(reference text) RETURNS boolean LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT reference ~ '^(/|[A-Za-z]:\\|\\\\[^\\])'
$$;
REVOKE ALL ON FUNCTION freightctl_absolute_reference(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_absolute_reference(text) TO freightctl_runtime;

-- Migration 125's rule with that function.
ALTER TABLE notification_subscriptions DROP CONSTRAINT notification_subscriptions_endpoint_check;
ALTER TABLE notification_subscriptions ADD CONSTRAINT notification_subscriptions_endpoint_check CHECK(
 jsonb_typeof(endpoint)='object' AND octet_length(endpoint::text)<=4096 AND (
  (endpoint ?& ARRAY['address','ca_reference','ca_sha256','path','secret_reference','secret_sha256','server_name']
   AND endpoint - ARRAY['address','ca_reference','ca_sha256','path','secret_reference','secret_sha256','server_name']='{}'::jsonb
   AND endpoint->>'ca_sha256' ~ '^[0-9a-f]{64}$' AND endpoint->>'secret_sha256' ~ '^[0-9a-f]{64}$'
   AND octet_length(endpoint->>'path')<=512 AND endpoint->>'path' ~ '^/[!-~]*$')
  OR
  (endpoint ?& ARRAY['address','ca_reference','ca_sha256','from','password_reference','password_sha256','server_name','starttls','to','user']
   AND endpoint - ARRAY['address','ca_reference','ca_sha256','from','password_reference','password_sha256','server_name','starttls','to','user']='{}'::jsonb
   AND endpoint->>'ca_sha256' ~ '^[0-9a-f]{64}$' AND jsonb_typeof(endpoint->'starttls')='boolean'
   AND endpoint->>'to' ~ '^[^@<>[:space:][:cntrl:]]{1,64}@[a-z0-9.-]{1,253}$' AND endpoint->>'from' ~ '^[^@<>[:space:][:cntrl:]]{1,64}@[a-z0-9.-]{1,253}$'
   AND ((endpoint->>'user'='' AND endpoint->>'password_reference'='' AND endpoint->>'password_sha256'='')
     OR (endpoint->>'user'<>'' AND freightctl_absolute_reference(endpoint->>'password_reference') AND endpoint->>'password_sha256' ~ '^[0-9a-f]{64}$')))));

-- Migration 96's rule with that function.
CREATE OR REPLACE FUNCTION public.freightctl_scanner_definition_shape(d jsonb)
 RETURNS boolean
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
 SELECT CASE d->>'kind'
  WHEN 'clamd-instream-v1' THEN NOT d ? 'icap' AND coalesce(freightctl_absolute_reference(d->>'socket_reference'),false)
  WHEN 'icap-respmod-v1' THEN jsonb_typeof(d->'icap')='object'
   AND (SELECT count(*) FROM jsonb_object_keys(d->'icap'))=3
   AND d->>'socket_reference'=''
   AND d->'icap'->>'address' ~ '^(\[[0-9a-f:.]+\]|[0-9.]+):[0-9]{1,5}$'
   AND length(d->'icap'->>'server_name') BETWEEN 1 AND 253
   AND d->'icap'->>'server_name' ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
   AND length(d->'icap'->>'service') <= 512
   AND d->'icap'->>'service' ~ '^/[A-Za-z0-9._~!$&''()*+,;=:@%/?-]*$'
   AND d->>'expected_version' ~ '^[\x21\x23-\x5b\x5d-\x7e]{1,32}$'
  ELSE false
 END
$function$;
