-- Migration 124 -> 125: notifications by mail.
--
-- A subscription now rings exactly one channel: the HTTPS endpoint of
-- migration 118, or one mail recipient through a relay (a fixed address,
-- the TLS name and CA it must present, STARTTLS or implicit TLS, optional
-- AUTH PLAIN with the password by reference). Like a doorbell that can
-- also be wired to a letterbox: the note is the same, only the wire
-- differs. Secrets stay references with SHA-256 pins.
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
     OR (endpoint->>'user'<>'' AND endpoint->>'password_reference' LIKE '/%' AND endpoint->>'password_sha256' ~ '^[0-9a-f]{64}$')))));
