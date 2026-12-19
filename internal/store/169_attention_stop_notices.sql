-- Failed stop notices in Attention (R009 after F857).
--
-- ELI5: when the warning letter to an account comes back undelivered, the
-- person still does not know their account is about to stop. Attention
-- now lists those accounts, so a manager can tell them another way or fix
-- the address. An attention digest may name this section like any other,
-- so the list of section names it may choose from grows by one.

CREATE OR REPLACE FUNCTION freightctl_attention_digest_sections(s text[]) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT s IS NULL OR (cardinality(s) BETWEEN 1 AND 11 AND array_position(s,NULL) IS NULL
  AND s <@ ARRAY['credential_expiry','report_schedule_overdue','report_windows_missed','delivery_attention','held_files',
   'collection_missing','arrival_missing','partner_certificate_expiry','guest_registration_requests','accounts_stopping',
   'stop_notices_failed']::text[]
  AND cardinality(s)=(SELECT count(DISTINCT x) FROM unnest(s) x))
$$;
