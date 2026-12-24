-- Storage near its limit in Attention (R002).
--
-- ELI5: a partner whose storage is full has its files refused, and until
-- now nobody heard of it before that happened. Attention now lists who has
-- used 80 percent of what it may store. How much that is stands beside the
-- files and not in this database, so nothing is kept here; but an attention
-- digest may name this section like any other, so the list of section names
-- it may choose from grows by one.

CREATE OR REPLACE FUNCTION freightctl_attention_digest_sections(s text[]) RETURNS boolean LANGUAGE sql IMMUTABLE
 SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT s IS NULL OR (cardinality(s) BETWEEN 1 AND 12 AND array_position(s,NULL) IS NULL
  AND s <@ ARRAY['credential_expiry','report_schedule_overdue','report_windows_missed','delivery_attention','held_files',
   'collection_missing','arrival_missing','partner_certificate_expiry','guest_registration_requests','accounts_stopping',
   'stop_notices_failed','storage_near_limit']::text[]
  AND cardinality(s)=(SELECT count(DISTINCT x) FROM unnest(s) x))
$$;
