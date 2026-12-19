-- Cancel a delivery while it stages (GOAL §16 cancellation).
--
-- Staging means a worker holds the delivery's lease and is writing to a
-- stage name, or uploading parts or blocks, that the receiver does not yet
-- treat as delivered: every protocol records its publication intent (the
-- move to publishing) before the rename, commit, finalize, send or POST
-- that delivers. So a staging delivery can still be cancelled honestly.
-- The cancellation clears the lease and keeps the fence and attempt count.
-- The worker's next lease check or renewal is refused, so it stops before
-- its publication intent; cancelled is final, and the guard below refuses
-- every later change, so a worker that missed the news can neither publish
-- nor queue a retry.
--
-- Publishing stays uncancellable: the receiver may already hold the file
-- and only an observation can say. An AS2 contracted replay is excluded;
-- its receiver contract decides how an unconfirmed send ends. What the
-- worker left at the receiver (a partial stage file, an unfinished
-- multipart upload, uncommitted blocks) stays there, named by the
-- delivery and fence, for the receiver's own cleanup.
--
-- The rest of the guard is migration 079's, unchanged.
CREATE OR REPLACE FUNCTION freightctl_delivery_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE k text; p jsonb; valid boolean:=false; replay boolean:=false; cutoff timestamptz;
BEGIN
 SELECT kind,payload INTO k,p FROM events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id) AND actor_id=NEW.actor_id AND resource_id=NEW.delivery_id;
 IF k IS DISTINCT FROM 'DeliveryTransitioned' OR p->>'file_id' IS DISTINCT FROM NEW.file_id::text OR
  p->'definition' IS DISTINCT FROM NEW.definition OR p->>'definition_hash' IS DISTINCT FROM NEW.definition_hash OR
  p->>'state' IS DISTINCT FROM NEW.state OR p->>'revision' IS DISTINCT FROM NEW.revision::text OR
  p->>'fence' IS DISTINCT FROM NEW.fence::text OR p->>'attempts' IS DISTINCT FROM NEW.attempts::text OR
  p->>'lease_owner' IS DISTINCT FROM coalesce(NEW.lease_owner::text,'') OR
  (p->>'lease_until')::timestamptz IS DISTINCT FROM NEW.lease_until OR
  (p->>'next_at')::timestamptz IS DISTINCT FROM NEW.next_at OR p->'observation' IS DISTINCT FROM NEW.observation THEN
  RAISE EXCEPTION 'delivery requires its exact event' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  valid:=NEW.state='draft' AND NEW.revision=1 AND NEW.fence=0 AND NEW.attempts=0;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.delivery_id,NEW.actor_id,NEW.file_id,NEW.definition,NEW.definition_hash) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.delivery_id,OLD.actor_id,OLD.file_id,OLD.definition,OLD.definition_hash) OR NEW.revision<>OLD.revision+1 THEN
   RAISE EXCEPTION 'delivery definition is immutable' USING ERRCODE='23514';
  END IF;
  IF OLD.definition->'as2' ? 'receiver_contract' THEN
   replay:=freightctl_as2_replay_authorized(OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.delivery_id,OLD.revision);
   cutoff:=(OLD.definition->'as2'->'receiver_contract'->>'replay_until')::timestamptz;
  END IF;
  IF NEW.state='staging' AND (OLD.state IN ('queued','retry') OR (OLD.state='staging' AND OLD.lease_until<=clock_timestamp())) THEN
   valid:=(NOT replay OR cutoff>clock_timestamp()) AND NEW.fence=OLD.fence+1 AND NEW.attempts=OLD.attempts+1 AND OLD.attempts<8 AND OLD.next_at<=clock_timestamp() AND NEW.lease_until>clock_timestamp() AND NEW.lease_until<=clock_timestamp()+interval '31 seconds';
  ELSIF OLD.state IN ('staging','publishing') AND NEW.state IN ('staging','publishing') THEN
   valid:=(NOT replay OR OLD.state='publishing' OR NEW.state<>'publishing' OR cutoff>clock_timestamp())
    AND OLD.lease_until>clock_timestamp() AND NEW.lease_owner=OLD.lease_owner AND NEW.lease_until>=OLD.lease_until AND NEW.lease_until<=clock_timestamp()+interval '31 seconds' AND NEW.fence=OLD.fence AND NEW.attempts=OLD.attempts AND (NEW.state=OLD.state OR (OLD.state='staging' AND NEW.state='publishing'));
  ELSE
   valid:=NEW.fence=OLD.fence AND NEW.attempts=OLD.attempts AND (
    (OLD.state='draft' AND NEW.state='queued') OR
    (OLD.state='ambiguous' AND NEW.state='retry' AND NOT replay AND cutoff>clock_timestamp()
      AND OLD.attempts<8 AND NEW.next_at<=clock_timestamp() AND OLD.lease_owner IS NULL AND OLD.lease_until IS NULL
      AND OLD.observation->>'code' IN ('as2_http_reply_unconfirmed','as2_signed_mdn_unconfirmed',
        'as2_receipt_retention_unavailable','worker_lost_during_publication')
      AND NEW.observation='{"code":"as2_contracted_replay_queued"}'::jsonb) OR
    (replay AND OLD.state IN ('retry','staging') AND NEW.state='ambiguous'
      AND NEW.observation='{"code":"as2_contracted_replay_abandoned"}'::jsonb) OR
    (OLD.state IN ('draft','queued','retry','ambiguous') AND NEW.state='cancelled') OR
    (NOT replay AND OLD.state='staging' AND NEW.state='cancelled' AND NEW.lease_owner IS NULL AND NEW.lease_until IS NULL
      AND NEW.observation IN ('{"code":"cancelled_while_staging"}'::jsonb,'{"code":"workflow_cancelled_while_staging"}'::jsonb)) OR
    (OLD.state IN ('blocked','staging') AND NEW.state='cancelled' AND NEW.observation->>'code'='onboarding_handoff' AND (OLD.state='blocked' OR OLD.lease_until<=clock_timestamp())) OR
    (NOT replay AND OLD.state='staging' AND NEW.state IN ('retry','blocked') AND OLD.lease_until>clock_timestamp()) OR
    (OLD.state='publishing' AND NEW.state='succeeded' AND OLD.lease_until>clock_timestamp()) OR
    (OLD.state='publishing' AND NEW.state='ambiguous') OR
    (OLD.state='ambiguous' AND NEW.state='succeeded') OR
    (OLD.state='ambiguous' AND NEW.state='ambiguous' AND NEW.definition->>'schema_version'='4'
      AND freightctl_as2_callback_observation(NEW.definition->'as2',OLD.observation,NEW.observation,false)) OR
    (NOT replay AND OLD.state IN ('queued','retry','staging') AND NEW.state='blocked'));
  END IF;
 END IF;
 IF NOT coalesce(valid,false) THEN RAISE EXCEPTION 'invalid delivery state or fence' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
