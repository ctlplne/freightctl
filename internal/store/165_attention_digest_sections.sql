-- Attention digests may name the sections they mail (R006: per-section
-- choice).
--
-- ELI5: a digest mails a person their whole Attention list as counts. Some
-- only care about a few rows of it, say expiring certificates and held
-- files. A digest may now name those sections; it then counts and mails
-- only them, and an empty choice of them means nothing to report. No choice
-- (NULL) still mails every section the account can read. The choice is
-- part of the digest's fixed definition and of its creation event, so it
-- can never change afterwards.

CREATE FUNCTION freightctl_attention_digest_sections(s text[]) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT s IS NULL OR (cardinality(s) BETWEEN 1 AND 10 AND array_position(s,NULL) IS NULL
  AND s <@ ARRAY['credential_expiry','report_schedule_overdue','report_windows_missed','delivery_attention','held_files',
   'collection_missing','arrival_missing','partner_certificate_expiry','guest_registration_requests','accounts_stopping']::text[]
  AND cardinality(s)=(SELECT count(DISTINCT x) FROM unnest(s) x))
$$;
REVOKE ALL ON FUNCTION freightctl_attention_digest_sections(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_attention_digest_sections(text[]) TO freightctl_runtime;

ALTER TABLE attention_digests ADD COLUMN sections text[] CHECK (freightctl_attention_digest_sections(sections));

CREATE OR REPLACE FUNCTION freightctl_attention_digest_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE actor uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid; c public.credentials; e public.events;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'attention digests are revoked, never deleted' USING ERRCODE='23514'; END IF;
 SELECT * INTO c FROM public.credentials WHERE (tenant_id,partner_id,actor_id)=(NEW.tenant_id,NEW.partner_id,actor);
 IF c.actor_id IS NULL OR c.revoked_at IS NOT NULL OR (c.expires_at IS NOT NULL AND c.expires_at<=clock_timestamp()) THEN
  RAISE EXCEPTION 'an attention digest needs a current account' USING ERRCODE='42501'; END IF;
 IF TG_OP='INSERT' THEN
  SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.created_event_id,actor,'AttentionDigestCreated');
  IF NEW.owner_actor_id<>actor OR NEW.state<>'active' OR NEW.revoked_event_id IS NOT NULL
   OR NOT ('admin'=ANY(c.permissions) OR 'connections_manage'=ANY(c.permissions))
   OR NEW.next_due_at<now() OR NEW.next_due_at>clock_timestamp()
   OR e.event_id IS NULL OR e.resource_id<>NEW.digest_id
   OR e.payload<>(jsonb_build_object('digest_id',NEW.digest_id::text,'horizon_seconds',NEW.horizon_seconds,'every_seconds',NEW.every_seconds,'mail_sha256',NEW.mail_sha256)
    || CASE WHEN NEW.sections IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('sections',to_jsonb(NEW.sections)) END)
  THEN RAISE EXCEPTION 'an attention digest needs its owner, an outbound-connection manager, a first window now and its exact event' USING ERRCODE='23514'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':attention-digests',0));
  IF (SELECT count(*) FROM public.attention_digests d WHERE (d.tenant_id,d.partner_id,d.owner_actor_id,d.state)=(NEW.tenant_id,NEW.partner_id,actor,'active'))>=4 THEN
   RAISE EXCEPTION 'at most four active attention digests per account' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.digest_id,NEW.owner_actor_id,NEW.mail,NEW.mail_sha256,NEW.horizon_seconds,NEW.every_seconds,NEW.created_event_id,NEW.sections)
    IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.digest_id,OLD.owner_actor_id,OLD.mail,OLD.mail_sha256,OLD.horizon_seconds,OLD.every_seconds,OLD.created_event_id,OLD.sections)
  OR OLD.state<>'active' THEN
  RAISE EXCEPTION 'an attention digest keeps its definition; only an active one advances or is revoked' USING ERRCODE='23514'; END IF;
 IF NEW.state='revoked' THEN
  SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.revoked_event_id,actor,'AttentionDigestRevoked');
  IF NEW.next_due_at<>OLD.next_due_at OR NOT (actor=OLD.owner_actor_id OR 'admin'=ANY(c.permissions))
   OR e.event_id IS NULL OR e.resource_id<>NEW.digest_id OR e.payload<>jsonb_build_object('digest_id',NEW.digest_id::text)
  THEN RAISE EXCEPTION 'an attention digest is revoked once, by its owner or an administrator, with its exact event' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 -- Advancing: only the owner, past the window it just queued, to the first
 -- window after now on the digest's own cadence: a whole number of periods
 -- later, after this transaction began, with the window before it not in
 -- the future (missed windows are not backfilled).
 IF actor<>OLD.owner_actor_id OR NEW.revoked_event_id IS NOT NULL
  OR NOT EXISTS(SELECT 1 FROM public.attention_digest_runs r WHERE (r.tenant_id,r.partner_id,r.digest_id,r.window_at)=(OLD.tenant_id,OLD.partner_id,OLD.digest_id,OLD.next_due_at))
  OR OLD.next_due_at>clock_timestamp() OR NEW.next_due_at<=now()
  OR NEW.next_due_at-make_interval(secs=>OLD.every_seconds)>clock_timestamp()
  OR mod(extract(epoch FROM NEW.next_due_at)-extract(epoch FROM OLD.next_due_at),OLD.every_seconds::numeric)<>0 THEN
  RAISE EXCEPTION 'a digest advances only past its queued window to its next window after now' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
