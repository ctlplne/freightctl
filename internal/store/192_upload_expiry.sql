-- Migration 192: abandoned upload tickets expire.
--
-- A resumable upload that stops half way keeps its ticket open so it can
-- continue, like a coat check holding your coat. Until now it was held for
-- ever: an upload nobody came back for kept its pieces on the disk and its
-- place among the account's 128 open tickets. Now each ticket carries the
-- time it ends, set when it is created and never changed. An expired ticket
-- takes no more bytes; it ends as an aborted one does, with an
-- UploadExpired event instead of UploadAborted, and its pieces are removed
-- (migration 191). The sender starts a new ticket for the same file.
--
-- Tickets already open when this migration runs get 30 days, the longest a
-- new ticket may have, so an upload paused before an upgrade is not cut off
-- by it. A finished ticket has nothing to expire and keeps no end time. This
-- one change of existing tickets needs no event of its own, so the table's
-- rules, including the check they defer to commit, pause just for it.
ALTER TABLE upload_sessions ADD COLUMN expires_at timestamptz;
ALTER TABLE upload_sessions DISABLE TRIGGER USER;
UPDATE upload_sessions SET expires_at=clock_timestamp()+interval '30 days' WHERE state='open';
ALTER TABLE upload_sessions ENABLE TRIGGER USER;
-- An account's expired tickets are found through this index.
CREATE INDEX upload_sessions_expiry ON upload_sessions(tenant_id,partner_id,actor_id,expires_at) WHERE state='open';

-- Migration 110's guard with the expiry rules added.
CREATE OR REPLACE FUNCTION freightctl_upload_guard() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE kind text; happened timestamptz;
BEGIN
 SELECT e.kind,e.happened_at INTO kind,happened FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id) AND e.actor_id=NEW.actor_id AND e.resource_id=NEW.upload_id;
 IF TG_OP='INSERT' AND (kind IS DISTINCT FROM 'UploadSessionCreated' OR NEW.state<>'open' OR NEW.revision<>1 OR NEW.committed_offset<>0 OR NEW.chunk_count<>0 OR NEW.storage_id='') THEN
  RAISE EXCEPTION 'upload requires its creation event' USING ERRCODE='23514';
 END IF;
 -- Every new ticket ends by itself: one hour to 30 days after it began (a
 -- minute either way covers the time the creating transaction takes).
 IF TG_OP='INSERT' AND (NEW.expires_at IS NULL OR NEW.expires_at NOT BETWEEN happened+interval '59 minutes' AND happened+interval '30 days 1 minute') THEN
  RAISE EXCEPTION 'an upload must expire within its bounds' USING ERRCODE='23514';
 END IF;
 -- The server refuses an expired ticket at the moment it expires; this
 -- backstop allows five minutes for a piece or completion already under way.
 IF TG_OP='UPDATE' AND kind IN ('UploadCheckpointed','UploadCompleted') AND OLD.expires_at IS NOT NULL AND clock_timestamp()>=OLD.expires_at+interval '5 minutes' THEN
  RAISE EXCEPTION 'an expired upload takes no more bytes' USING ERRCODE='23514';
 END IF;
 -- Only the clock ends a ticket this way, and only once its time is up.
 IF TG_OP='UPDATE' AND kind='UploadExpired' AND (NEW.state<>'aborted' OR OLD.expires_at IS NULL OR clock_timestamp()<OLD.expires_at) THEN
  RAISE EXCEPTION 'an upload expires only when its time is up' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND kind='UploadCheckpointed' AND NEW.segment_size IS NULL AND NOT EXISTS(SELECT 1 FROM events e
  WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND e.payload->>'chunk_offset'=OLD.committed_offset::text AND e.payload->>'chunk_size'=(NEW.committed_offset-OLD.committed_offset)::text) THEN
  RAISE EXCEPTION 'checkpoint must extend the exact contiguous prefix' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND kind='UploadCheckpointed' AND NEW.segment_size IS NOT NULL AND NOT EXISTS(SELECT 1 FROM events e
  WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND e.payload->>'chunk_size'=(NEW.committed_offset-OLD.committed_offset)::text
  AND freightctl_upload_segment_fits(NEW.segment_size,NEW.expected_size,e.payload->>'chunk_offset',e.payload->>'chunk_size')) THEN
  RAISE EXCEPTION 'checkpoint must add one aligned segment' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' AND (OLD.state<>'open' OR NEW.revision<>OLD.revision+1 OR
  (NEW.tenant_id,NEW.partner_id,NEW.upload_id) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.upload_id) OR
  (NEW.actor_id,NEW.namespace_root,NEW.authority_revision,NEW.target,NEW.expected_size,NEW.expected_sha256,NEW.storage_id) IS DISTINCT FROM (OLD.actor_id,OLD.namespace_root,OLD.authority_revision,OLD.target,OLD.expected_size,OLD.expected_sha256,OLD.storage_id) OR
  NEW.segment_size IS DISTINCT FROM OLD.segment_size OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR
  kind NOT IN ('UploadCheckpointed','UploadCompleted','UploadAborted','UploadRejected','UploadExpired') OR
  (kind='UploadCheckpointed' AND (NEW.state<>'open' OR NEW.committed_offset<=OLD.committed_offset OR NEW.chunk_count<>OLD.chunk_count+1)) OR
  (kind<>'UploadCheckpointed' AND (NEW.committed_offset<>OLD.committed_offset OR NEW.chunk_count<>OLD.chunk_count)) OR
  (kind='UploadCompleted' AND NEW.state<>'completed') OR (kind='UploadAborted' AND NEW.state<>'aborted') OR (kind='UploadRejected' AND NEW.state<>'rejected')) THEN
  RAISE EXCEPTION 'invalid upload transition' USING ERRCODE='23514';
 END IF;
 IF NEW.state='completed' AND NOT EXISTS(SELECT 1 FROM files f JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(f.tenant_id,f.partner_id,f.accepted_event_id)
  WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id) AND f.size_bytes=NEW.expected_size AND f.sha256=NEW.expected_sha256
  AND e.actor_id=NEW.actor_id AND e.payload->>'upload_session_id'=NEW.upload_id::text AND e.payload->>'storage_id'=NEW.storage_id) THEN
  RAISE EXCEPTION 'completed upload requires its exact accepted revision' USING ERRCODE='23514';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND e.actor_id=NEW.actor_id AND e.resource_id=NEW.upload_id
  AND e.payload->>'storage_id'=NEW.storage_id AND e.payload->>'namespace_root'=NEW.namespace_root AND e.payload->>'authority_revision'=NEW.authority_revision::text
  AND e.payload->'target'=NEW.target AND e.payload->>'expected_size'=NEW.expected_size::text AND e.payload->>'expected_sha256'=NEW.expected_sha256
  AND e.payload->>'committed_offset'=NEW.committed_offset::text AND e.payload->>'chunk_count'=NEW.chunk_count::text
  AND e.payload->>'segment_size' IS NOT DISTINCT FROM NEW.segment_size::text
  AND e.payload->>'expires_at_us' IS NOT DISTINCT FROM (extract(epoch FROM NEW.expires_at)*1000000)::bigint::text
  AND e.payload->>'state'=NEW.state AND e.payload->>'file_id'=coalesce(NEW.file_id::text,'') AND e.payload->>'revision'=NEW.revision::text) THEN
  RAISE EXCEPTION 'upload projection requires its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
