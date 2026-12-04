-- Segmented upload sessions: the same upload ticket, but its bytes may arrive
-- as fixed-size aligned segments in any order, over several connections at
-- once. A NULL segment_size keeps the original contiguous-prefix contract
-- unchanged for tus, SFTP, FTPS and ordinary PATCH clients.
--
-- For a segmented session committed_offset is the number of bytes received
-- (the sum of its segment sizes), chunk_count is the number of segments, and
-- segment N covers [N*segment_size, min((N+1)*segment_size, expected_size)).
-- Aligned offsets plus the (upload,start_offset) primary key make overlap
-- impossible, so "received == expected" means every byte is covered once.
ALTER TABLE upload_sessions ADD COLUMN segment_size bigint
 CHECK(segment_size IS NULL OR (segment_size BETWEEN 65536 AND 8388608 AND segment_size%65536=0));
ALTER TABLE upload_sessions ADD CONSTRAINT upload_segment_count_bounded
 CHECK(segment_size IS NULL OR expected_size<=4096*segment_size);

CREATE OR REPLACE FUNCTION freightctl_upload_segment_fits(segment bigint, expected bigint, start_text text, size_text text) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN segment IS NULL OR start_text IS NULL OR size_text IS NULL
   OR start_text !~ '^(0|[1-9][0-9]{0,17})$' OR size_text !~ '^[1-9][0-9]{0,17}$' THEN false
  ELSE start_text::bigint%segment=0 AND start_text::bigint<expected
   AND size_text::bigint=least(segment,expected-start_text::bigint) END
$$;

CREATE OR REPLACE FUNCTION freightctl_upload_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE kind text;
BEGIN
 SELECT e.kind INTO kind FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id) AND e.actor_id=NEW.actor_id AND e.resource_id=NEW.upload_id;
 IF TG_OP='INSERT' AND (kind IS DISTINCT FROM 'UploadSessionCreated' OR NEW.state<>'open' OR NEW.revision<>1 OR NEW.committed_offset<>0 OR NEW.chunk_count<>0 OR NEW.storage_id='') THEN
  RAISE EXCEPTION 'upload requires its creation event' USING ERRCODE='23514';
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
  NEW.segment_size IS DISTINCT FROM OLD.segment_size OR
  kind NOT IN ('UploadCheckpointed','UploadCompleted','UploadAborted','UploadRejected') OR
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
  AND e.payload->>'state'=NEW.state AND e.payload->>'file_id'=coalesce(NEW.file_id::text,'') AND e.payload->>'revision'=NEW.revision::text) THEN
  RAISE EXCEPTION 'upload projection requires its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION freightctl_upload_chunk_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM events e JOIN upload_sessions u ON (u.tenant_id,u.partner_id,u.upload_id)=(e.tenant_id,e.partner_id,e.resource_id)
  WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.checkpoint_event_id)
  AND e.kind='UploadCheckpointed' AND e.actor_id=NEW.actor_id AND u.actor_id=NEW.actor_id AND u.changed_event_id=e.event_id
  AND e.payload->>'chunk_object_id'=NEW.object_id::text AND e.payload->>'chunk_offset'=NEW.start_offset::text
  AND e.payload->>'chunk_size'=NEW.size_bytes::text AND e.payload->>'chunk_sha256'=NEW.sha256
  AND ((u.segment_size IS NULL AND u.committed_offset=NEW.start_offset+NEW.size_bytes) OR
   freightctl_upload_segment_fits(u.segment_size,u.expected_size,NEW.start_offset::text,NEW.size_bytes::text))) THEN
  RAISE EXCEPTION 'chunk requires its exact checkpoint event and head' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;

-- At commit a segmented session's counters must equal its stored segments:
-- a forged counter can never claim bytes that no immutable record holds.
CREATE OR REPLACE FUNCTION freightctl_upload_checkpoint_exists() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id) AND e.kind='UploadCheckpointed') AND
  NOT EXISTS(SELECT 1 FROM upload_chunks c WHERE (c.tenant_id,c.partner_id,c.upload_id,c.checkpoint_event_id)=(NEW.tenant_id,NEW.partner_id,NEW.upload_id,NEW.changed_event_id)
   AND (NEW.segment_size IS NOT NULL OR c.start_offset+c.size_bytes=NEW.committed_offset)) THEN
  RAISE EXCEPTION 'upload offset requires its immutable chunk record' USING ERRCODE='23514';
 END IF;
 IF NEW.segment_size IS NOT NULL AND (SELECT (coalesce(sum(c.size_bytes),0),count(*)) FROM upload_chunks c
  WHERE (c.tenant_id,c.partner_id,c.upload_id)=(NEW.tenant_id,NEW.partner_id,NEW.upload_id)) IS DISTINCT FROM (NEW.committed_offset::numeric,NEW.chunk_count::bigint) THEN
  RAISE EXCEPTION 'segmented upload counters must equal its stored segments' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION freightctl_upload_segment_fits(bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_upload_segment_fits(bigint,bigint,text,text) TO freightctl_runtime;
