-- Migration 191: give back the pieces of finished uploads.
--
-- A resumable upload arrives in pieces, each sealed on disk as its own
-- object so a lost connection costs at most one piece. When the upload
-- finishes, the whole file is stored again as one object, so the pieces are
-- copies nobody reads any more; when it is aborted or rejected they can
-- never be used. They used to stay for ever, like keeping every moving box
-- after unpacking: each finished upload held its bytes twice, and every
-- piece counted toward the store's ceiling of 10,000 objects, so about ten
-- 1 GiB uploads in 1 MiB pieces stopped the server from accepting any file.
--
-- Now the transaction that ends an upload also records, against the very
-- event that ended it, that its pieces are spare ('removing'). The server
-- then deletes them, checks that each is gone and records 'removed' with an
-- UploadPiecesReclaimed event. A crash in between leaves 'removing', which
-- the same account's next upload finishes; deleting twice is harmless. Only
-- pieces are deleted, never the accepted file, and their upload_chunks rows
-- stay as evidence of every piece's offset, size, SHA-256 and event.
CREATE TABLE upload_piece_reclaims (
 tenant_id uuid NOT NULL,
 partner_id uuid NOT NULL,
 upload_id uuid NOT NULL,
 actor_id uuid NOT NULL,
 storage_id text NOT NULL CHECK(storage_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
 piece_count integer NOT NULL CHECK(piece_count BETWEEN 1 AND 4096),
 piece_bytes bigint NOT NULL CHECK(piece_bytes BETWEEN 1 AND 1073741824),
 state text NOT NULL CHECK(state IN ('removing','removed')),
 started_event_id uuid NOT NULL,
 started_at timestamptz NOT NULL,
 finished_event_id uuid,
 finished_at timestamptz,
 PRIMARY KEY(tenant_id,partner_id,upload_id),
 FOREIGN KEY(tenant_id,partner_id,upload_id) REFERENCES upload_sessions(tenant_id,partner_id,upload_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,started_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 FOREIGN KEY(tenant_id,partner_id,finished_event_id) REFERENCES events(tenant_id,partner_id,event_id),
 CHECK((state='removed')=(finished_event_id IS NOT NULL)),
 CHECK((state='removed')=(finished_at IS NOT NULL))
);
-- Leftovers are found through this index, however many uploads are done.
CREATE INDEX upload_reclaims_pending ON upload_piece_reclaims(tenant_id,partner_id,actor_id,storage_id,started_at) WHERE state='removing';
ALTER TABLE upload_piece_reclaims ENABLE ROW LEVEL SECURITY;
ALTER TABLE upload_piece_reclaims FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON upload_piece_reclaims
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid);
-- The same readers as the pieces themselves: their account, a root inspector
-- reconciling storage, and the isolated reader that lists what a file
-- deletion must remove (migration 87). Only the account changes them.
CREATE POLICY reclaim_identity ON upload_piece_reclaims AS RESTRICTIVE
 USING(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid OR EXISTS(
  SELECT 1 FROM credentials c WHERE c.actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid AND c.revoked_at IS NULL AND c.namespace_root='/' AND 'inspect'=ANY(c.permissions))
  OR current_user='freightctl_retention_reader')
 WITH CHECK(actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
GRANT SELECT,INSERT ON upload_piece_reclaims TO freightctl_runtime;
GRANT UPDATE(state,finished_event_id,finished_at) ON upload_piece_reclaims TO freightctl_runtime;
GRANT SELECT ON upload_piece_reclaims TO freightctl_retention_reader;

-- Uploads that ended before this migration: their own ending event starts
-- the reclaim, as it does from now on. Two kinds are left alone: tickets
-- from before storage binding (an empty storage_id) name no store to remove
-- from, and a rejected upload may have failed because the disk damaged one
-- of its pieces, which older records cannot say, so its pieces stay as
-- possible evidence. From now on a rejection's event names a damaged piece.
INSERT INTO upload_piece_reclaims(tenant_id,partner_id,upload_id,actor_id,storage_id,piece_count,piece_bytes,state,started_event_id,started_at)
 SELECT u.tenant_id,u.partner_id,u.upload_id,u.actor_id,u.storage_id,u.chunk_count,
  (SELECT sum(c.size_bytes) FROM upload_chunks c WHERE (c.tenant_id,c.partner_id,c.upload_id)=(u.tenant_id,u.partner_id,u.upload_id)),
  'removing',u.changed_event_id,e.happened_at
 FROM upload_sessions u JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(u.tenant_id,u.partner_id,u.changed_event_id)
 WHERE u.state IN ('completed','aborted') AND u.chunk_count>0 AND u.storage_id<>'';

CREATE FUNCTION freightctl_upload_reclaim_guard() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public,pg_temp AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'removing' OR NOT EXISTS(SELECT 1 FROM public.upload_sessions u JOIN public.events e ON (e.tenant_id,e.partner_id,e.event_id)=(u.tenant_id,u.partner_id,u.changed_event_id)
   WHERE (u.tenant_id,u.partner_id,u.upload_id)=(NEW.tenant_id,NEW.partner_id,NEW.upload_id) AND u.actor_id=NEW.actor_id AND u.storage_id=NEW.storage_id
   AND u.state IN ('completed','aborted','rejected') AND NEW.started_event_id=u.changed_event_id AND NEW.started_at=e.happened_at AND NEW.piece_count=u.chunk_count
   AND NEW.piece_bytes=(SELECT sum(c.size_bytes) FROM public.upload_chunks c WHERE (c.tenant_id,c.partner_id,c.upload_id)=(u.tenant_id,u.partner_id,u.upload_id))) THEN
   RAISE EXCEPTION 'only a finished upload gives back its pieces, against the event that finished it' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.state<>'removing' OR NEW.state<>'removed' OR
  (NEW.tenant_id,NEW.partner_id,NEW.upload_id,NEW.actor_id,NEW.storage_id,NEW.piece_count,NEW.piece_bytes,NEW.started_event_id,NEW.started_at) IS DISTINCT FROM
  (OLD.tenant_id,OLD.partner_id,OLD.upload_id,OLD.actor_id,OLD.storage_id,OLD.piece_count,OLD.piece_bytes,OLD.started_event_id,OLD.started_at) THEN
  RAISE EXCEPTION 'removed pieces are recorded once' USING ERRCODE='23514';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM public.events e WHERE (e.tenant_id,e.partner_id,e.event_id)=(NEW.tenant_id,NEW.partner_id,NEW.finished_event_id)
  AND e.kind='UploadPiecesReclaimed' AND e.actor_id=NEW.actor_id AND e.resource_id=NEW.upload_id AND NEW.finished_at=e.happened_at
  AND e.payload->>'storage_id'=NEW.storage_id AND e.payload->>'piece_count'=NEW.piece_count::text AND e.payload->>'piece_bytes'=NEW.piece_bytes::text) THEN
  RAISE EXCEPTION 'removed pieces need their exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER upload_reclaim_guard BEFORE INSERT OR UPDATE ON upload_piece_reclaims FOR EACH ROW EXECUTE FUNCTION freightctl_upload_reclaim_guard();

-- A file deletion no longer claims to remove pieces that are already gone.
-- The reader keeps its owner, its fixed settings and its one new table.
CREATE OR REPLACE FUNCTION freightctl_file_objects(t uuid,p uuid,f uuid) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
 SET search_path=pg_catalog,public,pg_temp SET row_security=on AS $$
DECLARE out jsonb;
BEGIN
 IF t IS DISTINCT FROM nullif(current_setting('freightctl.tenant_id',true),'')::uuid OR p IS DISTINCT FROM nullif(current_setting('freightctl.partner_id',true),'')::uuid THEN
  RAISE EXCEPTION 'retention scope mismatch' USING ERRCODE='42501';
 END IF;
 SELECT coalesce(jsonb_agg(jsonb_build_object('class',x.class,'object_id',x.id,'size_bytes',x.size,'sha256',x.digest) ORDER BY x.class,x.id),'[]'::jsonb) INTO out FROM (
  SELECT 'file' class,v.file_id::text id,v.size_bytes size,v.sha256 digest FROM public.files v WHERE (v.tenant_id,v.partner_id,v.file_id)=(t,p,f)
  UNION ALL SELECT 'checkpoint',c.object_id::text,c.size_bytes,c.sha256 FROM public.upload_chunks c JOIN public.upload_sessions s ON (s.tenant_id,s.partner_id,s.upload_id)=(c.tenant_id,c.partner_id,c.upload_id)
   WHERE (s.tenant_id,s.partner_id,s.file_id)=(t,p,f)
   AND NOT EXISTS(SELECT 1 FROM public.upload_piece_reclaims r WHERE (r.tenant_id,r.partner_id,r.upload_id)=(c.tenant_id,c.partner_id,c.upload_id) AND r.state='removed')
  UNION ALL SELECT 'ciphertext',d.object_id::text,d.size_bytes,d.sha256 FROM public.delivery_ciphertexts d WHERE (d.tenant_id,d.partner_id,d.source_file_id)=(t,p,f)
  UNION ALL SELECT 'ciphertext',m.prepared_id::text,m.size_bytes,m.sha256 FROM public.as2_prepared_messages m WHERE (m.tenant_id,m.partner_id,m.file_id)=(t,p,f)
  UNION ALL SELECT 'ciphertext',o.object_id::text,o.size_bytes,o.sha256 FROM public.oftp2_prepared_files o WHERE (o.tenant_id,o.partner_id,o.source_file_id)=(t,p,f)
 ) x;
 RETURN out;
END $$;
