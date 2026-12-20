-- Migration 181: resume an interrupted share download.
--
-- A share retrieval was one attempt: if the connection broke, the recipient
-- had to enter the passcode again and spend another download. Now an
-- interrupted retrieval may be resumed, like picking a book up at the page
-- you stopped on rather than borrowing it again: the same retrieval, with
-- the same link secret and no passcode, continues from an offset the server
-- already sent. So that one retrieval can never become a stream of copies,
-- it may stream at most the file's size plus an allowance for bytes that
-- were in flight when a connection broke (half the file, at most 256 MiB:
-- always less than a second copy) across all its attempts, and be resumed
-- at most 8 times, while the link is active and unexpired.
--
-- bytes_sent stays the length of the prefix sent so far; bytes_total counts
-- every byte streamed by every attempt; resume_offset is where the latest
-- attempt began.
ALTER TABLE file_share_retrievals
 ADD COLUMN resumes integer NOT NULL DEFAULT 0 CHECK(resumes BETWEEN 0 AND 8),
 ADD COLUMN resume_offset bigint NOT NULL DEFAULT 0 CHECK(resume_offset>=0),
 ADD COLUMN bytes_total bigint NOT NULL DEFAULT 0 CHECK(bytes_total>=0);
-- Existing rows streamed once from the start: their total is what they sent.
ALTER TABLE file_share_retrievals DISABLE TRIGGER file_share_retrieval_guard;
UPDATE file_share_retrievals SET bytes_total=bytes_sent WHERE bytes_total<>bytes_sent;
ALTER TABLE file_share_retrievals ENABLE TRIGGER file_share_retrieval_guard;
-- A resumed attempt is started again with bytes already sent.
ALTER TABLE file_share_retrievals DROP CONSTRAINT file_share_retrievals_check2;
ALTER TABLE file_share_retrievals ADD CONSTRAINT file_share_retrievals_check2 CHECK(state IN ('completed','interrupted') OR bytes_sent=0 OR resumes>0);
ALTER TABLE file_share_retrievals ADD CONSTRAINT file_share_retrievals_resume_check
 CHECK(resume_offset<=bytes_sent AND bytes_sent<=bytes_total AND (resumes>0 OR resume_offset=0));

CREATE FUNCTION freightctl_share_resume_allowance(size bigint) RETURNS bigint LANGUAGE sql IMMUTABLE AS $$ SELECT LEAST(268435456::bigint, size/2) $$;

CREATE OR REPLACE FUNCTION freightctl_file_share_retrieval_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE s public.file_shares;p jsonb;me uuid;written bigint;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO s FROM public.file_shares WHERE (tenant_id,partner_id,share_id)=(NEW.tenant_id,NEW.partner_id,NEW.share_id);
 IF TG_OP='INSERT' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.admitted_event_id,me,'FileShareChanged');
  IF s.changed_event_id IS DISTINCT FROM NEW.admitted_event_id OR s.operation<>'retrieve' OR s.downloads<>NEW.ordinal
   OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text OR NEW.state<>'admitted'
   OR NEW.resumes<>0 OR NEW.resume_offset<>0 OR NEW.bytes_total<>0
   OR NEW.admitted_at<clock_timestamp()-interval '1 minute' OR NEW.admitted_at>clock_timestamp() THEN
   RAISE EXCEPTION 'a retrieval is admitted with the share change that counted it' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.share_id,NEW.retrieval_id,NEW.ordinal,NEW.admitted_event_id,NEW.admitted_at) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.share_id,OLD.retrieval_id,OLD.ordinal,OLD.admitted_event_id,OLD.admitted_at) THEN
  RAISE EXCEPTION 'a retrieval''s admission is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.state='admitted' AND NEW.state='started' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,me,NEW.share_id,'FileShareRetrievalStarted');
  IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['retrieval_id']::text[] OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text
   OR s.state<>'active' OR s.expires_at<=clock_timestamp() OR NEW.started_at<OLD.admitted_at OR NEW.started_at>clock_timestamp()
   OR NEW.started_at>OLD.admitted_at+interval '60 seconds'
   OR NEW.resumes<>0 OR NEW.resume_offset<>0 OR NEW.bytes_total<>0 OR NEW.bytes_sent<>0 THEN
   RAISE EXCEPTION 'a retrieval starts once, within its 60-second ticket' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 -- Resume: the same retrieval continues from a byte already sent, within
 -- the link's life, its resume count and its streaming allowance.
 IF OLD.state='interrupted' AND NEW.state='started' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,me,NEW.share_id,'FileShareRetrievalResumed');
  IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['offset','retrieval_id']::text[] OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text
   OR p->>'offset' IS DISTINCT FROM NEW.resume_offset::text
   OR s.state<>'active' OR s.expires_at<=clock_timestamp() OR NEW.started_at<OLD.finished_at OR NEW.started_at>clock_timestamp()
   OR NEW.resumes<>OLD.resumes+1 OR NEW.bytes_sent<>OLD.bytes_sent OR NEW.bytes_total<>OLD.bytes_total
   OR NEW.resume_offset>OLD.bytes_sent OR NEW.resume_offset>=s.file_size
   OR OLD.bytes_total+(s.file_size-NEW.resume_offset)>s.file_size+public.freightctl_share_resume_allowance(s.file_size)
   OR NEW.finished_event_id IS NOT NULL OR NEW.finished_at IS NOT NULL THEN
   RAISE EXCEPTION 'a retrieval resumes from a byte already sent, within its allowance, while the link is active' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.finished_event_id,me,NEW.share_id,'FileShareRetrievalFinished');
 written:=NEW.bytes_total-OLD.bytes_total;
 IF OLD.state<>'started' OR NEW.state NOT IN ('completed','interrupted') OR (NEW.started_event_id,NEW.started_at) IS DISTINCT FROM (OLD.started_event_id,OLD.started_at)
  OR (NEW.resumes,NEW.resume_offset) IS DISTINCT FROM (OLD.resumes,OLD.resume_offset)
  OR written<0 OR NEW.resume_offset+written>s.file_size
  OR NEW.bytes_sent<>GREATEST(OLD.bytes_sent,NEW.resume_offset+written) OR (NEW.state='completed')<>(NEW.bytes_sent=s.file_size)
  OR NEW.bytes_total>s.file_size+public.freightctl_share_resume_allowance(s.file_size)
  OR p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['bytes_sent','bytes_total','retrieval_id','state']::text[]
  OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'bytes_sent' IS DISTINCT FROM NEW.bytes_sent::text
  OR p->>'bytes_total' IS DISTINCT FROM NEW.bytes_total::text
  OR NEW.finished_at<OLD.started_at OR NEW.finished_at>clock_timestamp() THEN
  RAISE EXCEPTION 'a retrieval finishes once, with its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION freightctl_file_share_retrieval_guard(),freightctl_share_resume_allowance(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_share_resume_allowance(bigint) TO freightctl_runtime;
GRANT UPDATE(resumes,resume_offset,bytes_total) ON file_share_retrievals TO freightctl_runtime;
