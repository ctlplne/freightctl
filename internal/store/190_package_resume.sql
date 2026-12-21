-- Migration 190: resume an interrupted guest-package download.
--
-- A package member's download was one attempt: if the connection broke,
-- the recipient had to enter the passcode again and spend another of the
-- member's downloads, so a large file over a slow link could use up every
-- download without ever arriving. Now an interrupted retrieval may be
-- resumed, as share-link retrievals can (migration 181), like picking a book
-- up at the page you stopped on rather than borrowing it again: the same
-- retrieval, with the same link secret and no passcode, continues from an
-- offset the server already sent. So that one retrieval can never become a
-- stream of copies, it may stream at most the member's size plus the same
-- allowance as a share (half the file, at most 256 MiB) across all its
-- attempts, and resume at most 8 times, while the package is active,
-- unexpired, and still approved by current approvers under the rule in
-- force.
--
-- bytes_sent stays the length of the prefix sent so far; bytes_total counts
-- every byte streamed by every attempt; resume_offset is where the latest
-- attempt began.
ALTER TABLE file_package_retrievals
 ADD COLUMN resumes integer NOT NULL DEFAULT 0 CHECK(resumes BETWEEN 0 AND 8),
 ADD COLUMN resume_offset bigint NOT NULL DEFAULT 0 CHECK(resume_offset>=0),
 ADD COLUMN bytes_total bigint NOT NULL DEFAULT 0 CHECK(bytes_total>=0);
-- Existing rows streamed once from the start: their total is what they sent.
ALTER TABLE file_package_retrievals DISABLE TRIGGER file_package_retrieval_guard;
UPDATE file_package_retrievals SET bytes_total=bytes_sent WHERE bytes_total<>bytes_sent;
ALTER TABLE file_package_retrievals ENABLE TRIGGER file_package_retrieval_guard;
-- A resumed attempt is started again with bytes already sent.
ALTER TABLE file_package_retrievals DROP CONSTRAINT file_package_retrievals_check2;
ALTER TABLE file_package_retrievals ADD CONSTRAINT file_package_retrievals_check2 CHECK(state IN ('completed','interrupted') OR bytes_sent=0 OR resumes>0);
ALTER TABLE file_package_retrievals ADD CONSTRAINT file_package_retrievals_resume_check
 CHECK(resume_offset<=bytes_sent AND bytes_sent<=bytes_total AND (resumes>0 OR resume_offset=0));

CREATE OR REPLACE FUNCTION freightctl_file_package_retrieval_guard() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE k public.file_packages;p jsonb;me uuid;size bigint;written bigint;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO k FROM public.file_packages WHERE (tenant_id,partner_id,package_id)=(NEW.tenant_id,NEW.partner_id,NEW.package_id);
 IF TG_OP='INSERT' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.admitted_event_id,me,'FilePackageChanged');
  IF k.changed_event_id IS DISTINCT FROM NEW.admitted_event_id OR k.operation<>'retrieve'
   OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text OR p->>'member' IS DISTINCT FROM NEW.member::text
   OR NEW.ordinal<>1+(SELECT count(*) FROM public.file_package_retrievals r WHERE (r.tenant_id,r.partner_id,r.package_id,r.member)=(NEW.tenant_id,NEW.partner_id,NEW.package_id,NEW.member))
   OR NEW.ordinal>k.max_downloads OR NEW.state<>'admitted'
   OR NEW.resumes<>0 OR NEW.resume_offset<>0 OR NEW.bytes_total<>0
   OR NEW.admitted_at<clock_timestamp()-interval '1 minute' OR NEW.admitted_at>clock_timestamp() THEN
   RAISE EXCEPTION 'a package retrieval is admitted with the change that counted it' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF (NEW.tenant_id,NEW.partner_id,NEW.package_id,NEW.member,NEW.retrieval_id,NEW.ordinal,NEW.admitted_event_id,NEW.admitted_at) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.package_id,OLD.member,OLD.retrieval_id,OLD.ordinal,OLD.admitted_event_id,OLD.admitted_at) THEN
  RAISE EXCEPTION 'a package retrieval''s admission is immutable' USING ERRCODE='23514';
 END IF;
 SELECT m.file_size INTO size FROM public.file_package_members m WHERE (m.tenant_id,m.partner_id,m.package_id,m.ordinal)=(NEW.tenant_id,NEW.partner_id,NEW.package_id,NEW.member);
 IF OLD.state='admitted' AND NEW.state='started' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,me,NEW.package_id,'FilePackageRetrievalStarted');
  IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['retrieval_id']::text[] OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text
   OR k.state<>'active' OR k.expires_at<=clock_timestamp() OR NOT public.freightctl_file_package_reviewer_current(k)
   OR NEW.started_at<OLD.admitted_at OR NEW.started_at>clock_timestamp() OR NEW.started_at>OLD.admitted_at+interval '60 seconds'
   OR NEW.resumes<>0 OR NEW.resume_offset<>0 OR NEW.bytes_total<>0 OR NEW.bytes_sent<>0 THEN
   RAISE EXCEPTION 'a package retrieval starts once, within its 60-second ticket' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 -- Resume: the same retrieval continues from a byte already sent, within
 -- the package's life and approval, its resume count and its allowance.
 IF OLD.state='interrupted' AND NEW.state='started' THEN
  SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.started_event_id,me,NEW.package_id,'FilePackageRetrievalResumed');
  IF p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['offset','retrieval_id']::text[] OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text
   OR p->>'offset' IS DISTINCT FROM NEW.resume_offset::text
   OR k.state<>'active' OR k.expires_at<=clock_timestamp() OR NOT public.freightctl_file_package_reviewer_current(k)
   OR NEW.started_at<OLD.finished_at OR NEW.started_at>clock_timestamp()
   OR NEW.resumes<>OLD.resumes+1 OR NEW.bytes_sent<>OLD.bytes_sent OR NEW.bytes_total<>OLD.bytes_total
   OR size IS NULL OR NEW.resume_offset>OLD.bytes_sent OR NEW.resume_offset>=size
   OR OLD.bytes_total+(size-NEW.resume_offset)>size+public.freightctl_share_resume_allowance(size)
   OR NEW.finished_event_id IS NOT NULL OR NEW.finished_at IS NOT NULL THEN
   RAISE EXCEPTION 'a package retrieval resumes from a byte already sent, within its allowance, while the package is open' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 SELECT payload INTO p FROM public.events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.finished_event_id,me,NEW.package_id,'FilePackageRetrievalFinished');
 written:=NEW.bytes_total-OLD.bytes_total;
 IF OLD.state<>'started' OR NEW.state NOT IN ('completed','interrupted') OR (NEW.started_event_id,NEW.started_at) IS DISTINCT FROM (OLD.started_event_id,OLD.started_at)
  OR (NEW.resumes,NEW.resume_offset) IS DISTINCT FROM (OLD.resumes,OLD.resume_offset)
  OR size IS NULL OR written<0 OR NEW.resume_offset+written>size
  OR NEW.bytes_sent<>GREATEST(OLD.bytes_sent,NEW.resume_offset+written) OR (NEW.state='completed')<>(NEW.bytes_sent=size)
  OR NEW.bytes_total>size+public.freightctl_share_resume_allowance(size)
  OR p IS NULL OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['bytes_sent','bytes_total','retrieval_id','state']::text[]
  OR p->>'retrieval_id' IS DISTINCT FROM NEW.retrieval_id::text OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'bytes_sent' IS DISTINCT FROM NEW.bytes_sent::text
  OR p->>'bytes_total' IS DISTINCT FROM NEW.bytes_total::text
  OR NEW.finished_at<OLD.started_at OR NEW.finished_at>clock_timestamp() THEN
  RAISE EXCEPTION 'a package retrieval finishes once, with its exact event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
GRANT UPDATE(resumes,resume_offset,bytes_total) ON file_package_retrievals TO freightctl_runtime;
