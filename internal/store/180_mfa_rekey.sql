-- Migration 180: move MFA enrollments to a new deployment key.
--
-- The MFA key seals every TOTP seed and never enters PostgreSQL, so
-- rotating it means opening each seed with the old key and sealing it again
-- with the new one outside the database. This migration lets the database
-- accept that one change: the operation 'rekey', made only by a root account
-- manager, which moves an enrollment to a different key_id and sealed seed
-- and keeps its state, step, failures, lock and recovery codes exactly. The
-- exact AccountMFAChanged event is still required, as for every MFA change.
ALTER TABLE account_mfa DROP CONSTRAINT account_mfa_operation_check;
ALTER TABLE account_mfa ADD CONSTRAINT account_mfa_operation_check
 CHECK(operation IN ('enroll','confirm','verify','recover','fail','disable','reset','rekey'));
CREATE OR REPLACE FUNCTION freightctl_account_mfa_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e public.events;p jsonb;me uuid;manager boolean;
BEGIN
 me:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
 SELECT * INTO e FROM public.events WHERE (tenant_id,partner_id,event_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id)
  AND actor_id=me AND resource_id=NEW.actor_id AND kind='AccountMFAChanged';
 p:=e.payload;
 IF p IS NULL OR NEW.changed_by IS DISTINCT FROM me OR ARRAY(SELECT jsonb_object_keys(p) ORDER BY 1)<>ARRAY['actor_id','changed_by','enrollment_id','failures','key_id','last_step','locked_until','operation','recovery_digests','revision','sealed_seed_sha256','state']::text[]
  OR p->>'actor_id' IS DISTINCT FROM NEW.actor_id::text OR p->>'changed_by' IS DISTINCT FROM NEW.changed_by::text OR p->>'enrollment_id' IS DISTINCT FROM NEW.enrollment_id::text
  OR p->>'state' IS DISTINCT FROM NEW.state OR p->>'operation' IS DISTINCT FROM NEW.operation OR p->>'revision' IS DISTINCT FROM NEW.revision::text
  OR p->>'key_id' IS DISTINCT FROM NEW.key_id OR p->>'sealed_seed_sha256' IS DISTINCT FROM encode(sha256(NEW.sealed_seed),'hex')
  OR p->'recovery_digests' IS DISTINCT FROM to_jsonb(NEW.recovery_digests) OR p->>'last_step' IS DISTINCT FROM NEW.last_step::text
  OR p->>'failures' IS DISTINCT FROM NEW.failures::text OR (p->>'locked_until')::timestamptz IS DISTINCT FROM NEW.locked_until THEN
  RAISE EXCEPTION 'account MFA change requires exact event proof' USING ERRCODE='23514';
 END IF;
 manager:=public.freightctl_account_manager(NEW.tenant_id,NEW.partner_id);
 IF NEW.operation='reset' THEN
  IF NOT manager OR me=NEW.actor_id OR NEW.state<>'disabled' THEN RAISE EXCEPTION 'MFA reset needs a different root account manager' USING ERRCODE='42501';END IF;
 ELSIF NEW.operation='rekey' THEN
  IF NOT manager THEN RAISE EXCEPTION 'MFA rekey needs a root account manager' USING ERRCODE='42501';END IF;
 ELSIF me<>NEW.actor_id THEN
  RAISE EXCEPTION 'only the account itself changes its MFA' USING ERRCODE='42501';
 END IF;
 IF NEW.locked_until IS NOT NULL AND NEW.operation<>'rekey' AND (NEW.operation<>'fail' OR NEW.locked_until<=clock_timestamp() OR NEW.locked_until>clock_timestamp()+interval '15 minutes') THEN
  RAISE EXCEPTION 'MFA lock is set only by the fifth failure, for at most 15 minutes' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>1 OR NEW.operation<>'enroll' OR NEW.state<>'pending' OR NEW.last_step<>0 OR NEW.failures<>0 OR cardinality(NEW.recovery_digests)<>10 THEN
   RAISE EXCEPTION 'MFA starts as one pending enrollment' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.partner_id<>OLD.partner_id OR NEW.actor_id<>OLD.actor_id OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'MFA identity is immutable and revisions advance by one' USING ERRCODE='23514';
 END IF;
 -- A rekey moves the same enrollment to another deployment key and changes
 -- nothing else: the same state, step, failures, lock and recovery codes.
 IF NEW.operation='rekey' THEN
  IF TG_OP<>'UPDATE' OR OLD.state NOT IN ('pending','active') OR NEW.state<>OLD.state OR NEW.enrollment_id<>OLD.enrollment_id
   OR NEW.key_id IS NULL OR NEW.key_id=OLD.key_id OR NEW.sealed_seed IS NULL OR NEW.sealed_seed=OLD.sealed_seed
   OR NEW.last_step<>OLD.last_step OR NEW.failures<>OLD.failures OR NEW.locked_until IS DISTINCT FROM OLD.locked_until
   OR NEW.recovery_digests<>OLD.recovery_digests THEN
   RAISE EXCEPTION 'an MFA rekey moves one enrollment to another key and changes nothing else' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.operation='enroll' THEN
  IF OLD.state='active' OR NEW.state<>'pending' OR NEW.enrollment_id=OLD.enrollment_id OR NEW.last_step<>0 OR NEW.failures<>0 OR cardinality(NEW.recovery_digests)<>10 THEN
   RAISE EXCEPTION 'a new enrollment needs MFA off and a new seed' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 IF NEW.operation IN ('disable','reset') THEN
  IF OLD.state='disabled' THEN RAISE EXCEPTION 'MFA is already off' USING ERRCODE='23514';END IF;
  IF NEW.enrollment_id<>OLD.enrollment_id OR NEW.last_step<OLD.last_step THEN RAISE EXCEPTION 'invalid MFA removal' USING ERRCODE='23514';END IF;
  RETURN NEW;
 END IF;
 -- confirm, verify, recover and fail keep the enrollment exactly.
 IF (NEW.enrollment_id,NEW.key_id,NEW.sealed_seed) IS DISTINCT FROM (OLD.enrollment_id,OLD.key_id,OLD.sealed_seed) OR NEW.last_step<OLD.last_step
  OR NOT (NEW.recovery_digests<@OLD.recovery_digests) THEN
  RAISE EXCEPTION 'MFA enrollment is immutable between enrollments' USING ERRCODE='23514';
 END IF;
 IF NEW.operation='confirm' AND NOT (OLD.state='pending' AND NEW.state='active' AND NEW.last_step>OLD.last_step AND NEW.failures=0 AND NEW.recovery_digests=OLD.recovery_digests) THEN
  RAISE EXCEPTION 'invalid MFA confirmation' USING ERRCODE='23514';
 ELSIF NEW.operation='verify' AND NOT (OLD.state='active' AND NEW.state='active' AND NEW.last_step>OLD.last_step AND NEW.failures=0 AND NEW.recovery_digests=OLD.recovery_digests
  AND (OLD.locked_until IS NULL OR OLD.locked_until<=clock_timestamp())) THEN
  RAISE EXCEPTION 'invalid MFA verification' USING ERRCODE='23514';
 ELSIF NEW.operation='recover' AND NOT (OLD.state='active' AND NEW.state='active' AND NEW.last_step=OLD.last_step AND NEW.failures=0
  AND cardinality(NEW.recovery_digests)=cardinality(OLD.recovery_digests)-1 AND (OLD.locked_until IS NULL OR OLD.locked_until<=clock_timestamp())) THEN
  RAISE EXCEPTION 'invalid MFA recovery' USING ERRCODE='23514';
 ELSIF NEW.operation='fail' AND NOT (NEW.state=OLD.state AND OLD.state IN ('pending','active') AND NEW.last_step=OLD.last_step AND NEW.recovery_digests=OLD.recovery_digests
  AND (OLD.locked_until IS NULL OR OLD.locked_until<=clock_timestamp())
  AND NEW.failures=CASE WHEN OLD.failures>=5 THEN 1 ELSE OLD.failures+1 END AND (NEW.failures=5)=(NEW.locked_until IS NOT NULL)) THEN
  RAISE EXCEPTION 'invalid MFA failure count' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION freightctl_account_mfa_guard() FROM PUBLIC;
