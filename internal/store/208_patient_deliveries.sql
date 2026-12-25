-- A delivery outlasts its partner's outage.
--
-- Until now a delivery gave up after eight attempts, which took about three
-- minutes, and a partner whose server was down for ten lost it. It has sixty
-- attempts now. The pauses between them double up to half an hour, so they
-- last for about a day (internal/delivery, retryPause).
--
-- ELI5: a postman who finds the door closed comes back, first after a few
-- minutes, then every half hour until tomorrow, instead of sending the parcel
-- back after ringing eight times.
--
-- Its owner may also say "try now" while it waits, and start a new round after
-- the last attempt. Neither can send a file twice: a delivery waits or gives
-- up only while nothing could have been published. One that might have been is
-- ambiguous, and has its own way out.
ALTER TABLE delivery_intents DROP CONSTRAINT delivery_intents_attempts_check;
ALTER TABLE delivery_intents ADD CONSTRAINT delivery_intents_attempts_check CHECK(attempts BETWEEN 0 AND 60);

-- The server that a delivery goes to, or '' if the partner fetches it.
-- Graph has three servers; the one that takes the bytes is the partner's own.
CREATE FUNCTION freightctl_delivery_server(d jsonb) RETURNS text LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT coalesce(nullif(d->'destination'->>'address',''),d->'as2'->'target'->>'address',d->'graph_drive'->'destination'->>'content_address',
  (SELECT v->'destination'->>'address' FROM jsonb_each(d) AS kind(k,v) WHERE jsonb_typeof(v)='object' AND v ? 'destination' LIMIT 1),'')
$$;
-- A worker serves the partners in turn and leaves out a door that is closed.
-- With this index it finds the head of each line without reading the lines,
-- however many files wait behind one closed door.
ALTER TABLE delivery_intents ADD COLUMN server text GENERATED ALWAYS AS (freightctl_delivery_server(definition)) STORED;
CREATE INDEX delivery_intents_due ON delivery_intents(tenant_id,partner_id,actor_id,server,next_at,delivery_id) WHERE state IN ('queued','retry','staging','publishing');
CREATE INDEX delivery_intents_uncertain ON delivery_intents(tenant_id,partner_id,actor_id,delivery_id) WHERE state='ambiguous';

-- Where a second person has to agree, they agree to a number of attempts. It
-- is counted over the delivery's whole life by its fence, which each attempt
-- raises and nothing lowers. So a new round cannot stretch a consent, and one
-- given for eight attempts stays one for eight. NULL means that nobody has to
-- agree.
CREATE FUNCTION freightctl_outbound_dispatch_attempts(t uuid,p uuid,a uuid,id uuid) RETURNS integer LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT max((r.definition->>'attempt_limit')::integer) FROM outbound_dispatch_reviews r
 JOIN delivery_intents i ON (i.tenant_id,i.partner_id,i.actor_id,i.delivery_id)=(r.tenant_id,r.partner_id,r.actor_id,r.delivery_id)
 WHERE (r.tenant_id,r.partner_id,r.actor_id,r.delivery_id)=(t,p,a,id) AND r.state='approved' AND i.definition->'dispatch_approval_policy'->>'mode'='independent'
$$;

CREATE OR REPLACE FUNCTION public.freightctl_delivery_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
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
   IF NOT freightctl_restore_acknowledged() THEN
    RAISE EXCEPTION 'this database was restored from a backup and restore-hold has not run: no delivery may start until it does' USING ERRCODE='55000';
   END IF;
   valid:=(NOT replay OR cutoff>clock_timestamp()) AND NEW.fence=OLD.fence+1 AND NEW.attempts=OLD.attempts+1 AND OLD.attempts<60 AND OLD.next_at<=clock_timestamp() AND NEW.lease_until>clock_timestamp() AND NEW.lease_until<=clock_timestamp()+interval '31 seconds';
  ELSIF OLD.state IN ('staging','publishing') AND NEW.state IN ('staging','publishing') THEN
   valid:=(NOT replay OR OLD.state='publishing' OR NEW.state<>'publishing' OR cutoff>clock_timestamp())
    AND OLD.lease_until>clock_timestamp() AND NEW.lease_owner=OLD.lease_owner AND NEW.lease_until>=OLD.lease_until AND NEW.lease_until<=clock_timestamp()+interval '31 seconds' AND NEW.fence=OLD.fence AND NEW.attempts=OLD.attempts AND (NEW.state=OLD.state OR (OLD.state='staging' AND NEW.state='publishing'));
  ELSIF OLD.state='blocked' AND NEW.state='queued' AND OLD.observation->>'code'='attempt_budget_exhausted' THEN
   -- Every attempt ended before the receiver could take the file, or the
   -- delivery would be ambiguous. The owner may start a new round.
   valid:=NEW.fence=OLD.fence AND NEW.attempts=0 AND NEW.next_at<=clock_timestamp() AND NEW.lease_owner IS NULL AND NEW.lease_until IS NULL
    AND NEW.observation='{"code":"retry_requested"}'::jsonb;
  ELSE
   valid:=NEW.fence=OLD.fence AND NEW.attempts=OLD.attempts AND (
    (OLD.state='draft' AND NEW.state='queued') OR
    (OLD.state='retry' AND NEW.state='retry' AND NEW.next_at<=clock_timestamp()
      AND NEW.lease_owner IS NULL AND NEW.lease_until IS NULL AND NEW.observation=OLD.observation) OR
    (OLD.state='ambiguous' AND NEW.state='retry' AND NOT replay AND cutoff>clock_timestamp()
      AND OLD.attempts<60 AND NEW.next_at<=clock_timestamp() AND OLD.lease_owner IS NULL AND OLD.lease_until IS NULL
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
    (NOT replay AND OLD.state IN ('queued','retry','staging') AND NEW.state='blocked') OR
    (OLD.state='blocked' AND OLD.observation->>'code'='held_after_restore' AND NEW.state='queued'
      AND NEW.observation='{"code":"released_after_restore"}'::jsonb AND NEW.lease_owner IS NULL AND NEW.lease_until IS NULL
      AND NEW.next_at<=clock_timestamp()) OR
    (OLD.state='blocked' AND OLD.observation->>'code'='held_after_restore' AND NEW.state='cancelled'
      AND NEW.observation='{"code":"cancelled_after_restore"}'::jsonb));
  END IF;
 END IF;
 IF NOT coalesce(valid,false) THEN RAISE EXCEPTION 'invalid delivery state or fence' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $function$;

CREATE OR REPLACE FUNCTION public.freightctl_handoff_prepublication_proof(t uuid, p uuid, a uuid, i uuid, base bigint, completed boolean)
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
 WITH intent AS MATERIALIZED (
  SELECT * FROM delivery_intents WHERE (tenant_id,partner_id,actor_id,delivery_id)=(t,p,a,i)
   AND attempts BETWEEN 1 AND 60 AND fence=attempts AND (
    (NOT completed AND revision=base AND ((state IN ('retry','blocked') AND lease_owner IS NULL AND lease_until IS NULL) OR (state='staging' AND lease_owner IS NOT NULL AND lease_until<=clock_timestamp())))
    OR (completed AND revision=base+1 AND state='cancelled' AND observation->>'code'='onboarding_handoff' AND lease_owner IS NULL AND lease_until IS NULL))
 ), history AS MATERIALIZED (
  SELECT e.event_id,e.payload,(e.payload->>'revision')::bigint AS revision FROM events e CROSS JOIN intent i0
   WHERE (e.tenant_id,e.partner_id,e.actor_id,e.resource_id,e.kind)=(t,p,a,i,'DeliveryTransitioned')
    AND (NOT completed OR e.event_id<>i0.changed_event_id)
   ORDER BY (e.payload->>'revision')::bigint,e.event_id LIMIT 257
 ), summary AS (
  SELECT count(*) AS n,count(DISTINCT h.revision) AS distinct_n,min(h.revision) AS first,max(h.revision) AS last,
   bool_and(coalesce(h.payload->>'state' IN ('draft','queued','staging','retry','blocked') AND payload->>'id'=i::text AND payload->>'file_id'=i0.file_id::text AND payload->'definition'=i0.definition AND payload->>'definition_hash'=i0.definition_hash,false)) AS before_publication,
   encode(sha256(convert_to(string_agg(event_id::text||':'||payload::text,E'\n' ORDER BY h.revision,event_id),'UTF8')),'hex') AS history_hash
  FROM history h CROSS JOIN intent i0
 ), tail AS (SELECT * FROM history WHERE revision=base)
 SELECT jsonb_build_object('transitions',s.n,'history_hash',s.history_hash,'last_event_id',tail.event_id::text,'ciphertext',
  (SELECT jsonb_build_object('object_id',c.object_id::text,'sha256',c.sha256,'size_bytes',c.size_bytes) FROM delivery_ciphertexts c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.delivery_id)=(t,p,a,i)))
 FROM summary s CROSS JOIN intent i0 CROSS JOIN tail
 WHERE base BETWEEN 3 AND 256 AND s.n=base AND s.distinct_n=base AND s.first=1 AND s.last=base AND s.before_publication
  AND tail.payload->>'state' IN ('staging','retry','blocked') AND tail.payload->>'attempts'=i0.attempts::text AND tail.payload->>'fence'=i0.fence::text
  AND ((tail.payload->>'state' IN ('retry','blocked') AND tail.payload->>'lease_owner'='' AND tail.payload->>'lease_until' IS NULL)
   OR (tail.payload->>'state'='staging' AND (tail.payload->>'lease_until')::timestamptz<=clock_timestamp()))
  AND (completed OR tail.event_id=i0.changed_event_id)
$function$;

CREATE OR REPLACE FUNCTION public.freightctl_outbound_dispatch_review_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE e jsonb;d jsonb;a uuid;original delivery_intents%ROWTYPE;expected jsonb;recipient text;pending integer;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'outbound dispatch reviews cannot be deleted' USING ERRCODE='23514';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':accounts',0));
 IF TG_OP='UPDATE' THEN PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':outbound-dispatch-policy',0));END IF;
 a:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;d:=NEW.definition;
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,a,NEW.review_id,'OutboundDispatchReviewChanged');
 IF e IS NULL OR e->>'id' IS DISTINCT FROM NEW.review_id::text OR e->>'author_id' IS DISTINCT FROM NEW.actor_id::text OR e->>'reviewer_id' IS DISTINCT FROM NEW.reviewer_id::text OR e->>'delivery_id' IS DISTINCT FROM NEW.delivery_id::text OR e->'definition' IS DISTINCT FROM d OR e->>'definition_hash' IS DISTINCT FROM NEW.definition_hash OR e->>'state' IS DISTINCT FROM NEW.state OR e->>'revision' IS DISTINCT FROM NEW.revision::text OR (e->>'created_at')::timestamptz IS DISTINCT FROM NEW.created_at THEN RAISE EXCEPTION 'outbound review requires exact immutable journal record' USING ERRCODE='23514';END IF;
 IF TG_OP='INSERT' THEN
  SELECT count(*) INTO pending FROM outbound_dispatch_reviews WHERE tenant_id=NEW.tenant_id AND partner_id=NEW.partner_id AND actor_id=NEW.actor_id AND state='pending';IF pending>=128 THEN RAISE EXCEPTION 'outbound review admission full' USING ERRCODE='23514';END IF;
  IF a<>NEW.actor_id OR NEW.state<>'pending' OR NEW.revision<>1 OR NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,a) AND c.namespace_root='/' AND c.permissions @> ARRAY['read','deliver']::text[] AND c.authority_revision::text=d->>'authority_revision' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) THEN RAISE EXCEPTION 'dispatch review starts with authorized owner proposal' USING ERRCODE='42501';END IF;
  IF ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1) IS DISTINCT FROM ARRAY['attempt_limit','author_id','authority_revision','delivery_hash','delivery_id','delivery_revision','effect','namespace_root','policy','reviewer_authority_revision','reviewer_id','schema_version','source','storage_id']::text[] OR coalesce(d->>'schema_version','') NOT IN ('1','2','3','4','5','6','7','8','9','10','11','12','13','14','15') OR d->>'attempt_limit' IS DISTINCT FROM '60' OR d->>'namespace_root' IS DISTINCT FROM '/' OR d->>'author_id' IS DISTINCT FROM NEW.actor_id::text OR d->>'reviewer_id' IS DISTINCT FROM NEW.reviewer_id::text OR d->>'delivery_id' IS DISTINCT FROM NEW.delivery_id::text OR d->'policy' IS DISTINCT FROM freightctl_outbound_dispatch_policy_binding(NEW.tenant_id,NEW.partner_id) OR d->'policy'->>'mode' IS DISTINCT FROM 'independent' OR d->'policy'->>'revision' IS DISTINCT FROM NEW.policy_revision::text THEN RAISE EXCEPTION 'invalid exact dispatch review binding' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.reviewer_id) AND c.namespace_root='/' AND c.permissions @> ARRAY['inspect','workflow_approve']::text[] AND c.authority_revision::text=d->>'reviewer_authority_revision' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) THEN RAISE EXCEPTION 'dispatch reviewer lacks current authority' USING ERRCODE='42501';END IF;
  SELECT * INTO original FROM delivery_intents WHERE (tenant_id,partner_id,actor_id,delivery_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id);
  IF d->>'schema_version' IS DISTINCT FROM original.definition->>'schema_version' THEN RAISE EXCEPTION 'dispatch schema must equal exact intent' USING ERRCODE='23514';END IF;
  IF original.delivery_id IS NULL OR original.state NOT IN ('draft','queued') OR original.attempts<>0 OR original.fence<>0 OR original.lease_owner IS NOT NULL OR original.revision::text IS DISTINCT FROM d->>'delivery_revision' OR original.definition_hash IS DISTINCT FROM d->>'delivery_hash' OR original.definition->'source' IS DISTINCT FROM d->'source' OR original.definition->>'storage_id' IS DISTINCT FROM d->>'storage_id' OR original.definition->>'authority_revision' IS DISTINCT FROM d->>'authority_revision' OR original.definition->>'namespace_root' IS DISTINCT FROM d->>'namespace_root' OR original.definition->'dispatch_approval_policy' IS DISTINCT FROM d->'policy' OR EXISTS(SELECT 1 FROM delivery_ciphertexts WHERE (tenant_id,partner_id,actor_id,delivery_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id)) OR NOT freightctl_file_available(NEW.tenant_id,NEW.partner_id,original.file_id) THEN RAISE EXCEPTION 'review requires exact untouched authorized delivery' USING ERRCODE='23514';END IF;
  IF NOT EXISTS(SELECT 1 FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=(NEW.tenant_id,NEW.partner_id,original.file_id) AND d->'source'=jsonb_build_object('id',f.file_id::text,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id::text)) THEN RAISE EXCEPTION 'dispatch source must equal accepted file' USING ERRCODE='23514';END IF;
  recipient:='';IF original.definition ? 'encryption' THEN SELECT definition->>'fingerprint' INTO recipient FROM pgp_keys WHERE (tenant_id,partner_id,key_id,version)=(NEW.tenant_id,NEW.partner_id,(original.definition->'encryption'->'key'->>'id')::uuid,(original.definition->'encryption'->'key'->>'version')::integer) AND state='active' AND definition_hash=original.definition->'encryption'->'key'->>'hash' AND (valid_until IS NULL OR valid_until>clock_timestamp());IF recipient IS NULL THEN RAISE EXCEPTION 'dispatch recipient changed' USING ERRCODE='23514';END IF;END IF;
  expected:=freightctl_outbound_dispatch_expected_effect(original,recipient);
  IF d->'effect' IS DISTINCT FROM expected THEN RAISE EXCEPTION 'dispatch effects must equal exact intent' USING ERRCODE='23514';END IF;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.review_id,NEW.reviewer_id,NEW.delivery_id,NEW.definition,NEW.definition_hash,NEW.created_at,NEW.policy_revision) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.review_id,OLD.reviewer_id,OLD.delivery_id,OLD.definition,OLD.definition_hash,OLD.created_at,OLD.policy_revision) OR NEW.revision<>OLD.revision+1 THEN RAISE EXCEPTION 'dispatch review identity is immutable' USING ERRCODE='23514';END IF;
  IF NEW.state='withdrawn' AND OLD.state IN ('pending','approved') THEN IF a<>NEW.actor_id AND a<>NEW.reviewer_id THEN RAISE EXCEPTION 'only owner or named reviewer can withdraw' USING ERRCODE='42501';END IF;
  ELSIF NEW.state IN ('approved','rejected') AND OLD.state='pending' THEN
   IF a<>NEW.reviewer_id OR a=NEW.actor_id OR d->'policy' IS DISTINCT FROM freightctl_outbound_dispatch_policy_binding(NEW.tenant_id,NEW.partner_id) OR NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,a) AND c.authority_revision::text=d->>'reviewer_authority_revision' AND c.permissions @> ARRAY['inspect','workflow_approve']::text[] AND c.namespace_root='/' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) THEN RAISE EXCEPTION 'approval requires exact current independent dispatch reviewer' USING ERRCODE='42501';END IF;
   IF NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND c.authority_revision::text=d->>'authority_revision' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) THEN RAISE EXCEPTION 'dispatch author authority changed' USING ERRCODE='42501';END IF;
  ELSE RAISE EXCEPTION 'invalid dispatch review transition' USING ERRCODE='23514';END IF;
 END IF;RETURN NEW;
END $function$;

CREATE OR REPLACE FUNCTION public.freightctl_outbound_dispatch_effect_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE policy jsonb;
BEGIN
 IF TG_OP='INSERT' THEN
  PERFORM pg_advisory_xact_lock_shared(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':outbound-dispatch-policy',0));policy:=freightctl_outbound_dispatch_policy_binding(NEW.tenant_id,NEW.partner_id);
  IF coalesce(NEW.definition->'dispatch_approval_policy','{"revision":0,"mode":"author"}'::jsonb) IS DISTINCT FROM policy THEN RAISE EXCEPTION 'delivery must bind current dispatch policy' USING ERRCODE='23514';END IF;
 ELSIF NEW.state IN ('staging','publishing','succeeded') THEN
  -- Read-only reconciliation preserves an existing uncertain publication's
  -- integrity receipt. It cannot stage/send bytes or authorize another send.
  IF OLD.state='ambiguous' AND NEW.state='succeeded' AND NEW.observation->>'code'='remote_file_integrity_observed' AND NEW.observation->>'reconciled'='true' THEN RETURN NEW;END IF;
  IF NOT freightctl_outbound_dispatch_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id) THEN RAISE EXCEPTION 'current outbound dispatch approval required' USING ERRCODE='23514';END IF;
  IF NEW.fence>coalesce(freightctl_outbound_dispatch_attempts(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.delivery_id),NEW.fence) THEN RAISE EXCEPTION 'the dispatch approval covers no further attempt' USING ERRCODE='23514';END IF;
 END IF;RETURN NEW;
END $function$;
