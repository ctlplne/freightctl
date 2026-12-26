-- Migration 215: SSH keys without a shell on the server.
--
-- A key for SFTP could be registered only by somebody who sat at the server and held
-- the administrator's database reference and the account's credential. Now people add
-- keys to their own account, and managers of accounts add them for others, in the
-- browser, over the API or on the command line.
--
-- ELI5: a public key is a lock that somebody hands in, and only they have the key
-- that fits. People hand in locks for their own door. A manager may do it for others,
-- as long as that door leads nowhere they may not go themselves.
ALTER TABLE ssh_keys ADD COLUMN label text NOT NULL DEFAULT '' CHECK(octet_length(label)<=128 AND label !~ '[[:cntrl:]]');
ALTER TABLE ssh_keys ADD COLUMN enrolled_by uuid;
ALTER TABLE ssh_keys ADD COLUMN enrolled_at timestamptz;
ALTER TABLE ssh_keys ADD COLUMN last_used_at timestamptz;
CREATE INDEX ssh_keys_account ON ssh_keys(tenant_id,partner_id,actor_id) WHERE revoked_at IS NULL;

-- Whoever has a key of an account can do what the account can. So a manager looks
-- after the keys of an account only if they have all of its rights themselves; the
-- right to operate is the one that every manager may give (migration 212).
CREATE FUNCTION freightctl_may_keep_keys(t uuid,p uuid,account uuid) RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
 SELECT (t,p)=(nullif(current_setting('freightctl.tenant_id',true),'')::uuid,nullif(current_setting('freightctl.partner_id',true),'')::uuid)
  AND EXISTS(SELECT 1 FROM public.credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(t,p,account) AND c.revoked_at IS NULL
   AND (c.actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid
    OR public.freightctl_account_manager(t,p) AND EXISTS(SELECT 1 FROM public.credentials m WHERE (m.tenant_id,m.partner_id,m.actor_id)=(t,p,nullif(current_setting('freightctl.actor_id',true),'')::uuid) AND c.permissions <@ (m.permissions||'operate'::text))))
$$;

CREATE OR REPLACE FUNCTION freightctl_ssh_key_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE e jsonb;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (to_jsonb(NEW)-ARRAY['revoked_at','changed_event_id','last_used_at']) IS DISTINCT FROM (to_jsonb(OLD)-ARRAY['revoked_at','changed_event_id','last_used_at']) THEN RAISE EXCEPTION 'SSH key identity is immutable' USING ERRCODE='23514';END IF;
  -- That a key was used is noted at most once an hour, and needs no event.
  IF NEW.revoked_at IS NOT DISTINCT FROM OLD.revoked_at AND NEW.changed_event_id=OLD.changed_event_id THEN
   IF OLD.revoked_at IS NOT NULL OR NEW.last_used_at IS NULL OR NEW.last_used_at NOT BETWEEN clock_timestamp()-interval '1 minute' AND clock_timestamp() OR OLD.last_used_at>NEW.last_used_at-interval '1 hour' THEN RAISE EXCEPTION 'invalid note that an SSH key was used' USING ERRCODE='23514';END IF;
   RETURN NEW;
  END IF;
  IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.last_used_at IS DISTINCT FROM OLD.last_used_at THEN RAISE EXCEPTION 'a removed SSH key stays removed' USING ERRCODE='23514';END IF;
 ELSE
  IF NEW.revoked_at IS NOT NULL OR NEW.last_used_at IS NOT NULL OR NEW.enrolled_by IS DISTINCT FROM nullif(current_setting('freightctl.actor_id',true),'')::uuid OR NEW.enrolled_at IS NULL OR NEW.enrolled_at NOT BETWEEN clock_timestamp()-interval '1 minute' AND clock_timestamp() OR NEW.label='' THEN RAISE EXCEPTION 'a new SSH key says who added it, when and as what' USING ERRCODE='23514';END IF;
  IF NEW.fingerprint<>'SHA256:'||rtrim(encode(sha256(NEW.public_wire),'base64'),'=') THEN RAISE EXCEPTION 'the fingerprint belongs to another SSH key' USING ERRCODE='23514';END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text||':'||NEW.partner_id::text||':ssh-keys',0));
  IF (SELECT count(*) FROM public.ssh_keys k WHERE (k.tenant_id,k.partner_id,k.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND k.revoked_at IS NULL)>=50 THEN RAISE EXCEPTION 'an account keeps at most fifty SSH keys' USING ERRCODE='54000';END IF;
 END IF;
 SELECT payload INTO e FROM public.events WHERE (tenant_id,partner_id,event_id,resource_id,kind,actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,NEW.key_id,CASE WHEN NEW.revoked_at IS NULL THEN 'SSHKeyEnrolled' ELSE 'SSHKeyRevoked' END,nullif(current_setting('freightctl.actor_id',true),'')::uuid);
 IF e IS NULL OR e IS DISTINCT FROM jsonb_strip_nulls(jsonb_build_object('actor_id',NEW.actor_id,'fingerprint',NEW.fingerprint,'public_sha256',encode(sha256(NEW.public_wire),'hex'),'label',CASE WHEN NEW.revoked_at IS NULL THEN NEW.label END)) THEN RAISE EXCEPTION 'SSH key state requires its exact journal event' USING ERRCODE='23514';END IF;
 IF NOT public.freightctl_may_keep_keys(NEW.tenant_id,NEW.partner_id,NEW.actor_id) THEN RAISE EXCEPTION 'the keys of this account are for its owner, or a manager who has all of its rights' USING ERRCODE='42501';END IF;
 RETURN NEW;
END $$;

-- The row rules of the table keep every workspace to itself; the guard above says who
-- may change what in it.
GRANT INSERT(tenant_id,partner_id,key_id,actor_id,fingerprint,public_wire,changed_event_id,label,enrolled_by,enrolled_at) ON ssh_keys TO freightctl_runtime;
GRANT UPDATE(revoked_at,changed_event_id,last_used_at) ON ssh_keys TO freightctl_runtime;
