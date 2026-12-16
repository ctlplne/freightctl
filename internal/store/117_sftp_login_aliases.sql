-- Migration 116 -> 117: SFTP login aliases (J07 cut-over).
-- A partner moved from an incumbent keeps signing in with the username it
-- already uses. An account manager names one alias per account; an SFTP
-- listener configured for exactly one tenant and partner resolves a plain
-- username there, and only there, to that account, whose own registered key
-- must still verify. Like a forwarding note on a door: it only says which
-- room the old name now means, and the room's lock is unchanged.
CREATE TABLE sftp_login_aliases (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, actor_id uuid NOT NULL,
 alias text NOT NULL CHECK(alias ~ '^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$' AND alias !~ '^[0-9a-f]{8}-'),
 set_event_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,partner_id,alias),
 UNIQUE(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,set_event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
ALTER TABLE sftp_login_aliases ENABLE ROW LEVEL SECURITY;
ALTER TABLE sftp_login_aliases FORCE ROW LEVEL SECURITY;
-- Resolution happens before an actor is known: the scope is the configured
-- tenant and partner only.
CREATE POLICY sftp_login_alias_scope ON sftp_login_aliases USING(
 tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
 AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid);
REVOKE ALL ON sftp_login_aliases FROM PUBLIC;
GRANT SELECT,INSERT ON sftp_login_aliases TO freightctl_runtime;

CREATE FUNCTION freightctl_sftp_login_alias_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE manager uuid:=nullif(current_setting('freightctl.actor_id',true),'')::uuid;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'SFTP login aliases are set once' USING ERRCODE='23514'; END IF;
 IF manager IS NULL OR NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,manager)
   AND ('accounts_manage'=ANY(c.permissions) OR 'admin'=ANY(c.permissions)))
  OR NOT EXISTS(SELECT 1 FROM events e WHERE (e.tenant_id,e.partner_id,e.event_id,e.actor_id,e.kind)=(NEW.tenant_id,NEW.partner_id,NEW.set_event_id,manager,'SFTPLoginAliasSet')
   AND e.resource_id::text=NEW.actor_id::text AND e.payload=jsonb_build_object('alias',NEW.alias,'account_id',NEW.actor_id::text))
 THEN RAISE EXCEPTION 'an SFTP login alias needs an account manager and its exact event' USING ERRCODE='23514'; END IF;
 NEW.created_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER sftp_login_alias_guard BEFORE INSERT OR UPDATE OR DELETE ON sftp_login_aliases
 FOR EACH ROW EXECUTE FUNCTION freightctl_sftp_login_alias_guard();

CREATE FUNCTION freightctl_sftp_login_alias_event_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM sftp_login_aliases a WHERE (a.tenant_id,a.partner_id,a.set_event_id)=(NEW.tenant_id,NEW.partner_id,NEW.event_id))
 THEN RAISE EXCEPTION 'an SFTP login alias event requires its alias row' USING ERRCODE='23514'; END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER sftp_login_alias_event_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
 WHEN(NEW.kind='SFTPLoginAliasSet') EXECUTE FUNCTION freightctl_sftp_login_alias_event_complete();
REVOKE ALL ON FUNCTION freightctl_sftp_login_alias_guard(),freightctl_sftp_login_alias_event_complete() FROM PUBLIC;
