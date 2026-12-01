-- Saved report selectors are immutable and actor-owned. Their relative window
-- becomes an absolute half-open UTC interval only when a run is requested.
CREATE TABLE activity_report_definitions (
 tenant_id uuid NOT NULL, partner_id uuid NOT NULL, definition_id uuid NOT NULL, actor_id uuid NOT NULL,
 request_key text NOT NULL CHECK(request_key~'^[A-Za-z0-9._:-]{1,128}$'),
 definition_wire text NOT NULL CHECK(octet_length(definition_wire) BETWEEN 1 AND 4096 AND jsonb_typeof(definition_wire::jsonb)='object'),
 definition_hash text NOT NULL CHECK(definition_hash=encode(sha256(convert_to(definition_wire,'UTF8')),'hex')),
 created_at timestamptz NOT NULL, event_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,partner_id,definition_id),
 UNIQUE(tenant_id,partner_id,actor_id,request_key),
 FOREIGN KEY(tenant_id,partner_id,actor_id) REFERENCES credentials(tenant_id,partner_id,actor_id),
 FOREIGN KEY(tenant_id,partner_id,event_id) REFERENCES events(tenant_id,partner_id,event_id)
);
ALTER TABLE activity_report_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE activity_report_definitions FORCE ROW LEVEL SECURITY;
CREATE POLICY scope ON activity_report_definitions
 USING(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
  AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid)
 WITH CHECK(tenant_id=nullif(current_setting('freightctl.tenant_id',true),'')::uuid
  AND partner_id=nullif(current_setting('freightctl.partner_id',true),'')::uuid
  AND actor_id=nullif(current_setting('freightctl.actor_id',true),'')::uuid);
REVOKE ALL ON activity_report_definitions FROM PUBLIC;
GRANT SELECT,INSERT ON activity_report_definitions TO freightctl_runtime;

CREATE FUNCTION freightctl_report_definition_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE e jsonb;d jsonb;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'saved report definition is immutable' USING ERRCODE='23514';END IF;
 PERFORM freightctl_authority_read_lock(NEW.tenant_id,NEW.partner_id);
 d:=NEW.definition_wire::jsonb;
 IF d-ARRAY['request_key','name','actor_id','resource_id','kinds','window_seconds'] IS DISTINCT FROM '{}'::jsonb
  OR d->>'request_key' IS DISTINCT FROM NEW.request_key
  OR coalesce(d->>'name','') !~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$'
  OR jsonb_typeof(d->'kinds') IS DISTINCT FROM 'array' OR jsonb_array_length(d->'kinds') NOT BETWEEN 1 AND 16
  OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(d->'kinds') k WHERE k !~ '^[A-Za-z][A-Za-z0-9_.:-]{0,127}$')
  OR jsonb_typeof(d->'window_seconds') IS DISTINCT FROM 'number'
  OR coalesce(d->>'window_seconds','') !~ '^[0-9]{1,7}$'
  OR (d->>'window_seconds')::integer NOT BETWEEN 1 AND 2678400
  OR (d ? 'actor_id' AND coalesce(d->>'actor_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
  OR (d ? 'resource_id' AND coalesce(d->>'resource_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') THEN
  RAISE EXCEPTION 'invalid saved report selectors' USING ERRCODE='23514';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id)
  AND c.namespace_root='/' AND 'audit_read'=ANY(c.permissions) AND c.revoked_at IS NULL
  AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())) THEN
  RAISE EXCEPTION 'current root audit reader required' USING ERRCODE='42501';
 END IF;
 SELECT payload INTO e FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
  (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.definition_id,'ActivityReportDefinitionSaved');
 IF e-'created_at' IS DISTINCT FROM jsonb_build_object('schema_version',1,'definition',d,'definition_hash',NEW.definition_hash,
   'request_key',NEW.request_key) OR (e->>'created_at')::timestamptz IS DISTINCT FROM NEW.created_at THEN
  RAISE EXCEPTION 'saved report requires its exact original event' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER report_definition_guard BEFORE INSERT OR UPDATE OR DELETE ON activity_report_definitions
 FOR EACH ROW EXECUTE FUNCTION freightctl_report_definition_guard();

CREATE FUNCTION freightctl_report_definition_complete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM activity_report_definitions d WHERE
  (d.tenant_id,d.partner_id,d.actor_id,d.definition_id,d.event_id)=
  (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.resource_id,NEW.event_id)) THEN
  RAISE EXCEPTION 'saved report event requires its projection' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER report_definition_complete AFTER INSERT ON events DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN(NEW.kind='ActivityReportDefinitionSaved') EXECUTE FUNCTION freightctl_report_definition_complete();
REVOKE ALL ON FUNCTION freightctl_report_definition_guard(),freightctl_report_definition_complete() FROM PUBLIC;
