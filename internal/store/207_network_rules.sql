-- Where this installation may connect for its tenants.
--
-- Tenants name the servers that their files go to and come from, and
-- freightctl connects to them from inside the operator's network. Until now
-- SFTP and FTPS reached this machine only, and the others any address, but
-- never a name. Now every kind of connection takes an address or a DNS name,
-- and the operator says once which networks may be reached.
--
-- ELI5: a courier with keys to your offices also carries parcels for other
-- people. They write the street on the parcel; you say which streets the
-- courier may enter. Without this list somebody could send a parcel to your
-- own accounts department and learn whether its door opens.
--
-- Rows are only ever added: the newest one counts, the older ones say who set
-- what and when. A row without a list says that the standard counts again,
-- which is the Internet and this machine, but nothing else inside the
-- operator's network. The rules belong to the installation and to no tenant.
-- A server may read them, and only whoever administers the database may add
-- one.
CREATE TABLE network_rules (
 revision bigint PRIMARY KEY CHECK(revision>=1),
 allow jsonb,
 set_by text NOT NULL,
 set_at timestamptz NOT NULL
);
ALTER TABLE network_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY servers_read ON network_rules FOR SELECT TO freightctl_runtime USING(true);
REVOKE ALL ON network_rules FROM PUBLIC;
GRANT SELECT ON network_rules TO freightctl_runtime;

-- The shape of a list. The server checks it again, in full, each time it
-- reads one, and connects to nothing if it cannot.
CREATE FUNCTION freightctl_network_rules_shape(a jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE r jsonb;n text;
BEGIN
 IF jsonb_typeof(a) IS DISTINCT FROM 'array' OR jsonb_array_length(a)>200 THEN RETURN false;END IF;
 FOR r IN SELECT value FROM jsonb_array_elements(a) LOOP
  IF jsonb_typeof(r) IS DISTINCT FROM 'object' OR jsonb_typeof(r->'network') IS DISTINCT FROM 'string'
   OR EXISTS(SELECT 1 FROM jsonb_object_keys(r) k WHERE k NOT IN ('network','ports','tenants')) THEN RETURN false;END IF;
  FOREACH n IN ARRAY ARRAY['ports','tenants'] LOOP
   IF r ? n AND (jsonb_typeof(r->n)<>'array' OR EXISTS(SELECT 1 FROM jsonb_array_elements(r->n) x WHERE jsonb_typeof(x)<>'string')) THEN RETURN false;END IF;
  END LOOP;
  n:=r->>'network';
  IF n NOT IN ('public','loopback') AND n<>(CASE WHEN position('/' in n)>0 THEN n::cidr::text ELSE host(n::inet) END) THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_text_representation THEN RETURN false;
END $$;

CREATE FUNCTION freightctl_network_rules_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'network rules are only ever added' USING ERRCODE='23514';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('freightctl:network-rules',0));
 IF NEW.revision<>(SELECT coalesce(max(revision),0)+1 FROM public.network_rules) THEN
  RAISE EXCEPTION 'network rules follow the ones before them' USING ERRCODE='23514';
 END IF;
 IF NEW.allow IS NOT NULL AND NOT public.freightctl_network_rules_shape(NEW.allow) THEN
  RAISE EXCEPTION 'malformed network rules' USING ERRCODE='23514';
 END IF;
 NEW.set_by:=session_user;NEW.set_at:=clock_timestamp();
 RETURN NEW;
END $$;
CREATE TRIGGER network_rules_guard BEFORE INSERT OR UPDATE OR DELETE ON network_rules FOR EACH ROW EXECUTE FUNCTION freightctl_network_rules_guard();
CREATE TRIGGER network_rules_kept BEFORE TRUNCATE ON network_rules FOR EACH STATEMENT EXECUTE FUNCTION freightctl_network_rules_guard();

-- "host:port" the way freightctl stores it: an IP address in its shortest
-- form, or a DNS name in lower case with at least two labels, the last of
-- which starts with a letter. internal/egress says the same in Go. Where the
-- address leads is judged when freightctl connects, not here.
CREATE FUNCTION freightctl_peer_address(a text) RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE h text;p text;ip inet;
BEGIN
 IF a IS NULL OR octet_length(a)>262 THEN RETURN false;END IF;
 IF left(a,1)='[' THEN h:=substring(a FROM '^\[([0-9a-f:.]+)\]:[0-9]+$');p:=substring(a FROM '\]:([0-9]+)$');
  IF h IS NULL OR position(':' in h)=0 THEN RETURN false;END IF;
 ELSE h:=substring(a FROM '^([a-z0-9.-]+):[0-9]+$');p:=substring(a FROM ':([0-9]+)$');END IF;
 IF h IS NULL OR p IS NULL OR p !~ '^[1-9][0-9]{0,4}$' OR p::integer>65535 THEN RETURN false;END IF;
 IF position(':' in h)=0 AND h ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$' THEN RETURN octet_length(h)<=253;END IF;
 ip:=h::inet;
 RETURN host(ip)=h AND h NOT IN ('0.0.0.0','::') AND NOT (family(ip)=4 AND ip<<='224.0.0.0/4'::inet)
  AND NOT (family(ip)=6 AND (ip<<='ff00::/8'::inet OR ip<<='::ffff:0:0/96'::inet OR (ip<<='::/96'::inet AND h<>'::1')));
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;

-- The three definitions whose address was a number, or this machine only.
CREATE OR REPLACE FUNCTION public.freightctl_as3_delivery_definition(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE a jsonb; dest jsonb; c jsonb; ref text; dir text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '7'::jsonb
 OR d->>'namespace_root' IS DISTINCT FROM '/'
 OR NOT freightctl_as1_keys(d-'dispatch_approval_policy',ARRAY['as3','authority_revision','destination','directory','filename','namespace_root','schema_version','source','storage_id'])
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR d->'directory' IS DISTINCT FROM '""'::jsonb
 OR jsonb_typeof(d->'filename') IS DISTINCT FROM 'string' OR coalesce(d->>'filename','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' OR right(d->>'filename',1)='.' THEN RETURN false;END IF;
 a:=d->'as3';dest:=a->'destination';c:=a->'receiver_contract';dir:=a->>'directory';
 IF NOT freightctl_as1_keys(a,ARRAY['destination','directory','partner_route','from','to','signer_certificate_reference','signer_certificate_sha256','signer_key_reference','recipient_certificate_reference','recipient_certificate_sha256','receipt_signer_certificate_reference','receipt_signer_certificate_sha256','envelope_profile','receiver_contract','signed_entity_sha256'])
 OR NOT freightctl_as1_keys(dest,ARRAY['address','server_name','mode','user','ca_reference','ca_sha256','password_reference','password_sha256'])
 OR coalesce(dest->>'mode','') NOT IN ('explicit','implicit')
 OR NOT freightctl_peer_address(dest->>'address')
 OR coalesce(dest->>'server_name','') !~ '^[A-Za-z0-9.:-]{1,253}$'
 OR jsonb_typeof(dest->'user') IS DISTINCT FROM 'string' OR octet_length(dest->>'user') NOT BETWEEN 1 AND 256 OR dest->>'user' ~ '[[:cntrl:]]'
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'password_sha256','') !~ '^[0-9a-f]{64}$'
 OR jsonb_typeof(a->'partner_route') IS DISTINCT FROM 'string' OR a->>'partner_route' !~ '^[a-z0-9][a-z0-9._-]{0,63}$'
 -- AS3 names: exact, unquoted atom text, 1-128 characters.
 OR jsonb_typeof(a->'from') IS DISTINCT FROM 'string' OR a->>'from' !~ '^[A-Za-z0-9!#$%&''*+./=?^_`{|}~-]{1,128}$'
 OR jsonb_typeof(a->'to') IS DISTINCT FROM 'string' OR a->>'to' !~ '^[A-Za-z0-9!#$%&''*+./=?^_`{|}~-]{1,128}$'
 OR coalesce(a->>'signer_certificate_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(a->>'recipient_certificate_sha256','') !~ '^[0-9a-f]{64}$'
 OR coalesce(a->>'receipt_signer_certificate_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(a->>'signed_entity_sha256','') !~ '^[0-9a-f]{64}$'
 OR jsonb_typeof(a->'envelope_profile') IS DISTINCT FROM 'string' OR a->>'envelope_profile' NOT IN ('','cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1')
 -- The partner's folder may be its account root: a partner account confined
 -- to its route folder sees that folder as "/".
 OR jsonb_typeof(a->'directory') IS DISTINCT FROM 'string' OR left(dir,1)<>'/' OR octet_length(dir)>512 OR dir ~ '[[:cntrl:]]'
 OR dir ~ '(^|/)\.\.?(/|$)' OR dir ~ '//' OR (dir<>'/' AND right(dir,1)='/') OR dir ~ '(^|/)\.freightctl(/|$)'
 OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','acceptance','ftp-226-stored','receipt','signed-mdn-sha256-pull') THEN RETURN false;END IF;
 IF (regexp_replace(dest->>'address','^.*:',''))::integer NOT BETWEEN 1 AND 65535 THEN RETURN false;END IF;
 FOREACH ref IN ARRAY ARRAY[dest->>'ca_reference',dest->>'password_reference',a->>'signer_certificate_reference',a->>'signer_key_reference',a->>'recipient_certificate_reference',a->>'receipt_signer_certificate_reference'] LOOP
  IF ref IS NULL OR left(ref,1)<>'/' OR octet_length(ref)>1024 OR ref ~ '[[:cntrl:]]' OR ref ~ '(^|/)\.\.?(/|$)' OR ref ~ '//' OR (ref<>'/' AND right(ref,1)='/') THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_bearer_dav_collection_connection(d jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE v jsonb; n text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR jsonb_typeof(d->'dav') IS DISTINCT FROM 'object' THEN RETURN false;END IF;
 IF ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1)<>ARRAY['dav','destination','directory','schema_version']::text[]
 OR jsonb_typeof(d->'schema_version') IS DISTINCT FROM 'number' OR d->>'schema_version'<>'4'
 OR d->'destination'<>'{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR jsonb_typeof(d->'directory') IS DISTINCT FROM 'string' OR octet_length(d->>'directory') NOT BETWEEN 1 AND 1024
 OR left(d->>'directory',1)<>'/' OR (d->>'directory'<>'/' AND right(d->>'directory',1)='/')
 OR d->>'directory' ~ '(^|/)[.]{1,2}(/|$)|//|[[:cntrl:]:\\]'
 OR ARRAY(SELECT jsonb_object_keys(d->'dav') ORDER BY 1)<>ARRAY['destination','schema_version']::text[]
 OR jsonb_typeof(d->'dav'->'schema_version') IS DISTINCT FROM 'number' OR d->'dav'->>'schema_version'<>'1'
 OR jsonb_typeof(d->'dav'->'destination') IS DISTINCT FROM 'object' THEN RETURN false;END IF;
 v:=d->'dav'->'destination';
 IF ARRAY(SELECT jsonb_object_keys(v) ORDER BY 1)<>ARRAY['address','ca_reference','ca_sha256','server_name','token_reference','token_sha256']::text[]
 OR EXISTS(SELECT 1 FROM jsonb_each(v) x WHERE jsonb_typeof(x.value)<>'string')
 OR v->>'ca_sha256' !~ '^[0-9a-f]{64}$' OR v->>'token_sha256' !~ '^[0-9a-f]{64}$' THEN RETURN false;END IF;
 FOREACH n IN ARRAY ARRAY['ca_reference','token_reference'] LOOP
  IF octet_length(v->>n) NOT BETWEEN 1 AND 1024 OR v->>n ~ '[[:cntrl:]]'
  OR NOT(left(v->>n,1)='/' OR (substring(v->>n,1,1) ~ '^[A-Za-z]$' AND substring(v->>n,2,1)=':' AND substring(v->>n,3,1) IN ('/',chr(92)))) THEN RETURN false;END IF;
 END LOOP;
 IF NOT freightctl_peer_address(v->>'address') THEN RETURN false;END IF;
 n:=v->>'server_name';
 IF octet_length(n) NOT BETWEEN 1 AND 253 THEN RETURN false;END IF;
 IF position(':' in n)>0 THEN
  IF host(n::inet)<>n THEN RETURN false;END IF;
 ELSE
  IF n !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$' THEN RETURN false;END IF;
 END IF;
 RETURN true;
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $function$;
CREATE OR REPLACE FUNCTION public.freightctl_scanner_definition_shape(d jsonb)
 RETURNS boolean
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
 SELECT CASE d->>'kind'
  WHEN 'clamd-instream-v1' THEN NOT d ? 'icap' AND coalesce(freightctl_absolute_reference(d->>'socket_reference'),false)
  WHEN 'icap-respmod-v1' THEN jsonb_typeof(d->'icap')='object'
   AND (SELECT count(*) FROM jsonb_object_keys(d->'icap'))=3
   AND d->>'socket_reference'=''
   AND public.freightctl_peer_address(d->'icap'->>'address')
   AND length(d->'icap'->>'server_name') BETWEEN 1 AND 253
   AND d->'icap'->>'server_name' ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
   AND length(d->'icap'->>'service') <= 512
   AND d->'icap'->>'service' ~ '^/[A-Za-z0-9._~!$&''()*+,;=:@%/?-]*$'
   AND d->>'expected_version' ~ '^[\x21\x23-\x5b\x5d-\x7e]{1,32}$'
  ELSE false
 END
$function$;

-- A connectivity test says why it did not even try.
CREATE OR REPLACE FUNCTION public.freightctl_onboarding_probe_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE e events;d jsonb;o jsonb;k text;
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'onboarding probes retain their history' USING ERRCODE='23514';END IF;
 SELECT * INTO e FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=(NEW.tenant_id,NEW.partner_id,NEW.changed_event_id,NEW.actor_id,NEW.probe_id,'OnboardingProbeChanged');
 IF e.payload->>'author_id' IS DISTINCT FROM NEW.actor_id::text THEN RAISE EXCEPTION 'probe requires its exact author' USING ERRCODE='23514';END IF;
 IF e.payload->>'id' IS DISTINCT FROM NEW.probe_id::text OR e.payload->'definition' IS DISTINCT FROM NEW.definition OR e.payload->>'definition_hash' IS DISTINCT FROM NEW.definition_hash OR e.payload->>'state' IS DISTINCT FROM NEW.state OR e.payload->>'revision' IS DISTINCT FROM NEW.revision::text OR e.payload->>'worker_key' IS DISTINCT FROM NEW.worker_key OR e.payload->>'lease_owner' IS DISTINCT FROM coalesce(NEW.lease_owner::text,'') OR (e.payload->>'lease_until')::timestamptz IS DISTINCT FROM NEW.lease_until OR (e.payload->>'started_at')::timestamptz IS DISTINCT FROM NEW.started_at OR (e.payload->>'completed_at')::timestamptz IS DISTINCT FROM NEW.completed_at OR e.payload->'observation' IS DISTINCT FROM NEW.observation OR (e.payload->>'created_at')::timestamptz IS DISTINCT FROM NEW.created_at THEN RAISE EXCEPTION 'probe requires its exact event' USING ERRCODE='23514';END IF;
 d:=NEW.definition;o:=NEW.observation;
 IF NEW.state IN ('running','succeeded') AND NOT freightctl_onboarding_probe_current(NEW.tenant_id,NEW.partner_id,NEW.actor_id,d) THEN RAISE EXCEPTION 'probe requires current bindings' USING ERRCODE='23514';END IF;
 IF ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1) IS DISTINCT FROM ARRAY['authority_revision','connection','plan','profile','requirement_id','schema_version']::text[] OR d->>'schema_version' IS DISTINCT FROM '1' OR d->>'profile' IS DISTINCT FROM 'sftp-readonly-v1' OR d->'plan'->>'id' IS DISTINCT FROM NEW.plan_id::text OR d->'plan'->>'version' IS DISTINCT FROM NEW.plan_version::text OR d->'connection'->>'id' IS DISTINCT FROM NEW.connection_id::text OR d->'connection'->>'version' IS DISTINCT FROM NEW.connection_version::text OR d->>'requirement_id' IS DISTINCT FROM NEW.requirement_id::text OR coalesce((d->>'authority_revision')::bigint,0)<1 THEN RAISE EXCEPTION 'invalid probe definition' USING ERRCODE='23514';END IF;
 FOREACH k IN ARRAY ARRAY['plan','connection'] LOOP
  IF jsonb_typeof(d->k) IS DISTINCT FROM 'object' OR ARRAY(SELECT jsonb_object_keys(d->k) ORDER BY 1) IS DISTINCT FROM ARRAY['hash','id','version']::text[] OR coalesce(d->k->>'hash','') !~ '^[0-9a-f]{64}$' THEN RAISE EXCEPTION 'invalid probe binding' USING ERRCODE='23514';END IF;
 END LOOP;
 IF ARRAY(SELECT jsonb_object_keys(o) ORDER BY 1) IS DISTINCT FROM ARRAY['code','directory_traversable','required_extensions','sftp_negotiated','ssh_identity_and_authentication']::text[] OR coalesce(o->>'code','') NOT IN ('awaiting_worker','probing','connectivity_verified','connection_failed','network_not_allowed','receiver_name_unknown','required_extensions_missing','directory_unavailable','binding_changed','lease_expired','probe_deadline_exceeded') THEN RAISE EXCEPTION 'invalid probe observation' USING ERRCODE='23514';END IF;
 FOREACH k IN ARRAY ARRAY['directory_traversable','required_extensions','sftp_negotiated','ssh_identity_and_authentication'] LOOP
  IF jsonb_typeof(o->k) IS DISTINCT FROM 'boolean' THEN RAISE EXCEPTION 'invalid probe check flag' USING ERRCODE='23514';END IF;
 END LOOP;
 IF (o->>'ssh_identity_and_authentication')::boolean IS DISTINCT FROM (o->>'sftp_negotiated')::boolean OR ((o->>'required_extensions')::boolean AND NOT (o->>'sftp_negotiated')::boolean) OR ((o->>'directory_traversable')::boolean AND NOT (o->>'required_extensions')::boolean)
 OR (o->>'code' IN ('awaiting_worker','probing','binding_changed','lease_expired','connection_failed','network_not_allowed','receiver_name_unknown') AND o IS DISTINCT FROM jsonb_build_object('code',o->>'code','ssh_identity_and_authentication',false,'sftp_negotiated',false,'required_extensions',false,'directory_traversable',false)) THEN RAISE EXCEPTION 'probe checks must follow the recorded profile' USING ERRCODE='23514';END IF;
 IF NEW.state='succeeded' AND (o->>'code'<>'connectivity_verified' OR NOT ((o->>'directory_traversable')::boolean AND (o->>'required_extensions')::boolean AND (o->>'sftp_negotiated')::boolean AND (o->>'ssh_identity_and_authentication')::boolean)) OR (NEW.state<>'succeeded' AND o->>'code'='connectivity_verified') THEN RAISE EXCEPTION 'probe success requires all checks' USING ERRCODE='23514';END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.state<>'queued' OR NEW.revision<>1 OR NEW.worker_key<>'' OR NEW.lease_owner IS NOT NULL OR NEW.lease_until IS NOT NULL OR NEW.started_at IS NOT NULL OR NEW.completed_at IS NOT NULL OR o IS DISTINCT FROM '{"code":"awaiting_worker","ssh_identity_and_authentication":false,"sftp_negotiated":false,"required_extensions":false,"directory_traversable":false}'::jsonb
   OR NOT EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id) AND c.authority_revision=(d->>'authority_revision')::bigint)
   OR NOT EXISTS(SELECT 1 FROM onboarding_plans p WHERE (p.tenant_id,p.partner_id,p.plan_id,p.version,p.definition_hash)=(NEW.tenant_id,NEW.partner_id,NEW.plan_id,NEW.plan_version,d->'plan'->>'hash') AND NOT EXISTS(SELECT 1 FROM onboarding_plans newer WHERE (newer.tenant_id,newer.partner_id,newer.plan_id)=(p.tenant_id,p.partner_id,p.plan_id) AND newer.version>p.version) AND EXISTS(SELECT 1 FROM jsonb_array_elements(p.definition->'requirements') r WHERE r->>'id'=NEW.requirement_id::text AND r->>'protocol'='sftp' AND r->>'direction'='send'))
   OR NOT EXISTS(SELECT 1 FROM connection_revisions c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.connection_id,c.version,c.definition_hash,c.state)=(NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.connection_id,NEW.connection_version,d->'connection'->>'hash','active')) THEN RAISE EXCEPTION 'probe intent requires current reviewed bindings' USING ERRCODE='23514';END IF;
 ELSE
  IF (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.probe_id,NEW.plan_id,NEW.plan_version,NEW.requirement_id,NEW.connection_id,NEW.connection_version,NEW.definition,NEW.definition_hash,NEW.created_at) IS DISTINCT FROM (OLD.tenant_id,OLD.partner_id,OLD.actor_id,OLD.probe_id,OLD.plan_id,OLD.plan_version,OLD.requirement_id,OLD.connection_id,OLD.connection_version,OLD.definition,OLD.definition_hash,OLD.created_at) OR NEW.revision<>OLD.revision+1 OR OLD.state NOT IN ('queued','running') THEN RAISE EXCEPTION 'probe definition and terminal results are immutable' USING ERRCODE='23514';END IF;
  IF OLD.state='queued' THEN
   IF NEW.worker_key !~ '^[A-Za-z0-9._:-]{1,128}$' THEN RAISE EXCEPTION 'probe work requires an operation key' USING ERRCODE='23514';END IF;
   IF NEW.state='running' THEN
    IF NEW.lease_owner IS NULL OR NEW.started_at IS NULL OR NEW.lease_until IS DISTINCT FROM NEW.started_at+interval '20 seconds' OR NEW.lease_until<=clock_timestamp() OR NEW.completed_at IS NOT NULL OR o IS DISTINCT FROM '{"code":"probing","ssh_identity_and_authentication":false,"sftp_negotiated":false,"required_extensions":false,"directory_traversable":false}'::jsonb THEN RAISE EXCEPTION 'invalid probe lease' USING ERRCODE='23514';END IF;
   ELSIF NEW.state<>'blocked' OR NEW.lease_owner IS NOT NULL OR NEW.lease_until IS NOT NULL OR NEW.started_at IS NOT NULL OR o->>'code'<>'binding_changed' OR NEW.completed_at IS NULL THEN RAISE EXCEPTION 'invalid queued probe transition' USING ERRCODE='23514';END IF;
  ELSE
   IF (NEW.worker_key,NEW.lease_owner,NEW.lease_until,NEW.started_at) IS DISTINCT FROM (OLD.worker_key,OLD.lease_owner,OLD.lease_until,OLD.started_at) OR NEW.completed_at IS NULL OR NEW.state NOT IN ('succeeded','failed','blocked','expired') THEN RAISE EXCEPTION 'probe result requires its exact fence' USING ERRCODE='23514';END IF;
   IF NEW.state='expired' THEN
    IF OLD.lease_until>clock_timestamp() OR o->>'code'<>'lease_expired' THEN RAISE EXCEPTION 'live probe cannot expire' USING ERRCODE='23514';END IF;
   ELSIF OLD.lease_until<=clock_timestamp() THEN RAISE EXCEPTION 'expired probe worker cannot complete' USING ERRCODE='23514';END IF;
  END IF;
 END IF;
 RETURN NEW;
END $function$;

REVOKE ALL ON FUNCTION freightctl_network_rules_shape(jsonb),freightctl_network_rules_guard(),freightctl_peer_address(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_peer_address(text) TO freightctl_runtime;
