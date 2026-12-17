-- A OneDrive for Business or SharePoint folder as a read-only collection
-- source (connection schema 5, step kind msgraph.collect): the connection
-- names one drive, the three pinned Microsoft services (Entra ID token
-- service, Graph, the drive's content host) and the application's pinned
-- certificate credential; its directory "/<folder>" is the one folder files
-- are read from by name against an immutable SHA-256 manifest. The
-- connection can never become a delivery endpoint. Existing connection,
-- collection, custody, event, approval and RLS guards remain enforced.
--
-- Like a library card for one shelf: it lets freightctl take down the
-- books a packing list names, from that shelf only, and put nothing back.
CREATE FUNCTION freightctl_graph_collection_connection(d jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE g jsonb; dest jsonb; segment text; peer text; ref text;
BEGIN
 IF jsonb_typeof(d) IS DISTINCT FROM 'object' OR d->'schema_version' IS DISTINCT FROM '5'::jsonb
 OR ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1) IS DISTINCT FROM ARRAY['destination','directory','graph_drive','schema_version']::text[]
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR jsonb_typeof(d->'directory') IS DISTINCT FROM 'string' OR octet_length(d->>'directory')>401
 OR d->>'directory' !~ '^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$' THEN RETURN false;END IF;
 g:=d->'graph_drive';dest:=g->'destination';
 IF jsonb_typeof(g) IS DISTINCT FROM 'object' OR ARRAY(SELECT jsonb_object_keys(g) ORDER BY 1) IS DISTINCT FROM ARRAY['destination','schema_version']::text[]
 OR g->'schema_version' IS DISTINCT FROM '1'::jsonb OR jsonb_typeof(dest) IS DISTINCT FROM 'object'
 OR ARRAY(SELECT jsonb_object_keys(dest) ORDER BY 1) IS DISTINCT FROM ARRAY['address','ca_reference','ca_sha256','client_id','content_address','content_server_name','credential_reference','credential_sha256','drive_id','server_name','tenant_id','token_address','token_server_name']::text[]
 OR coalesce(dest->>'tenant_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
 OR coalesce(dest->>'client_id','') !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
 OR coalesce(dest->>'drive_id','') !~ '^[A-Za-z0-9!_-]{1,128}$'
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'credential_sha256','') !~ '^[0-9a-f]{64}$'
 OR dest->>'ca_reference'=dest->>'credential_reference' THEN RETURN false;END IF;
 FOREACH ref IN ARRAY ARRAY[dest->>'ca_reference',dest->>'credential_reference'] LOOP
  IF ref IS NULL OR left(ref,1)<>'/' OR octet_length(ref)>1024 OR ref ~ '[[:cntrl:]]' OR ref ~ '(^|/)\.\.?(/|$)' OR ref ~ '//' OR (ref<>'/' AND right(ref,1)='/') THEN RETURN false;END IF;
 END LOOP;
 FOREACH peer IN ARRAY ARRAY['','token_','content_'] LOOP
  IF coalesce(dest->>(peer||'address'),'') !~ '^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]{2,45}\]):[0-9]{1,5}$'
  OR (regexp_replace(dest->>(peer||'address'),'^.*:',''))::integer NOT BETWEEN 1 AND 65535 OR regexp_replace(dest->>(peer||'address'),'^.*:','') ~ '^0'
  OR octet_length(coalesce(dest->>(peer||'server_name'),''))>253
  OR coalesce(dest->>(peer||'server_name'),'') !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
  OR dest->>(peer||'server_name') ~ '^[0-9.]+$' THEN RETURN false;END IF;
 END LOOP;
 FOREACH segment IN ARRAY string_to_array(substr(d->>'directory',2),'/') LOOP
  IF segment IN ('.','..') OR octet_length(segment)>255 THEN RETURN false;END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range OR invalid_regular_expression THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION freightctl_graph_collection_connection(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION freightctl_graph_collection_connection(jsonb) TO freightctl_runtime;
-- PostgreSQL checks EXECUTE on functions a table constraint references.
GRANT EXECUTE ON FUNCTION freightctl_graph_collection_connection(jsonb) TO freightctl_connection_writer;

ALTER TABLE connection_revisions ADD CONSTRAINT graph_collection_connection_shape
 CHECK(CASE WHEN definition ? 'graph_drive' OR definition->>'schema_version'='5'
 THEN freightctl_graph_collection_connection(definition) ELSE true END);

CREATE OR REPLACE FUNCTION freightctl_ftps_connection_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d jsonb:=NEW.definition;f jsonb;dest jsonb;c jsonb;
BEGIN
 -- Only the exact read-only local shape may enter the existing connection registry.
 IF freightctl_graph_collection_connection(d) THEN RETURN NEW;END IF;
 IF freightctl_dav_collection_connection(d) THEN RETURN NEW;END IF;
 IF freightctl_local_collection_connection(d) THEN RETURN NEW;END IF;
 IF d->>'schema_version'='1' AND NOT d ? 'ftps' THEN RETURN NEW;END IF;
 IF d->>'schema_version' IS DISTINCT FROM '2' THEN RAISE EXCEPTION 'unsupported delivery protocol definition' USING ERRCODE='23514';END IF;
 f:=d->'ftps';dest:=f->'destination';c:=f->'receiver_contract';
 IF ARRAY(SELECT jsonb_object_keys(d) ORDER BY 1) IS DISTINCT FROM ARRAY['destination','directory','ftps','schema_version']::text[]
 OR d->'destination' IS DISTINCT FROM '{"address":"","user":"","host":{"Wire":null,"Fingerprint":""},"key_reference":"","key_fingerprint":""}'::jsonb
 OR ARRAY(SELECT jsonb_object_keys(f) ORDER BY 1) IS DISTINCT FROM ARRAY['destination','receiver_contract','staging_directory']::text[]
 OR ARRAY(SELECT jsonb_object_keys(dest) ORDER BY 1) IS DISTINCT FROM ARRAY['address','ca_reference','ca_sha256','mode','password_reference','password_sha256','server_name','user']::text[]
 OR coalesce(dest->>'mode','') NOT IN ('explicit','implicit')
 OR coalesce(dest->>'ca_sha256','') !~ '^[0-9a-f]{64}$' OR coalesce(dest->>'password_sha256','') !~ '^[0-9a-f]{64}$'
 OR coalesce(c->>'document_sha256','') !~ '^[0-9a-f]{64}$'
 OR c IS DISTINCT FROM jsonb_build_object('schema_version',1,'document_sha256',c->>'document_sha256','staging_visibility','receiver-private','rename','may-replace','duplicates','receiver-deduplicates-delivery-id','receipt','exact-readback')
 OR coalesce(f->>'staging_directory','')='' OR coalesce(d->>'directory','')='' OR f->>'staging_directory'=d->>'directory'
 THEN RAISE EXCEPTION 'invalid distinct FTPS receiver contract' USING ERRCODE='23514';END IF;
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION freightctl_collection_protocol_matches(source jsonb,c connection_revisions) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(CASE WHEN jsonb_typeof(source->'connection')='object'
 THEN ARRAY(SELECT jsonb_object_keys(source->'connection') ORDER BY 1)=ARRAY['hash','id','version']::text[] ELSE false END
 AND CASE WHEN c.definition->>'schema_version'='1' AND NOT c.definition ? 'ftps' AND NOT c.definition ? 'local' AND NOT c.definition ? 'dav' THEN source->>'kind'='sftp.collect'
 WHEN c.definition->>'schema_version'='2' AND c.definition ? 'ftps' AND NOT c.definition ? 'local' AND NOT c.definition ? 'dav' THEN source->>'kind'='ftps.collect'
 WHEN NOT c.definition ? 'dav' AND freightctl_local_collection_connection(c.definition) THEN source->>'kind'='local.collect' AND source->>'completion_contract' IN ('immutable-files-sha256-manifest-v1','immutable-files-sha256-scheduled-manifest-v1')
 WHEN freightctl_dav_collection_connection(c.definition) THEN source->>'kind'='webdav.collect' AND source->>'completion_contract'='immutable-files-sha256-manifest-v1'
 WHEN freightctl_graph_collection_connection(c.definition) THEN source->>'kind'='msgraph.collect' AND source->>'completion_contract'='immutable-files-sha256-manifest-v1'
 ELSE false END,false)
$$;

CREATE OR REPLACE FUNCTION freightctl_collection_connection_view(c connection_revisions) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN c.definition->>'schema_version'='1' AND NOT c.definition ? 'ftps' AND NOT c.definition ? 'local' AND NOT c.definition ? 'dav' THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',c.definition->'destination'->>'address','user',c.definition->'destination'->>'user','directory',c.definition->>'directory','host_fingerprint',c.definition->'destination'->'host'->>'Fingerprint','key_fingerprint',c.definition->'destination'->>'key_fingerprint')
 WHEN c.definition->>'schema_version'='2' AND c.definition ? 'ftps' AND NOT c.definition ? 'local' AND NOT c.definition ? 'dav' THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',c.definition->'ftps'->'destination'->>'address','user',c.definition->'ftps'->'destination'->>'user','directory',c.definition->>'directory','host_fingerprint','','key_fingerprint','','protocol','ftps',
 'ftps',jsonb_build_object('mode',c.definition->'ftps'->'destination'->>'mode','server_name',c.definition->'ftps'->'destination'->>'server_name','ca_sha256',c.definition->'ftps'->'destination'->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(c.definition->'ftps'->'destination'->>'ca_reference','UTF8')),'hex'),'password_reference_sha256',encode(sha256(convert_to(c.definition->'ftps'->'destination'->>'password_reference','UTF8')),'hex'),'staging_directory',c.definition->'ftps'->>'staging_directory','receiver_contract',c.definition->'ftps'->'receiver_contract'))
 WHEN NOT c.definition ? 'dav' AND freightctl_local_collection_connection(c.definition) THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address','','user','','directory','/','host_fingerprint','','key_fingerprint','','protocol','local',
 'local',jsonb_build_object('profile','freightctl-local-collection-source-v1','root_reference_sha256',encode(sha256(convert_to(c.definition->'local'->>'root_reference','UTF8')),'hex'),'configuration_sha256',c.definition->'local'->>'configuration_sha256','root_fingerprint',c.definition->'local'->>'root_fingerprint','read_only',true))
 WHEN c.definition->'dav'->>'schema_version'='2' AND freightctl_dav_collection_connection(c.definition) THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',c.definition->'dav'->'destination'->>'address','user',c.definition->'dav'->'destination'->>'user','directory',c.definition->>'directory','host_fingerprint','','key_fingerprint','','protocol','webdav',
 'dav',jsonb_build_object('profile','freightctl-webdav-basic-collection-source-v1','server_name',c.definition->'dav'->'destination'->>'server_name','ca_sha256',c.definition->'dav'->'destination'->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(c.definition->'dav'->'destination'->>'ca_reference','UTF8')),'hex'),'read_only',true,'authentication','basic','password_reference_sha256',encode(sha256(convert_to(c.definition->'dav'->'destination'->>'password_reference','UTF8')),'hex')))
 WHEN freightctl_bearer_dav_collection_connection(c.definition) THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',c.definition->'dav'->'destination'->>'address','user','','directory',c.definition->>'directory','host_fingerprint','','key_fingerprint','','protocol','webdav',
 'dav',jsonb_build_object('profile','freightctl-webdav-collection-source-v1','server_name',c.definition->'dav'->'destination'->>'server_name','ca_sha256',c.definition->'dav'->'destination'->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(c.definition->'dav'->'destination'->>'ca_reference','UTF8')),'hex'),'token_reference_sha256',encode(sha256(convert_to(c.definition->'dav'->'destination'->>'token_reference','UTF8')),'hex'),'read_only',true))
 WHEN freightctl_graph_collection_connection(c.definition) THEN
 jsonb_build_object('id',c.connection_id,'version',c.version,'definition_hash',c.definition_hash,'state',c.state,'revision',c.revision,'address',c.definition->'graph_drive'->'destination'->>'address','user',c.definition->'graph_drive'->'destination'->>'client_id','directory',c.definition->>'directory','host_fingerprint','','key_fingerprint','','protocol','msgraph-drive',
 'graph_drive',jsonb_build_object('profile','freightctl-msgraph-drive-collection-source-v1','server_name',c.definition->'graph_drive'->'destination'->>'server_name',
  'token_address',c.definition->'graph_drive'->'destination'->>'token_address','token_server_name',c.definition->'graph_drive'->'destination'->>'token_server_name',
  'content_address',c.definition->'graph_drive'->'destination'->>'content_address','content_server_name',c.definition->'graph_drive'->'destination'->>'content_server_name',
  'ca_sha256',c.definition->'graph_drive'->'destination'->>'ca_sha256','ca_reference_sha256',encode(sha256(convert_to(c.definition->'graph_drive'->'destination'->>'ca_reference','UTF8')),'hex'),
  'credential_reference_sha256',encode(sha256(convert_to(c.definition->'graph_drive'->'destination'->>'credential_reference','UTF8')),'hex'),'credential_sha256',c.definition->'graph_drive'->'destination'->>'credential_sha256',
  'tenant_id',c.definition->'graph_drive'->'destination'->>'tenant_id','client_id',c.definition->'graph_drive'->'destination'->>'client_id','drive_id',c.definition->'graph_drive'->'destination'->>'drive_id','read_only',true)) END
$$;
