-- Let read-only WebDAV and Microsoft Graph (OneDrive/SharePoint) sources
-- wait for a scheduled, due-named ready manifest, exactly as SFTP, FTPS and
-- local sources already can.
--
-- ELI5: a schedule is a delivery slot ("the 06:00 batch"). The producer
-- drops its files and then a small "ready" note named for that slot, such as
-- batch-20261218T060000Z.ready.json. freightctl knocks on the door every
-- poll interval: no note yet means "keep waiting" until the arrival cutoff,
-- then the slot is marked missing. A note means the batch it lists is
-- copied, verified byte for byte, and taken into custody.
--
-- Only the kind lists change. Each source still needs its own exact
-- approved read-only connection revision (protocol_matches), the due-token
-- manifest pattern, the bounded file/batch limits, a writable target, the
-- current authority and the same row-level security. These sources still
-- cannot recurse, list folders, write, delete or deliver.

CREATE OR REPLACE FUNCTION freightctl_collection_protocol_matches(source jsonb,c connection_revisions) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(CASE WHEN jsonb_typeof(source->'connection')='object'
 THEN ARRAY(SELECT jsonb_object_keys(source->'connection') ORDER BY 1)=ARRAY['hash','id','version']::text[] ELSE false END
 AND CASE WHEN c.definition->>'schema_version'='1' AND NOT c.definition ? 'ftps' AND NOT c.definition ? 'local' AND NOT c.definition ? 'dav' THEN source->>'kind'='sftp.collect'
 WHEN c.definition->>'schema_version'='2' AND c.definition ? 'ftps' AND NOT c.definition ? 'local' AND NOT c.definition ? 'dav' THEN source->>'kind'='ftps.collect'
 WHEN NOT c.definition ? 'dav' AND freightctl_local_collection_connection(c.definition) THEN source->>'kind'='local.collect' AND source->>'completion_contract' IN ('immutable-files-sha256-manifest-v1','immutable-files-sha256-scheduled-manifest-v1')
 WHEN freightctl_dav_collection_connection(c.definition) THEN source->>'kind'='webdav.collect' AND source->>'completion_contract' IN ('immutable-files-sha256-manifest-v1','immutable-files-sha256-scheduled-manifest-v1')
 WHEN freightctl_graph_collection_connection(c.definition) THEN source->>'kind'='msgraph.collect' AND source->>'completion_contract' IN ('immutable-files-sha256-manifest-v1','immutable-files-sha256-scheduled-manifest-v1')
 ELSE false END,false)
$$;

CREATE OR REPLACE FUNCTION freightctl_scheduled_source_shape(source jsonb) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
 SELECT coalesce(ARRAY(SELECT jsonb_object_keys(source) ORDER BY 1)=ARRAY['completion_contract','connection','kind','manifest','max_file_bytes','max_files','max_total_bytes','target_directory']::text[]
 AND ARRAY(SELECT jsonb_object_keys(source->'connection') ORDER BY 1)=ARRAY['hash','id','version']::text[]
 AND source->>'kind' IN ('sftp.collect','ftps.collect','local.collect','webdav.collect','msgraph.collect') AND source->>'completion_contract'='immutable-files-sha256-scheduled-manifest-v1'
 AND freightctl_collection_manifest_pattern(source->>'completion_contract',source->>'manifest')
 AND jsonb_typeof(source->'max_files')='number' AND (source->>'max_files')::integer BETWEEN 1 AND 64
 AND jsonb_typeof(source->'max_file_bytes')='number' AND (source->>'max_file_bytes')::bigint BETWEEN 1 AND 1073741824
 AND jsonb_typeof(source->'max_total_bytes')='number' AND (source->>'max_total_bytes')::bigint BETWEEN 1 AND (source->>'max_files')::bigint*(source->>'max_file_bytes')::bigint,false)
$$;

CREATE OR REPLACE FUNCTION freightctl_schedule_collection_config_default(t uuid,p uuid,a uuid,d jsonb) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT CASE WHEN NOT (d ? 'collection') THEN coalesce(d->'source'->>'kind','')='' AND NOT EXISTS(SELECT 1 FROM workflow_revisions w WHERE (w.tenant_id,w.partner_id,w.actor_id,w.workflow_id,w.version)=(t,p,a,(d->'workflow'->>'id')::uuid,(d->'workflow'->>'version')::integer) AND w.definition ? 'source')
 ELSE
 freightctl_scheduled_source_shape(d->'collection'->'source')
 AND ARRAY(SELECT jsonb_object_keys(d->'collection') ORDER BY 1)=ARRAY['arrival','source','source_connection']::text[]
 AND ARRAY(SELECT jsonb_object_keys(d->'collection'->'arrival') ORDER BY 1)=ARRAY['arrival_deadline_seconds','late_after_seconds','poll_interval_seconds']::text[]
 AND (d->'collection'->'arrival'->>'late_after_seconds')::integer>=0
 AND (d->'collection'->'arrival'->>'arrival_deadline_seconds')::integer>(d->'collection'->'arrival'->>'late_after_seconds')::integer
 AND (d->'collection'->'arrival'->>'arrival_deadline_seconds')::integer<(d->>'execution_deadline_seconds')::integer
 AND (d->'collection'->'arrival'->>'poll_interval_seconds')::integer BETWEEN 1 AND least(3600,(d->'collection'->'arrival'->>'arrival_deadline_seconds')::integer)
 AND ((d->'collection'->'arrival'->>'arrival_deadline_seconds')::integer+(d->'collection'->'arrival'->>'poll_interval_seconds')::integer-1)/(d->'collection'->'arrival'->>'poll_interval_seconds')::integer+1<=65536
 AND d->'source'->>'kind'=d->'collection'->'source'->>'kind' AND d->'source'->>'kind' IN ('sftp.collect','ftps.collect','local.collect','webdav.collect','msgraph.collect') AND d->'source'->>'recursive'='false' AND d->'source'->>'filename_regex'=''
 AND d->'source'->>'directory'=d->'collection'->'source'->>'target_directory' AND d->'source'->>'filename_pattern'=d->'collection'->'source'->>'manifest'
 AND d->>'max_files_per_occurrence'=d->'collection'->'source'->>'max_files'
 AND EXISTS(SELECT 1 FROM workflow_revisions w JOIN connection_revisions c ON (c.tenant_id,c.partner_id,c.actor_id,c.connection_id,c.version,c.definition_hash,c.state)=(t,p,a,(d->'collection'->'source'->'connection'->>'id')::uuid,(d->'collection'->'source'->'connection'->>'version')::integer,d->'collection'->'source'->'connection'->>'hash','active')
 WHERE (w.tenant_id,w.partner_id,w.actor_id,w.workflow_id,w.version,w.definition_hash,w.state,w.approval_authority)=(t,p,a,(d->'workflow'->>'id')::uuid,(d->'workflow'->>'version')::integer,d->'workflow'->>'hash','approved',(d->>'authority_revision')::bigint)
 AND freightctl_collection_protocol_matches(d->'collection'->'source',c) AND w.definition->'source'=d->'collection'->'source' AND w.definition->'source'->>'completion_contract'='immutable-files-sha256-scheduled-manifest-v1'
 AND freightctl_collection_manifest_pattern(w.definition->'source'->>'completion_contract',w.definition->'source'->>'manifest')
 AND freightctl_collection_target_writable(t,p,a,w.definition->'source'->>'target_directory')
 AND d->'collection'->'source_connection'=freightctl_collection_connection_view(c)) END
$$;
