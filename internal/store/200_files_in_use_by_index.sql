-- Whether a file is still in use was answered by reading a partner's paths,
-- deliveries, runs and so on from end to end, for each file anew: like
-- looking for one name in a phone book sorted by street. The retention sweep
-- asks it for every old file, so with 20,000 files it never finished within
-- PostgreSQL's time limit and nothing expired. Every deletion asks it too.
-- These indexes are sorted by the name.
CREATE INDEX namespace_live_file ON namespace_entries(tenant_id,partner_id,file_id) WHERE NOT deleted AND file_id IS NOT NULL;
CREATE INDEX delivery_intents_file ON delivery_intents(tenant_id,partner_id,file_id);
CREATE INDEX workflow_runs_file ON workflow_runs(tenant_id,partner_id,file_id);
CREATE INDEX artifact_exchanges_file ON artifact_exchanges(tenant_id,partner_id,file_id);
CREATE INDEX file_rechecks_source_file ON file_rechecks(tenant_id,partner_id,source_file_id);
CREATE INDEX record_projections_source_file ON record_projections(tenant_id,partner_id,source_file_id);
