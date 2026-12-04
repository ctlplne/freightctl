-- Signed agent updates (E-AGENT). An update job tells one agent "fetch the
-- signed release manifest at remote_path and install it if it is newer".
-- The database only carries the request and the report: whether the bytes
-- are trustworthy is decided on the agent host, by the Ed25519 key its
-- operator pinned at enrollment, so a compromised server can at most offer
-- a release the agent then refuses.
--
-- An update has no local folder of its own: it touches only the agent's
-- installation, so its folder is always the fixed name 'self' and it names
-- exactly one manifest file.
ALTER TABLE agent_jobs DROP CONSTRAINT agent_jobs_kind_check;
ALTER TABLE agent_jobs ADD CONSTRAINT agent_jobs_kind_check CHECK(kind IN ('collect','deliver','update'));
ALTER TABLE agent_jobs ADD CONSTRAINT agent_jobs_update_shape CHECK(kind<>'update' OR (folder='self' AND max_files=1 AND remote_path<>'/'));
