-- Migration 115 -> 116: a migration wave may copy into its account's root.
-- An imported account owns what it copies only when it copies with its own
-- credential, and its folder is its root: the wave's target is then "/"
-- (the root of that account), which the first check refused.
ALTER TABLE migration_waves DROP CONSTRAINT migration_waves_target_check;
ALTER TABLE migration_waves ADD CONSTRAINT migration_waves_target_check CHECK(
 target='/' OR (target ~ '^/[^/]' AND octet_length(target)<=768 AND target !~ '[[:cntrl:]]' AND target !~ '/$'));
