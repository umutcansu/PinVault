-- Vault files: a display name, a description, and whether the dashboard may
-- show and edit the content as text. Off by default: an administrator could
-- upload a file but never read it back, and that stays so for every file
-- nobody switched on.
ALTER TABLE vault_files ADD COLUMN label TEXT;
ALTER TABLE vault_files ADD COLUMN description TEXT;
ALTER TABLE vault_files ADD COLUMN panel_editable INTEGER NOT NULL DEFAULT 0;

-- A second name devices can fetch a file under. The app asks for the alias;
-- the administrator decides which file answers and can change it later
-- without an app update.
--
-- `version` is the alias's own counter: it rises when the alias is pointed
-- at another file and whenever the file it points at gets a new version, and
-- it never goes back (devices keep the newest version they verified as a
-- floor, by the name they asked for). Its high-water mark lives in
-- vault_version_watermark under the alias name, so an alias that is removed
-- and made again continues its sequence. Aliases and files share one
-- namespace per Config API.
CREATE TABLE IF NOT EXISTS vault_aliases (
    config_api_id TEXT NOT NULL,
    alias         TEXT NOT NULL,
    target_key    TEXT NOT NULL,
    version       INTEGER NOT NULL,
    updated_at    TEXT NOT NULL,
    PRIMARY KEY (config_api_id, alias)
);
CREATE INDEX IF NOT EXISTS idx_vault_aliases_target ON vault_aliases (config_api_id, target_key);
