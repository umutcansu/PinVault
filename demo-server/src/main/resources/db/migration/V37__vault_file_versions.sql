-- The stored versions of a vault file: what "go back to this version" in the
-- dashboard reads. One row per version the file had, newest kept, oldest
-- trimmed (20 versions and 32 MiB per file; VaultFileStore). The rows go
-- with the file when it is deleted.
--
-- `content` is in the form the file was stored in when the version was
-- written; `sealed` = 1 when that is the at-rest cipher's output (bound to
-- this Config API and key, like the file's own blob). `sha256` is of the
-- plaintext; null for the rows seeded below.
CREATE TABLE IF NOT EXISTS vault_file_versions (
    config_api_id TEXT NOT NULL,
    key           TEXT NOT NULL,
    version       INTEGER NOT NULL,
    content       BLOB NOT NULL,
    sealed        INTEGER NOT NULL DEFAULT 0,
    access_policy TEXT NOT NULL,
    encryption    TEXT NOT NULL,
    sha256        TEXT,
    restored_from INTEGER,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (config_api_id, key, version)
);

-- The files there are today start their history with the version they have
-- (large ones are left out: they would be trimmed at once).
INSERT OR IGNORE INTO vault_file_versions (config_api_id, key, version, content, sealed, access_policy, encryption, created_at)
SELECT config_api_id, key, version, content,
       CASE WHEN encryption IN ('at_rest', 'end_to_end', 'user_auth') AND substr(content, 1, 7) = CAST('VLT-ENC' AS BLOB) THEN 1 ELSE 0 END,
       access_policy, encryption, updated_at
FROM vault_files WHERE length(content) <= 33554432;
