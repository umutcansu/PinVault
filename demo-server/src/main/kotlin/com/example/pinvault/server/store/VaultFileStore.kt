package com.example.pinvault.server.store

import com.example.pinvault.server.service.VaultAtRestCipher
import com.example.pinvault.server.service.VaultKeyMismatchException

/**
 * Persistent store for vault file content. Every entry is scoped to a Config
 * API — two Config APIs may hold files with the same key without collision.
 *
 * Added in V2: access_policy and encryption are persisted per-file. Default
 * policy is "token" (least-privilege); admin must explicitly issue a per-device
 * token before the device can fetch the file.
 */
class VaultFileStore(
    private val db: DatabaseManager,
    private val cipher: VaultAtRestCipher = VaultAtRestCipher.fromEnv(),
    /**
     * `VAULT_AT_REST_BIND_LEGACY=true`: a stored blob that is not bound to its
     * file (`VLT-ENC1`, as written before 2.10.0) is opened and, by the startup
     * pass, bound. Off by default (review 2026-11-14, S2): the same password
     * seals other things in this database — the bodies of waiting change
     * requests, the PinVault-Token secrets — and an unbound blob of those,
     * copied into a vault row, was opened and served as that file's content.
     * A server that ran 2.10.0 once has no unbound vault blob left; one
     * upgraded from an older version needs this switch for a single start.
     */
    private val bindLegacy: Boolean = false
) {

    fun get(configApiId: String, key: String): VaultEntry? {
        db.connection().use { conn ->
            conn.prepareStatement("""
                SELECT config_api_id, key, version, content, access_policy, encryption, updated_at, expires_at
                FROM vault_files
                WHERE config_api_id = ? AND key = ?
            """).use { stmt ->
                stmt.setString(1, configApiId)
                stmt.setString(2, key)
                val rs = stmt.executeQuery()
                return if (rs.next()) rs.toEntry() else null
            }
        }
    }

    /**
     * Upsert file content. Version is auto-incremented on every call (no
     * content-dedup; identical uploads still bump the version — see
     * VaultRoutesTest.`v1 to v2 to v3 bump`).
     *
     * If the row exists, [accessPolicy] / [encryption] defaults keep the
     * existing values; pass non-null to override.
     */
    fun put(
        configApiId: String,
        key: String,
        content: ByteArray,
        accessPolicy: String? = null,
        encryption: String? = null,
        /** The file's expiry (`VaultExpiry.parse`): null keeps what the row has, [ExpirySetting] of null clears it. */
        expiresAt: ExpirySetting? = null,
        /** Whether the dashboard may show and edit the content as text: null keeps what the row has (off for a new file). */
        panelEditable: Boolean? = null,
        /**
         * The version the writer saw (0: no such file). Another one now —
         * someone saved in between — throws [VaultVersionConflict] and
         * writes nothing. Null writes whatever is there.
         */
        expectedVersion: Int? = null,
        /** Set when the content is that of an earlier version ([restore]): noted in the history. */
        restoredFrom: Int? = null
    ): Int {
        var written = 0
        // One IMMEDIATE transaction: the version is read and then written. As
        // two steps, two uploads of one file at the same time both got version
        // N with different content, and a device holding the first answered
        // "already current" to the second for good.
        db.immediateConnection().use { conn ->
            conn.autoCommit = false
            try {
            // First statement on this connection: takes the write lock.
            val watermark = versionWatermark(conn, configApiId, key)
            // Metadata only: a file that no longer decrypts can still be replaced.
            val existing = meta(configApiId, key)
            if (expectedVersion != null && expectedVersion != (existing?.version ?: 0)) {
                throw VaultVersionConflict(key, expectedVersion, existing?.version ?: 0)
            }
            // Files and aliases share one namespace: a file under an alias's name
            // would answer in the alias's place, with a version of its own.
            if (existing == null && aliasExists(conn, configApiId, key)) throw VaultNameTaken(key, "alias")
            // A new file under a deleted file's name: aliases an earlier server version's delete left
            // behind pointing here are removed, not woken up to answer with this file.
            if (existing == null) dropAliasesOf(conn, configApiId, key)
            // Past the highest version this file ever had, also when it was deleted in
            // between: devices keep the newest version they verified as a floor, and a
            // file that started over at v1 would be refused by all of them (V32).
            val newVersion = maxOf(existing?.version ?: 0, watermark) + 1
            val finalPolicy = accessPolicy ?: existing?.accessPolicy ?: "token"
            val finalEncryption = encryption ?: existing?.encryption ?: "plain"
            val finalExpiry = if (expiresAt != null) expiresAt.value else existing?.expiresAt
            val finalEditable = panelEditable ?: existing?.panelEditable ?: false
            // at_rest, end_to_end and user_auth: store the content AES-256-GCM
            // encrypted; reads decrypt it transparently (see toEntry). The wire format
            // is unchanged: plain for at_rest, per-device envelope for the other two.
            val storedContent = storedForm(configApiId, key, finalEncryption, content)

            conn.prepareStatement("""
                INSERT OR REPLACE INTO vault_files
                    (config_api_id, key, content, version, access_policy, encryption, updated_at, expires_at,
                     label, description, panel_editable)
                VALUES (?, ?, ?, ?, ?, ?, datetime('now'), ?, ?, ?, ?)
            """).use { stmt ->
                stmt.setString(1, configApiId)
                stmt.setString(2, key)
                stmt.setBytes(3, storedContent)
                stmt.setInt(4, newVersion)
                stmt.setString(5, finalPolicy)
                stmt.setString(6, finalEncryption)
                stmt.setString(7, finalExpiry)
                // INSERT OR REPLACE writes a new row: what the upload does not set is carried over.
                stmt.setString(8, existing?.label)
                stmt.setString(9, existing?.description)
                stmt.setInt(10, if (finalEditable) 1 else 0)
                stmt.executeUpdate()
            }
            raiseVersionWatermark(conn, configApiId, key)
            bumpAliasesOf(conn, configApiId, key)
            recordVersion(conn, configApiId, key, newVersion, storedContent, finalEncryption in ENCRYPTED_MODES,
                finalPolicy, finalEncryption, sha256Hex(content), restoredFrom)
            // A file kept encrypted from this upload on: the versions it had in the clear are encrypted with it.
            if (finalEncryption in ENCRYPTED_MODES) sealHistory(conn, configApiId, key)
            conn.commit()
            written = newVersion
            } catch (e: Exception) {
                runCatching { conn.rollback() }
                throw e
            }
        }
        return written
    }

    private fun versionWatermark(conn: java.sql.Connection, configApiId: String, key: String): Int =
        conn.prepareStatement("SELECT max_version FROM vault_version_watermark WHERE config_api_id = ? AND key = ?").use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            val rs = stmt.executeQuery()
            if (rs.next()) rs.getInt(1) else 0
        }

    /** Records the file's current version as the highest it had, never lowering what is recorded. */
    private fun raiseVersionWatermark(conn: java.sql.Connection, configApiId: String, key: String) {
        conn.prepareStatement(
            """INSERT INTO vault_version_watermark (config_api_id, key, max_version)
               SELECT config_api_id, key, version FROM vault_files WHERE config_api_id = ? AND key = ?
               ON CONFLICT(config_api_id, key) DO UPDATE SET max_version = MAX(max_version, excluded.max_version)"""
        ).use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            stmt.executeUpdate()
        }
    }

    /**
     * Sets or clears (null) the date a file stops being valid. Metadata only:
     * the version does not move, devices keep what they hold. False when
     * there is no such file.
     */
    fun setExpiry(configApiId: String, key: String, expiresAt: String?): Boolean = db.connection().use { conn ->
        conn.prepareStatement("UPDATE vault_files SET expires_at = ? WHERE config_api_id = ? AND key = ?").use { stmt ->
            stmt.setString(1, expiresAt)
            stmt.setString(2, configApiId)
            stmt.setString(3, key)
            stmt.executeUpdate() > 0
        }
    }

    /** Every file with an expiry, across scopes, for the expiry monitor. */
    fun expiring(): List<ExpiringVaultFile> = db.connection().use { conn ->
        conn.createStatement().use { stmt ->
            val rs = stmt.executeQuery("SELECT config_api_id, key, expires_at FROM vault_files WHERE expires_at IS NOT NULL ORDER BY expires_at")
            buildList { while (rs.next()) add(ExpiringVaultFile(rs.getString(1), rs.getString(2), rs.getString(3))) }
        }
    }

    /**
     * Update policy/encryption for an existing row. When the encryption mode
     * flips to/from `at_rest`, the stored content is rewritten in the target
     * format — get() returns plaintext, so we just re-encrypt it (or keep it
     * plain). Without this, an at_rest read would fail or a plain file would be
     * served as ciphertext after a mode switch.
     *
     * A change of either value bumps the version: devices holding the file
     * ask with their version and got 304, keeping the copy in the old form
     * (a plain copy of a file that is now sealed to the user, say). With a new
     * version every device fetches it again, in the new form and under the
     * new policy. Setting the same values again changes nothing.
     */
    fun updatePolicy(configApiId: String, key: String, accessPolicy: String, encryption: String, ifVersion: Int? = null): Boolean {
        // One IMMEDIATE transaction: the content read here is written back. An
        // upload that landed in between was silently undone.
        db.immediateConnection().use { conn ->
            conn.autoCommit = false
            try {
            versionWatermark(conn, configApiId, key)   // first statement: takes the write lock
            val current = get(configApiId, key) ?: return false   // content already decrypted
            // [ifVersion]: the caller decided against that version; another content is not what it decided about.
            if (ifVersion != null && current.version != ifVersion) return false
            val storedContent = storedForm(configApiId, key, encryption, current.content)
            conn.prepareStatement("""
                UPDATE vault_files
                SET version = version + CASE WHEN access_policy <> ? OR encryption <> ? THEN 1 ELSE 0 END,
                    access_policy = ?, encryption = ?, content = ?, updated_at = datetime('now')
                WHERE config_api_id = ? AND key = ?
            """).use { stmt ->
                stmt.setString(1, accessPolicy)
                stmt.setString(2, encryption)
                stmt.setString(3, accessPolicy)
                stmt.setString(4, encryption)
                stmt.setBytes(5, storedContent)
                stmt.setString(6, configApiId)
                stmt.setString(7, key)
                val updated = stmt.executeUpdate() > 0
                if (updated) raiseVersionWatermark(conn, configApiId, key)
                // A new version of the file is a new version of every alias that answers with it.
                if (updated && (current.accessPolicy != accessPolicy || current.encryption != encryption)) {
                    bumpAliasesOf(conn, configApiId, key)
                    recordVersion(conn, configApiId, key, current.version + 1, storedContent, encryption in ENCRYPTED_MODES,
                        accessPolicy, encryption, sha256Hex(current.content), null)
                    // A file that is now kept encrypted keeps no earlier version in the clear.
                    if (encryption in ENCRYPTED_MODES) sealHistory(conn, configApiId, key)
                }
                conn.commit()
                return updated
            }
            } catch (e: Exception) {
                runCatching { conn.rollback() }
                throw e
            }
        }
    }

    /**
     * Startup pass over every at_rest / end_to_end / user_auth file so each one opens with
     * the current `VAULT_AT_REST_PASSWORD`:
     * - stored before it was kept encrypted (end_to_end files once were): encrypted;
     * - opens only with a previous password (`VAULT_AT_REST_PASSWORD_PREVIOUS`,
     *   or the demo password when the variable was unset): re-encrypted;
     * - opens with none: listed in [AtRestReport.unreadable] and left as it is.
     *   Reads of it fail until the old password is supplied or it is uploaded again.
     * One key derivation per file, so a few hundred files take seconds.
     */
    fun secureStoredFiles(): AtRestReport = db.connection().use { conn ->
        val rows = conn.prepareStatement(
            "SELECT config_api_id, key, content FROM vault_files WHERE encryption IN ('at_rest', 'end_to_end', 'user_auth') ORDER BY config_api_id, key"
        ).use { stmt ->
            val rs = stmt.executeQuery()
            buildList { while (rs.next()) add(Triple(rs.getString(1), rs.getString(2), rs.getBytes(3))) }
        }
        val encrypted = mutableListOf<String>()
        val rekeyed = mutableListOf<String>()
        val unreadable = mutableListOf<String>()
        val unbound = mutableListOf<String>()
        for ((scope, key, stored) in rows) {
            val name = "$scope/$key"
            val plaintext = if (!VaultAtRestCipher.isEncrypted(stored)) {
                encrypted += name
                stored
            } else if (!VaultAtRestCipher.isBound(stored) && !bindLegacy) {
                // Not this file's blob as far as anything shows: left as it is, never opened.
                unbound += name
                continue
            } else when (val opened = cipher.open(stored, placeOf(scope, key))) {
                VaultAtRestCipher.Opened.Current -> continue
                is VaultAtRestCipher.Opened.Previous -> { rekeyed += name; opened.plaintext }
                VaultAtRestCipher.Opened.Unreadable -> { unreadable += name; continue }
            }
            conn.prepareStatement("UPDATE vault_files SET content = ? WHERE config_api_id = ? AND key = ?").use { stmt ->
                stmt.setBytes(1, cipher.encrypt(plaintext, placeOf(scope, key)))
                stmt.setString(2, scope)
                stmt.setString(3, key)
                stmt.executeUpdate()
            }
        }
        AtRestReport(encrypted, rekeyed, unreadable, unbound)
    }

    /** [unbound]: blobs in the pre-2.10.0 form, not opened (see `bindLegacy`). */
    data class AtRestReport(
        val encrypted: List<String>, val rekeyed: List<String>, val unreadable: List<String>,
        val unbound: List<String> = emptyList()
    )

    /**
     * A file's version, access policy and encryption without its content
     * (`size` is 0): nothing is decrypted. The download route decides
     * everything from this — existence, policy, token, 304 — and calls [get]
     * only for a request it is going to answer with the file.
     */
    fun meta(configApiId: String, key: String): VaultFileSummary? {
        db.connection().use { conn ->
            conn.prepareStatement("""
                SELECT version, access_policy, encryption, expires_at, label, description, panel_editable
                FROM vault_files WHERE config_api_id = ? AND key = ?
            """).use { stmt ->
                stmt.setString(1, configApiId)
                stmt.setString(2, key)
                val rs = stmt.executeQuery()
                return if (rs.next()) VaultFileSummary(key, rs.getInt(1), 0, rs.getString(2), rs.getString(3), rs.getString(4),
                    label = rs.getString(5), description = rs.getString(6), panelEditable = rs.getInt(7) == 1) else null
            }
        }
    }

    /**
     * Sets what administrators see of a file and whether the dashboard may
     * open it: metadata only, the version does not move. A null argument
     * keeps the value, an empty [label] / [description] clears it. False when
     * there is no such file.
     */
    fun setInfo(configApiId: String, key: String, label: String?, description: String?, panelEditable: Boolean?): Boolean =
        db.connection().use { conn ->
            conn.prepareStatement("""
                UPDATE vault_files SET
                    label = CASE WHEN ? = 1 THEN ? ELSE label END,
                    description = CASE WHEN ? = 1 THEN ? ELSE description END,
                    panel_editable = COALESCE(?, panel_editable)
                WHERE config_api_id = ? AND key = ?
            """).use { stmt ->
                stmt.setInt(1, if (label != null) 1 else 0)
                stmt.setString(2, label?.ifEmpty { null })
                stmt.setInt(3, if (description != null) 1 else 0)
                stmt.setString(4, description?.ifEmpty { null })
                if (panelEditable == null) stmt.setNull(5, java.sql.Types.INTEGER) else stmt.setInt(5, if (panelEditable) 1 else 0)
                stmt.setString(6, configApiId)
                stmt.setString(7, key)
                stmt.executeUpdate() > 0
            }
        }

    // ── Aliases: a second name a file is served under ─────────────────

    /** The alias [alias] of this Config API, or null. */
    fun alias(configApiId: String, alias: String): VaultAlias? = db.connection().use { conn ->
        conn.prepareStatement(
            "SELECT alias, target_key, version, updated_at FROM vault_aliases WHERE config_api_id = ? AND alias = ?"
        ).use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, alias)
            val rs = stmt.executeQuery()
            if (rs.next()) VaultAlias(rs.getString(1), rs.getString(2), rs.getInt(3), rs.getString(4)) else null
        }
    }

    /** Every alias of this Config API, by name. */
    fun aliases(configApiId: String): List<VaultAlias> = db.connection().use { conn ->
        conn.prepareStatement(
            "SELECT alias, target_key, version, updated_at FROM vault_aliases WHERE config_api_id = ? ORDER BY alias"
        ).use { stmt ->
            stmt.setString(1, configApiId)
            val rs = stmt.executeQuery()
            buildList { while (rs.next()) add(VaultAlias(rs.getString(1), rs.getString(2), rs.getInt(3), rs.getString(4))) }
        }
    }

    /**
     * Points [alias] at the file [targetKey], making the alias when there is
     * none. Its version goes past every version the name ever had — as an
     * alias or as a file — so devices that fetched under it take the new
     * content. Pointing it at the file it already answers with changes nothing.
     *
     * @throws VaultNameTaken when a file has that name
     * @throws VaultAliasTargetMissing when [targetKey] is not a file (an alias cannot point at an alias)
     */
    fun setAlias(configApiId: String, alias: String, targetKey: String): VaultAlias {
        db.immediateConnection().use { conn ->
            inTransaction(conn) {
                val watermark = versionWatermark(conn, configApiId, alias)   // first statement: takes the write lock
                if (meta(configApiId, alias) != null) throw VaultNameTaken(alias, "file")
                if (meta(configApiId, targetKey) == null) throw VaultAliasTargetMissing(targetKey)
                val existing = conn.prepareStatement(
                    "SELECT target_key, version FROM vault_aliases WHERE config_api_id = ? AND alias = ?"
                ).use { stmt ->
                    stmt.setString(1, configApiId)
                    stmt.setString(2, alias)
                    val rs = stmt.executeQuery()
                    if (rs.next()) rs.getString(1) to rs.getInt(2) else null
                }
                if (existing?.first != targetKey) {
                    conn.prepareStatement("""
                        INSERT OR REPLACE INTO vault_aliases (config_api_id, alias, target_key, version, updated_at)
                        VALUES (?, ?, ?, ?, datetime('now'))
                    """).use { stmt ->
                        stmt.setString(1, configApiId)
                        stmt.setString(2, alias)
                        stmt.setString(3, targetKey)
                        stmt.setInt(4, maxOf(existing?.second ?: 0, watermark) + 1)
                        stmt.executeUpdate()
                    }
                    raiseAliasWatermark(conn, configApiId, "alias = ?", alias)
                }
            }
        }
        return alias(configApiId, alias)!!
    }

    /** Removes an alias; its version high-water mark stays. False when there was none. */
    fun deleteAlias(configApiId: String, alias: String): Boolean = db.connection().use { conn ->
        conn.prepareStatement("DELETE FROM vault_aliases WHERE config_api_id = ? AND alias = ?").use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, alias)
            stmt.executeUpdate() > 0
        }
    }

    private fun aliasExists(conn: java.sql.Connection, configApiId: String, name: String): Boolean =
        conn.prepareStatement("SELECT 1 FROM vault_aliases WHERE config_api_id = ? AND alias = ?").use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, name)
            stmt.executeQuery().next()
        }

    /**
     * Removes every alias whose target is [key], their version watermarks raised
     * first (a re-created alias continues its counter). Returns their names.
     */
    private fun dropAliasesOf(conn: java.sql.Connection, configApiId: String, key: String): List<String> {
        raiseAliasWatermark(conn, configApiId, "target_key = ?", key)
        val aliases = conn.prepareStatement(
            "SELECT alias FROM vault_aliases WHERE config_api_id = ? AND target_key = ? ORDER BY alias"
        ).use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            val rs = stmt.executeQuery()
            buildList { while (rs.next()) add(rs.getString(1)) }
        }
        if (aliases.isNotEmpty()) conn.prepareStatement("DELETE FROM vault_aliases WHERE config_api_id = ? AND target_key = ?").use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            stmt.executeUpdate()
        }
        return aliases
    }

    /**
     * Aliases whose file is gone (left behind by an earlier server version, whose delete kept
     * them): they answer with nothing, and must not wake up to a later file of the
     * same name. [put] removes them when that file is uploaded; the upload card names them.
     */
    fun orphanedAliasesOf(configApiId: String, key: String): List<String> =
        if (meta(configApiId, key) != null) emptyList()
        else aliases(configApiId).filter { it.targetKey == key }.map { it.alias }

    /** The file [key] has a new version: so has every alias that answers with it. */
    private fun bumpAliasesOf(conn: java.sql.Connection, configApiId: String, key: String) {
        conn.prepareStatement(
            "UPDATE vault_aliases SET version = version + 1, updated_at = datetime('now') WHERE config_api_id = ? AND target_key = ?"
        ).use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            if (stmt.executeUpdate() == 0) return
        }
        raiseAliasWatermark(conn, configApiId, "target_key = ?", key)
    }

    private fun raiseAliasWatermark(conn: java.sql.Connection, configApiId: String, where: String, value: String) {
        conn.prepareStatement(
            """INSERT INTO vault_version_watermark (config_api_id, key, max_version)
               SELECT config_api_id, alias, version FROM vault_aliases WHERE config_api_id = ? AND $where
               ON CONFLICT(config_api_id, key) DO UPDATE SET max_version = MAX(max_version, excluded.max_version)"""
        ).use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, value)
            stmt.executeUpdate()
        }
    }

    private fun storedForm(configApiId: String, key: String, encryption: String, content: ByteArray): ByteArray =
        if (encryption in ENCRYPTED_MODES) cipher.encrypt(content, placeOf(configApiId, key)) else content

    /**
     * The associated data of a stored blob: the row it belongs to (review 2026-11-11 R-17).
     * A blob copied into another file or Config API does not open there.
     */
    private fun placeOf(configApiId: String, key: String): ByteArray =
        "pinvault-vault-at-rest:v1:$configApiId:$key".toByteArray(Charsets.UTF_8)

    /**
     * Deletes the file, its stored versions and every alias that answers with it,
     * in one transaction. Returns the names of the aliases removed (their version
     * watermarks stay: a re-created alias continues its counter).
     *
     * An alias does not outlive its file: one left behind answered with nothing
     * and then, silently, with whatever was uploaded under the same name later
     * (review 2026-12-12) — another file, perhaps public, to every device asking
     * for the alias, with no approval card ever naming it.
     */
    fun delete(configApiId: String, key: String): List<String> =
        // One transaction: an upload landing between the two deletes would lose the version it just stored.
        db.immediateConnection().use { conn ->
            inTransaction(conn) {
                // Under the write lock: an alias pointed at the file after the caller looked is caught too.
                val aliases = dropAliasesOf(conn, configApiId, key)
                // Its stored versions go with it: a deleted file leaves no content behind.
                for (table in listOf("vault_files", "vault_file_versions")) {
                    conn.prepareStatement("DELETE FROM $table WHERE config_api_id = ? AND key = ?").use { stmt ->
                        stmt.setString(1, configApiId)
                        stmt.setString(2, key)
                        stmt.executeUpdate()
                    }
                }
                aliases
            }
        }

    // ── Stored versions: what "go back to this version" reads ─────────

    /** The stored versions of a file, newest first, without content. */
    fun versions(configApiId: String, key: String): List<VaultFileVersion> = db.connection().use { conn ->
        conn.prepareStatement("""
            SELECT version, length(content) AS stored, substr(content, 1, ${VaultAtRestCipher.MARKER_LEN}) AS head,
                   sealed, access_policy, encryption, sha256, restored_from, created_at
            FROM vault_file_versions WHERE config_api_id = ? AND key = ? ORDER BY version DESC
        """).use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            val rs = stmt.executeQuery()
            buildList {
                while (rs.next()) {
                    // The size from the length and the first bytes: a listing loads no content.
                    val stored = rs.getInt("stored")
                    add(VaultFileVersion(
                        version = rs.getInt("version"),
                        size = if (rs.getInt("sealed") == 1) VaultAtRestCipher.plaintextSize(rs.getBytes("head") ?: ByteArray(0), stored) else stored,
                        accessPolicy = rs.getString("access_policy"),
                        encryption = rs.getString("encryption"),
                        sha256 = rs.getString("sha256"),
                        restoredFrom = rs.getInt("restored_from").takeIf { !rs.wasNull() },
                        createdAt = rs.getString("created_at")
                    ))
                }
            }
        }
    }

    /**
     * The content the file had at [version], or null when that version is not
     * stored (never was, trimmed, or the file was deleted since).
     *
     * @throws VaultKeyMismatchException when it is kept encrypted and does not open with the current password
     */
    fun versionContent(configApiId: String, key: String, version: Int): ByteArray? {
        val (stored, sealed) = db.connection().use { conn ->
            conn.prepareStatement(
                "SELECT content, sealed FROM vault_file_versions WHERE config_api_id = ? AND key = ? AND version = ?"
            ).use { stmt ->
                stmt.setString(1, configApiId)
                stmt.setString(2, key)
                stmt.setInt(3, version)
                val rs = stmt.executeQuery()
                if (rs.next()) rs.getBytes(1) to (rs.getInt(2) == 1) else null
            }
        } ?: return null
        if (!sealed) return stored
        return try {
            cipher.decrypt(stored, placeOf(configApiId, key), boundOnly = !bindLegacy)
        } catch (e: VaultKeyMismatchException) {
            throw VaultKeyMismatchException("version $version of vault file '$key' does not open with VAULT_AT_REST_PASSWORD")
        }
    }

    /**
     * Makes the content of [version] the file's content again — as a NEW
     * version, never by going back: devices refuse a version lower than the
     * newest they verified. The file keeps the access policy, encryption and
     * expiry it has now. Returns the new version, or null when [version] is
     * not stored.
     *
     * @throws VaultVersionConflict when [expectedVersion] is given and the file is at another version
     */
    fun restore(configApiId: String, key: String, version: Int, expectedVersion: Int? = null): Int? {
        if (meta(configApiId, key) == null) return null
        val content = versionContent(configApiId, key, version) ?: return null
        // The version this write made, not whatever the file is at a moment later.
        return put(configApiId, key, content, expectedVersion = expectedVersion, restoredFrom = version)
    }

    /** Size of the file's content without loading or decrypting it; null when there is no such file. */
    fun contentSize(configApiId: String, key: String): Int? = db.connection().use { conn ->
        conn.prepareStatement("""
            SELECT length(content), substr(content, 1, ${VaultAtRestCipher.MARKER_LEN}), encryption
            FROM vault_files WHERE config_api_id = ? AND key = ?
        """).use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            val rs = stmt.executeQuery()
            if (!rs.next()) null
            else if (rs.getString(3) in ENCRYPTED_MODES) VaultAtRestCipher.plaintextSize(rs.getBytes(2) ?: ByteArray(0), rs.getInt(1))
            else rs.getInt(1)
        }
    }

    private fun recordVersion(
        conn: java.sql.Connection, configApiId: String, key: String, version: Int, stored: ByteArray, sealed: Boolean,
        accessPolicy: String, encryption: String, sha256: String, restoredFrom: Int?
    ) {
        conn.prepareStatement("""
            INSERT OR REPLACE INTO vault_file_versions
                (config_api_id, key, version, content, sealed, access_policy, encryption, sha256, restored_from, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        """).use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            stmt.setInt(3, version)
            stmt.setBytes(4, stored)
            stmt.setInt(5, if (sealed) 1 else 0)
            stmt.setString(6, accessPolicy)
            stmt.setString(7, encryption)
            stmt.setString(8, sha256)
            if (restoredFrom == null) stmt.setNull(9, java.sql.Types.INTEGER) else stmt.setInt(9, restoredFrom)
            stmt.executeUpdate()
        }
        // Newest first: keep while both limits hold, drop everything older than the first that breaks one.
        val sizes = conn.prepareStatement(
            "SELECT version, length(content) FROM vault_file_versions WHERE config_api_id = ? AND key = ? ORDER BY version DESC"
        ).use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            val rs = stmt.executeQuery()
            buildList { while (rs.next()) add(rs.getInt(1) to rs.getLong(2)) }
        }
        var total = 0L
        var kept = 0
        val firstDropped = sizes.firstOrNull { (_, size) ->
            total += size
            kept++
            kept > HISTORY_MAX_VERSIONS || total > HISTORY_MAX_BYTES
        }?.first ?: return
        conn.prepareStatement("DELETE FROM vault_file_versions WHERE config_api_id = ? AND key = ? AND version <= ?").use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            stmt.setInt(3, firstDropped)
            stmt.executeUpdate()
        }
    }

    /** Encrypts the stored versions of a file that are still in the clear. */
    private fun sealHistory(conn: java.sql.Connection, configApiId: String, key: String) {
        val plain = conn.prepareStatement(
            "SELECT version, content FROM vault_file_versions WHERE config_api_id = ? AND key = ? AND sealed = 0"
        ).use { stmt ->
            stmt.setString(1, configApiId)
            stmt.setString(2, key)
            val rs = stmt.executeQuery()
            buildList { while (rs.next()) add(rs.getInt(1) to rs.getBytes(2)) }
        }
        for ((version, content) in plain) writeSealed(conn, configApiId, key, version, content)
    }

    private fun writeSealed(conn: java.sql.Connection, configApiId: String, key: String, version: Int, plaintext: ByteArray) {
        conn.prepareStatement(
            "UPDATE vault_file_versions SET content = ?, sealed = 1 WHERE config_api_id = ? AND key = ? AND version = ?"
        ).use { stmt ->
            stmt.setBytes(1, cipher.encrypt(plaintext, placeOf(configApiId, key)))
            stmt.setString(2, configApiId)
            stmt.setString(3, key)
            stmt.setInt(4, version)
            stmt.executeUpdate()
        }
    }

    /**
     * The startup pass for stored versions, after [secureStoredFiles]: those
     * of a file that is kept encrypted are encrypted too, and those that open
     * only with a previous password are re-encrypted with the current one.
     * One that opens with none is left as it is (it cannot be restored).
     */
    fun secureStoredVersions() {
        db.immediateConnection().use { conn ->
            inTransaction(conn) {
                val rows = conn.createStatement().use { stmt ->
                    val rs = stmt.executeQuery("""
                        SELECT h.config_api_id, h.key, h.version, h.content, h.sealed
                        FROM vault_file_versions h JOIN vault_files f ON f.config_api_id = h.config_api_id AND f.key = h.key
                        WHERE h.sealed = 1 OR f.encryption IN ('at_rest', 'end_to_end', 'user_auth')
                    """)
                    buildList { while (rs.next()) add(listOf(rs.getString(1), rs.getString(2), rs.getInt(3), rs.getBytes(4), rs.getInt(5) == 1)) }
                }
                for ((scope, key, version, content, sealed) in rows) {
                    scope as String; key as String; version as Int; content as ByteArray
                    if (sealed == false) { writeSealed(conn, scope, key, version, content); continue }
                    if (!VaultAtRestCipher.isBound(content) && !bindLegacy) continue
                    val opened = cipher.open(content, placeOf(scope, key))
                    if (opened is VaultAtRestCipher.Opened.Previous) writeSealed(conn, scope, key, version, opened.plaintext)
                }
            }
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    /**
     * The admin listing: sizes come from the stored blob, nothing is
     * decrypted (one key derivation per file per listing would add up, and a
     * file that no longer opens must still be listed).
     */
    fun summaries(configApiId: String): List<VaultFileSummary> {
        db.connection().use { conn ->
            conn.prepareStatement("""
                SELECT key, version, content, access_policy, encryption, expires_at, label, description, panel_editable
                FROM vault_files
                WHERE config_api_id = ?
                ORDER BY key
            """).use { stmt ->
                stmt.setString(1, configApiId)
                val rs = stmt.executeQuery()
                return buildList {
                    while (rs.next()) {
                        val encryption = rs.getString("encryption")
                        val stored = rs.getBytes("content")
                        add(VaultFileSummary(
                            key = rs.getString("key"),
                            version = rs.getInt("version"),
                            size = if (encryption in ENCRYPTED_MODES) VaultAtRestCipher.plaintextSize(stored) else stored.size,
                            accessPolicy = rs.getString("access_policy"),
                            encryption = encryption,
                            expiresAt = rs.getString("expires_at"),
                            label = rs.getString("label"),
                            description = rs.getString("description"),
                            panelEditable = rs.getInt("panel_editable") == 1
                        ))
                    }
                }
            }
        }
    }

    /** All files for a specific Config API, content decrypted. */
    fun listForConfigApi(configApiId: String): List<VaultEntry> {
        db.connection().use { conn ->
            conn.prepareStatement("""
                SELECT config_api_id, key, version, content, access_policy, encryption, updated_at, expires_at
                FROM vault_files
                WHERE config_api_id = ?
                ORDER BY key
            """).use { stmt ->
                stmt.setString(1, configApiId)
                val rs = stmt.executeQuery()
                return buildList { while (rs.next()) add(rs.toEntry()) }
            }
        }
    }

    /** All files across all Config APIs (admin-wide listing, rarely used). */
    fun listAll(): List<VaultEntry> {
        db.connection().use { conn ->
            conn.createStatement().use { stmt ->
                val rs = stmt.executeQuery("""
                    SELECT config_api_id, key, version, content, access_policy, encryption, updated_at, expires_at
                    FROM vault_files
                    ORDER BY config_api_id, key
                """)
                return buildList { while (rs.next()) add(rs.toEntry()) }
            }
        }
    }

    private fun java.sql.ResultSet.toEntry() = VaultEntry(
        configApiId  = getString("config_api_id"),
        key          = getString("key"),
        version      = getInt("version"),
        content      = readContent(getString("config_api_id"), getString("key"), getString("encryption"), getBytes("content")),
        accessPolicy = getString("access_policy"),
        encryption   = getString("encryption"),
        updatedAt    = getString("updated_at"),
        expiresAt    = getString("expires_at")
    )

    /**
     * A plain file is served as stored. An encrypted one must open with the
     * current password: serving the ciphertext instead would hand devices a
     * garbage file with a valid signature (the signature covers what is served).
     */
    private fun readContent(configApiId: String, key: String, encryption: String, stored: ByteArray): ByteArray {
        if (encryption !in ENCRYPTED_MODES || !VaultAtRestCipher.isEncrypted(stored)) return stored
        if (!bindLegacy && !VaultAtRestCipher.isBound(stored)) {
            throw VaultKeyMismatchException(
                "vault file '$key' is stored in the form used before 2.10.0, which does not say which file it belongs to, " +
                "and is not opened: upload the file again, or — upgrading from a version before 2.10.0 — start once with " +
                "VAULT_AT_REST_BIND_LEGACY=true"
            )
        }
        return try {
            cipher.decrypt(stored, placeOf(configApiId, key), boundOnly = !bindLegacy)
        } catch (e: VaultKeyMismatchException) {
            throw VaultKeyMismatchException(
                "vault file '$key' does not open with VAULT_AT_REST_PASSWORD: set VAULT_AT_REST_PASSWORD_PREVIOUS " +
                "to the password it was stored with and restart, or upload the file again"
            )
        }
    }

    private companion object {
        val ENCRYPTED_MODES = setOf("at_rest", "end_to_end", "user_auth")
        /** How many versions of a file are kept, and how many stored bytes of them. */
        const val HISTORY_MAX_VERSIONS = 20
        const val HISTORY_MAX_BYTES = 32L * 1024 * 1024
    }
}

/** A vault file without its content (listings). */
data class VaultFileSummary(
    val key: String,
    val version: Int,
    val size: Int,
    val accessPolicy: String,
    val encryption: String,
    /** ISO instant the file stops being valid; null = no expiry. */
    val expiresAt: String? = null,
    /** A name and a note for administrators; devices never see either. */
    val label: String? = null,
    val description: String? = null,
    /** Whether the dashboard may show and edit the content as text. */
    val panelEditable: Boolean = false
)

/** A second name a file is served under ([VaultFileStore.alias]). [version] is the alias's own counter. */
@kotlinx.serialization.Serializable
data class VaultAlias(val alias: String, val targetKey: String, val version: Int, val updatedAt: String)

/** A stored version of a file ([VaultFileStore.versions]), without its content. [sha256] is null for versions from before the history was kept. */
data class VaultFileVersion(
    val version: Int,
    val size: Int,
    val accessPolicy: String,
    val encryption: String,
    val sha256: String?,
    /** The version whose content this one brought back, or null. */
    val restoredFrom: Int?,
    val createdAt: String
)

/** A save that named the version it edited, when the file has another one by now. */
class VaultVersionConflict(val key: String, val expected: Int, val current: Int) :
    RuntimeException("vault file '$key' is at version $current, not $expected")

/** A file or alias name that is already the other kind ([kind]: `file` or `alias`) in this Config API. */
class VaultNameTaken(val name: String, val kind: String) : RuntimeException("'$name' is already a vault $kind")

/** An alias pointed at a file that does not exist. */
class VaultAliasTargetMissing(val target: String) : RuntimeException("no vault file '$target'")

/** A file's expiry as a write wants it: [value] null clears it. */
class ExpirySetting(val value: String?)

data class ExpiringVaultFile(val configApiId: String, val key: String, val expiresAt: String)

data class VaultEntry(
    val configApiId: String,
    val key: String,
    val version: Int,
    val content: ByteArray,
    val accessPolicy: String = "token",
    val encryption: String = "plain",
    val updatedAt: String = "",
    val expiresAt: String? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VaultEntry) return false
        return configApiId == other.configApiId &&
                key == other.key &&
                version == other.version &&
                content.contentEquals(other.content) &&
                accessPolicy == other.accessPolicy &&
                encryption == other.encryption
    }

    override fun hashCode(): Int {
        var result = configApiId.hashCode()
        result = 31 * result + key.hashCode()
        result = 31 * result + version
        result = 31 * result + content.contentHashCode()
        result = 31 * result + accessPolicy.hashCode()
        result = 31 * result + encryption.hashCode()
        return result
    }
}
