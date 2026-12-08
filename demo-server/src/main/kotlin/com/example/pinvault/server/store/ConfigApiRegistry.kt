package com.example.pinvault.server.store

/**
 * Row-level access to the `config_apis` table — the registry every Config API
 * scope is keyed on, and the home of the per-scope `vault_enabled` switch.
 *
 * Two things this fixes, both found by E2E scenario C09:
 *
 *  1. The default Config API (`default-tls`) is started directly by Main.kt
 *     and never went through `POST /api/v1/config-apis/start`, so it had no
 *     row here. `PUT /api/v1/config-apis/default-tls/vault-enabled` then hit
 *     `UPDATE … WHERE id = ?` with zero affected rows and answered 404: the
 *     switch was dead on exactly the scope the sample app uses.
 *     [ensureRegistered] is called at boot so every served scope has a row.
 *  2. Nothing read the flag back. [isVaultEnabled] is now consulted by the
 *     vault download route.
 *
 * [isVaultEnabled] answers `true` for a scope with no row. A missing row means
 * "not registered", not "disabled" — failing closed there would silently break
 * embedded/test listeners that mount [com.example.pinvault.server.route.vaultRoutes]
 * without a registry entry. The flag is an operator switch, not an
 * authentication boundary; per-file `access_policy` is what guards content.
 */
class ConfigApiRegistry(private val db: DatabaseManager) {

    /**
     * Makes sure [id] has a row, without disturbing an existing one's
     * `vault_enabled` value.
     *
     * `INSERT OR IGNORE` + a separate `UPDATE` of the mutable columns, rather
     * than the `INSERT OR REPLACE` used by the start route: REPLACE deletes
     * and re-inserts, which would reset `vault_enabled` to its column default
     * (1) on every boot and quietly re-enable a vault the operator had turned
     * off.
     */
    fun ensureRegistered(id: String, port: Int, mode: String) {
        db.connection().use { conn ->
            conn.prepareStatement(
                "INSERT OR IGNORE INTO config_apis (id, port, mode, auto_start, created_at) " +
                    "VALUES (?, ?, ?, 1, datetime('now'))"
            ).use { stmt ->
                stmt.setString(1, id)
                stmt.setInt(2, port)
                stmt.setString(3, mode)
                stmt.executeUpdate()
            }
            // A start makes the API come back at the next boot, also one an import
            // registered stopped ([registerStopped]).
            conn.prepareStatement("UPDATE config_apis SET port = ?, mode = ?, auto_start = 1 WHERE id = ?").use { stmt ->
                stmt.setInt(1, port)
                stmt.setString(2, mode)
                stmt.setString(3, id)
                stmt.executeUpdate()
            }
        }
    }

    /**
     * Registers [id] without starting it (`auto_start = 0`): a settings import
     * creates the Config APIs its file names and this server lacks this way, so
     * that nothing listens on a port before an admin starts it. Returns false
     * when [id] has a row already (left as it is).
     */
    fun registerStopped(id: String, port: Int, mode: String): Boolean = db.connection().use { conn ->
        conn.prepareStatement(
            "INSERT OR IGNORE INTO config_apis (id, port, mode, auto_start, created_at) VALUES (?, ?, ?, 0, datetime('now'))"
        ).use { stmt ->
            stmt.setString(1, id)
            stmt.setInt(2, port)
            stmt.setString(3, mode)
            stmt.executeUpdate() > 0
        }
    }

    /** One registered Config API: what the boot and a settings export read. */
    data class Row(val id: String, val port: Int, val mode: String, val autoStart: Boolean, val vaultEnabled: Boolean)

    /** Every registered Config API, by id. */
    fun rows(): List<Row> = db.connection().use { conn ->
        conn.prepareStatement("SELECT id, port, mode, auto_start, vault_enabled FROM config_apis ORDER BY id").use { stmt ->
            val rs = stmt.executeQuery()
            buildList {
                while (rs.next()) add(Row(rs.getString("id"), rs.getInt("port"), rs.getString("mode"), rs.getInt("auto_start") == 1, rs.getInt("vault_enabled") == 1))
            }
        }
    }

    /** True when the scope may serve vault downloads. Unknown scope → true. */
    fun isVaultEnabled(id: String): Boolean {
        db.connection().use { conn ->
            conn.prepareStatement("SELECT vault_enabled FROM config_apis WHERE id = ?").use { stmt ->
                stmt.setString(1, id)
                val rs = stmt.executeQuery()
                return if (rs.next()) rs.getInt("vault_enabled") == 1 else true
            }
        }
    }

    /** Writes the flag. Returns false when [id] has no row (caller → 404). */
    fun setVaultEnabled(id: String, enabled: Boolean): Boolean {
        db.connection().use { conn ->
            conn.prepareStatement("UPDATE config_apis SET vault_enabled = ? WHERE id = ?").use { stmt ->
                stmt.setInt(1, if (enabled) 1 else 0)
                stmt.setString(2, id)
                return stmt.executeUpdate() > 0
            }
        }
    }

    /** What [purge] removed, for the caller's follow-up (mock servers, audit). */
    data class Purged(val hostnames: List<String>, val cancelledChangeRequests: List<Long>)

    /**
     * Removes everything scoped to Config API [id], in one transaction.
     *
     * Deleting used to clear only the pin tables. The `config_apis` row stayed
     * (auto_start = 1, so the API came back on the next boot), and vault files,
     * vault tokens, device keys, host ACLs and host client certs stayed too —
     * a new API created under the same id inherited all of them.
     *
     * Kept on purpose:
     *  - `host_version_watermark`: a recreated API continues each host's version
     *    from the old maximum. Starting again at 1 would look like a downgrade
     *    to every device that still holds the old config, and they would
     *    refuse it.
     *  - `audit_log`: hash-chained, never rewritten.
     *  - `change_requests` history. Pending requests for [id] are closed as
     *    rejected so they cannot later apply to a new API with the same id —
     *    except [keepChangeRequest], the approved request performing this
     *    delete, which its replay closes as applied.
     */
    fun purge(id: String, keepChangeRequest: Long? = null): Purged {
        // IMMEDIATE: reads what belongs to the API, then deletes it, in one transaction.
        db.immediateConnection().use { conn ->
            conn.autoCommit = false
            try {
                val hostnames = conn.prepareStatement(
                    "SELECT hostname FROM hosts WHERE config_api_id = ? " +
                        "UNION SELECT hostname FROM pin_hashes WHERE config_api_id = ?"
                ).use { stmt ->
                    stmt.setString(1, id)
                    stmt.setString(2, id)
                    val rs = stmt.executeQuery()
                    buildList { while (rs.next()) add(rs.getString(1)) }
                }
                val cancelled = conn.prepareStatement(
                    "SELECT id FROM change_requests WHERE config_api_id = ? AND status IN ('pending', 'approved') AND id <> ?"
                ).use { stmt ->
                    stmt.setString(1, id)
                    stmt.setLong(2, keepChangeRequest ?: -1)
                    val rs = stmt.executeQuery()
                    buildList { while (rs.next()) add(rs.getLong(1)) }
                }
                for (cr in cancelled) {
                    conn.prepareStatement(
                        "UPDATE change_requests SET status = 'rejected', decided_by = 'system', decided_at = ?, " +
                            "reason = 'Config API deleted', body = NULL, prepared = NULL WHERE id = ? AND status IN ('pending', 'approved')"
                    ).use { stmt ->
                        stmt.setString(1, java.time.Instant.now().toString())
                        stmt.setLong(2, cr)
                        stmt.executeUpdate()
                    }
                }
                // Devices still waiting to be let into this API: closed, so they are
                // not approved later into a new API that took the same id. Decided
                // requests stay as the history of who was let in.
                conn.prepareStatement(
                    "UPDATE enrollment_requests SET status = 'rejected', decided_by = 'system', decided_at = ? " +
                        "WHERE config_api_id = ? AND status = 'pending'"
                ).use { stmt ->
                    stmt.setString(1, java.time.Instant.now().toString())
                    stmt.setString(2, id)
                    stmt.executeUpdate()
                }
                conn.prepareStatement("DELETE FROM config_apis WHERE id = ?").use { stmt ->
                    stmt.setString(1, id)
                    stmt.executeUpdate()
                }
                for (table in SCOPED_TABLES) {
                    conn.prepareStatement("DELETE FROM $table WHERE config_api_id = ?").use { stmt ->
                        stmt.setString(1, id)
                        stmt.executeUpdate()
                    }
                }
                conn.commit()
                return Purged(hostnames, cancelled)
            } catch (e: Exception) {
                conn.rollback()
                throw e
            }
        }
    }

    /** How many Config APIs are registered (rate-limit tables keyed per Config API are sized by it). */
    fun count(): Int = db.connection().use { conn ->
        conn.prepareStatement("SELECT COUNT(*) FROM config_apis").use { stmt -> stmt.executeQuery().use { rs -> rs.next(); rs.getInt(1) } }
    }

    /** Reads the flag. Null when [id] has no row (caller → 404). */
    fun vaultEnabledOrNull(id: String): Boolean? {
        db.connection().use { conn ->
            conn.prepareStatement("SELECT vault_enabled FROM config_apis WHERE id = ?").use { stmt ->
                stmt.setString(1, id)
                val rs = stmt.executeQuery()
                return if (rs.next()) rs.getInt("vault_enabled") == 1 else null
            }
        }
    }

    companion object {
        /** Tables whose rows belong to one Config API (column `config_api_id`). */
        val SCOPED_TABLES = listOf(
            "pin_config", "pin_hashes", "pin_history", "hosts", "host_client_certs",
            // The stored pin sets (V30): a new API under the same id must not offer the old one's sets to restore.
            "pin_snapshots",
            "vault_files", "vault_file_versions", "vault_aliases", "vault_file_tokens", "vault_distributions", "device_public_keys",
            "device_user_auth_keys", "device_host_acl", "default_host_acl", "connection_history", "client_identities",
            // Attestation (V21): the policy, the devices with their keys and verdicts, the counters.
            "attestation_policies", "attested_devices", "attestation_verdict_counts"
        )
    }
}
