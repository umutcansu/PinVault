package com.example.pinvault.server.service

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

/**
 * `--preflight`: would this version of the server start on this installation,
 * and would devices on the current libraries still accept what it serves?
 * Run with the NEW server against the CURRENT data before an upgrade.
 *
 * It runs the server's own start-up — the same code, not a model of it — up
 * to the point where a normal start begins to listen, on a COPY of the data:
 * the database (SQLite's backup, read-only on the original), the saved
 * dashboard settings, `certs/` and the local signing key files go into a
 * private temporary directory (`PREFLIGHT_WORK_DIR`, else the system's),
 * which is deleted afterwards. Nothing is
 * listened on, no webhook is sent and no key is generated inside an HSM
 * (`PKCS11_GENERATE_KEY` is off for the check). An external `command` signer
 * is asked for one signature, as at every start.
 *
 * What a start would refuse stops the check with the start's own message.
 * What a start would only change is reported from the copy: a key or CA it
 * would make, a client truststore it would point at another CA, and what
 * devices hold against the published signing-key set
 * ([SigningKeySetService.publishedSetProblems]).
 *
 * Exit status 0 = the server starts and nothing found would break devices;
 * 1 = it would not start, or something found would.
 */
object Preflight {

    /** The real `certs/` and its copy while a check runs; null in a normal start. */
    @Volatile
    private var certsCopy: Pair<File, File>? = null

    /**
     * A host keystore path as the start reads it: itself in a normal start;
     * during a check, the same file in the copy of `certs/`, or null (left
     * out) when it lies outside `certs/`.
     */
    fun mapPath(path: String): String? {
        val (real, copy) = certsCopy ?: return path
        val file = runCatching { File(path).canonicalFile }.getOrNull() ?: return null
        val relative = file.relativeToOrNull(real)?.path ?: return null
        if (relative.startsWith("..")) return null
        return File(copy, relative).path
    }

    enum class Level { OK, WARN, FAIL }

    data class Finding(val level: Level, val text: String)

    /**
     * Runs [start] (Main's start-up with `preflight = true`) on a copy of the
     * data and prints what it found. Returns the exit status.
     */
    internal fun run(start: () -> com.example.pinvault.server.PreflightFindings?): Int {
        val findings = check(start)
        val stdout = System.out
        stdout.println("-".repeat(60))
        stdout.println("PinVault preflight summary")
        findings.forEach { stdout.println("  ${it.level.name.padEnd(4)} ${it.text}") }
        val failed = findings.any { it.level == Level.FAIL }
        stdout.println(
            if (failed) "Result: NOT ready — fix every FAIL above before upgrading."
            else "Result: ready — this version starts on this installation" +
                (if (findings.any { it.level == Level.WARN }) "; read the WARN lines." else ".")
        )
        stdout.flush()
        return if (failed) 1 else 0
    }

    /** What [run] prints, as findings. */
    internal fun check(start: () -> com.example.pinvault.server.PreflightFindings?): List<Finding> {
        val findings = mutableListOf<Finding>()
        val outerOverrides = ServerEnv.overrides
        val outerOverlay = ServerEnv.overlay
        // PREFLIGHT_WORK_DIR: where the copy goes (the system temporary directory by default; a
        // container's /tmp may be a small tmpfs, so the sample host's script puts it under /data).
        val owner = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
        val work = (ServerEnv.get("PREFLIGHT_WORK_DIR")?.let { File(it).apply { mkdirs() } }
            ?.let { Files.createTempDirectory(it.toPath(), "pinvault-preflight", owner) }
            ?: Files.createTempDirectory("pinvault-preflight", owner)).toFile()
        val stdout = System.out
        try {
            val copied = mutableListOf<String>()

            // ── The database and the dashboard's saved settings ─────────────
            val realDb = File(ServerEnv.get("DB_PATH") ?: "pinvault.db").absoluteFile
            val db = File(work, "db/${realDb.name}").also { it.parentFile.mkdirs() }
            val existing = realDb.isFile
            if (existing) {
                backupDatabase(realDb, db)
                copied += realDb.path
            } else {
                findings += Finding(Level.OK, "No database at ${realDb.path}: this is a first start.")
            }
            File(realDb.parentFile, "server-settings.json").takeIf { it.isFile }?.let {
                it.copyTo(File(db.parentFile, it.name)); copied += it.path
            }
            val settings = ServerSettingsStore.forDbPath(db.path)
            val saved = settings.read().values
            SavedSettingsCheck.dropped(saved).forEach { findings += Finding(Level.WARN, "server-settings.json — $it") }
            val savedProblems = SavedSettingsCheck.problems(saved)
            if (savedProblems.isNotEmpty()) {
                findings += Finding(Level.FAIL, "Settings saved from the dashboard would stop the start and be set aside: " +
                    savedProblems.joinToString("; ") + ". The check goes on without them, as the next start would.")
            } else {
                ServerEnv.overlay = settings.values()
            }

            // ── certs/ and the local signing keys ───────────────────────────
            val realCerts = File(ServerEnv.get("CERTS_DIR") ?: "certs").canonicalFile
            val certs = File(work, "certs")
            if (realCerts.isDirectory) {
                realCerts.copyRecursively(certs)
                copied += realCerts.path
            }
            certs.mkdirs()
            certsCopy = realCerts to certs.canonicalFile

            val overrides = LinkedHashMap(outerOverrides).apply { putAll(linkedMapOf(
                "DB_PATH" to db.path,
                "CERTS_DIR" to certs.path,
                // Nothing leaves the machine but what a start itself asks for (a command signer's one signature).
                "NOTIFY_WEBHOOK_URL" to "",
                "PKCS11_GENERATE_KEY" to "false"
            )) }
            val keys = File(work, "keys").also { it.mkdirs() }
            val realKey = File(ServerEnv.get("SIGNING_KEY_PATH") ?: "signing-key.pem").absoluteFile
            // The default key and the named signers' keys next to it (signing-key-<name>.pem).
            realKey.parentFile?.listFiles { f -> f.isFile && (f == realKey || (f.name.startsWith("signing-key") && f.name.endsWith(".pem"))) }
                ?.forEach { it.copyTo(File(keys, it.name)); copied += it.path }
            overrides["SIGNING_KEY_PATH"] = File(keys, realKey.name).path
            ServerEnv.all().forEach { (name, value) ->
                when {
                    name.startsWith("SIGNING_KEY_PATH_") && value.isNotBlank() -> {
                        val real = File(value).absoluteFile
                        val copy = File(keys, "${name.lowercase()}-${real.name}")
                        if (real.isFile) { real.copyTo(copy); copied += real.path }
                        overrides[name] = copy.path
                    }
                    name.startsWith("PKCS11_GENERATE_KEY_") -> overrides[name] = "false"
                }
            }
            ServerEnv.overrides = overrides

            // ── What the start would make or change, seen on the copy ───────
            val made = listOf(
                "the signing key ${realKey.name}" to File(keys, realKey.name),
                "the client CA (client-ca.jks)" to File(certs, "client-ca.jks"),
                "the server CA (server-ca.jks)" to File(certs, "server-ca.jks"),
                "the Config API certificate (demo-server.jks)" to File(certs, "demo-server.jks")
            ).filter { !it.second.exists() }
            val trustedBefore = trustedClientCa(certs)

            stdout.println("PinVault preflight: running this version's start-up on a copy of ${copied.ifEmpty { listOf("(nothing yet)") }.joinToString()}")
            stdout.println("-".repeat(60))
            val result = try {
                start()
            } catch (e: Throwable) {
                findings += Finding(Level.FAIL, "The server would not start: ${e.message ?: e.javaClass.simpleName}")
                null
            }

            if (result != null) {
                findings += Finding(Level.OK, "The start-up checks pass: signers ${result.signers.joinToString()}.")
                made.filter { it.second.exists() }.forEach { (what, _) ->
                    findings += if (existing && what.startsWith("the signing key")) {
                        Finding(Level.FAIL, "The start would make a new key for $what. Devices trust the key that signed until now and " +
                            "would refuse every config: put the key file back (SIGNING_KEY_PATH) before the upgrade.")
                    } else if (existing) {
                        Finding(Level.WARN, "The start would make $what: it is not in ${realCerts.path}.")
                    } else {
                        Finding(Level.OK, "The start would make $what (first start).")
                    }
                }
                val trustedAfter = trustedClientCa(certs)
                if (trustedBefore != null && trustedAfter != null && !trustedBefore.contentEquals(trustedAfter)) {
                    findings += Finding(Level.WARN, "The client truststore holds another CA than client-ca.jks: the start would trust the one " +
                        "in client-ca.jks, and certificates the other CA issued would no longer be accepted on the mTLS ports (those " +
                        "devices enroll again). SECURE_OPERATIONS: \"Rotating the client CA\".")
                }
                if (result.keySetProblems.isEmpty()) {
                    findings += Finding(Level.OK, "Devices on this release accept the published signing-key set (or none is published).")
                }
                result.keySetProblems.forEach { problem ->
                    val level = if (problem.refusedByCurrentApps) Level.FAIL else Level.WARN
                    findings += Finding(level, problem.message +
                        (problem.standardForm?.let { " Standard form of key ${(problem.entry ?: 0) + 1}: $it" } ?: ""))
                }
            }
        } catch (e: Throwable) {
            findings += Finding(Level.FAIL, "The check itself failed: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            certsCopy = null
            ServerEnv.overrides = outerOverrides
            ServerEnv.overlay = outerOverlay
            work.deleteRecursively()
        }
        return findings
    }

    /** A consistent copy of a live SQLite database (WAL included), opened read-only. */
    private fun backupDatabase(from: File, to: File) {
        val config = org.sqlite.SQLiteConfig().apply { setReadOnly(true) }
        config.createConnection("jdbc:sqlite:${from.path}").use { conn ->
            conn.createStatement().use { it.executeUpdate("backup to '${to.path.replace("'", "''")}'") }
        }
    }

    /** The certificate the client truststore holds under `client-ca`, or null (no truststore, unreadable). */
    private fun trustedClientCa(certs: File): ByteArray? = runCatching {
        val file = File(certs, "client-truststore.jks").takeIf { it.isFile } ?: return null
        val passwords = listOfNotNull(CertificateService.KEYSTORE_PASSWORD, ServerEnv.get("KEYSTORE_PASSWORD_PREVIOUS"), "changeit")
        passwords.firstNotNullOfOrNull { password ->
            runCatching { ServerKeyStores.load(file, password.toCharArray()).getCertificate(CertificateService.CLIENT_CA_ALIAS)?.encoded }.getOrNull()
        }
    }.getOrNull()
}
