package com.example.pinvault.server

import com.example.pinvault.server.route.scopedVaultAdminRoutes
import com.example.pinvault.server.route.vaultRoutes
import com.example.pinvault.server.service.ConfigSigningService
import com.example.pinvault.server.service.VaultAccessTokenService
import com.example.pinvault.server.service.VaultEncryptionService
import com.example.pinvault.server.store.DatabaseManager
import com.example.pinvault.server.store.DevicePublicKeyStore
import com.example.pinvault.server.store.VaultDistributionStore
import com.example.pinvault.server.store.VaultFileStore
import com.example.pinvault.server.store.VaultFileTokenStore
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.routing.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.*
import java.io.File
import java.security.MessageDigest
import kotlin.test.*

/**
 * Editing a text file in the dashboard and aliases.
 *
 * Editing: the content is read back only for a file an administrator opened
 * (`panel_editable`); a save names the version it edited and is refused when
 * the file moved on; "save as" writes a new name and never an existing one.
 *
 * Aliases: a device fetching under an alias gets the target's content, under
 * the target's access policy, with the alias's own version — which only
 * rises — and a signature that names the alias.
 */
class VaultEditAndAliasTest {

    private val scope = "edit-api"
    private val base get() = "/api/v1/config-apis/$scope"
    private lateinit var dbFile: File
    private lateinit var keyFile: File
    private lateinit var db: DatabaseManager
    private lateinit var files: VaultFileStore
    private lateinit var tokens: VaultFileTokenStore
    private lateinit var tokenService: VaultAccessTokenService
    private lateinit var signing: ConfigSigningService

    @BeforeTest
    fun setUp() {
        dbFile = File.createTempFile("pinvault-vault-edit-", ".db").also { it.deleteOnExit() }
        keyFile = File.createTempFile("pinvault-vault-edit-key-", ".pem").apply { delete(); deleteOnExit() }
        db = DatabaseManager(dbFile.absolutePath)
        files = VaultFileStore(db)
        tokens = VaultFileTokenStore(db)
        tokenService = VaultAccessTokenService(tokens)
        signing = ConfigSigningService(keyFile)
    }

    @AfterTest
    fun tearDown() { dbFile.delete(); keyFile.delete() }

    private fun ApplicationTestBuilder.app() {
        val dist = VaultDistributionStore(db)
        val keys = DevicePublicKeyStore(db)
        install(ContentNegotiation) { json(Json { ignoreUnknownKeys = true }) }
        routing {
            scopedVaultAdminRoutes(files, dist, tokens, tokenService, publicKeyStore = keys)
            vaultRoutes(scope, files, dist, tokens, keys, tokenService, VaultEncryptionService(), signing)
        }
    }

    private suspend fun ApplicationTestBuilder.upload(key: String, text: String, query: String = ""): HttpResponse =
        client.put("$base/vault/$key$query") {
            contentType(ContentType.Application.OctetStream)
            setBody(text.toByteArray())
        }

    private suspend fun ApplicationTestBuilder.policy(key: String, body: String): HttpResponse =
        client.put("$base/vault/$key/policy") { contentType(ContentType.Application.Json); setBody(body) }

    private suspend fun ApplicationTestBuilder.alias(name: String, target: String): HttpResponse =
        client.put("$base/vault-aliases/$name") { contentType(ContentType.Application.Json); setBody("""{"target":"$target"}""") }

    private suspend fun HttpResponse.json(): JsonObject = Json.parseToJsonElement(bodyAsText()).jsonObject
    private fun JsonObject.text(field: String) = this[field]!!.jsonPrimitive.content

    private fun canonical(key: String, version: Int, content: ByteArray): String {
        val hex = MessageDigest.getInstance("SHA-256").digest(content).joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        return "pinvault-vault-file:v1:$key:$version:$hex"
    }

    // ── Editing ─────────────────────────────────────────────────────

    @Test
    fun `content is read back only for a file opened to the dashboard`() = testApplication {
        app()
        upload("notes", "hello")
        val closed = client.get("$base/vault/notes/content")
        assertEquals(HttpStatusCode.Forbidden, closed.status)
        assertEquals("not_editable", closed.json().text("error"))
        assertFalse("hello" in closed.bodyAsText())

        assertEquals(HttpStatusCode.OK, policy("notes", """{"access_policy":"token","encryption":"plain","panel_editable":true}""").status)
        assertEquals(1, files.meta(scope, "notes")!!.version, "opening a file to the dashboard is metadata")
        val open = client.get("$base/vault/notes/content")
        assertEquals(HttpStatusCode.OK, open.status, open.bodyAsText())
        assertEquals("hello", open.json().text("text"))
        assertEquals(1, open.json()["version"]!!.jsonPrimitive.int)
        assertEquals("no-store", open.headers[HttpHeaders.CacheControl])

        assertEquals(HttpStatusCode.NotFound, client.get("$base/vault/missing/content").status)
    }

    @Test
    fun `an encrypted file opened to the dashboard is read back as its plaintext`() = testApplication {
        app()
        upload("secret", "düz metin ✓", "?encryption=at_rest&editable=true")
        assertEquals("düz metin ✓", client.get("$base/vault/secret/content").json().text("text"))
    }

    @Test
    fun `a binary or oversized file is not opened in the editor`() = testApplication {
        app()
        client.put("$base/vault/blob?editable=true") {
            contentType(ContentType.Application.OctetStream); setBody(byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x00, 0x41))
        }
        val binary = client.get("$base/vault/blob/content")
        assertEquals(HttpStatusCode.UnsupportedMediaType, binary.status)
        assertEquals("not_text", binary.json().text("error"))

        upload("big", "x".repeat(256 * 1024 + 1), "?editable=true")
        val big = client.get("$base/vault/big/content")
        assertEquals(HttpStatusCode.PayloadTooLarge, big.status)
        assertEquals("too_large_to_edit", big.json().text("error"))
    }

    @Test
    fun `a save names the version it edited and is refused when the file moved on`() = testApplication {
        app()
        upload("cfg", "one", "?editable=true")
        val saved = upload("cfg", "two", "?ifVersion=1")
        assertEquals(HttpStatusCode.OK, saved.status, saved.bodyAsText())
        assertEquals("2", saved.json().text("version"))

        // A second editor that opened v1 saves after the first.
        val stale = upload("cfg", "lost update", "?ifVersion=1")
        assertEquals(HttpStatusCode.Conflict, stale.status)
        assertEquals("version_conflict", stale.json().text("error"))
        assertEquals("2", stale.json().text("currentVersion"))
        assertEquals("two", String(files.get(scope, "cfg")!!.content), "nothing was written")
        assertEquals(2, files.meta(scope, "cfg")!!.version)

        assertEquals(HttpStatusCode.BadRequest, upload("cfg", "x", "?ifVersion=abc").status)
        assertEquals(HttpStatusCode.BadRequest, upload("cfg", "x", "?editable=maybe").status)
    }

    @Test
    fun `save as writes a new name and never an existing one`() = testApplication {
        app()
        upload("cfg", "one", "?policy=public&editable=true")
        val copy = upload("cfg-2", "one, edited", "?ifVersion=0&policy=public&encryption=plain&editable=true")
        assertEquals(HttpStatusCode.OK, copy.status, copy.bodyAsText())
        assertEquals("1", copy.json().text("version"))
        assertEquals("one", String(files.get(scope, "cfg")!!.content), "the source stays as it is")
        assertTrue(files.meta(scope, "cfg-2")!!.panelEditable)

        val again = upload("cfg", "overwrite", "?ifVersion=0")
        assertEquals(HttpStatusCode.Conflict, again.status)
        assertEquals("one", String(files.get(scope, "cfg")!!.content))
    }

    @Test
    fun `label, description and the editing switch survive a new upload and are listed`() = testApplication {
        app()
        upload("model", "v1")
        val set = policy("model", """{"access_policy":"token","encryption":"plain","label":"Product model","description":"Used by the scanner","panel_editable":true}""")
        assertEquals(HttpStatusCode.OK, set.status, set.bodyAsText())
        upload("model", "v2")
        val listed = Json.parseToJsonElement(client.get("$base/vault").bodyAsText()).jsonArray.single().jsonObject
        assertEquals("Product model", listed.text("label"))
        assertEquals("Used by the scanner", listed.text("description"))
        assertEquals("true", listed.text("panel_editable"))
        assertEquals("2", listed.text("version"))

        // Absent keeps, empty clears, and the switch can be closed again.
        policy("model", """{"access_policy":"token","encryption":"plain","label":"","panel_editable":false}""")
        val after = files.meta(scope, "model")!!
        assertNull(after.label)
        assertEquals("Used by the scanner", after.description)
        assertFalse(after.panelEditable)
        assertEquals(HttpStatusCode.Forbidden, client.get("$base/vault/model/content").status)

        assertEquals(HttpStatusCode.BadRequest, policy("model", """{"access_policy":"token","encryption":"plain","label":"${"x".repeat(81)}"}""").status)
        assertEquals(HttpStatusCode.BadRequest, policy("model", """{"access_policy":"token","encryption":"plain","label":"a\nb"}""").status)
        assertEquals(HttpStatusCode.BadRequest, policy("model", """{"access_policy":"token","encryption":"plain","panel_editable":"yes"}""").status)
    }

    // ── Stored versions ─────────────────────────────────────────────

    private suspend fun ApplicationTestBuilder.stored(key: String): List<JsonObject> =
        Json.parseToJsonElement(client.get("$base/vault/$key/versions").bodyAsText()).jsonArray.map { it.jsonObject }

    @Test
    fun `going back to a version writes its content as the next version, under the file's present rules`() = testApplication {
        app()
        upload("cfg", "one", "?policy=public")
        upload("cfg", "two")
        upload("cfg", "three")
        policy("cfg", """{"access_policy":"token","encryption":"plain"}""")          // v4: same content, new rule
        alias("ptr", "cfg")
        assertEquals(listOf(4, 3, 2, 1), stored("cfg").map { it["version"]!!.jsonPrimitive.int })
        assertTrue(stored("cfg").first()["current"]!!.jsonPrimitive.boolean)

        val back = client.post("$base/vault/cfg/versions/1/restore?ifVersion=4")
        assertEquals(HttpStatusCode.OK, back.status, back.bodyAsText())
        assertEquals("5", back.json().text("version"))
        val now = files.get(scope, "cfg")!!
        assertEquals("one", String(now.content))
        assertEquals(5, now.version, "never a lower version: devices would refuse it")
        assertEquals("token", now.accessPolicy, "v1 was public; the file's present rule stays")
        assertEquals(1, stored("cfg").first()["restored_from"]!!.jsonPrimitive.int)
        assertEquals(2, files.alias(scope, "ptr")!!.version, "an alias of the file moves on with it")

        // The version it was edited against, the current one and one that is not stored.
        assertEquals(HttpStatusCode.Conflict, client.post("$base/vault/cfg/versions/2/restore?ifVersion=4").status)
        assertEquals(HttpStatusCode.BadRequest, client.post("$base/vault/cfg/versions/5/restore").status)
        assertEquals(HttpStatusCode.NotFound, client.post("$base/vault/cfg/versions/99/restore").status)
        assertEquals(HttpStatusCode.NotFound, client.post("$base/vault/none/versions/1/restore").status)
        assertEquals(HttpStatusCode.BadRequest, client.post("$base/vault/cfg/versions/x/restore").status)
        assertEquals("one", String(files.get(scope, "cfg")!!.content))
    }

    @Test
    fun `an earlier version is shown only for a file open to the dashboard, and a binary one is restored unseen`() = testApplication {
        app()
        upload("notes", "eski-icerik")
        upload("notes", "second")
        val closed = client.get("$base/vault/notes/versions/1/content")
        assertEquals(HttpStatusCode.Forbidden, closed.status)
        assertFalse("eski-icerik" in closed.bodyAsText())
        policy("notes", """{"access_policy":"token","encryption":"plain","panel_editable":true}""")
        assertEquals("eski-icerik", client.get("$base/vault/notes/versions/1/content").json().text("text"))
        assertEquals(HttpStatusCode.NotFound, client.get("$base/vault/notes/versions/9/content").status)

        val blob = byteArrayOf(0xFF.toByte(), 0x00, 0x10)
        client.put("$base/vault/bin") { contentType(ContentType.Application.OctetStream); setBody(blob) }
        upload("bin", "replaced")
        assertEquals(HttpStatusCode.OK, client.post("$base/vault/bin/versions/1/restore").status)
        assertContentEquals(blob, files.get(scope, "bin")!!.content)
    }

    @Test
    fun `stored versions of an encrypted file are encrypted, trimmed to twenty, and go with the file`() = testApplication {
        app()
        upload("secret", "plain-era-content")                                        // v1, stored in the clear
        policy("secret", """{"access_policy":"token","encryption":"at_rest"}""")     // v2, sealed — and v1 with it
        upload("secret", "sealed-era-content")                                       // v3
        val raw = dbFile.readBytes().toString(Charsets.ISO_8859_1) +
            File(dbFile.absolutePath + "-wal").takeIf { it.exists() }?.readBytes()?.toString(Charsets.ISO_8859_1).orEmpty()
        assertFalse("sealed-era-content" in raw, "a version of an encrypted file is not kept in the clear")
        assertEquals("plain-era-content", String(files.versionContent(scope, "secret", 1)!!))
        assertEquals(17, stored("secret").first { it["version"]!!.jsonPrimitive.int == 1 }["size"]!!.jsonPrimitive.int)
        assertEquals(HttpStatusCode.OK, client.post("$base/vault/secret/versions/1/restore").status)
        assertEquals("plain-era-content", String(files.get(scope, "secret")!!.content))
        assertEquals("at_rest", files.meta(scope, "secret")!!.encryption)

        upload("busy", "v1", "?policy=public")
        repeat(24) { upload("busy", "v${it + 2}") }
        val kept = stored("busy").map { it["version"]!!.jsonPrimitive.int }
        assertEquals((25 downTo 6).toList(), kept)
        assertEquals(HttpStatusCode.NotFound, client.post("$base/vault/busy/versions/5/restore").status)

        client.delete("$base/vault/busy")
        assertTrue(files.versions(scope, "busy").isEmpty(), "a deleted file leaves no content behind")
        upload("busy", "again", "?policy=public")
        assertEquals(listOf(26), stored("busy").map { it["version"]!!.jsonPrimitive.int })
    }

    // ── Aliases ─────────────────────────────────────────────────────

    @Test
    fun `a device fetching an alias gets the target's content signed under the alias's name and version`() = testApplication {
        app()
        upload("model-v3", "three", "?policy=public")
        val made = alias("current-model", "model-v3")
        assertEquals(HttpStatusCode.OK, made.status, made.bodyAsText())
        assertEquals(1, made.json()["version"]!!.jsonPrimitive.int)

        val got = client.get("/api/v1/vault/current-model?version=0")
        assertEquals(HttpStatusCode.OK, got.status, got.bodyAsText())
        assertEquals("three", got.bodyAsText())
        assertEquals("1", got.headers["X-Vault-Version"])
        assertTrue(signing.verify(canonical("current-model", 1, "three".toByteArray()), got.headers["X-Vault-Signature"]!!),
            "the signature names the name the device asked for")
        assertFalse(signing.verify(canonical("model-v3", 1, "three".toByteArray()), got.headers["X-Vault-Signature"]!!))

        assertEquals(HttpStatusCode.NotModified, client.get("/api/v1/vault/current-model?version=1").status)
    }

    @Test
    fun `the alias's version rises with a new target and with every new version of its file, never back`() = testApplication {
        app()
        upload("model-v3", "three", "?policy=public")
        repeat(4) { upload("model-v3", "three.$it") }                    // the file is at v5
        upload("model-v4", "four", "?policy=public")                     // v1
        alias("current-model", "model-v3")                               // alias v1
        assertEquals("1", client.get("/api/v1/vault/current-model?version=0").headers["X-Vault-Version"])

        upload("model-v3", "three, again")                               // file v6 → alias v2
        assertEquals(2, files.alias(scope, "current-model")!!.version)
        val second = client.get("/api/v1/vault/current-model?version=1")
        assertEquals("three, again", second.bodyAsText())
        assertEquals("2", second.headers["X-Vault-Version"])

        // Pointed at a file whose own version (1) is far below: the alias still goes up.
        val moved = alias("current-model", "model-v4")
        assertEquals(3, moved.json()["version"]!!.jsonPrimitive.int)
        val third = client.get("/api/v1/vault/current-model?version=2")
        assertEquals("four", third.bodyAsText())
        assertEquals("3", third.headers["X-Vault-Version"])
        assertTrue(signing.verify(canonical("current-model", 3, "four".toByteArray()), third.headers["X-Vault-Signature"]!!))

        // The same target again changes nothing; a policy change of the file is a new version of it.
        assertEquals(3, alias("current-model", "model-v4").json()["version"]!!.jsonPrimitive.int)
        policy("model-v4", """{"access_policy":"public","encryption":"at_rest"}""")
        assertEquals(4, files.alias(scope, "current-model")!!.version)

        // Removed and made again: the sequence continues.
        assertEquals(HttpStatusCode.OK, client.delete("$base/vault-aliases/current-model").status)
        assertEquals(5, alias("current-model", "model-v3").json()["version"]!!.jsonPrimitive.int)
    }

    @Test
    fun `the target's access policy decides, and a token for the alias or for the file opens it`() = testApplication {
        app()
        upload("secret-a", "A")                                          // token policy
        alias("current", "secret-a")
        val url = "/api/v1/vault/current?version=0"
        assertEquals(HttpStatusCode.Unauthorized, client.get(url).status)
        assertEquals(HttpStatusCode.Unauthorized, client.get(url) { header("X-Device-Id", "dev-1"); header("X-Vault-Token", "wrong") }.status)

        val forAlias = tokenService.generate(scope, "current", "dev-1").plaintext
        val forFile = tokenService.generate(scope, "secret-a", "dev-2").plaintext
        assertEquals("A", client.get(url) { header("X-Device-Id", "dev-1"); header("X-Vault-Token", forAlias) }.bodyAsText())
        assertEquals("A", client.get(url) { header("X-Device-Id", "dev-2"); header("X-Vault-Token", forFile) }.bodyAsText())
        // The alias's token is for the alias: it does not open the file under its own name.
        assertEquals(HttpStatusCode.Unauthorized,
            client.get("/api/v1/vault/secret-a?version=0") { header("X-Device-Id", "dev-1"); header("X-Vault-Token", forAlias) }.status)
        // Another device's token opens nothing.
        assertEquals(HttpStatusCode.Unauthorized, client.get(url) { header("X-Device-Id", "dev-3"); header("X-Vault-Token", forAlias) }.status)

        // Tokens for an alias are issued like a file's, and go when the alias is removed.
        val issued = client.post("$base/vault/current/tokens") { contentType(ContentType.Application.Json); setBody("""{"deviceId":"dev-9"}""") }
        assertEquals(HttpStatusCode.OK, issued.status, issued.bodyAsText())
        client.delete("$base/vault-aliases/current")
        assertFalse(tokenService.validate(scope, "current", "dev-9", issued.json().text("token")))
        assertFalse(tokenService.validate(scope, "current", "dev-1", forAlias))
        assertTrue(tokenService.validate(scope, "secret-a", "dev-2", forFile), "the file's own tokens stay")
    }

    @Test
    fun `a token for an alias goes with the file it answered with, and does not open a later file of that name`() = testApplication {
        app()
        upload("secrets", "first")                                       // token policy
        alias("current", "secrets")
        val forAlias = tokenService.generate(scope, "current", "dev-1").plaintext
        val url = "/api/v1/vault/current?version=0"
        assertEquals("first", client.get(url) { header("X-Device-Id", "dev-1"); header("X-Vault-Token", forAlias) }.bodyAsText())

        assertEquals(HttpStatusCode.OK, client.delete("$base/vault/secrets").status)
        assertFalse(tokenService.validate(scope, "current", "dev-1", forAlias), "the alias's tokens are revoked with the file")
        upload("secrets", "another file altogether")
        val later = client.get(url) { header("X-Device-Id", "dev-1"); header("X-Vault-Token", forAlias) }
        assertEquals(HttpStatusCode.Unauthorized, later.status)
        assertFalse("another file" in later.bodyAsText())

        // An alias is removed as an alias: the file route refuses its name and leaves its tokens alone.
        assertNull(files.alias(scope, "current"), "the alias went with its file")
        alias("current", "secrets")
        val fresh = tokenService.generate(scope, "current", "dev-1").plaintext
        assertEquals(HttpStatusCode.Conflict, client.delete("$base/vault/current").status)
        assertTrue(tokenService.validate(scope, "current", "dev-1", fresh))
        assertNotNull(files.alias(scope, "current"))
    }

    @Test
    fun `a file switched to an encrypted mode by an upload has its earlier versions encrypted too`() = testApplication {
        app()
        upload("notes", "clear-era-content", "?policy=token")
        upload("notes", "kept-encrypted-now", "?encryption=at_rest")
        val raw = dbFile.readBytes().toString(Charsets.ISO_8859_1) +
            File(dbFile.absolutePath + "-wal").takeIf { it.exists() }?.readBytes()?.toString(Charsets.ISO_8859_1).orEmpty()
        val sealed = db.connection().use { conn ->
            conn.createStatement().use { it.executeQuery("SELECT count(*) FROM vault_file_versions WHERE key = 'notes' AND sealed = 0").use { rs -> rs.next(); rs.getInt(1) } }
        }
        assertEquals(0, sealed, "no version of an encrypted file stays in the clear")
        assertEquals("clear-era-content", String(files.versionContent(scope, "notes", 1)!!))
        // Sizes are still the content's, read without loading it.
        assertEquals(listOf(18, 17), files.versions(scope, "notes").map { it.size })
        assertEquals(18, files.contentSize(scope, "notes"))
    }

    @Test
    fun `a label takes no invisible formatting characters`() = testApplication {
        app()
        upload("model", "x")
        assertEquals(HttpStatusCode.BadRequest, policy("model", """{"access_policy":"token","encryption":"plain","label":"safe\u202Eevil"}""").status)
        assertEquals(HttpStatusCode.OK, policy("model", """{"access_policy":"token","encryption":"plain","label":"Mağaza ayarı"}""").status)
    }

    @Test
    fun `an alias goes with its file and never answers with a later file of the same name`() = testApplication {
        app()
        upload("gone", "x", "?policy=token")
        alias("ptr", "gone")
        upload("gone", "x2")   // a new version of the file is a new version of its alias
        val aliasVersion = files.alias(scope, "ptr")!!.version
        tokenService.generate(scope, "ptr", "dev-1")
        assertEquals(HttpStatusCode.OK, client.delete("$base/vault/gone").status)

        // Removed with the file, its tokens revoked: the name answers like one nobody has.
        assertNull(files.alias(scope, "ptr"))
        assertTrue(Json.parseToJsonElement(client.get("$base/vault-aliases").bodyAsText()).jsonArray.isEmpty())
        val nobody = client.get("/api/v1/vault/never-existed?version=0")
        val dangling = client.get("/api/v1/vault/ptr?version=0")
        assertEquals(nobody.status, dangling.status)
        assertEquals(nobody.bodyAsText().replace("never-existed", "ptr"), dangling.bodyAsText())

        // Months later another file under the old name — public this time. Devices that
        // ask for the alias get nothing from it (before: this file, silently).
        upload("gone", "someone else's", "?policy=public")
        assertEquals(nobody.status, client.get("/api/v1/vault/ptr?version=0").status)
        assertNull(files.alias(scope, "ptr"))

        // Made again on purpose, the alias continues its counter: no device sees it go back.
        alias("ptr", "gone")
        assertTrue(files.alias(scope, "ptr")!!.version > aliasVersion)
    }

    @Test
    fun `an alias an earlier server left behind is removed when a file of its target's name is uploaded`() = testApplication {
        app()
        upload("old", "x", "?policy=token")
        alias("legacy", "old")
        // A delete as an earlier server did it: the file's rows go, the alias stays.
        db.connection().use { conn ->
            conn.prepareStatement("DELETE FROM vault_files WHERE config_api_id = ? AND key = 'old'").use { it.setString(1, scope); it.executeUpdate() }
        }
        assertEquals(listOf("legacy"), files.orphanedAliasesOf(scope, "old"))
        val lateToken = tokenService.generate(scope, "legacy", "dev-1")

        upload("old", "new content", "?policy=public")
        assertNull(files.alias(scope, "legacy"), "not woken up to answer with the new file")
        assertNotEquals("new content", client.get("/api/v1/vault/legacy?version=0").bodyAsText())
        assertFalse(tokenService.validate(scope, "legacy", "dev-1", lateToken.plaintext), "its tokens go with it")
        assertTrue(files.orphanedAliasesOf(scope, "old").isEmpty())
    }

    @Test
    fun `files and aliases share one namespace and an alias points only at a file`() = testApplication {
        app()
        upload("a", "A", "?policy=public")
        upload("b", "B", "?policy=public")
        alias("ptr", "a")

        val asFile = upload("ptr", "shadow")
        assertEquals(HttpStatusCode.Conflict, asFile.status)
        assertEquals("name_is_alias", asFile.json().text("error"))
        assertNull(files.meta(scope, "ptr"))

        val onFile = alias("b", "a")
        assertEquals(HttpStatusCode.Conflict, onFile.status)
        assertEquals("name_is_file", onFile.json().text("error"))

        assertEquals(HttpStatusCode.NotFound, alias("ptr2", "ptr").status, "never an alias of an alias")
        assertEquals(HttpStatusCode.NotFound, alias("ptr2", "missing").status)
        assertEquals(HttpStatusCode.BadRequest, alias("same", "same").status)
        assertEquals(HttpStatusCode.BadRequest, alias("stats", "a").status, "a reserved word")
        assertEquals(HttpStatusCode.BadRequest,
            client.put("$base/vault-aliases/x") { contentType(ContentType.Application.Json); setBody("""{}""") }.status)
        assertEquals(HttpStatusCode.NotFound, client.delete("$base/vault-aliases/none").status)

        // A file's own name always wins: an alias row left behind by any other path changes nothing.
        assertEquals("A", client.get("/api/v1/vault/a?version=0").bodyAsText())
    }

    @Test
    fun `an alias of one Config API is not served by another`() = testApplication {
        app()
        upload("a", "A", "?policy=public")
        files.put("other-api", "a", "OTHER".toByteArray(), "public")
        files.setAlias("other-api", "ptr", "a")
        assertNull(files.alias(scope, "ptr"))
        val got = client.get("/api/v1/vault/ptr?version=0")
        assertNotEquals(HttpStatusCode.OK, got.status)
        assertFalse("OTHER" in got.bodyAsText())
    }
}
