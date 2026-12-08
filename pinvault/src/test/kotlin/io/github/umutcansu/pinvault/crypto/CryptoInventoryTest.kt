package io.github.umutcansu.pinvault.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every place the library names a public-key algorithm, a key size, a cipher
 * or a TLS context is on one list: `src/test/resources/crypto-inventory.txt`.
 * A line that appears, disappears or changes fails this test, so a new key
 * type or signature algorithm cannot arrive without `CRYPTO_INVENTORY.md`
 * (repository root) being looked at. The iOS library and the server have the
 * same test over their own sources.
 *
 * After a deliberate change: update `CRYPTO_INVENTORY.md` when an algorithm,
 * key type or size changed, then rewrite the list with
 * `UPDATE_CRYPTO_INVENTORY=1 ./gradlew :pinvault:testDebugUnitTest --tests '*CryptoInventoryTest'`.
 */
class CryptoInventoryTest {

    private val sources = File("src/main/kotlin")
    private val list = File("src/test/resources/crypto-inventory.txt")

    private val patterns = listOf(
        Regex("""\b(?:Signature|KeyPairGenerator|KeyFactory|Cipher|KeyAgreement|SSLContext)\.getInstance\("""),
        Regex("""\bECGenParameterSpec\("""),
        Regex("""\.setKeySize\("""),
        Regex("""\.initialize\(\s*\d+\s*\)"""),
        Regex("""\bKEY_ALGORITHM_[A-Z_]+"""),
        Regex(""""[A-Za-z0-9]+with[A-Za-z0-9]+""""),
        Regex(""""(?:RSA|AES)/[^"]*""""),
        Regex(""""(?:secp[0-9a-z]+|prime256v1)""""),
        Regex(""""(?:ES|HS|RS|PS)(?:256|384|512)""""),
        Regex(""""[0-2](?:\.[0-9]+){5,}""""),
        Regex("""\b(?:SECObjectIdentifiers|MGF1ParameterSpec)\.[A-Za-z0-9]+"""),
        Regex("""(?:ecdsa_secp|rsa_pss_|rsa_pkcs1_)[a-z0-9_]+"""),
    )

    private fun actual(): List<String> {
        assertTrue("run from the pinvault module directory (${sources.absolutePath})", sources.isDirectory)
        return sources.walkTopDown().filter { it.isFile && it.extension == "kt" }.sortedBy { it.path }.flatMap { file ->
            val path = file.relativeTo(sources).invariantSeparatorsPath.removePrefix("io/github/umutcansu/pinvault/")
            file.readLines().map { it.trim() }
                .filterNot { it.startsWith("//") || it.startsWith("*") || it.startsWith("/*") }
                .filter { line -> patterns.any { it.containsMatchIn(line) } }
                .map { "$path: $it" }
        }.groupingBy { it }.eachCount().map { (line, count) -> if (count > 1) "$line  ×$count" else line }.sorted().toList()
    }

    @Test
    fun `every use of a public-key algorithm is on the inventory list`() {
        val now = actual()
        if (System.getenv("UPDATE_CRYPTO_INVENTORY") == "1") {
            list.parentFile.mkdirs()
            list.writeText(now.joinToString("\n", postfix = "\n"))
            return
        }
        val listed = if (list.isFile) list.readLines().filter { it.isNotBlank() } else emptyList()
        val added = now - listed.toSet()
        val gone = listed - now.toSet()
        assertEquals(
            "crypto usage changed. Update CRYPTO_INVENTORY.md if an algorithm, key type or size changed, then run " +
                "UPDATE_CRYPTO_INVENTORY=1 ./gradlew :pinvault:testDebugUnitTest --tests '*CryptoInventoryTest'",
            emptyList<String>(), added.map { "+ $it" } + gone.map { "- $it" }
        )
    }
}
