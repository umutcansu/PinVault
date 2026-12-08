package io.github.umutcansu.pinvault.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The shared key and signature vectors
 * (`pinvault-ios/Tests/PinVaultTests/Fixtures/parity/`, packaged as assets of
 * this test) checked with the phone's own providers. The JVM tests of the
 * same files cannot say what a phone's provider does with a P-384 key or a
 * SHA-384 signature, and Android versions have not always agreed with each
 * other about keys; this runs on the device.
 */
@RunWith(AndroidJUnit4::class)
class SignatureVectorsDeviceTest {

    private fun asset(name: String): JSONObject {
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        return JSONObject(assets.open(name).use { it.readBytes().toString(Charsets.UTF_8) })
    }

    private val vectors: JSONObject by lazy { asset("signature-vectors.json") }

    private val keys by lazy {
        val array = vectors.getJSONArray("keys")
        (0 until array.length()).map { array.getJSONObject(it) }
    }

    private val message by lazy { vectors.getString("message") }

    @Test
    fun aKeyIsASigningKeyExactlyWhenTheSharedVectorsSaySo() {
        assertTrue(keys.size >= 10)
        val mismatches = keys.mapNotNull { k ->
            val expected = k.getBoolean("signingKey")
            val actual = ConfigSignatureVerifier.canonicalKey(k.getString("spki")) != null
            if (actual == expected) null else "${k.getString("id")}: expected signingKey=$expected, got $actual"
        }
        assertTrue("differs from signature-vectors.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }

    @Test
    fun nothingVerifiesUnderAKeyThatIsNotASigningKey() {
        val verified = keys.filterNot { it.getBoolean("signingKey") }
            .filter { k -> !k.isNull("signature") && ConfigSignatureVerifier.verifyQuietly(message, k.getString("signature"), k.getString("spki")) }
            .map { it.getString("id") }
        assertTrue("keys that are not signing keys and still verify: $verified", verified.isEmpty())
    }

    @Test
    fun signaturesVerifyAndFailAsTheSharedVectorsSay() {
        val byId = keys.associate { it.getString("id") to it.getString("spki") }
        val array = vectors.getJSONArray("signatures")
        val cases = (0 until array.length()).map { array.getJSONObject(it) }
        assertTrue(cases.size >= 25)
        val mismatches = cases.mapNotNull { v ->
            val expected = v.getBoolean("verifies")
            val actual = ConfigSignatureVerifier.verifyQuietly(message, v.getString("signature"), byId.getValue(v.getString("key")))
            if (actual == expected) null else "${v.getString("name")}: expected verifies=$expected, got $actual"
        }
        assertTrue("differs from signature-vectors.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }

    @Test
    fun keysAreClassedAsTheSharedCasesSay() {
        val array = asset("spki-classes.json").getJSONArray("cases")
        val cases = (0 until array.length()).map { array.getJSONObject(it) }
        assertTrue(cases.size >= 75)
        val mismatches = cases.mapNotNull { c ->
            val actual = SpkiKeys.read(c.getString("text")).keyClass.label
            if (actual == c.getString("class")) null else "${c.getString("name")}: expected ${c.getString("class")}, got $actual"
        }
        assertTrue("differs from spki-classes.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }

    /** A key the reader calls a signing key is one this phone's provider loads: the reader never promises more than the phone does. */
    @Test
    fun everySigningKeyOfTheSharedCasesLoadsOnThisPhone() {
        val array = asset("spki-classes.json").getJSONArray("cases")
        val failed = (0 until array.length()).map { array.getJSONObject(it) }
            .filter { it.getString("class").startsWith("ec-") }
            .filter { c ->
                runCatching {
                    java.security.KeyFactory.getInstance("EC").generatePublic(
                        java.security.spec.X509EncodedKeySpec(android.util.Base64.decode(c.getString("canonical"), android.util.Base64.NO_WRAP))
                    )
                }.isFailure
            }.map { it.getString("name") }
        assertTrue("signing keys this phone's provider cannot load: $failed", failed.isEmpty())
    }
}
