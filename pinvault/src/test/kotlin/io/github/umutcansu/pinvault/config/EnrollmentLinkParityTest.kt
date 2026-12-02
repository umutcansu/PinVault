package io.github.umutcansu.pinvault.config

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.File

/**
 * [EnrollmentLink.parse] against the cases the iOS library shares:
 * `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/enrollment-link.json`
 * (Gradle does not know the JSON as an input: a change to it alone needs `--rerun-tasks`).
 */
@RunWith(RobolectricTestRunner::class)
class EnrollmentLinkParityTest {

    @Test
    fun `every case of the shared fixture`() {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/enrollment-link.json")
        val cases = JSONObject(file.readText(Charsets.UTF_8)).getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val expected = if (case.isNull("value")) null else case.getString("value")
            assertEquals(case.getString("name"), expected, EnrollmentLink.parse(case.getString("text"))?.value)
        }
    }

    @Test
    fun `the value never shows in toString`() {
        val link = EnrollmentLink.parse("a1b2c3d4e5f6a7b8")!!
        assertFalse(link.toString().contains("a1b2c3d4e5f6a7b8"))
    }
}
