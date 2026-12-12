package com.example.pinvault.server.service.signing

/**
 * The one structural rule for every signed JSON text (a signing-key set, a
 * signed config, a signed view), checked right after its signature verified
 * and before any field of it is read — on the server, on Android and on iOS
 * (`SignedJson.swift`), held to `Fixtures/parity/strict-signed-json.json`.
 *
 * Why: one signed string was read by four parsers. Apple's decoders take the
 * FIRST of two equal keys, Gson and kotlinx the LAST, so a set with two
 * `keys` members showed the approver one list and put another in force on
 * every iPhone; Gson also reads `"5"` as 5 and `"true"` as true where
 * `JSONDecoder` refuses them (review 2026-12-12, F1). The rule:
 *  - at most [MAX_BYTES] bytes of well-formed UTF-8 (no byte order mark);
 *  - RFC 8259 JSON whose top level is an object, nothing after it;
 *  - no object holds a key twice — compared after unescaping
 *    (`"keys"` is `"keys"`), case kept (`Keys` is another key);
 *  - objects and arrays nested at most [MAX_DEPTH] deep;
 *  - every key printable ASCII, at most [MAX_KEY_LENGTH] characters
 *    (string values may hold any character);
 *  - members named in [INTEGER_FIELDS] are integer literals (no fraction,
 *    no exponent, no quotes), those in [NULLABLE_INTEGER_FIELDS] may also be
 *    null; members in [BOOLEAN_FIELDS] are `true` / `false`; members in
 *    [STRING_FIELDS] are strings; members in [STRING_LIST_FIELDS] are arrays
 *    of strings — wherever they appear.
 *
 * A wire rule from 2.19.0 on: future fields and custom `SignedConfigSource`
 * backends are held to it too (CRYPTO_INVENTORY). The server's copy
 * (`demo-server/.../service/signing/SignedJson.kt`) is this file with its
 * package changed; a server test holds the two equal.
 */
internal object SignedJson {

    const val MAX_BYTES = 1 shl 20
    const val MAX_DEPTH = 8
    const val MAX_KEY_LENGTH = 128

    val INTEGER_FIELDS = setOf("version", "issuedAt", "expiresAt")
    val NULLABLE_INTEGER_FIELDS = setOf("requiredSignatures", "clientCertVersion")
    val BOOLEAN_FIELDS = setOf("forceUpdate", "mtls")
    val STRING_FIELDS = setOf("type", "hostname", "configApiId")
    val STRING_LIST_FIELDS = setOf("keys", "sha256", "trustRoots", "configApiIds")

    /** Null when [text] meets the rule, else why not. */
    fun problem(text: String): String? = problem(text.toByteArray(Charsets.UTF_8))

    /** Null when [bytes] meet the rule, else why not. */
    fun problem(bytes: ByteArray): String? {
        if (bytes.size > MAX_BYTES) return "larger than $MAX_BYTES bytes"
        if (bytes.size >= 3 && bytes[0] == 0xEF.toByte() && bytes[1] == 0xBB.toByte() && bytes[2] == 0xBF.toByte()) {
            return "not valid JSON (a byte order mark)"
        }
        val text = try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        } catch (_: java.nio.charset.CharacterCodingException) {
            return "not valid UTF-8"
        }
        return try {
            Reader(text).document()
            null
        } catch (e: Refused) {
            e.message
        }
    }

    private class Refused(message: String) : Exception(message)

    private enum class Kind { OBJECT, ARRAY, STRING, INTEGER, NUMBER, BOOLEAN, NULL }

    private class Reader(private val s: String) {
        private var i = 0

        fun document() {
            skipWhitespace()
            if (i >= s.length || s[i] != '{') fail("", "the top level must be a JSON object")
            value("", 0)
            skipWhitespace()
            if (i != s.length) fail("", "not valid JSON (content after the value)")
        }

        private fun fail(path: String, detail: String): Nothing =
            throw Refused(if (path.isEmpty()) detail else "$path: $detail")

        private fun notJson(): Nothing = fail("", "not valid JSON (at character ${i + 1})")

        private fun skipWhitespace() {
            while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++
        }

        private fun value(path: String, depth: Int): Kind {
            if (i >= s.length) notJson()
            return when (val c = s[i]) {
                '{' -> { obj(path, depth + 1); Kind.OBJECT }
                '[' -> { array(path, depth + 1); Kind.ARRAY }
                '"' -> { string(); Kind.STRING }
                't' -> { literal("true"); Kind.BOOLEAN }
                'f' -> { literal("false"); Kind.BOOLEAN }
                'n' -> { literal("null"); Kind.NULL }
                else -> if (c == '-' || c in '0'..'9') number() else notJson()
            }
        }

        private fun literal(word: String) {
            if (!s.startsWith(word, i)) notJson()
            i += word.length
        }

        private fun obj(path: String, depth: Int) {
            if (depth > MAX_DEPTH) fail(path, "nested more than $MAX_DEPTH deep")
            i++ // {
            val seen = HashSet<String>()
            skipWhitespace()
            if (i < s.length && s[i] == '}') { i++; return }
            while (true) {
                skipWhitespace()
                if (i >= s.length || s[i] != '"') notJson()
                val key = string()
                if (key.length > MAX_KEY_LENGTH) fail(path, "a key is longer than $MAX_KEY_LENGTH characters")
                if (key.any { it.code !in 0x20..0x7e }) fail(path, "a key is not printable ASCII")
                val keyPath = if (path.isEmpty()) key else "$path.$key"
                if (!seen.add(key)) fail(keyPath, "given twice")
                skipWhitespace()
                if (i >= s.length || s[i] != ':') notJson()
                i++
                skipWhitespace()
                val kind = value(keyPath, depth)
                checkType(keyPath, key, kind)
                skipWhitespace()
                if (i >= s.length) notJson()
                when (s[i]) {
                    ',' -> i++
                    '}' -> { i++; return }
                    else -> notJson()
                }
            }
        }

        /** The kinds of the members the libraries read, by name, wherever they appear. */
        private fun checkType(path: String, key: String, kind: Kind) {
            val ok = when (key) {
                in INTEGER_FIELDS -> kind == Kind.INTEGER
                in NULLABLE_INTEGER_FIELDS -> kind == Kind.INTEGER || kind == Kind.NULL
                in BOOLEAN_FIELDS -> kind == Kind.BOOLEAN
                in STRING_FIELDS -> kind == Kind.STRING
                in STRING_LIST_FIELDS -> kind == Kind.ARRAY && lastArrayAllStrings
                else -> true
            }
            if (!ok) fail(path, when (key) {
                in INTEGER_FIELDS -> "must be a whole number (no quotes, decimal point or exponent)"
                in NULLABLE_INTEGER_FIELDS -> "must be a whole number or null"
                in BOOLEAN_FIELDS -> "must be true or false"
                in STRING_FIELDS -> "must be a string"
                else -> "must be an array of strings"
            })
        }

        /** Whether the array read last held strings only (read by [checkType] right after it). */
        private var lastArrayAllStrings = false

        private fun array(path: String, depth: Int) {
            if (depth > MAX_DEPTH) fail(path, "nested more than $MAX_DEPTH deep")
            i++ // [
            var allStrings = true
            var n = 0
            skipWhitespace()
            if (i < s.length && s[i] == ']') { i++; lastArrayAllStrings = true; return }
            while (true) {
                skipWhitespace()
                if (value("$path[$n]", depth) != Kind.STRING) allStrings = false
                n++
                skipWhitespace()
                if (i >= s.length) notJson()
                when (s[i]) {
                    ',' -> i++
                    ']' -> { i++; lastArrayAllStrings = allStrings; return }
                    else -> notJson()
                }
            }
        }

        /** A string, unescaped. Raw control characters and unpaired surrogate escapes are refused. */
        private fun string(): String {
            i++ // opening quote
            val sb = StringBuilder()
            while (true) {
                if (i >= s.length) notJson()
                val c = s[i++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        if (i >= s.length) notJson()
                        when (s[i++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                val code = hex4()
                                when (code) {
                                    in 0xD800..0xDBFF -> {
                                        if (i + 2 > s.length || s[i] != '\\' || s[i + 1] != 'u') fail("", "not valid JSON (an unpaired surrogate escape)")
                                        i += 2
                                        val low = hex4()
                                        if (low !in 0xDC00..0xDFFF) fail("", "not valid JSON (an unpaired surrogate escape)")
                                        sb.append(code.toChar()).append(low.toChar())
                                    }
                                    in 0xDC00..0xDFFF -> fail("", "not valid JSON (an unpaired surrogate escape)")
                                    else -> sb.append(code.toChar())
                                }
                            }
                            else -> { i--; notJson() }
                        }
                    }
                    c.code < 0x20 -> { i--; notJson() }
                    else -> sb.append(c)
                }
            }
        }

        private fun hex4(): Int {
            if (i + 4 > s.length) notJson()
            var code = 0
            repeat(4) {
                val ch = s[i]
                val digit = when (ch) {
                    in '0'..'9' -> ch - '0'
                    in 'a'..'f' -> ch - 'a' + 10
                    in 'A'..'F' -> ch - 'A' + 10
                    else -> notJson()
                }
                code = code * 16 + digit
                i++
            }
            return code
        }

        private fun number(): Kind {
            if (s[i] == '-') i++
            if (i >= s.length) notJson()
            if (s[i] == '0') {
                i++
            } else if (s[i] in '1'..'9') {
                while (i < s.length && s[i] in '0'..'9') i++
            } else notJson()
            var integral = true
            if (i < s.length && s[i] == '.') {
                integral = false
                i++
                if (i >= s.length || s[i] !in '0'..'9') notJson()
                while (i < s.length && s[i] in '0'..'9') i++
            }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
                integral = false
                i++
                if (i < s.length && (s[i] == '+' || s[i] == '-')) i++
                if (i >= s.length || s[i] !in '0'..'9') notJson()
                while (i < s.length && s[i] in '0'..'9') i++
            }
            return if (integral) Kind.INTEGER else Kind.NUMBER
        }
    }
}
