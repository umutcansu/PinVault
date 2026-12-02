package io.github.umutcansu.pinvault.internal

/**
 * A refusal of strictly read JSON: not JSON, unknown key, wrong type, value
 * out of range, oversized input. [path] is the JSON path of the value
 * (`configApis[0].url`), empty for the document itself; [detail] says what is
 * wrong with it. The caller turns it into its own public exception.
 */
internal class StrictJsonException(val path: String, val detail: String) :
    IllegalArgumentException(if (path.isEmpty()) detail else "$path: $detail")

/**
 * Strict JSON for files the library trusts (the app's security file). A port
 * of the React Native bridge's `StrictJson` with its own parser instead of
 * `org.json`, so the same rules hold in plain JVM tests and nothing depends on
 * Gson (R8 keep rules):
 *  - text → plain Kotlin values (Map in document order, List, String,
 *    Boolean, Long / Double, null); a key given twice in one object is
 *    refused (two parsers would disagree on which value counts); nesting
 *    deeper than [MAX_DEPTH] and input longer than the limit are refused;
 *  - every string, object keys and values, is printable ASCII after
 *    unescaping (values may also hold TAB, LF, CR); object keys are at most
 *    [MAX_KEY_LENGTH] characters. Checked here, once, so no field can forget
 *    it: the Android and iOS libraries compare, trim, case-fold and measure
 *    text differently beyond ASCII (a key spelled with U+212A KELVIN SIGN
 *    matched `k` on one of them), so one file could mean two things;
 *  - [Fields] then reads an object key by key and refuses every key it did
 *    not read ([Fields.finish]). Nothing is silently ignored and nothing is
 *    coerced (a "1" is not a number, a 1 is not a boolean).
 *
 * Paths are built per key and per element; they stay short because depth is
 * bounded and a key is at most [MAX_KEY_LENGTH] characters (checked before its
 * path is built). No other text is copied per element.
 */
internal object StrictJson {

    const val MAX_INPUT_CHARS = 256 * 1024
    const val MAX_DEPTH = 8
    const val MAX_KEY_LENGTH = 128

    /**
     * [json] must be one JSON object; returns its reader with path "" (the document).
     *
     * [asciiOnly] false is for the bridges' JSON from JS / Dart
     * (`BridgeSecurityFile.jsonProblem`), which carries free text such as a
     * device alias: string VALUES may then hold any character, while object
     * keys stay printable ASCII of at most [MAX_KEY_LENGTH] characters. Every
     * other rule is the same.
     */
    fun parseObject(json: String, maxChars: Int = MAX_INPUT_CHARS, asciiOnly: Boolean = true): Fields {
        if (json.length > maxChars) throw StrictJsonException("", "larger than $maxChars characters")
        val value = Parser(json, asciiOnly).document()
        if (value !is Map<*, *>) throw StrictJsonException("", "must be a JSON object")
        @Suppress("UNCHECKED_CAST")
        return Fields("", value as Map<String, Any?>)
    }

    /** `path` + `key` → `path.key`, or `key` at the document's top level. */
    fun child(path: String, key: String): String = if (path.isEmpty()) key else "$path.$key"

    /** A recursive-descent parser of RFC 8259 JSON, bounded in depth. */
    private class Parser(private val s: String, private val asciiOnly: Boolean = true) {
        private var i = 0

        fun document(): Any? {
            // A UTF-8 byte order mark some editors write.
            if (s.isNotEmpty() && s[0].code == 0xFEFF) i = 1
            skipWhitespace()
            val value = value("", 0)
            skipWhitespace()
            if (i != s.length) fail("", "not valid JSON (unexpected content after the value)")
            return value
        }

        private fun fail(path: String, detail: String): Nothing = throw StrictJsonException(path, detail)

        private fun notJson(): Nothing = fail("", "not valid JSON (at character ${i + 1})")

        private fun skipWhitespace() {
            while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++
        }

        private fun value(path: String, depth: Int): Any? {
            if (i >= s.length) notJson()
            return when (val c = s[i]) {
                '{' -> obj(path, depth + 1)
                '[' -> array(path, depth + 1)
                '"' -> string(path, isKey = false)
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> if (c == '-' || c in '0'..'9') number(path) else notJson()
            }
        }

        private fun literal(word: String, value: Any?): Any? {
            if (!s.startsWith(word, i)) notJson()
            i += word.length
            return value
        }

        private fun obj(path: String, depth: Int): Map<String, Any?> {
            if (depth > MAX_DEPTH + 1) fail(path, "nested too deeply")
            i++ // {
            val out = LinkedHashMap<String, Any?>()
            skipWhitespace()
            if (i < s.length && s[i] == '}') { i++; return out }
            while (true) {
                skipWhitespace()
                if (i >= s.length || s[i] != '"') notJson()
                val key = string(path, isKey = true)
                if (key.length > MAX_KEY_LENGTH) fail(path, "an object key is longer than $MAX_KEY_LENGTH characters")
                val keyPath = child(path, key)
                if (key in out) fail(keyPath, "given twice")
                skipWhitespace()
                if (i >= s.length || s[i] != ':') notJson()
                i++
                skipWhitespace()
                out[key] = value(keyPath, depth)
                skipWhitespace()
                if (i >= s.length) notJson()
                when (s[i]) {
                    ',' -> i++
                    '}' -> { i++; return out }
                    else -> notJson()
                }
            }
        }

        private fun array(path: String, depth: Int): List<Any?> {
            if (depth > MAX_DEPTH + 1) fail(path, "nested too deeply")
            i++ // [
            val out = ArrayList<Any?>()
            skipWhitespace()
            if (i < s.length && s[i] == ']') { i++; return out }
            while (true) {
                skipWhitespace()
                out += value("$path[${out.size}]", depth)
                skipWhitespace()
                if (i >= s.length) notJson()
                when (s[i]) {
                    ',' -> i++
                    ']' -> { i++; return out }
                    else -> notJson()
                }
            }
        }

        /**
         * A string, unescaped; refused unless every character is printable
         * ASCII (U+0020..U+007E), or TAB / LF / CR in a value, whether it
         * was written raw or as an escape. Refused at [path]: the value's,
         * or for a key the object's.
         */
        private fun string(path: String, isKey: Boolean): String {
            val start = i
            i++ // opening quote
            val sb = StringBuilder()
            while (true) {
                if (i >= s.length) notJson()
                val c = s[i++]
                when {
                    c == '"' -> {
                        if (!isKey && !asciiOnly) return sb.toString()
                        for (ch in sb) {
                            val printable = ch.code in 0x20..0x7e
                            val lineChar = !isKey && (ch == '\t' || ch == '\n' || ch == '\r')
                            if (!printable && !lineChar) {
                                fail(path, "not ASCII: every key and value of the file must be printable ASCII " +
                                    "(found U+${ch.code.toString(16).uppercase(java.util.Locale.ROOT).padStart(4, '0')} in the " +
                                    "${if (isKey) "key" else "string"} at character ${start + 1})")
                            }
                        }
                        return sb.toString()
                    }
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
                                    // A high surrogate counts only with the low one right after it.
                                    in 0xD800..0xDBFF -> {
                                        if (i + 2 > s.length || s[i] != '\\' || s[i + 1] != 'u') {
                                            fail("", "not valid JSON (an unpaired surrogate escape, at character ${i + 1})")
                                        }
                                        i += 2
                                        val low = hex4()
                                        if (low !in 0xDC00..0xDFFF) {
                                            fail("", "not valid JSON (an unpaired surrogate escape, at character ${i - 5})")
                                        }
                                        sb.append(code.toChar()).append(low.toChar())
                                    }
                                    in 0xDC00..0xDFFF -> fail("", "not valid JSON (an unpaired surrogate escape, at character ${i - 5})")
                                    else -> sb.append(code.toChar())
                                }
                            }
                            else -> { i--; notJson() }
                        }
                    }
                    // RFC 8259: control characters must be escaped inside a string.
                    c.code < 0x20 -> { i--; notJson() }
                    else -> sb.append(c)
                }
            }
        }

        /**
         * The four hex digits of a `\u` escape, exactly four `[0-9A-Fa-f]`:
         * `toIntOrNull(16)` would also take a sign (`\u+041`), which other
         * parsers refuse.
         */
        private fun hex4(): Int {
            if (i + 4 > s.length) fail("", "not valid JSON (a \\u escape needs four hex digits, at character ${i + 1})")
            var code = 0
            repeat(4) {
                val digit = Character.digit(s[i], 16)
                if (digit < 0 || s[i].code > 0x7f) fail("", "not valid JSON (a \\u escape needs four hex digits, at character ${i + 1})")
                code = code * 16 + digit
                i++
            }
            return code
        }

        private fun number(path: String): Any {
            val start = i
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
            val text = s.substring(start, i)
            if (integral) text.toLongOrNull()?.let { return it }
            val d = text.toDouble()
            if (d.isNaN() || d.isInfinite()) fail(path, "not a finite number")
            return d
        }
    }
}

/** One JSON object; every accessor marks its key as known. JSON `null` counts as absent. */
internal class Fields(val path: String, private val map: Map<String, Any?>) {

    private val known = mutableSetOf<String>()

    private fun at(key: String) = StrictJson.child(path, key)

    private fun fail(key: String, detail: String): Nothing = throw StrictJsonException(at(key), detail)

    private fun raw(key: String): Any? {
        known += key
        readHook?.invoke(path, key)
        return map[key]
    }

    fun has(key: String): Boolean = raw(key) != null

    companion object {
        /** Tests only: told of every key a parser asks for (path of the object, key). */
        @Volatile
        internal var readHook: ((path: String, key: String) -> Unit)? = null
    }

    /** Refuses every key no accessor asked for. */
    fun finish() {
        val unknown = map.keys.filter { it !in known }
        if (unknown.isNotEmpty()) {
            throw StrictJsonException(
                path,
                "unknown key${if (unknown.size > 1) "s" else ""} ${unknown.joinToString { "'${it.take(64)}'" }}"
            )
        }
    }

    fun string(key: String, maxLength: Int = 2048, allowEmpty: Boolean = false, multiline: Boolean = false): String? {
        val v = raw(key) ?: return null
        if (v !is String) fail(key, "must be a string")
        if (v.length > maxLength) fail(key, "longer than $maxLength characters")
        if (!allowEmpty && v.isEmpty()) fail(key, "must not be empty")
        if (v.any { badChar(it, multiline) }) fail(key, "control characters are not allowed")
        return v
    }

    private fun badChar(c: Char, multiline: Boolean): Boolean =
        (c.code < 0x20 || c.code == 0x7f) && !(multiline && (c == '\n' || c == '\r'))

    fun requireString(key: String, maxLength: Int = 2048): String =
        string(key, maxLength) ?: fail(key, "required")

    fun bool(key: String): Boolean? {
        val v = raw(key) ?: return null
        if (v !is Boolean) fail(key, "must be a boolean")
        return v
    }

    fun long(key: String, min: Long, max: Long): Long? {
        val v = raw(key) ?: return null
        if (v !is Number) fail(key, "must be a number")
        val n = when (v) {
            is Long -> v
            else -> {
                val d = v.toDouble()
                if (d != Math.floor(d)) fail(key, "must be a whole number")
                if (d < min || d > max) fail(key, "must be between $min and $max")
                d.toLong()
            }
        }
        if (n < min || n > max) fail(key, "must be between $min and $max")
        return n
    }

    fun int(key: String, min: Int, max: Int): Int? = long(key, min.toLong(), max.toLong())?.toInt()

    fun stringList(key: String, maxItems: Int = 64, maxLength: Int = 2048, multiline: Boolean = false): List<String>? {
        val v = raw(key) ?: return null
        if (v !is List<*>) fail(key, "must be a list of strings")
        if (v.size > maxItems) fail(key, "more than $maxItems items")
        return v.mapIndexed { i, item ->
            val itemPath = "${at(key)}[$i]"
            if (item !is String) throw StrictJsonException(itemPath, "must be a string")
            if (item.isEmpty() || item.length > maxLength) throw StrictJsonException(itemPath, "must be 1 to $maxLength characters")
            if (item.any { badChar(it, multiline) }) throw StrictJsonException(itemPath, "control characters are not allowed")
            item
        }
    }

    fun obj(key: String): Fields? {
        val v = raw(key) ?: return null
        if (v !is Map<*, *>) fail(key, "must be an object")
        @Suppress("UNCHECKED_CAST")
        return Fields(at(key), v as Map<String, Any?>)
    }

    fun objList(key: String, maxItems: Int): List<Fields>? {
        val v = raw(key) ?: return null
        if (v !is List<*>) fail(key, "must be a list of objects")
        if (v.size > maxItems) fail(key, "more than $maxItems items")
        return v.mapIndexed { i, item ->
            val itemPath = "${at(key)}[$i]"
            if (item !is Map<*, *>) throw StrictJsonException(itemPath, "must be an object")
            @Suppress("UNCHECKED_CAST")
            Fields(itemPath, item as Map<String, Any?>)
        }
    }

    /** A string → string map (`ios.resolve`). */
    fun stringMap(key: String, maxItems: Int, maxKeyLength: Int, maxValueLength: Int): Map<String, String>? {
        val v = raw(key) ?: return null
        if (v !is Map<*, *>) fail(key, "must be an object")
        if (v.size > maxItems) fail(key, "more than $maxItems entries")
        return v.entries.associate { (k, value) ->
            val name = k as String
            if (name.isEmpty() || name.length > maxKeyLength) fail(key, "key '${name.take(40)}' has a bad length")
            if (value !is String) throw StrictJsonException("${at(key)}.$name", "must be a string")
            if (value.length > maxValueLength) throw StrictJsonException("${at(key)}.$name", "longer than $maxValueLength characters")
            name to value
        }
    }

    /** `enum` by its Kotlin constant name. */
    fun <E : Enum<E>> enum(key: String, values: Array<E>): E? {
        val v = string(key, 64) ?: return null
        return values.firstOrNull { it.name == v }
            ?: fail(key, "'${v.take(64)}' is not one of ${values.joinToString { it.name }}")
    }
}
