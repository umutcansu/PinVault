package io.github.umutcansu.pinvault.internal

import io.github.umutcansu.pinvault.config.SecurityFile

/**
 * **Not public API.** For PinVault's own bridges (the React Native and
 * Flutter plugins); it may change or go in any release, and apps have no use
 * for it — a native app starts from the security file with
 * `PinVault.init(context)`, which applies all of this itself.
 *
 * The bridges read the app's native security file (`pinvault_security.json`)
 * and the config JS / Dart sends with parsers of their own. On a device those
 * sit on Android's `org.json`, which takes a key given twice (the last one
 * wins), comments, single quotes and trailing content, so the same text could
 * mean one thing to a bridge and another to the library (review 2026-12-02,
 * B3/B5). This hands the bridges the library's own strict parser and file
 * rules, to call BEFORE their own code reads the text: what passes here
 * means the same on every platform.
 */
object BridgeSecurityFile {

    /**
     * Null when [text] is one strict JSON object by the library's parser,
     * else why not: a key given twice, a trailing comma or content after the
     * value, a comment, a bad escape, nesting deeper than 8, more than
     * [maxChars] characters, an object key that is not printable ASCII or is
     * longer than 128 characters. With [asciiOnly] every string value must be
     * printable ASCII too (TAB, LF, CR allowed), as in the security file;
     * pass false for JSON from JS / Dart, whose free text (a device alias, a
     * prompt, a request body) may hold any character — the bridge's field
     * reader decides which values must still be ASCII.
     */
    @JvmStatic
    @JvmOverloads
    fun jsonProblem(text: String, asciiOnly: Boolean, maxChars: Int = StrictJson.MAX_INPUT_CHARS): String? = try {
        StrictJson.parseObject(text, maxChars = maxChars, asciiOnly = asciiOnly)
        null
    } catch (e: StrictJsonException) {
        e.message
    }

    /**
     * Null when the library's security file reader accepts [bytes] as far as
     * the fields they hold go, else why not (the message carries the JSON
     * path; the bridge names its file). Everything the reader checks about a
     * field that is present applies: strict UTF-8 (no replacement
     * characters) and JSON, ASCII, unknown keys, types and ranges
     * (`maxClientCertLifetimeDays` ≤ 825), the URL shape, host lists,
     * `ios.resolve`, bootstrap and static pins, duplicate block ids / hosts /
     * vault keys, enum values, endpoints, `staticPins` with `configApis`.
     * What a file must contain — a block's `url`, `bootstrapPins` and
     * `signaturePublicKeys`, at least one of `configApis` / `staticPins`, a
     * vault entry's `endpoint` and the declared, started block its
     * `configApi` names — and the probe build of each block stay the
     * bridge's rules: JS / Dart may still supply part of them.
     */
    @JvmStatic
    fun fileProblem(bytes: ByteArray): String? = SecurityFile.bridgeProblem(bytes)

    /** SHA-256 of [bytes] in lower-case hex: what a bridge logs at start, so a build pipeline can pin the file. */
    @JvmStatic
    fun fileDigest(bytes: ByteArray): String = SecurityFile.sha256Hex(bytes)
}
