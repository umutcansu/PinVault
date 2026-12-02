package io.github.umutcansu.pinvault.config

/**
 * The app's security file (`assets/pinvault_security.json`) cannot be used:
 * it is missing, unreadable, larger than 256 KB, not UTF-8 or not JSON, it
 * has a key PinVault does not know, a value of the wrong type or out of range,
 * or what it declares breaks a rule of the library (two pins per host, an
 * https URL, a signing key…), or [SecurityFileOptions] name something the
 * file does not declare.
 *
 * The message starts with the JSON path of the value at fault
 * (`configApis[0].url: must be an https:// URL (assets/pinvault_security.json)`),
 * or with the file's name when the problem is the file as a whole. Nothing is
 * set up when it is thrown: `PinVault.init(context)` returns
 * [io.github.umutcansu.pinvault.model.InitResult.Failed] with it and leaves the
 * library as it was.
 */
class SecurityFileException @JvmOverloads constructor(
    message: String,
    cause: Throwable? = null
) : Exception(message, cause)
