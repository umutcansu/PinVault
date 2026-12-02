package com.example.pinvault.server.service

import com.example.pinvault.server.model.PinConfig

/**
 * What a full-config pin write (`PUT /api/v1/certificate-config`,
 * `POST /api/v1/config/{id}/update`) publishes. The handler and the approval
 * card both ask here, so the card shows the versions the write will store.
 */
object PinUpdate {

    /**
     * [incoming] as it would be saved over [current].
     *
     * Per-host versioning: only a changed host moves to the next version.
     * "Changed" is the whole entry but its version — pins, `mtls`,
     * `forceUpdate`, `clientCertVersion`. The client's change detection is
     * version based (SSLCertificateUpdater.updateNow answers AlreadyCurrent
     * for a version it holds), so a flag that moved without the version
     * never reached a fielded device: a host switched to mTLS, or a rotated
     * host client certificate, was seen only by a device whose data had been
     * wiped. The toggle-mtls and upload-client-cert routes bump for their own
     * change; this is the same rule for the whole entry.
     *
     * Names are matched ignoring case, as devices match them: an entry that
     * differs from a host of the scope only by case is that host — it keeps
     * the stored spelling and its version goes on from where it was.
     *
     * Managed trust roots (ATTESTATION.md §10) travel with the pins. A body
     * that carries `trustRoots` ([trustRootsSent]) replaces the scope's list
     * (`[]` clears it); a body without the field — an older script or
     * dashboard — keeps the list the scope has, so a pin edit cannot drop
     * the roots by accident.
     */
    fun plan(current: PinConfig, incoming: PinConfig, trustRootsSent: Boolean): PinConfig {
        val currentByLowerName = current.pins.associateBy { it.hostname.lowercase() }
        val pins = incoming.pins.map { sent ->
            val old = currentByLowerName[sent.hostname.lowercase()]
            val pin = if (old != null) sent.copy(hostname = old.hostname) else sent
            when {
                old == null -> pin.copy(version = 1) // new host
                old.copy(version = pin.version) != pin -> pin.copy(version = old.version + 1) // entry changed
                else -> pin.copy(version = old.version) // unchanged
            }
        }
        val trustRoots = if (trustRootsSent) incoming.trustRoots.map { it.trim() } else current.trustRoots
        return incoming.copy(pins = pins, trustRoots = trustRoots)
    }
}
