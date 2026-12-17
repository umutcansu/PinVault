package com.example.pinvault.server.route

import com.example.pinvault.server.service.AuditLog
import com.example.pinvault.server.service.CertificateService
import com.example.pinvault.server.service.ClientCertResult
import com.example.pinvault.server.store.ClientCertStore
import com.example.pinvault.server.store.ClientIdentityStore
import com.example.pinvault.server.store.Displacement
import com.example.pinvault.server.store.KeyAttestation
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject

/**
 * The steps of `POST /api/v1/client-certs/enroll` that the Config API handler
 * and the management port's copy both take. They were written out twice, the
 * second "as on the Config API copy" — and it had fallen behind: no reserved
 * client ids, no token given back when issuing failed.
 */
internal object TokenEnrollment {

    /** An answer that ends the request. [report] is the line for the refusal log; null = not logged. */
    class Refusal(val status: HttpStatusCode, val body: String, val report: String? = null)

    sealed interface Checked {
        /** [deviceUid]: the device id the identity is stored under (the token's, when the body named none). */
        class Passed(val deviceUid: String?) : Checked
        class Refused(val refusal: Refusal) : Checked
    }

    private const val INVALID_ID_MESSAGE = "Letters, digits, '.', '_', ':' and '-' only, at most 64."
    private const val DEVICE_ALREADY_ENROLLED =
        """{"error":"device_already_enrolled","message":"This device is enrolled under another client id. Ask an administrator to revoke it, then retry with the same token."}"""
    private const val CLIENT_ID_IS_A_DEVICE =
        """{"error":"device_already_enrolled","message":"This client id is the device id of another enrolled identity. Ask an administrator to revoke that identity, or for a token under another client id."}"""
    private const val REVOKED =
        """{"error":"revoked","message":"This client id was revoked. Ask an administrator for a new one."}"""

    /**
     * What is checked before the token is spent, so a refused device keeps it.
     *
     * The client id is printed in the dashboard and goes into the certificate
     * subject; the device id is stored and matched against `X-Device-Id`.
     * Neither may carry markup or extra name parts, and `client-ca` would name
     * the client CA's truststore entry, which revoke and forget act on.
     *
     * A token minted for one device ([boundUid], V20) enrolls that device
     * only; a body naming no device means that one.
     *
     * A revoked client id stays revoked: re-enrolling it would put the
     * identity straight back into trust.
     *
     * One active identity per device: token_mtls and E2E key registration
     * trust the device id to tie a certificate to a device, so a second
     * identity claiming an enrolled device id could act for it. Re-enrolling
     * under the same client id replaces it; a new client id needs the old one
     * revoked first.
     */
    fun precheck(
        clientId: String,
        deviceUid: String?,
        boundUid: String?,
        clientCertStore: ClientCertStore?,
        clientIdentityStore: ClientIdentityStore?,
        /**
         * The request carries a key attestation that, if it passes, proves the
         * device id ([displacesWith]): an identity that only claimed the device
         * does not block it here — the write decides.
         */
        mayDisplaceByAttestation: Boolean = false
    ): Checked {
        fun refused(status: HttpStatusCode, body: String, report: String? = null) = Checked.Refused(Refusal(status, body, report))
        if (!isValidIdentifier(clientId)) {
            return refused(HttpStatusCode.BadRequest, """{"error":"invalid_client_id","message":"$INVALID_ID_MESSAGE"}""")
        }
        if (isReservedClientId(clientId)) return refused(HttpStatusCode.BadRequest, RESERVED_CLIENT_ID)
        if (deviceUid != null && !isValidIdentifier(deviceUid)) {
            return refused(HttpStatusCode.BadRequest, """{"error":"invalid_device_uid","message":"$INVALID_ID_MESSAGE"}""")
        }
        val device = deviceUid ?: boundUid
        if (boundUid != null && device != boundUid) {
            return refused(
                HttpStatusCode.Forbidden, """{"error":"device_uid_mismatch","message":"This token was issued for another device."}""",
                "Enrollment of $clientId refused: the token is bound to another device"
            )
        }
        if (clientCertStore?.get(clientId)?.revoked == true || clientIdentityStore?.get(clientId)?.revoked == true) {
            return refused(HttpStatusCode.Forbidden, REVOKED, "Enrollment of revoked client id $clientId refused")
        }
        // A token bound to the device, or an attestation still to be checked, may take the
        // device id from identities that only claimed it (review 2026-12-12, F2).
        val mayDisplace = (boundUid != null && device == boundUid) || mayDisplaceByAttestation
        val holder = device?.let { clientCertStore?.blockingHolderOf(it, exceptId = clientId, mayDisplace = mayDisplace) }
        if (holder != null) {
            return refused(HttpStatusCode.Conflict, DEVICE_ALREADY_ENROLLED, "Enrollment of $clientId refused: device $device is enrolled as $holder")
        }
        // The same rule from the other side: the client id is itself the device id
        // another active identity is enrolled for (a certificate whose id is a device
        // id proves that device). With device == clientId the check above was this one.
        if (device != clientId) {
            clientCertStore?.activeHolderOf(clientId, exceptId = clientId)?.let { idHolder ->
                return refused(HttpStatusCode.Conflict, CLIENT_ID_IS_A_DEVICE,
                    "Enrollment of $clientId refused: $clientId is the device id identity $idHolder is enrolled for")
            }
        }
        return Checked.Passed(device)
    }

    sealed interface P12 {
        /** [anchorRemoved]: an old self-signed P12 of the id left the truststore — the mTLS listeners need a restart. */
        class Issued(val result: ClientCertResult, val anchorRemoved: Boolean) : P12
        class Refused(val refusal: Refusal) : P12
    }

    /**
     * A server-made key and its certificate for [clientId], on record. Called
     * with the token already spent: [giveTokenBack] runs where nothing was
     * issued and the device is told to retry (review E6), and when making the
     * certificate throws.
     *
     * The certificate comes from the client CA: nothing is added to the
     * truststore. The row is never written over a revoked one — a revocation
     * that landed after [precheck] stays.
     */
    fun issueServerMadeP12(
        clientId: String,
        password: String,
        deviceAlias: String?,
        deviceUid: String?,
        deviceUidProven: Boolean,
        configApiId: String,
        remote: String,
        certService: CertificateService,
        clientCertStore: ClientCertStore?,
        clientIdentityStore: ClientIdentityStore?,
        audit: AuditLog?,
        giveTokenBack: () -> Unit,
        /** A token bound to the device: it takes the device id from identities that only claimed it. */
        displaces: Boolean = false
    ): P12 {
        val result = try {
            certService.generateClientCertificate(clientId, password)
        } catch (e: Exception) {
            giveTokenBack()
            throw e
        }
        if (clientCertStore?.addUnlessRevoked(clientId, result.commonName, result.fingerprint, java.time.Instant.now().toString(),
                deviceAlias = deviceAlias, deviceUid = deviceUid, deviceUidProven = deviceUidProven,
                displaces = displaces, onDisplaced = { recordDisplacement(audit, it, clientId, configApiId, remote) }) == false) {
            // Another enrollment won the device id meanwhile (decided in the write itself).
            deviceUid?.let { clientCertStore.activeHolderOf(it, exceptId = clientId) }?.let { holder ->
                giveTokenBack()
                return P12.Refused(Refusal(HttpStatusCode.Conflict, DEVICE_ALREADY_ENROLLED,
                    "Enrollment of $clientId refused: device $deviceUid is enrolled as $holder"))
            }
            return P12.Refused(Refusal(HttpStatusCode.Forbidden, REVOKED, "Enrollment of $clientId refused: revoked while it was being issued"))
        }
        val now = java.time.Instant.now().toString()
        // A token minted again for an id enrolled over a CSR, used without
        // one: the P12 replaces that identity, whose key is retired.
        clientIdentityStore?.supersede(clientId, now)?.takeIf { it > 0 }?.let { retired ->
            audit?.record("client_cert_key_replaced", "$clientId re-enrolled with a server-made P12: its $retired previous key(s) retired",
                configApiId, clientId, actor = clientId, ip = remote)
        }
        // The new key on record, every older one of the id retired.
        clientIdentityStore?.recordServerMadeKey(clientId, result.spkiSha256, now)
        // An older self-signed P12 of the same id was its own trust anchor: it goes.
        val anchorRemoved = retireLegacyAnchor(certService, clientIdentityStore, clientId, keep = result.spkiSha256, now = now)
        // A private key was made here and is leaving the server: recorded like a CSR issuance.
        audit?.record("client_cert_issued", "Certificate issued to $clientId as a server-made P12 (valid until ${result.validUntil})",
            configApiId, clientId, actor = clientId, ip = remote,
            detail = buildJsonObject {
                put("format", JsonPrimitive("p12"))
                put("fingerprint", JsonPrimitive(result.fingerprint))
                put("notAfter", JsonPrimitive(result.validUntil))
            })
        return P12.Issued(result, anchorRemoved)
    }

    /**
     * Whether an enrollment proves its device id strongly enough to take it
     * from identities that only claimed it: a token an administrator bound to
     * the device, or a passing Android key attestation with the app binding
     * under a verified-boot requirement. App Attest does not count (an iPhone
     * displaces with a bound token), and neither does "the client id is the
     * device id": in open mode nothing authenticates that.
     */
    fun displacesWith(deviceUid: String?, boundUid: String?, attestation: KeyAttestation?, verifiedBootRequired: Boolean): Boolean =
        deviceUid != null && (
            (boundUid != null && boundUid == deviceUid) ||
                (verifiedBootRequired && attestation?.attested == true &&
                    !com.example.pinvault.server.service.attestation.AppAttestAdmission.admitted(attestation)))

    /** The audit entry for a [Displacement]: who lost the device id, and what to do about them. */
    fun recordDisplacement(audit: AuditLog?, d: Displacement, newClientId: String, configApiId: String, remote: String) {
        audit?.record(
            "device_claim_displaced",
            "Device ${d.deviceUid} proven by $newClientId: taken from ${d.displacedIds.joinToString()}, which had only claimed it " +
                "(${d.e2eKeysDeleted} E2E and ${d.userAuthKeysDeleted} user-auth key(s) of the device deleted; it registers again). " +
                "Their certificates stay valid with no device: revoke them unless they are yours.",
            configApiId, d.deviceUid, actor = newClientId, ip = remote,
            detail = buildJsonObject {
                put("deviceUid", JsonPrimitive(d.deviceUid))
                put("displaced", kotlinx.serialization.json.JsonArray(d.displacedIds.map { JsonPrimitive(it) }))
                put("e2eKeysDeleted", JsonPrimitive(d.e2eKeysDeleted))
                put("userAuthKeysDeleted", JsonPrimitive(d.userAuthKeysDeleted))
            })
    }
}
