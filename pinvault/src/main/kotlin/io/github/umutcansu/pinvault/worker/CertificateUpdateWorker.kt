package io.github.umutcansu.pinvault.worker

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import io.github.umutcansu.pinvault.PinVault
import io.github.umutcansu.pinvault.model.UpdateResult
import timber.log.Timber

/**
 * WorkManager worker that periodically updates the SSL certificate config.
 * Accesses [PinVault] singleton directly (no Hilt needed).
 */
class CertificateUpdateWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        Timber.d("CertificateUpdateWorker started (attempt: %d)", runAttemptCount)

        // Not initialized (reset(), a failed init, a process the job woke
        // before the app started PinVault): nothing to update. Quiet — no
        // listener call, no retry (iOS the same).
        if (!PinVault.isInitializedForWorker()) {
            Timber.d("Worker: PinVault is not initialized — nothing to update")
            return Result.success()
        }

        val updateResult = PinVault.updateNow()
        PinVault.notifyUpdateResult(updateResult)

        // The other Config APIs' configs expire too; keep them fresh.
        try {
            PinVault.updateOtherConfigApis()
        } catch (e: Exception) {
            Timber.e(e, "Config update of the other Config APIs failed during periodic update")
        }

        // Sync vault files with updateWithPins=true
        try {
            PinVault.syncAllFiles()
        } catch (e: Exception) {
            Timber.e(e, "Vault file sync failed during periodic update")
        }

        // Files past their offline lifetime (maxOfflineAge + wipeWhenStale) are
        // deleted — after the sync, so a file just confirmed stays.
        try {
            PinVault.wipeStaleVaultFiles()
        } catch (e: Exception) {
            Timber.e(e, "Offline-lifetime check failed during periodic update")
        }

        // A device whose enrollment waits for approval asks again; once let in,
        // its certificate is stored and presented. Never affects the result.
        try {
            PinVault.pickUpPendingEnrollments()
        } catch (e: Exception) {
            Timber.e(e, "Pending enrollment check failed during periodic update")
        }

        // Keep CSR-enrolled client certificates alive. Never affects the
        // worker result: a failed renewal is retried on the next run.
        try {
            PinVault.renewClientCertsIfNeeded()
        } catch (e: Exception) {
            Timber.e(e, "Client cert renewal failed during periodic update")
        }

        // Attesting blocks attest, so a backgrounded app wakes with a fresh
        // token (and a config the attestation answer may carry). A reject or
        // a failure never affects the worker result.
        try {
            PinVault.attestAll()
        } catch (e: Exception) {
            Timber.e(e, "Attestation failed during periodic update")
        }

        return when (updateResult) {
            is UpdateResult.Updated -> {
                Timber.d("Worker: config updated to version %d", updateResult.newVersion)
                Result.success()
            }

            is UpdateResult.AlreadyCurrent -> {
                Timber.d("Worker: config already up to date")
                Result.success()
            }

            is UpdateResult.Failed -> {
                Timber.e("Worker: update failed — %s", updateResult.reason)
                if (runAttemptCount < MAX_RETRIES) {
                    Result.retry()
                } else {
                    Result.failure()
                }
            }
        }
    }

    companion object {
        private const val MAX_RETRIES = 3
    }
}
