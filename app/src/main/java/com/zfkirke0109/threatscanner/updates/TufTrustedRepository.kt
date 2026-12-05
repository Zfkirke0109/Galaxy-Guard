package com.zfkirke0109.threatscanner.updates

import com.zfkirke0109.threatscanner.data.DeferReason
import com.zfkirke0109.threatscanner.data.RejectReason
import com.zfkirke0109.threatscanner.update.TufBridge
import java.io.File

/**
 * [TrustedRepository] through the tough bridge. Metadata comes from `baseUrl/metadata/` and targets from
 * `baseUrl/targets/`. Trusted metadata persists in [datastore] between refreshes, which is what protects against
 * rollback; [shippedRoot] is the root.json the app trusts first. The caller loads the native library.
 */
class TufTrustedRepository(
    private val shippedRoot: ByteArray,
    private val datastore: File,
    private val baseUrl: String,
    private val fetcher: TufBridge.Fetcher,
) : TrustedRepository {
    init {
        require(baseUrl.startsWith("https://") && baseUrl.endsWith("/")) { "The repository URL must be https and end in /" }
    }

    override fun fetch(names: List<String>, maxBytes: Long): TrustedRepository.Verified {
        try {
            val targets = TufBridge.refreshAndFetch(
                shippedRoot, datastore.path, baseUrl + "metadata/", baseUrl + "targets/", names.toTypedArray(), maxBytes, fetcher,
            )
            // A successful refresh leaves all four top-level roles trusted.
            val until = TufBridge.trustedUntil(datastore.path)
                ?: throw TufBridge.TufException("internal", "no trusted expiry after a refresh")
            return TrustedRepository.Verified(targets.toList(), until)
        } catch (failure: TufBridge.TufException) {
            throw TrustedRepository.Refused(failureOf(failure))
        }
    }

    private fun failureOf(failure: TufBridge.TufException): UpdateResult.Failure = when (failure.kind()) {
        "transport" -> UpdateResult.Deferred(DeferReason.TRANSPORT)
        "clock" -> UpdateResult.Deferred(DeferReason.CLOCK)
        "internal" -> UpdateResult.Deferred(DeferReason.UNAVAILABLE)
        "rejected" -> UpdateResult.Rejected(RejectReason.VERIFICATION_FAILED)
        "expired" -> UpdateResult.Rejected(RejectReason.METADATA_EXPIRED)
        "not_listed" -> UpdateResult.Rejected(RejectReason.NOT_LISTED)
        "too_large" -> UpdateResult.Rejected(RejectReason.TOO_LARGE)
        // invalid_argument: this class called the bridge wrongly.
        else -> throw IllegalStateException("TUF bridge failure ${failure.kind()}", failure)
    }
}
