package com.zfkirke0109.threatscanner.updates

import com.zfkirke0109.threatscanner.data.DeferReason
import com.zfkirke0109.threatscanner.data.RejectReason
import java.time.Instant

/** What one update attempt did. Only [Activated] changes the evidence store. */
sealed interface UpdateResult {
    /**
     * [generation] is now active. Its data was confirmed current at [dataAsOf]; the signed metadata that vouched
     * for it verifies until [verifiedUntil].
     */
    data class Activated(val generation: Long, val dataAsOf: String, val verifiedUntil: Instant) : UpdateResult

    /** The repository holds the active generation, as of [dataAsOf], vouched for until [verifiedUntil]. */
    data class AlreadyCurrent(val generation: Long, val dataAsOf: String, val verifiedUntil: Instant) : UpdateResult

    /** Nothing changed. */
    sealed interface Failure : UpdateResult

    /** Nothing changed, for a reason that may clear: a later attempt may succeed. */
    data class Deferred(val reason: DeferReason) : Failure

    /** Nothing changed, and what the repository serves now will never activate. */
    data class Rejected(val reason: RejectReason) : Failure
}
