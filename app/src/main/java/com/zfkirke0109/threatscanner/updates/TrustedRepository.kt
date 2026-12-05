package com.zfkirke0109.threatscanner.updates

import java.time.Instant

/** A signed repository: targets verified against freshly refreshed trusted metadata. */
interface TrustedRepository {
    /**
     * Refreshes trusted metadata, then returns the verified bytes of [names], in order, all checked against that
     * one refresh. A target listed as larger than [maxBytes] is not downloaded. Throws [Refused] when the refresh
     * or any target fails; nothing from a refused call may be used.
     */
    fun fetch(names: List<String>, maxBytes: Long): Verified

    /** Verified target bytes, and the time the metadata that verified them stops verifying. */
    class Verified(val targets: List<ByteArray>, val trustedUntil: Instant)

    class Refused(val failure: UpdateResult.Failure) : Exception(failure.toString())
}
