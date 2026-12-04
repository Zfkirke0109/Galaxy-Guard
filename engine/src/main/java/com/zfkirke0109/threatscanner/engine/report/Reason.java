package com.zfkirke0109.threatscanner.engine.report;

/** Why a scan did not complete. Each value renders as its own user-visible state. */
public enum Reason {
    CANCELLED,
    TIMED_OUT,
    OVERSIZE,
    ACCESS_DENIED,
    READ_ERROR,
    STALLED,
    UNAVAILABLE,
    DATABASE_UNAVAILABLE,
    INTERRUPTED
}
