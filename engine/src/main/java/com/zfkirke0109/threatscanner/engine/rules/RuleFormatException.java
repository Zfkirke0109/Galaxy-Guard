package com.zfkirke0109.threatscanner.engine.rules;

/** A rule set that is not valid {@code ats-rules-v1}. The message names where, never the offending text. */
public final class RuleFormatException extends Exception {
    private static final long serialVersionUID = 1L;

    public RuleFormatException(String message) { super(message); }
}
