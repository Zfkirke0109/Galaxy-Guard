package com.zfkirke0109.threatscanner.engine.policy;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.regex.Pattern;

/**
 * Checks for the identifiers that sources and rules supply. They are data, shown and compared but never interpreted, so
 * they are kept to plain ASCII without spaces or control characters.
 */
final class Ids {
    /** Source, independence group and reviewer names: the evidence store's source IDs ({@code GenerationImporter}). */
    private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9._-]{0,63}");
    /** Evidence IDs: a digest, a rule ID or a record ID. */
    private static final Pattern EVIDENCE_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    private static final DateTimeFormatter DATE =
        DateTimeFormatter.ofPattern("uuuu-MM-dd").withResolverStyle(ResolverStyle.STRICT);

    private Ids() {}

    static String name(String value, String what) {
        if (value == null || !NAME.matcher(value).matches()) throw new IllegalArgumentException("Not a valid " + what);
        return value;
    }

    static String evidenceId(String value) {
        if (value == null || !EVIDENCE_ID.matcher(value).matches()) {
            throw new IllegalArgumentException("Not a valid evidence ID");
        }
        return value;
    }

    static String sha256(String value) {
        if (value == null || !SHA256.matcher(value).matches()) {
            throw new IllegalArgumentException("Not a lowercase SHA-256 digest");
        }
        return value;
    }

    static String date(String value) {
        try {
            LocalDate.parse(value, DATE);
            return value;
        } catch (DateTimeParseException | NullPointerException ex) {
            throw new IllegalArgumentException("Not an ISO date (yyyy-mm-dd)");
        }
    }
}
