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
public final class Ids {
    /** Source, independence group and reviewer names: the evidence store's source IDs ({@code GenerationImporter}). */
    private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9._-]{0,63}");
    /** Evidence IDs: a digest, a rule ID or a record ID. */
    private static final Pattern EVIDENCE_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    /** Plain text for a reader: printable ASCII, so no control, format or look-alike characters. */
    private static final Pattern TEXT = Pattern.compile("[ -~]{1,512}");
    /** The longest explanation a rule can give. */
    public static final int MAX_EXPLANATION = 512;
    /** Years 2000 to 2099 only, so that every reader agrees: java.time accepts year 0, Python's date does not. */
    private static final Pattern DATE_FORM = Pattern.compile("20[0-9]{2}-[0-9]{2}-[0-9]{2}");
    private static final DateTimeFormatter DATE =
        DateTimeFormatter.ofPattern("uuuu-MM-dd").withResolverStyle(ResolverStyle.STRICT);

    private Ids() {}

    public static String name(String value, String what) {
        if (value == null || !NAME.matcher(value).matches()) throw new IllegalArgumentException("Not a valid " + what);
        return value;
    }

    public static String evidenceId(String value) {
        if (value == null || !EVIDENCE_ID.matcher(value).matches()) {
            throw new IllegalArgumentException("Not a valid evidence ID");
        }
        return value;
    }

    public static String sha256(String value) {
        if (value == null || !SHA256.matcher(value).matches()) {
            throw new IllegalArgumentException("Not a lowercase SHA-256 digest");
        }
        return value;
    }

    /** A rule's explanation: printable ASCII, 1 to 512 characters, with no space at either end. */
    public static String explanation(String value) {
        if (value == null || !TEXT.matcher(value).matches() || value.charAt(0) == ' '
                || value.charAt(value.length() - 1) == ' ') {
            throw new IllegalArgumentException("Not plain text: printable ASCII, 1 to " + MAX_EXPLANATION + " characters");
        }
        return value;
    }

    public static String date(String value) {
        if (value == null || !DATE_FORM.matcher(value).matches()) {
            throw new IllegalArgumentException("Not an ISO date (yyyy-mm-dd)");
        }
        try {
            LocalDate.parse(value, DATE);
            return value;
        } catch (DateTimeParseException | NullPointerException ex) {
            throw new IllegalArgumentException("Not an ISO date (yyyy-mm-dd)");
        }
    }
}
