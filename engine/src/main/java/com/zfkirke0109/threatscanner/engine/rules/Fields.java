package com.zfkirke0109.threatscanner.engine.rules;

import com.zfkirke0109.threatscanner.engine.policy.Ids;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** One JSON object of a rule set, read field by field. Every error names the field's path and never its value. */
final class Fields {
    private static final Pattern ASCII_TEXT = Pattern.compile("[ -~]*");

    final String path;
    private final Map<String, Object> members;

    private Fields(String path, Map<String, Object> members) {
        this.path = path;
        this.members = members;
    }

    @SuppressWarnings("unchecked")
    static Fields of(Object value, String path) throws RuleFormatException {
        if (!(value instanceof Map)) throw new RuleFormatException(where(path) + ": not an object");
        return new Fields(path, (Map<String, Object>) value);
    }

    /**
     * Every required field is present, and no other field than the optional ones is. The required fields are checked
     * in the format's order, so that with several missing the same one is named on every run and by every reader.
     */
    void only(List<String> required, List<String> optional) throws RuleFormatException {
        for (String key : required) {
            if (!members.containsKey(key)) throw new RuleFormatException(where(path) + ": " + key + " is missing");
        }
        for (String key : members.keySet()) {
            if (!required.contains(key) && !optional.contains(key)) {
                throw new RuleFormatException(where(path) + ": a field this format does not have");
            }
        }
    }

    boolean has(String key) { return members.containsKey(key); }

    RuleFormatException error(String key, String problem) {
        return new RuleFormatException((path.isEmpty() ? key : path + "." + key) + ": " + problem);
    }

    /** The top-level object has the empty path; errors call it the rule set. */
    static String where(String path) { return path.isEmpty() ? "the rule set" : path; }

    Fields object(String key) throws RuleFormatException {
        return of(members.get(key), path.isEmpty() ? key : path + "." + key);
    }

    @SuppressWarnings("unchecked")
    List<Object> array(String key) throws RuleFormatException {
        Object value = members.get(key);
        if (!(value instanceof List)) throw error(key, "not an array");
        return (List<Object>) value;
    }

    String string(String key) throws RuleFormatException {
        Object value = members.get(key);
        if (!(value instanceof String)) throw error(key, "not a string");
        return (String) value;
    }

    long integer(String key, long min, long max) throws RuleFormatException {
        Object value = members.get(key);
        if (!(value instanceof Long)) throw error(key, "not a whole number");
        long number = (Long) value;
        if (number < min || number > max) throw error(key, "outside " + min + " to " + max);
        return number;
    }

    boolean bool(String key) throws RuleFormatException {
        Object value = members.get(key);
        if (!(value instanceof Boolean)) throw error(key, "not true or false");
        return (Boolean) value;
    }

    String matching(String key, Pattern pattern, String what) throws RuleFormatException {
        String value = string(key);
        if (!pattern.matcher(value).matches()) throw error(key, "not " + what);
        return value;
    }

    /** A source, group or reviewer name, as the evidence store's source IDs. */
    String name(String key) throws RuleFormatException {
        String value = string(key);
        try {
            return Ids.name(value, key);
        } catch (IllegalArgumentException ex) {
            throw error(key, "not a name: lowercase ASCII letters, digits, '.', '_' and '-', at most 64");
        }
    }

    String sha256(String key) throws RuleFormatException {
        String value = string(key);
        try {
            return Ids.sha256(value);
        } catch (IllegalArgumentException ex) {
            throw error(key, "not a lowercase SHA-256 digest");
        }
    }

    /** A date as yyyy-mm-dd, which must exist. */
    String date(String key) throws RuleFormatException {
        String value = string(key);
        try {
            return Ids.date(value);
        } catch (IllegalArgumentException ex) {
            throw error(key, "not a date as yyyy-mm-dd");
        }
    }

    /** The start of a date's day in UTC, in milliseconds. */
    static long startOfDay(String date) { return LocalDate.parse(date).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli(); }

    /** Plain text for people: printable ASCII, 1 to {@code max} characters, without spaces at either end. */
    String text(String key, int max) throws RuleFormatException {
        String value = string(key);
        if (value.isEmpty() || value.length() > max || !ASCII_TEXT.matcher(value).matches()
                || value.charAt(0) == ' ' || value.charAt(value.length() - 1) == ' ') {
            throw error(key, "not plain text: printable ASCII, 1 to " + max + " characters, no space at either end");
        }
        return value;
    }
}
