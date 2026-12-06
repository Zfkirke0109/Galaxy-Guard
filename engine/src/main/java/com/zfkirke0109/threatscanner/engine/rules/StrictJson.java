package com.zfkirke0109.threatscanner.engine.rules;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A strict, bounded reader for JSON text (RFC 8259) that holds only objects, arrays, strings, whole non-negative
 * numbers and booleans. It refuses null, fractions, exponents, minus signs, leading zeros, duplicate keys, a byte-order
 * mark, invalid UTF-8, lone surrogates and any text after the value. It stops at the first object or array nested past
 * its depth, so it never recurses further than that, and at the first array, object or string past its size.
 * Values are {@code Map<String, Object>} (in document order), {@code List<Object>}, {@code String}, {@code Long} and
 * {@code Boolean}. Errors give a position in the text, never the text.
 */
final class StrictJson {
    private final String text;
    private final int maxDepth;
    private final int maxItems;
    private final int maxMembers;
    private final int maxString;
    private int pos;

    private StrictJson(String text, int maxDepth, int maxItems, int maxMembers, int maxString) {
        this.text = text;
        this.maxDepth = maxDepth;
        this.maxItems = maxItems;
        this.maxMembers = maxMembers;
        this.maxString = maxString;
    }

    static Object parse(byte[] utf8, int maxDepth, int maxItems, int maxMembers, int maxString) throws RuleFormatException {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(utf8))
                .toString();
        } catch (CharacterCodingException ex) {
            throw new RuleFormatException("The rule set is not UTF-8 text");
        }
        if (!text.isEmpty() && text.charAt(0) == 0xFEFF) throw new RuleFormatException("The rule set starts with a byte-order mark");
        StrictJson reader = new StrictJson(text, maxDepth, maxItems, maxMembers, maxString);
        reader.whitespace();
        Object value = reader.value(1);
        reader.whitespace();
        if (reader.pos != text.length()) throw reader.error("text after the value");
        return value;
    }

    private Object value(int depth) throws RuleFormatException {
        if (pos >= text.length()) throw error("the text ends where a value belongs");
        char c = text.charAt(pos);
        if (c == '{') return object(depth);
        if (c == '[') return array(depth);
        if (c == '"') return string();
        if (c == 't') return literal("true", Boolean.TRUE);
        if (c == 'f') return literal("false", Boolean.FALSE);
        if (c >= '0' && c <= '9') return number();
        throw error("a value this format does not allow");
    }

    private Map<String, Object> object(int depth) throws RuleFormatException {
        if (depth > maxDepth) throw error("nesting deeper than " + maxDepth);
        pos++;
        Map<String, Object> members = new LinkedHashMap<>();
        whitespace();
        if (at('}')) {
            pos++;
            return members;
        }
        while (true) {
            whitespace();
            if (!at('"')) throw error("a key that is not a string");
            String key = string();
            if (members.containsKey(key)) throw error("a key that appears twice");
            if (members.size() == maxMembers) throw error("an object with more than " + maxMembers + " members");
            whitespace();
            expect(':');
            whitespace();
            members.put(key, value(depth + 1));
            whitespace();
            if (at(',')) {
                pos++;
                continue;
            }
            expect('}');
            return members;
        }
    }

    private List<Object> array(int depth) throws RuleFormatException {
        if (depth > maxDepth) throw error("nesting deeper than " + maxDepth);
        pos++;
        List<Object> items = new ArrayList<>();
        whitespace();
        if (at(']')) {
            pos++;
            return items;
        }
        while (true) {
            whitespace();
            if (items.size() == maxItems) throw error("an array with more than " + maxItems + " items");
            items.add(value(depth + 1));
            whitespace();
            if (at(',')) {
                pos++;
                continue;
            }
            expect(']');
            return items;
        }
    }

    private String string() throws RuleFormatException {
        pos++;
        StringBuilder out = new StringBuilder();
        while (true) {
            if (pos >= text.length()) throw error("a string that does not end");
            char c = text.charAt(pos++);
            if (c == '"') return out.toString();
            if (c < 0x20) throw error("a control character inside a string");
            if (c == '\\') {
                if (pos >= text.length()) throw error("a string that does not end");
                char escape = text.charAt(pos++);
                switch (escape) {
                    case '"': out.append('"'); break;
                    case '\\': out.append('\\'); break;
                    case '/': out.append('/'); break;
                    case 'b': out.append('\b'); break;
                    case 'f': out.append('\f'); break;
                    case 'n': out.append('\n'); break;
                    case 'r': out.append('\r'); break;
                    case 't': out.append('\t'); break;
                    case 'u': escapedCharacter(out); break;
                    default: throw error("an escape JSON does not define");
                }
            } else {
                out.append(c);
            }
            if (out.length() > maxString) throw error("a string longer than " + maxString + " characters");
        }
    }

    /** Four hex digits after a backslash and u; a high surrogate must be followed by an escaped low surrogate. */
    private void escapedCharacter(StringBuilder out) throws RuleFormatException {
        char unit = hex4();
        if (Character.isLowSurrogate(unit)) throw error("a lone surrogate");
        if (Character.isHighSurrogate(unit)) {
            if (pos + 1 >= text.length() || text.charAt(pos) != '\\' || text.charAt(pos + 1) != 'u') {
                throw error("a lone surrogate");
            }
            pos += 2;
            char low = hex4();
            if (!Character.isLowSurrogate(low)) throw error("a lone surrogate");
            out.append(unit).append(low);
            return;
        }
        out.append(unit);
    }

    private char hex4() throws RuleFormatException {
        if (pos + 4 > text.length()) throw error("a short escape");
        int value = 0;
        for (int i = 0; i < 4; i++) {
            char c = text.charAt(pos++);
            int digit;
            if (c >= '0' && c <= '9') digit = c - '0';
            else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
            else throw error("an escape that is not four hex digits");
            value = value * 16 + digit;
        }
        return (char) value;
    }

    private Long number() throws RuleFormatException {
        int start = pos;
        if (text.charAt(pos) == '0') {
            pos++;
            if (pos < text.length() && digit(text.charAt(pos))) throw error("a number with a leading zero");
        } else {
            while (pos < text.length() && digit(text.charAt(pos))) pos++;
        }
        if (pos < text.length() && (text.charAt(pos) == '.' || text.charAt(pos) == 'e' || text.charAt(pos) == 'E')) {
            throw error("a number that is not whole");
        }
        try {
            return Long.parseLong(text.substring(start, pos));
        } catch (NumberFormatException ex) {
            throw error("a number above 9223372036854775807");
        }
    }

    private Boolean literal(String word, Boolean value) throws RuleFormatException {
        if (!text.startsWith(word, pos)) throw error("a value this format does not allow");
        pos += word.length();
        return value;
    }

    private static boolean digit(char c) { return c >= '0' && c <= '9'; }

    private boolean at(char c) { return pos < text.length() && text.charAt(pos) == c; }

    private void expect(char c) throws RuleFormatException {
        if (!at(c)) throw error("expected '" + c + "'");
        pos++;
    }

    private void whitespace() {
        while (pos < text.length()) {
            char c = text.charAt(pos);
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') return;
            pos++;
        }
    }

    private RuleFormatException error(String problem) {
        return new RuleFormatException("Not a valid rule set: " + problem + " at character " + pos);
    }
}
