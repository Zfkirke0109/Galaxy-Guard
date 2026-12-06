#!/usr/bin/env python3
"""Checks rule sets in the ats-rules-v1 format (issue 10.2) exactly as the engine's RuleSet reads them.

The engine and this tool are two readers of one format. tests/rule-vectors holds both to the same answers: the
summary of every valid set and the message refusing every invalid one, so a set that passes here is read the same way
on the phone. A rule set is data: this tool reads it within fixed bounds and never runs any part of it. Errors name a
path in the set, never a value from it.

Usage: python3 tools/check_rules.py FILE...
"""
import datetime
import re
import sys

FORMAT = "ats-rules-v1"
MAX_BYTES = 1 << 20
MAX_RULES = 2000
MAX_DEPTH = 6
MAX_MEMBERS = 16
MAX_REVISION = 999_999_999
MAX_VERSION = 999_999
MAX_EXPLANATION = 512
MAX_SIGNERS = 16
MAX_PACKAGE_NAME = 223
MAX_LONG = (1 << 63) - 1

KINDS = ("exact-hash", "release", "signer", "package-name", "permission", "manifest")
CATEGORIES = ("test-marker", "known-good", "surveillance-associated", "pua", "malware")
HARMFUL = ("surveillance-associated", "malware")
SIGNALS = ("accessibility-service", "device-admin", "notification-listener", "input-method", "vpn-service")

# Each object's fields in the format's order: with several missing, the first is named, as the engine names it.
TOP_FIELDS = ("format", "revision", "rules")
RULE_FIELDS = ("id", "version", "kind", "category", "explanation", "source", "group", "match")
RULE_OPTIONAL = ("review", "expires")
REVIEW_FIELDS = ("reviewer", "group", "date", "promotes")
MATCH_FIELDS = {
    "exact-hash": (("sha256",), ()),
    "release": (("package", "signers"), ("min_version", "max_version")),
    "signer": (("certificate",), ()),
    "package-name": (("package",), ()),
    "permission": (("permission",), ()),
    "manifest": (("signal",), ()),
}

RULE_ID = re.compile("[a-z0-9][a-z0-9._-]{0,95}")
NAME = re.compile("[a-z0-9][a-z0-9._-]{0,63}")
SHA256 = re.compile("[0-9a-f]{64}")
DATE_FORM = re.compile("20[0-9]{2}-[0-9]{2}-[0-9]{2}")
PRINTABLE_ASCII = re.compile("[ -~]*")

BACKSLASH = chr(92)
ESCAPES = {'"': '"', BACKSLASH: BACKSLASH, "/": "/", "b": chr(8), "f": chr(12), "n": chr(10), "r": chr(13), "t": chr(9)}
WHITESPACE = re.compile("[ \t\n\r]*")
DIGITS = re.compile("[0-9]*")
# Characters that stand for themselves inside a string: anything but a quote, a backslash or a control character.
PLAIN = re.compile('[^"' + re.escape(BACKSLASH) + chr(0) + "-" + chr(31) + "]+")
ASTRAL = re.compile("[" + chr(0x10000) + "-" + chr(0x10FFFF) + "]")
SURROGATE = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")


class RuleError(ValueError):
    """A rule set the format refuses."""


def _as_utf16_units(text):
    """The text as Java holds it, one character per UTF-16 code unit, so positions and lengths agree with the engine."""

    def split(match):
        code = ord(match.group()) - 0x10000
        return chr(0xD800 | (code >> 10)) + chr(0xDC00 | (code & 0x3FF))

    return text if text.isascii() else ASTRAL.sub(split, text)


def _from_utf16_units(units):
    """A string read from the text: surrogates come only in pairs here, which become the characters they encode."""
    return units.encode("utf-16-le", "surrogatepass").decode("utf-16-le") if SURROGATE.search(units) else units


class _Reader:
    """A port of the engine's StrictJson: objects, arrays, strings, whole non-negative numbers and booleans, within
    the format's depth, size and member bounds. It refuses null, fractions, exponents, signs, leading zeros, duplicate
    keys, lone surrogates and any text after the value, and stops at the first container nested past the depth."""

    def __init__(self, text):
        self.text = text
        self.pos = 0

    def error(self, problem):
        return RuleError(f"Not a valid rule set: {problem} at character {self.pos}")

    def whitespace(self):
        self.pos = WHITESPACE.match(self.text, self.pos).end()

    def at(self, c):
        return self.pos < len(self.text) and self.text[self.pos] == c

    def expect(self, c):
        if not self.at(c):
            raise self.error(f"expected '{c}'")
        self.pos += 1

    def value(self, depth):
        if self.pos >= len(self.text):
            raise self.error("the text ends where a value belongs")
        c = self.text[self.pos]
        if c == "{":
            return self.object(depth)
        if c == "[":
            return self.array(depth)
        if c == '"':
            return self.string()
        if c == "t":
            return self.literal("true", True)
        if c == "f":
            return self.literal("false", False)
        if "0" <= c <= "9":
            return self.number()
        raise self.error("a value this format does not allow")

    def object(self, depth):
        if depth > MAX_DEPTH:
            raise self.error(f"nesting deeper than {MAX_DEPTH}")
        self.pos += 1
        members = {}
        self.whitespace()
        if self.at("}"):
            self.pos += 1
            return members
        while True:
            self.whitespace()
            if not self.at('"'):
                raise self.error("a key that is not a string")
            key = self.string()
            if key in members:
                raise self.error("a key that appears twice")
            if len(members) == MAX_MEMBERS:
                raise self.error(f"an object with more than {MAX_MEMBERS} members")
            self.whitespace()
            self.expect(":")
            self.whitespace()
            members[key] = self.value(depth + 1)
            self.whitespace()
            if self.at(","):
                self.pos += 1
                continue
            self.expect("}")
            return members

    def array(self, depth):
        if depth > MAX_DEPTH:
            raise self.error(f"nesting deeper than {MAX_DEPTH}")
        self.pos += 1
        items = []
        self.whitespace()
        if self.at("]"):
            self.pos += 1
            return items
        while True:
            self.whitespace()
            if len(items) == MAX_RULES:
                raise self.error(f"an array with more than {MAX_RULES} items")
            items.append(self.value(depth + 1))
            self.whitespace()
            if self.at(","):
                self.pos += 1
                continue
            self.expect("]")
            return items

    def string(self):
        text = self.text
        self.pos += 1
        parts = []
        units = 0
        too_long = f"a string longer than {MAX_EXPLANATION} characters"
        while True:
            run = PLAIN.match(text, self.pos)
            if run:
                if units + len(run.group()) > MAX_EXPLANATION:
                    self.pos += MAX_EXPLANATION - units + 1  # where the engine, reading one at a time, stops
                    raise self.error(too_long)
                parts.append(run.group())
                units += len(run.group())
                self.pos = run.end()
            if self.pos >= len(text):
                raise self.error("a string that does not end")
            c = text[self.pos]
            self.pos += 1
            if c == '"':
                return _from_utf16_units("".join(parts))
            if c < " ":
                raise self.error("a control character inside a string")
            if self.pos >= len(text):  # c is a backslash
                raise self.error("a string that does not end")
            escape = text[self.pos]
            self.pos += 1
            if escape == "u":
                decoded = self.escaped_character()
            elif escape in ESCAPES:
                decoded = ESCAPES[escape]
            else:
                raise self.error("an escape JSON does not define")
            parts.append(decoded)
            units += len(decoded)
            if units > MAX_EXPLANATION:
                raise self.error(too_long)

    def escaped_character(self):
        """Four hex digits after a backslash and u; a high surrogate must be followed by an escaped low surrogate."""
        unit = self.hex4()
        if 0xDC00 <= unit <= 0xDFFF:
            raise self.error("a lone surrogate")
        if 0xD800 <= unit <= 0xDBFF:
            if self.pos + 1 >= len(self.text) or self.text[self.pos] != BACKSLASH or self.text[self.pos + 1] != "u":
                raise self.error("a lone surrogate")
            self.pos += 2
            low = self.hex4()
            if not 0xDC00 <= low <= 0xDFFF:
                raise self.error("a lone surrogate")
            return chr(unit) + chr(low)
        return chr(unit)

    def hex4(self):
        if self.pos + 4 > len(self.text):
            raise self.error("a short escape")
        value = 0
        for _ in range(4):
            c = self.text[self.pos]
            self.pos += 1
            if "0" <= c <= "9":
                digit = ord(c) - ord("0")
            elif "a" <= c <= "f":
                digit = ord(c) - ord("a") + 10
            elif "A" <= c <= "F":
                digit = ord(c) - ord("A") + 10
            else:
                raise self.error("an escape that is not four hex digits")
            value = value * 16 + digit
        return value

    def number(self):
        text = self.text
        start = self.pos
        if text[self.pos] == "0":
            self.pos += 1
            if self.pos < len(text) and "0" <= text[self.pos] <= "9":
                raise self.error("a number with a leading zero")
        else:
            self.pos = DIGITS.match(text, self.pos).end()
        if self.pos < len(text) and text[self.pos] in (".", "e", "E"):
            raise self.error("a number that is not whole")
        digits = text[start:self.pos]
        if len(digits) > len(str(MAX_LONG)) or int(digits) > MAX_LONG:
            raise self.error(f"a number above {MAX_LONG}")
        return int(digits)

    def literal(self, word, value):
        if not self.text.startswith(word, self.pos):
            raise self.error("a value this format does not allow")
        self.pos += len(word)
        return value


def _parse(data):
    if len(data) > MAX_BYTES:
        raise RuleError(f"A rule set is at most {MAX_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise RuleError("The rule set is not UTF-8 text") from None
    if text.startswith(chr(0xFEFF)):
        raise RuleError("The rule set starts with a byte-order mark")
    reader = _Reader(_as_utf16_units(text))
    reader.whitespace()
    value = reader.value(1)
    reader.whitespace()
    if reader.pos != len(reader.text):
        raise reader.error("text after the value")
    return value


def _where(path):
    """The top-level object has the empty path; messages call it the rule set."""
    return path or "the rule set"


class _Fields:
    """One object of a rule set, read field by field, as the engine's Fields reads it."""

    def __init__(self, value, path):
        if not isinstance(value, dict):
            raise RuleError(f"{_where(path)}: not an object")
        self.path = path
        self.members = value

    def only(self, required, optional=()):
        for key in required:
            if key not in self.members:
                raise RuleError(f"{_where(self.path)}: {key} is missing")
        for key in self.members:
            if key not in required and key not in optional:
                raise RuleError(f"{_where(self.path)}: a field this format does not have")

    def has(self, key):
        return key in self.members

    def error(self, key, problem):
        return RuleError(f"{self.path + '.' + key if self.path else key}: {problem}")

    def object(self, key):
        return _Fields(self.members.get(key), self.path + "." + key if self.path else key)

    def array(self, key):
        value = self.members.get(key)
        if not isinstance(value, list):
            raise self.error(key, "not an array")
        return value

    def string(self, key):
        value = self.members.get(key)
        if not isinstance(value, str):
            raise self.error(key, "not a string")
        return value

    def integer(self, key, low, high):
        value = self.members.get(key)
        if type(value) is not int:  # In Python a boolean is an int; in JSON it is not a number.
            raise self.error(key, "not a whole number")
        if value < low or value > high:
            raise self.error(key, f"outside {low} to {high}")
        return value

    def boolean(self, key):
        value = self.members.get(key)
        if type(value) is not bool:
            raise self.error(key, "not true or false")
        return value

    def matching(self, key, pattern, what):
        value = self.string(key)
        if not pattern.fullmatch(value):
            raise self.error(key, "not " + what)
        return value

    def name(self, key):
        return self.matching(key, NAME, "a name: lowercase ASCII letters, digits, '.', '_' and '-', at most 64")

    def sha256(self, key):
        return self.matching(key, SHA256, "a lowercase SHA-256 digest")

    def date(self, key):
        """A date as yyyy-mm-dd, in 2000 to 2099, which must exist."""
        value = self.string(key)
        if not DATE_FORM.fullmatch(value) or not _exists(value):
            raise self.error(key, "not a date as yyyy-mm-dd")
        return value

    def text(self, key, limit):
        """Plain text for people: printable ASCII, 1 to limit characters, without spaces at either end."""
        value = self.string(key)
        if not value or len(value) > limit or not PRINTABLE_ASCII.fullmatch(value) or value[0] == " " or value[-1] == " ":
            raise self.error(key, f"not plain text: printable ASCII, 1 to {limit} characters, no space at either end")
        return value


def _exists(value):
    try:
        datetime.date(int(value[0:4]), int(value[5:7]), int(value[8:10]))
        return True
    except ValueError:
        return False


def is_android_name(name):
    """The engine's PackageNames.isValid: the names Android accepts for a package or a permission."""
    if not name or len(name) > MAX_PACKAGE_NAME or name in (".", ".."):
        return False
    separator = False
    front = True
    for c in name:
        if "a" <= c <= "z" or "A" <= c <= "Z":
            front = False
        elif not front and ("0" <= c <= "9" or c == "_"):
            continue
        elif c == ".":
            separator = True
            front = True
        else:
            return False
    return separator


def _android_name(fields, key):
    value = fields.string(key)
    if not is_android_name(value):
        raise fields.error(key, "not a name Android accepts")
    return value


def _signers(match):
    """The exact current signers: 1 to 16 certificate digests, sorted and unique, so a set has one spelling."""
    items = match.array("signers")
    if not 1 <= len(items) <= MAX_SIGNERS:
        raise match.error("signers", f"not 1 to {MAX_SIGNERS} certificates")
    for i, item in enumerate(items):
        if not isinstance(item, str) or not SHA256.fullmatch(item):
            raise match.error(f"signers[{i}]", "not a lowercase SHA-256 digest")
        if i and items[i - 1] >= item:
            raise match.error(f"signers[{i}]", "not after the one before: sorted and unique")


def _review(review, kind, category):
    """The table reads a review only on an exact file or a release, and promotes only what is labelled harmful."""
    review.only(REVIEW_FIELDS)
    if kind not in ("exact-hash", "release"):
        raise RuleError(f"{_where(review.path)}: a review is read only on an exact file or a release")
    review.name("reviewer")
    review.name("group")
    review.date("date")
    if review.boolean("promotes") and category not in HARMFUL:
        raise review.error("promotes", "only surveillance-associated or malware can be promoted")


def _match(match, kind):
    match.only(*MATCH_FIELDS[kind])
    if kind == "exact-hash":
        match.sha256("sha256")
    elif kind == "release":
        _android_name(match, "package")
        _signers(match)
        low = match.integer("min_version", 0, MAX_LONG) if match.has("min_version") else None
        high = match.integer("max_version", 0, MAX_LONG) if match.has("max_version") else None
        if low is not None and high is not None and low > high:
            raise match.error("max_version", "below min_version")
    elif kind == "signer":
        match.sha256("certificate")
    elif kind == "package-name":
        _android_name(match, "package")
    elif kind == "permission":
        _android_name(match, "permission")
    elif match.string("signal") not in SIGNALS:
        raise match.error("signal", "not a manifest signal this format has")


def _rule(rule):
    """One rule, checked in the engine's order, so the first problem found is the one the engine names."""
    rule.only(RULE_FIELDS, RULE_OPTIONAL)
    rule.matching("id", RULE_ID, "a rule ID: lowercase ASCII letters, digits, '.', '_' and '-', at most 96")
    rule.integer("version", 1, MAX_VERSION)
    kind = rule.string("kind")
    if kind not in KINDS:
        raise rule.error("kind", "not a kind this format has")
    category = rule.string("category")
    if category not in CATEGORIES:
        raise rule.error("category", "not a category this format has")
    if category == "test-marker":
        raise rule.error("category", "the test marker is the project's own, not a rule")
    if category == "known-good" and kind != "release":
        raise rule.error("category", "only a release can be known good")
    rule.text("explanation", MAX_EXPLANATION)
    rule.name("source")
    rule.name("group")
    if rule.has("review"):
        _review(rule.object("review"), kind, category)
    if rule.has("expires"):
        rule.date("expires")
    _match(rule.object("match"), kind)


def read(data):
    """The rule set in data, checked: a dict with format, revision and rules, each rule as written. Raises RuleError."""
    top = _Fields(_parse(data), "")
    top.only(TOP_FIELDS)
    if top.string("format") != FORMAT:
        raise top.error("format", "not " + FORMAT)
    top.integer("revision", 1, MAX_REVISION)
    ids = set()
    for i, item in enumerate(top.array("rules")):  # The reader refuses any array of more than MAX_RULES items.
        path = f"rules[{i}]"
        _rule(_Fields(item, path))
        if item["id"] in ids:
            raise RuleError(f"{path}.id: another rule has this ID")
        ids.add(item["id"])
    return top.members


def summaries(document):
    """One canonical line per rule, the same as the engine's Rule.summary(), so the two readers can be compared."""
    lines = []
    for rule in document["rules"]:
        review = rule.get("review")
        review_text = "-" if review is None else "/".join(
            (review["reviewer"], review["group"], review["date"], "promotes" if review["promotes"] else "holds"))
        match = ";".join(f"{key}={','.join(value) if isinstance(value, list) else value}"
                         for key, value in sorted(rule["match"].items()))
        lines.append(f"{rule['id']}:v{rule['version']} {rule['kind']} {rule['category']} source={rule['source']} "
                     f"group={rule['group']} review={review_text} expires={rule.get('expires', '-')} match={match} "
                     f"explanation={rule['explanation']}")
    return lines


def check(path):
    """One line for one file, and whether it passed: its format, revision and rule count, or why it is refused."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError as error:
        return False, f"{path}: cannot be read ({error.strerror or type(error).__name__})"
    try:
        document = read(data)
    except RuleError as error:
        return False, f"{path}: {error}"
    count = len(document["rules"])
    return True, f"{path}: {FORMAT} revision {document['revision']}, {count} rule{'' if count == 1 else 's'}"


def main(argv):
    if not argv:
        print("usage: python3 tools/check_rules.py FILE...", file=sys.stderr)
        return 2
    passed = True
    for path in argv:
        ok, line = check(path)
        print(line)
        passed = passed and ok
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
