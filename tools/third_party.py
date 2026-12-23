#!/usr/bin/env python3
"""Issue 14.2: what the APK ships, and under which license.

  --check   compares third_party/ with the lockfiles. Needs no network, Gradle or Cargo; tools/verify.py runs it.
  --write   regenerates third_party/ after a dependency changed. Needs a machine that has built the app.
  --sbom    writes a CycloneDX bill of materials for one commit.

third_party/toolchain.json is the part written by hand: the code that the Rust and Android toolchains add to the app.
"""
import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import unicodedata
import uuid
import zipfile
import zlib
from pathlib import Path
from urllib.parse import quote
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]

# The licenses this project accepts in its APK, the preferred first. Where a component offers a choice, the first of
# these is elected: the Apache license's text ships once for all, while the others each bring a copyright line of
# their own. Anything else needs a person's decision, so it stops the tool.
ACCEPTED = ("Apache-2.0", "Apache-2.0 WITH LLVM-exception", "MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Unicode-3.0")

# A license that asks for the component's own copyright line or notice, and the words that show a text is that license.
OWN_TEXT = {
    "Apache-2.0 WITH LLVM-exception": ("LLVM Exceptions to the Apache 2.0 License",),
    "MIT": ("Permission is hereby granted, free of charge, to any person obtaining a copy of this software",),
    "ISC": ("Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted",),
    "BSD-2-Clause": ("Redistribution and use in source and binary forms, with or without modification, are permitted",),
    "BSD-3-Clause": ("Redistribution and use in source and binary forms, with or without modification, are permitted", "Neither the name"),
    "Unicode-3.0": ("UNICODE LICENSE V3",),
}

MAX_EXPRESSION = 500
MAX_NESTING = 16
MAX_TEXT = 1024 * 1024
MAX_EXPANDED = 512 * 1024 * 1024

LICENSE_FILE = re.compile(r"(?i)(?:(?:un)?licen[cs]e|copying|copyright|notice)(?:[-_.][\w.-]+)?")
CODE_FILE = re.compile(r"(?i).*\.(?:rs|c|cc|cpp|h|hpp|go|py|pl|sh|s|asm|js|ts|json|toml|ya?ml|html?|xml|java|kt)")


class LicenseError(Exception):
    """A license this project has not accepted, or a component that does not give what its license asks for."""


def spdx(expression):
    """The SPDX form of a license expression. Older crates write a choice as MIT/Apache-2.0."""
    if not isinstance(expression, str) or not 0 < len(expression) <= MAX_EXPRESSION:
        raise LicenseError(f"not a license expression: {str(expression)[:80]!r}")
    if "/" in expression:
        parts = expression.split("/")
        if not all(re.fullmatch(r"[A-Za-z0-9.+-]+", part) for part in parts):
            raise LicenseError(f"not a license expression: {expression[:80]!r}")
        return " OR ".join(parts)
    return expression


def elect(expression):
    """The licenses under which this project takes a component, given its SPDX license expression.

    AND needs every part, OR the best part this project accepts. Raises LicenseError for an expression that is not
    well formed, and for one that leaves a license this project has not accepted.
    """
    text = spdx(expression)
    if not re.fullmatch(r"[A-Za-z0-9.+() -]+", text):
        raise LicenseError(f"not a license expression: {text[:80]!r}")
    tokens = re.findall(r"[()]|[A-Za-z0-9.+-]+", text)
    position = 0

    def malformed():
        return LicenseError(f"not a license expression: {text[:80]!r}")

    def take(*wanted):
        nonlocal position
        if position < len(tokens) and tokens[position] in wanted:
            position += 1
            return True
        return False

    def name():
        nonlocal position
        if position >= len(tokens) or tokens[position] in ("(", ")", "AND", "OR", "WITH"):
            raise malformed()
        position += 1
        return tokens[position - 1]

    def unit(depth):
        if take("("):
            if depth == MAX_NESTING:
                raise malformed()
            inner = either(depth + 1)
            if not take(")"):
                raise malformed()
            return inner
        license_id = name()
        if take("WITH"):
            license_id += " WITH " + name()
        return frozenset([license_id]) if license_id in ACCEPTED else None

    def every(depth):
        parts = [unit(depth)]
        while take("AND"):
            parts.append(unit(depth))
        return None if None in parts else frozenset().union(*parts)

    def either(depth):
        choices = [every(depth)]
        while take("OR"):
            choices.append(every(depth))
        accepted = [choice for choice in choices if choice is not None]
        return min(accepted, key=lambda c: (len(c), max(map(ACCEPTED.index, c)))) if accepted else None

    elected = either(0)
    if position != len(tokens):
        raise malformed()
    if elected is None:
        raise LicenseError(f"{text[:200]!r} has no license this project accepts: it needs a decision")
    return sorted(elected)


def normalized(data, where):
    """A license text with plain line ends and no trailing blanks. Refuses bytes that are not text."""
    if len(data) > MAX_TEXT:
        raise LicenseError(f"{where} is over {MAX_TEXT} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise LicenseError(f"{where} is not UTF-8") from None
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n").replace("\f", "\n")
    odd = next((c for c in text if c not in "\n\t" and unicodedata.category(c) in ("Cc", "Cf", "Co", "Cs", "Cn")), None)
    if odd is not None:
        raise LicenseError(f"{where} holds U+{ord(odd):04X}")
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n") + "\n"


def kinds(text):
    """The licenses whose words a text holds, wherever its lines break and also where each line is a comment."""
    flat = " ".join(re.sub(r"(?m)^\s*(?://|#|\*)", "", text).split())
    return {license_id for license_id, words in OWN_TEXT.items() if all(word in flat for word in words)}


def select_texts(elected, files, where):
    """The texts that must go with a component taken under these licenses: {path: text} to a list, each text once."""
    chosen = []
    for path in sorted(files, key=lambda path: (path.count("/"), path)):
        text = files[path]
        if (kinds(text) & set(elected) or path.rsplit("/", 1)[-1].lower().startswith("notice")) and text not in chosen:
            chosen.append(text)
    require_texts(elected, chosen, where)
    return chosen


def require_texts(elected, texts, where):
    """Raises LicenseError when a component comes without the words that its license asks to pass on."""
    missing = {license_id for license_id in elected if license_id in OWN_TEXT}.difference(*map(kinds, texts))
    if missing:
        raise LicenseError(f"{where} does not ship its own text for {', '.join(sorted(missing))}")


def crate_texts(archive, name, version, elected):
    """The license texts that a crate's archive, the .crate file crates.io serves, must bring to the APK."""
    where, prefix, files, expanded = f"{name} {version}", f"{name}-{version}/", {}, 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            for member in tar:
                expanded += member.size
                if expanded > MAX_EXPANDED:
                    raise LicenseError(f"{where}: the archive is too large")
                if not member.name.startswith(prefix):
                    raise LicenseError(f"{where}: the archive holds a file outside {prefix}")
                base = member.name.rsplit("/", 1)[-1]
                if member.isdir() or not LICENSE_FILE.fullmatch(base) or CODE_FILE.fullmatch(base):
                    continue
                if not member.isreg():
                    raise LicenseError(f"{where}: {member.name[:200]!r} is not a plain file")
                files[member.name.removeprefix(prefix)] = normalized(tar.extractfile(member).read(MAX_TEXT + 1), where)
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
        raise LicenseError(f"{where}: the archive cannot be read: {type(e).__name__}") from None
    return select_texts(elected, files, where)


CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
SHA256 = re.compile(r"[0-9a-f]{64}")


BRIDGE = "tuf-bridge"
TREE_LINE = re.compile(r"(\d+)([A-Za-z0-9_-]+) v([0-9][A-Za-z0-9.+-]*)( \(\*\)| \(/[^)]*\))?")


def linked_crates(metadata, trees):
    """(direct, all) of the crates linked into the native library for any packaged ABI.

    All is {(name, version): license, authors without their addresses, and the crates it depends on}. `trees` holds,
    for each ABI, what `cargo tree -e normal,no-proc-macro --prefix depth` prints. Only that says what is linked:
    `cargo metadata` also counts optional crates that this build leaves off, and describes each crate here.
    """
    described = {(package["name"], package["version"]): package for package in metadata["packages"]}
    edges = {}
    for tree in trees:
        path, expanded, later = [], set(), set()
        for line in tree.splitlines():
            match = TREE_LINE.fullmatch(line)
            depth = int(match[1]) if match else -1
            if not match or depth > len(path) or (depth == 0) != (not path):
                raise LicenseError(f"not a line of cargo's tree: {line[:120]!r}")
            crate = match[2], match[3]
            del path[depth:]
            if path:
                edges.setdefault(path[-1], set()).add(crate)
            edges.setdefault(crate, set())
            (later if match[4] == " (*)" else expanded).add(crate)
            path.append(crate)
        if not path or not later <= expanded:
            raise LicenseError("cargo's tree is not whole")
    direct, found = set(), {}
    for (name, version), below in edges.items():
        if name == BRIDGE:
            direct |= below
            continue
        package = described.get((name, version))
        if package is None or package["source"] != CRATES_IO:
            raise LicenseError(f"{name} {version} does not come from crates.io: it needs a decision")
        if not package["license"]:
            raise LicenseError(f"{name} {version} declares no license: it needs a decision")
        authors = (re.sub(r"\s*<[^>]*>", "", author).strip() for author in package["authors"])
        found[name, version] = {
            "license": package["license"],
            "authors": [author for author in authors if author and "@" not in author],
            "depends_on": sorted(below),
        }
    return sorted(direct), found


def locked_crates(text):
    """{(name, version): SHA-256 of its .crate file} for every crates.io package in a Cargo.lock."""
    head, *blocks = text.split("\n[[package]]\n")
    if not blocks or not re.search(r"(?m)^version = [34]$", head):
        raise LicenseError("Cargo.lock has no lockfile version this tool reads")
    locked = {}
    for block in blocks:
        fields = dict(re.findall(r'(?m)^(\w+) = "([^"\n]*)"$', block))
        name, version = fields.get("name"), fields.get("version")
        if not name or not version:
            raise LicenseError("Cargo.lock has a package without a name or a version")
        if "source" not in fields:
            continue  # the workspace's own crate
        if fields["source"] != CRATES_IO or not SHA256.fullmatch(fields.get("checksum", "")):
            raise LicenseError(f"{name} {version} has no crates.io digest in Cargo.lock")
        locked[name, version] = fields["checksum"]
    return locked


RELEASE_CLASSPATHS = ("baseReleaseRuntimeClasspath", "inventoryReleaseRuntimeClasspath")
COORDINATE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")


def coordinates(module):
    """group, name and version, each safe as one directory name."""
    parts = module.split(":")
    if len(parts) != 3 or not all(COORDINATE.fullmatch(part) for part in parts):
        raise LicenseError(f"not a module: {module[:120]!r}")
    return parts


def locked_modules(text):
    """{module: the configurations it is locked for} from a Gradle lockfile. "empty" holds those without a module."""
    locked = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        module, equals, configurations = line.partition("=")
        if not equals:
            raise LicenseError(f"not a line of a Gradle lockfile: {line[:120]!r}")
        if module != "empty":
            coordinates(module)
        locked[module] = set(configurations.split(","))
    return locked


def shipped_modules(text):
    """The modules on both channels' release classpaths, as Gradle's lockfile lists them."""
    locked = locked_modules(text)
    if not set().union(*locked.values()).issuperset(RELEASE_CLASSPATHS):
        raise LicenseError("the Gradle lockfile does not lock both release classpaths")
    base, inventory = ({module for module in locked.keys() - {"empty"} if name in locked[module]} for name in RELEASE_CLASSPATHS)
    if base != inventory:
        raise LicenseError(f"the channels ship different modules, but have one notice: {sorted(base ^ inventory)}")
    return sorted(base)


GRADLE_LINE = re.compile(r"((?:[| ] {4})*)[+\\]--- (.+?)( \((?:\*|c)\))?")
GRADLE_NODE = re.compile(r"([^:\s]+:[^:\s]+)(?::(\{[^}]*\}|[^\s{]+))?(?: -> (\S+))?")


def gradle_tree(report):
    """(direct, all) from `gradlew :app:dependencies --configuration ...`, all being {module: the modules it needs}.

    A project of this build, such as :engine, is part of the app, so what it needs counts as the app's own.
    """
    direct, below, expanded, later, path = set(), {}, set(), set(), []
    for line in report.splitlines():
        if line[:1] not in ("+", "\\", "|", " "):
            continue
        match = GRADLE_LINE.fullmatch(line)
        depth = len(match[1]) // 5 if match else 0
        node = match and GRADLE_NODE.fullmatch(match[2])
        project = match and re.fullmatch(r"project (?::[\w.-]+)+", match[2])
        if not (node or project) or depth > len(path):
            raise LicenseError(f"not a line of Gradle's dependency report: {line[:160]!r}")
        del path[depth:]
        if match[3] == " (c)":
            continue
        module = None
        if node:
            module = node[3] if node[3] and ":" in node[3] else f"{node[1]}:{node[3] or node[2]}"
            coordinates(module)
            below.setdefault(module, set())
            (below[path[-1]] if path and path[-1] else direct).add(module)
            (later if match[3] else expanded).add(module)
        if not match[3]:
            path.append(module)
    if not below or not later <= expanded:
        raise LicenseError("Gradle's dependency report is not whole")
    return sorted(direct), {module: sorted(needs) for module, needs in below.items()}


def xml_root(data, where):
    """The root element of a small XML file from the build's own cache. Refuses a document type and its entities."""
    if len(data) > 16 * MAX_TEXT or b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise LicenseError(f"{where} is not XML this tool reads")
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError:
        raise LicenseError(f"{where} is not XML this tool reads") from None
    for element in root.iter():
        element.tag = element.tag.rsplit("}", 1)[-1]
    return root


def verified_files(xml):
    """{module: {file name: SHA-256}} from Gradle's verification metadata, which must verify every file."""
    root = xml_root(xml, "the verification metadata")
    if root.findtext("configuration/verify-metadata") != "true" or root.find("configuration/trusted-artifacts") is not None:
        raise LicenseError("the verification metadata does not verify every file")
    verified = {}
    for component in root.findall("components/component"):
        module = f"{component.get('group')}:{component.get('name')}:{component.get('version')}"
        files = verified.setdefault(module, {})
        for artifact in component.findall("artifact"):
            digests = [digest.get("value", "") for digest in artifact.findall("sha256")]
            if len(digests) != 1 or not SHA256.fullmatch(digests[0]):
                raise LicenseError(f"{artifact.get('name')} of {module} has no single SHA-256")
            files[artifact.get("name")] = digests[0]
    return verified


class GradleCache:
    """The files Gradle downloaded, each read only if it has the digest that the verification metadata names.

    Gradle names none for the POM of a module that also has Gradle's own metadata, because it takes only a marker from
    it. Such a POM is read as the repository served it: its license is wanted here, and nothing of it is built."""

    def __init__(self, root, verified):
        self.root, self.verified = Path(root), verified

    def read(self, module, name):
        group, artifact, version = coordinates(module)
        verified = self.verified.get(module, {})
        files = [path.read_bytes() for path in (self.root / group / artifact / version).glob("*/*") if path.name == name]
        copies = {hashlib.sha256(data).hexdigest(): data for data in files}
        if verified.get(name) in copies:
            return copies[verified[name]]
        if name == f"{artifact}-{version}.pom" and name not in verified and f"{artifact}-{version}.module" in verified and len(copies) == 1:
            return files[0]
        raise LicenseError(f"no verified copy of {name} of {module} in {self.root}")


# How the POMs of the shipped modules name the Apache license. The name and the address must both be known.
APACHE_NAMES = {"Apache-2.0", "Apache License, Version 2.0", "The Apache License, Version 2.0", "The Apache Software License, Version 2.0"}
APACHE_URLS = {f"{scheme}://www.apache.org/licenses/LICENSE-2.0{end}" for scheme in ("http", "https") for end in ("", ".txt")}


def pom(cache, module):
    """(license, supplier) of a module, from its POM or the nearest parent that names them."""
    license_id = supplier = None
    current = module
    for _ in range(8):
        _, artifact, version = coordinates(current)
        root = xml_root(cache.read(current, f"{artifact}-{version}.pom"), f"the POM of {current}")

        def said(path):
            return (root.findtext(path) or "").strip() or None

        supplier = supplier or said("organization/name") or said("developers/developer/organization") or said("developers/developer/name")
        licenses = root.findall("licenses/license")
        if license_id is None and licenses:
            named = {((one.findtext("name") or "").strip(), (one.findtext("url") or "").strip()) for one in licenses}
            if not all(name in APACHE_NAMES and url in APACHE_URLS for name, url in named):
                raise LicenseError(f"{module} is under {sorted(named)!r}: it needs a decision")
            license_id = "Apache-2.0"
        if license_id and supplier:
            return license_id, supplier
        parent = root.find("parent")
        if parent is None:
            break
        current = ":".join((parent.findtext(part) or "").strip() for part in ("groupId", "artifactId", "version"))
    raise LicenseError(f"{module} names no license or no supplier in its POM or its parents: it needs a decision")


def library(cache, module):
    """The name of the JAR or AAR that a module brings, or None for a module that only points to others.

    The module's own metadata decides: in Gradle's report and digests, a module without a file and a file that could
    not be downloaded look the same."""
    _, artifact, version = coordinates(module)
    verified, name = cache.verified.get(module, {}), f"{artifact}-{version}.module"
    if name in verified:
        try:
            runtime = [variant for variant in json.loads(cache.read(module, name))["variants"]
                       if (variant["attributes"].get("org.gradle.category"), variant["attributes"].get("org.gradle.usage")) == ("library", "java-runtime")]
            names = {file["name"] for variant in runtime for file in variant.get("files", [])}
        except (ValueError, TypeError, KeyError, AttributeError) as e:
            raise LicenseError(f"{name} of {module} cannot be read: {type(e).__name__}") from None
        needed = bool(names)
    else:
        packaging = (xml_root(cache.read(module, f"{artifact}-{version}.pom"), f"the POM of {module}").findtext("packaging") or "jar").strip()
        names, needed = {f"{artifact}-{version}.{'aar' if packaging == 'aar' else 'jar'}"}, packaging != "pom"
    found = sorted(names & verified.keys())
    if len(found) > 1 or needed and not found:
        raise LicenseError(f"{module} brings one of {sorted(names)}, and the verification metadata names {found or 'none'} of them")
    return found[0] if found else None


def library_texts(library, module, elected):
    """The license texts that a JAR or AAR must bring to the APK. An AAR keeps its classes in JARs inside it."""
    files = {}

    def read(data, prefix):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for member in archive.infolist():
                base = member.filename.rsplit("/", 1)[-1]
                if not prefix and re.fullmatch(r"classes\.jar|libs/[^/]+\.jar", member.filename):
                    if member.file_size > MAX_EXPANDED:
                        raise LicenseError(f"{module}: {member.filename[:200]!r} is too large")
                    read(archive.read(member), member.filename + "/")
                elif LICENSE_FILE.fullmatch(base) and not CODE_FILE.fullmatch(base):
                    with archive.open(member) as text:
                        files[prefix + member.filename] = normalized(text.read(MAX_TEXT + 1), module)

    try:
        read(library, "")
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error, EOFError) as e:
        raise LicenseError(f"{module}: the archive cannot be read: {type(e).__name__}") from None
    return select_texts(elected, files, module)


BRIDGE_LOCK, BRIDGE_TOML = "native/tuf-bridge/Cargo.lock", "native/tuf-bridge/Cargo.toml"
TOOLCHAIN, INVENTORY, NOTICES, TEXTS = "third_party/toolchain.json", "third_party/inventory.json", "third_party/NOTICES.txt", "third_party/texts"


def text_id(text):
    """The name of a license text's file: the start of its digest."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def read(root, path):
    try:
        return (Path(root) / path).read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise LicenseError(f"{path} cannot be read: {type(e).__name__}") from None


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def dump(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def crate_purl(name, version):
    return f"pkg:cargo/{name}@{quote(version, safe='.-_~')}"


def module_purl(module, name):
    """The package URL of a module that brings the JAR or AAR of this name, or None."""
    group, artifact, version = coordinates(module)
    kind = name.rsplit(".", 1)[-1] if name else "pom"
    return f"pkg:maven/{group}/{artifact}@{quote(version, safe='.-_~')}" + ("" if kind == "jar" else f"?type={kind}")


def write(root, *, gradle_trees, gradle_cache, cargo_metadata, cargo_trees, crate_cache):
    """Regenerates the inventory, its texts and the notices. Refuses, and writes nothing, when anything disagrees."""
    root, components, texts = Path(root), [], {}
    modules = shipped_modules(read(root, "app/gradle.lockfile"))
    verified = verified_files(read(root, "gradle/verification-metadata.xml").encode("utf-8"))
    cache = GradleCache(gradle_cache, verified)
    (direct, below), *others = [gradle_tree(report) for report in gradle_trees]
    if any(other != (direct, below) for other in others) or sorted(below) != modules:
        raise LicenseError("Gradle's dependency report and app/gradle.lockfile name different modules")
    names = {module: library(cache, module) for module in modules}
    for module, name in names.items():
        license_id, supplier = pom(cache, module)
        own = library_texts(cache.read(module, name), module, elect(license_id)) if name else []
        texts.update((text_id(text), text) for text in own)
        components.append({
            "purl": module_purl(module, name), "name": module.rpartition(":")[0], "version": module.rpartition(":")[2],
            "supplier": supplier, "sha256": verified[module][name] if name else None, "license": license_id,
            "texts": [text_id(text) for text in own], "depends_on": sorted(module_purl(other, names[other]) for other in below[module]),
            "direct": module in direct,
        })
    locked = locked_crates(read(root, BRIDGE_LOCK))
    direct, crates = linked_crates(cargo_metadata, cargo_trees)
    for (name, version), crate in crates.items():
        path = Path(crate_cache) / f"{name}-{version}.crate"
        data = path.read_bytes() if path.is_file() else b""
        if hashlib.sha256(data).hexdigest() != locked.get((name, version)):
            raise LicenseError(f"no copy of {name} {version} with its digest from Cargo.lock in {crate_cache}")
        own = crate_texts(data, name, version, elect(crate["license"]))
        texts.update((text_id(text), text) for text in own)
        components.append({
            "purl": crate_purl(name, version), "name": name, "version": version, "supplier": "crates.io",
            "authors": crate["authors"], "sha256": locked[name, version], "license": crate["license"],
            "texts": [text_id(text) for text in own], "depends_on": sorted(crate_purl(*other) for other in crate["depends_on"]),
            "direct": (name, version) in direct,
        })
    inventory = {
        "schema": "ats-third-party-v1", "cargo_lock_sha256": digest(read(root, BRIDGE_LOCK)), "cargo_toml_sha256": digest(read(root, BRIDGE_TOML)),
        "components": sorted(components, key=lambda component: component["purl"]),
    }
    for component in toolchain(root):
        texts.update((name, read(root, f"{TEXTS}/{name}.txt")) for name in component["texts"])
    rendered = notices(root, join(root, inventory, texts), texts)
    for path in (root / TEXTS).glob("*"):
        if path.stem not in texts:
            path.unlink()
    for path, text in {INVENTORY: dump(inventory), NOTICES: rendered, **{f"{TEXTS}/{name}.txt": text for name, text in texts.items()}}.items():
        (root / path).write_bytes(text.encode("utf-8"))


def toolchain(root):
    """The components written by hand, each only while the line that pins its version stands as it was read."""
    record = parsed(root, TOOLCHAIN, "ats-third-party-toolchain-v1")
    for component in record["components"]:
        pin = component["pinned_by"]
        lines = [line.strip() for line in read(root, pin["file"]).splitlines()]
        if pin["line"] not in lines:
            raise LicenseError(f"{pin['file']} no longer says {pin['line']!r}: read the licenses of {component['name']} again")
        if component["purl"].startswith("pkg:generic/") and (component["version"] not in pin["line"] or not component["purl"].endswith("@" + component["version"])):
            raise LicenseError(f"{TOOLCHAIN}: {component['name']} names another version than the line that pins it")
    return record["components"]


def parsed(root, path, schema):
    text = read(root, path)
    try:
        record = json.loads(text)
    except ValueError:
        raise LicenseError(f"{path} is not JSON") from None
    if not isinstance(record, dict) or record.get("schema") != schema:
        raise LicenseError(f"{path} does not have the schema {schema}")
    return record


def join(root, inventory, texts):
    """Every shipped component, after checking the inventory against the lockfiles and each component's own claims."""
    generated = {component["purl"]: component for component in inventory["components"]}
    verified = verified_files(read(root, "gradle/verification-metadata.xml").encode("utf-8"))
    listed = [(f"{component['name']}:{component['version']}", component) for purl, component in generated.items() if purl.startswith("pkg:maven/")]
    modules = shipped_modules(read(root, "app/gradle.lockfile"))
    if sorted(module for module, _ in listed) != modules:
        raise LicenseError(f"the inventory and app/gradle.lockfile differ in {sorted({module for module, _ in listed} ^ set(modules))[:5]}")
    for module, component in listed:
        name = {value: name for name, value in verified.get(module, {}).items()}.get(component["sha256"])
        if (name is None) != (component["sha256"] is None) or component["purl"] != module_purl(module, name):
            raise LicenseError(f"the verification metadata has no file of {module} as the inventory names it")
    for path, key in ((BRIDGE_LOCK, "cargo_lock_sha256"), (BRIDGE_TOML, "cargo_toml_sha256")):
        if digest(read(root, path)) != inventory[key]:
            raise LicenseError(f"{path} changed since the inventory was written")
    locked = {crate_purl(*crate): checksum for crate, checksum in locked_crates(read(root, BRIDGE_LOCK)).items()}
    for purl, component in generated.items():
        if not purl.startswith("pkg:maven/") and component["sha256"] != locked.get(purl):
            raise LicenseError(f"{purl} is not in Cargo.lock with this digest")
    joined = dict(generated)
    for component in toolchain(root):
        other = joined.get(component["purl"])
        if other and any(other[key] != component[key] for key in ("sha256", "license", "texts")):
            raise LicenseError(f"{TOOLCHAIN} and {INVENTORY} disagree about {component['purl']}")
        joined[component["purl"]] = {**component, **(other or {})}
        joined[component["purl"]]["direct"] = component["direct"] or bool(other and other["direct"])
        joined[component["purl"]]["depends_on"] = sorted({*component["depends_on"], *(other["depends_on"] if other else [])})
    for purl, component in joined.items():
        if not set(component["depends_on"]) <= joined.keys():
            raise LicenseError(f"{purl} depends on something that is not listed")
        if not set(component["texts"]) <= texts.keys():
            raise LicenseError(f"{purl} names a license text that is not there")
        require_texts(elect(component["license"]), [texts[name] for name in component["texts"]], purl)
    unused = texts.keys() - {name for component in joined.values() for name in component["texts"]}
    if unused:
        raise LicenseError(f"no component uses the license text {sorted(unused)[0]}")
    return [joined[purl] for purl in sorted(joined)]


def check(root):
    """Every shipped component. Raises LicenseError when anything under third_party/ no longer fits the repository."""
    root, texts = Path(root), {}
    for path in sorted((root / TEXTS).glob("*")):
        texts[path.stem] = text = read(root, f"{TEXTS}/{path.name}")
        if path.suffix != ".txt" or text_id(text) != path.stem or normalized(text.encode("utf-8"), path.name) != text:
            raise LicenseError(f"{TEXTS}/{path.name} was changed")
    inventory = parsed(root, INVENTORY, "ats-third-party-v1")
    if dump(inventory) != read(root, INVENTORY):
        raise LicenseError(f"{INVENTORY} was changed by hand")
    components = join(root, inventory, texts)
    if notices(root, components, texts) != read(root, NOTICES):
        raise LicenseError(f"{NOTICES} is not what the inventory and its texts give")
    return components


def indicator_data(root):
    """The bundled indicators as a component, from the record the publisher tools keep."""
    record = json.loads(read(root, "seed/provenance.json"))
    source = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+)/", record["upstream"])
    if record["license"] != "CC-BY-4.0" or not source:
        raise LicenseError("the bundled indicators have a license or a source that the notices do not describe")
    return record, source[0].rstrip("/"), f"pkg:github/{source[1].lower()}/{source[2].lower()}@{record['revision']}"


def notices(root, components, texts):
    """The notices as the app shows them: each license text once, and a heading in every line that starts with "#", so
    a text's own such line gets a space before it. New indicators do not change them."""
    record, source, _ = indicator_data(root)
    numbered = [normalized(read(root, "LICENSE").encode("utf-8"), "LICENSE")]
    entries = []
    for component in components:
        if component["purl"].endswith("?type=pom"):
            continue  # it only points to other modules, so nothing of it is in the app
        elected, numbers = elect(component["license"]), []
        if any(license_id.startswith("Apache-2.0") for license_id in elected):
            numbers.append(1)
        for name in component["texts"]:
            if texts[name] not in numbered:
                numbered.append(texts[name])
            numbers.append(numbered.index(texts[name]) + 1)
        by = ", ".join(component.get("authors") or [component["supplier"]])
        entries.append(f"{component['name']} {component['version']}\nBy {by}\n{' AND '.join(elected)}: text {', '.join(map(str, numbers))}\n")
    return "\n".join([
        "# Third-party licenses\n",
        "Android Threat Scanner is under the Apache License 2.0, text 1 below. It contains the data and the software listed here.\n",
        "## Indicator data\n",
        f"{record['attribution']}\n{source}\nCreative Commons Attribution 4.0 International: https://creativecommons.org/licenses/by/4.0/\n"
        f"Changes: {record['transformation']}\nIts authors do not endorse this app.\n",
        "## Software\n",
        "Each entry names the license under which this app uses the software, and the texts that belong to it.\n",
        *entries,
        *(f"## Text {number}\n\n" + re.sub("(?m)^#", " #", text) for number, text in enumerate(numbered, 1)),
    ])


PROJECT = "Android Threat Scanner"


def sbom(root, version, commit, time):
    """A CycloneDX 1.6 bill of materials for one commit's release APKs, always the same for the same arguments."""
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", version) or not re.fullmatch(r"[0-9a-f]{40}", commit) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", time):
        raise LicenseError("the bill of materials needs a version, a full commit and a UTC time")
    listed, dependencies = [], {}
    components = check(root)
    for component in components:
        group, _, name = component["name"].rpartition(":")
        listed.append({
            "type": "library", "bom-ref": component["purl"], "supplier": {"name": component["supplier"]},
            **({"authors": [{"name": author} for author in component["authors"]]} if component.get("authors") else {}),
            **({"group": group} if group else {}), "name": name, "version": component["version"],
            **({"hashes": [{"alg": "SHA-256", "content": component["sha256"]}]} if component["sha256"] else {}),
            "licenses": [{"expression": spdx(component["license"]), "acknowledgement": "declared"}], "purl": component["purl"],
            "properties": [{"name": "ats:elected-license", "value": " AND ".join(elect(component["license"]))}],
        })
        dependencies[component["purl"]] = component["depends_on"]
    record, source, purl = indicator_data(root)
    listed.append({
        "type": "data", "bom-ref": purl, "supplier": {"name": record["attribution"]}, "name": source.rsplit("/", 1)[-1], "version": record["revision"],
        "description": record["transformation"], "hashes": [{"alg": "SHA-256", "content": record["canonical_sha256"]}],
        "licenses": [{"license": {"id": record["license"], "acknowledgement": "declared"}}], "purl": purl,
    })
    dependencies[purl] = []
    app = f"{PROJECT}@{version}"
    dependencies[app] = sorted([purl, *(component["purl"] for component in components if component["direct"])])
    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "timestamp": time, "lifecycles": [{"phase": "build"}], "authors": [{"name": f"{PROJECT} project"}], "supplier": {"name": f"{PROJECT} project"},
            "tools": {"components": [{"type": "application", "name": "tools/third_party.py", "version": commit}]},
            "component": {
                "type": "application", "bom-ref": app, "name": PROJECT, "version": version, "supplier": {"name": f"{PROJECT} project"},
                "licenses": [{"license": {"id": "Apache-2.0"}}], "properties": [{"name": "ats:commit", "value": commit}],
            },
        },
        "components": listed,
        "dependencies": [{"ref": ref, "dependsOn": dependencies[ref]} for ref in sorted(dependencies)],
    }
    return dump({**bom, "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, dump(bom))}"})


ABIS = ("aarch64-linux-android", "x86_64-linux-android")


def collect(root):
    """What only a machine that has built the app can say: both package managers' own trees, and their caches."""
    bridge = root / "native/tuf-bridge"
    gradle_home = Path(os.environ.get("GRADLE_USER_HOME") or Path.home() / ".gradle")
    cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")

    def run(*command, cwd):
        return subprocess.run(command, cwd=cwd, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout

    metadata = [json.loads(run("cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", abi, cwd=bridge)) for abi in ABIS]
    caches = sorted((cargo_home / "registry/cache").glob("index.crates.io-*"))
    if len(caches) != 1:
        raise LicenseError(f"{cargo_home} does not hold one cache of crates.io")
    gradlew = str(root / ("gradlew.bat" if os.name == "nt" else "gradlew"))
    return {
        "gradle_trees": [run(gradlew, "-q", ":app:dependencies", "--configuration", name, cwd=root) for name in RELEASE_CLASSPATHS],
        "gradle_cache": gradle_home / "caches/modules-2/files-2.1",
        "cargo_metadata": {"packages": [package for one in metadata for package in one["packages"]]},
        "cargo_trees": [run("cargo", "tree", "--locked", "--target", abi, "-e", "normal,no-proc-macro", "--prefix", "depth", cwd=bridge) for abi in ABIS],
        "crate_cache": caches[0],
    }


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true")
    action.add_argument("--write", action="store_true")
    action.add_argument("--sbom", type=Path, metavar="FILE")
    parser.add_argument("--app-version", default="")
    parser.add_argument("--commit", default="", help="the full commit that the APKs were built from")
    parser.add_argument("--time", default="", help="that commit's time, as 2026-12-23T00:00:00Z")
    options = parser.parse_args(arguments)
    try:
        if options.write:
            write(ROOT, **collect(ROOT))
        if options.sbom:
            options.sbom.write_bytes(sbom(ROOT, options.app_version, options.commit, options.time).encode("utf-8"))
        print(f"third-party: {len(check(ROOT))} components match the lockfiles")
    except (LicenseError, subprocess.CalledProcessError, OSError) as e:
        print(f"third-party: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
