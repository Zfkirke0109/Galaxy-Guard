"""Issue 14.2: what the APK ships and under which license, on synthetic lockfiles, archives and POMs.

Nothing here needs a network, Gradle or Cargo. The last class checks the committed inventory, notices and license
texts against the repository's own lockfiles, so that none of them can go stale unseen.
"""
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import third_party  # noqa: E402

MIT = "MIT License\n\nCopyright (c) 2021 {}\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software.\n"
ISC = "Copyright 2015 {}\n\nPermission to use, copy, modify, and/or distribute this software for any\npurpose with or without fee is hereby granted.\n"
BSD = "Copyright (c) 2016 {}\n\nRedistribution and use in source and binary forms, with or without\nmodification, are permitted.\n\nNeither the name of the holder may be used.\n"
UNICODE = "UNICODE LICENSE V3\n\nCOPYRIGHT AND PERMISSION NOTICE\n\nCopyright (c) 1991-2024 {}\n\nPermission is hereby granted, free of charge, to any person obtaining a\ncopy of data files.\n"
APACHE = "                                 Apache License\n                           Version 2.0, January 2004\n"
UNLICENSE = "This is free and unencumbered software released into the public domain.\n"


def crate(name, version, files, *, root=None, links=()):
    """A .crate file as crates.io serves it: a gzipped tar whose members sit under NAME-VERSION/."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for path, text in files.items():
            data = text if isinstance(text, bytes) else text.encode("utf-8")
            info = tarfile.TarInfo(f"{name}-{version}/{path}" if root is None else root + path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for path, target in links:
            info = tarfile.TarInfo(f"{name}-{version}/{path}")
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
    return out.getvalue()


class LicenseExpressionTest(unittest.TestCase):
    def test_a_choice_elects_the_license_the_project_prefers(self):
        # Every expression that a shipped crate declares today, then what the grammar allows beyond them.
        for expression, elected in {
            "Apache-2.0": ["Apache-2.0"],
            "MIT": ["MIT"],
            "Unicode-3.0": ["Unicode-3.0"],
            "MIT OR Apache-2.0": ["Apache-2.0"],
            "Apache-2.0 OR MIT": ["Apache-2.0"],
            "MIT/Apache-2.0": ["Apache-2.0"],
            "Unlicense OR MIT": ["MIT"],
            "Unlicense/MIT": ["MIT"],
            "Zlib OR Apache-2.0 OR MIT": ["Apache-2.0"],
            "Apache-2.0 OR ISC OR MIT": ["Apache-2.0"],
            "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT": ["Apache-2.0"],
            "(MIT OR Apache-2.0) AND Unicode-3.0": ["Apache-2.0", "Unicode-3.0"],
            "ISC AND (Apache-2.0 OR ISC)": ["Apache-2.0", "ISC"],
            "ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) "
            "AND (Apache-2.0 OR ISC OR MIT-0)": ["Apache-2.0", "BSD-3-Clause", "ISC", "MIT"],
            "Apache-2.0 WITH LLVM-exception": ["Apache-2.0 WITH LLVM-exception"],
            "((MIT))": ["MIT"],
        }.items():
            with self.subTest(expression):
                self.assertEqual(elected, third_party.elect(expression))

    def test_and_binds_tighter_than_or(self):
        self.assertEqual(["MIT"], third_party.elect("MIT OR Apache-2.0 AND ISC"))
        self.assertEqual(["Apache-2.0", "ISC"], third_party.elect("(MIT OR Apache-2.0) AND ISC"))

    def test_a_license_outside_the_list_needs_a_decision(self):
        # One acceptable alternative is enough; a part that cannot be avoided is not.
        self.assertEqual(["MIT"], third_party.elect("GPL-3.0-only OR MIT"))
        for expression in ("GPL-3.0-only", "MIT AND GPL-2.0-only", "GPL-2.0-only OR LGPL-3.0-only", "Proprietary",
                           "Apache-2.0 WITH Classpath-exception-2.0", "MIT AND (GPL-2.0-only OR AGPL-3.0-only)"):
            with self.subTest(expression), self.assertRaisesRegex(third_party.LicenseError, "needs a decision"):
                third_party.elect(expression)

    def test_a_malformed_expression_is_refused(self):
        for expression in ("", " ", "MIT OR", "OR MIT", "(MIT", "MIT)", "MIT Apache-2.0", "MIT or Apache-2.0", "MIT AND",
                           "()", "WITH LLVM-exception", "MIT WITH", "MIT, Apache-2.0", "MIT OR\nGPL", "(" * 40 + "MIT" + ")" * 40,
                           " OR ".join(["MIT"] * 400), None):
            with self.subTest(str(expression)[:40]), self.assertRaises(third_party.LicenseError):
                third_party.elect(expression)

    def test_the_older_slash_is_written_as_or(self):
        self.assertEqual("MIT OR Apache-2.0", third_party.spdx("MIT/Apache-2.0"))
        self.assertEqual("(MIT OR Apache-2.0) AND Unicode-3.0", third_party.spdx("(MIT OR Apache-2.0) AND Unicode-3.0"))


class LicenseTextTest(unittest.TestCase):
    def test_a_license_that_needs_its_own_text_brings_that_text(self):
        files = {"LICENSE-MIT": MIT.format("Ada"), "LICENSE-APACHE": APACHE, "src/lib.rs": "fn main() {}"}
        archive = crate("ada", "1.0.0", files)
        self.assertEqual([], third_party.crate_texts(archive, "ada", "1.0.0", ["Apache-2.0"]))
        self.assertEqual([MIT.format("Ada")], third_party.crate_texts(archive, "ada", "1.0.0", ["MIT"]))

    def test_each_kind_is_known_by_its_words_not_by_its_file_name(self):
        for license_id, text in {"MIT": MIT, "ISC": ISC, "BSD-3-Clause": BSD, "Unicode-3.0": UNICODE}.items():
            with self.subTest(license_id):
                archive = crate("x", "1.0.0", {"COPYING": text.format("Bo"), "UNLICENSE": UNLICENSE})
                self.assertEqual([text.format("Bo")], third_party.crate_texts(archive, "x", "1.0.0", [license_id]))

    def test_a_text_written_as_comments_is_known_and_kept_as_it_is(self):
        # As the untrusted crate ships its own.
        for mark in ("//", "#", " *"):
            with self.subTest(mark):
                text = "".join(f"{mark} {line}".rstrip() + "\n" for line in ISC.format("Bo").splitlines())
                self.assertEqual([text.strip("\n") + "\n"], third_party.crate_texts(crate("x", "1.0.0", {"LICENSE.txt": text}), "x", "1.0.0", ["ISC"]))

    def test_a_license_that_begins_like_another_does_not_stand_for_it(self):
        with self.assertRaisesRegex(third_party.LicenseError, "x 1.0.0 .* MIT"):
            third_party.crate_texts(crate("x", "1.0.0", {"LICENSE": UNICODE.format("Unicode")}), "x", "1.0.0", ["MIT"])

    def test_a_missing_text_stops_the_tool(self):
        for files in ({}, {"LICENSE-APACHE": APACHE}, {"LICENSE": UNLICENSE}, {"README.md": MIT.format("Ada")}):
            with self.subTest(files), self.assertRaisesRegex(third_party.LicenseError, r"x 1\.0\.0 .*MIT"):
                third_party.crate_texts(crate("x", "1.0.0", files), "x", "1.0.0", ["MIT"])

    def test_licenses_below_the_top_directory_and_notices_are_kept(self):
        files = {"LICENSE": ISC.format("Top"), "vendor/fiat/LICENSE": MIT.format("Fiat"), "NOTICE": "This product includes Z.\n"}
        archive = crate("aws", "2.0.0", files)
        self.assertEqual([ISC.format("Top"), MIT.format("Fiat"), "This product includes Z.\n"],
                         sorted(third_party.crate_texts(archive, "aws", "2.0.0", ["Apache-2.0", "ISC", "MIT"]), key=lambda t: "Z" in t))
        # A NOTICE file goes with the Apache license too (its section 4d).
        self.assertEqual(["This product includes Z.\n"], third_party.crate_texts(archive, "aws", "2.0.0", ["Apache-2.0"]))

    def test_texts_are_normalized_and_kept_once(self):
        messy = MIT.format("Ada").replace("\n", "  \r\n") + "\r\n\r\n"
        archive = crate("x", "1.0.0", {"LICENSE": messy, "copy/LICENSE": MIT.format("Ada")})
        self.assertEqual([MIT.format("Ada")], third_party.crate_texts(archive, "x", "1.0.0", ["MIT"]))

    def test_an_archive_is_read_within_bounds(self):
        text = MIT.format("Ada")
        for archive in (
            crate("x", "1.0.0", {"LICENSE": text}, root="../x-1.0.0/"),
            crate("x", "1.0.0", {"LICENSE": text}, root="/x-1.0.0/"),
            crate("y", "1.0.0", {"LICENSE": text}),
            crate("x", "1.0.0", {}, links=[("LICENSE", "/etc/hostname")]),
            crate("x", "1.0.0", {"LICENSE": text + "a" * (third_party.MAX_TEXT + 1)}),
            crate("x", "1.0.0", {"LICENSE": text.encode() + b"\xff\xfe"}),
            crate("x", "1.0.0", {"LICENSE": text + "\x00"}),
            crate("x", "1.0.0", {"LICENSE": text + "\u202e"}),
            gzip.compress(b"not a tar"),
            b"not a gzip",
        ):
            with self.subTest(len(archive)), self.assertRaises(third_party.LicenseError):
                third_party.crate_texts(archive, "x", "1.0.0", ["MIT"])


CARGO_LOCK = """# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "ada"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{ada}"
dependencies = [
 "bo 2.0.0",
]

[[package]]
name = "bo"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{bo}"

[[package]]
name = "tuf-bridge"
version = "0.1.0"
dependencies = [
 "ada",
]
"""


def package(name, version, license_id="MIT OR Apache-2.0", authors=()):
    """What `cargo metadata` says about a crate, as far as this tool reads it."""
    source = None if name == "tuf-bridge" else "registry+https://github.com/rust-lang/crates.io-index"
    return {"name": name, "version": version, "license": license_id, "authors": list(authors), "source": source,
            "repository": f"https://example.org/{name}"}


# What `cargo tree --target ... -e normal,no-proc-macro --prefix depth` prints for each packaged ABI: a crate's own
# dependencies follow its first mention, and a later one ends in (*).
TREE_ARM64 = """0tuf-bridge v0.1.0 (/home/someone/native/tuf-bridge)
1ada v1.0.0
2bo v2.0.0
2bo v1.0.0
1bo v2.0.0
1cy v3.0.0+build.7
2ada v1.0.0 (*)
"""
TREE_X86 = """0tuf-bridge v0.1.0 (/home/someone/native/tuf-bridge)
1ada v1.0.0
2bo v2.0.0
2x86-only v0.3.1
"""


class CrateTest(unittest.TestCase):
    # Cargo's metadata also describes crates that this build does not link: here ring, a choice of bo's that is off.
    METADATA = {"packages": [
        package("tuf-bridge", "0.1.0", "Apache-2.0"),
        package("ada", "1.0.0", authors=["Ada <ada@example.org>", "The Ada Developers", "bare@example.org"]),
        package("bo", "2.0.0", "ISC"),
        package("bo", "1.0.0", "MIT"),
        package("cy", "3.0.0+build.7"),
        package("x86-only", "0.3.1"),
        package("ring", "0.17.0"),
    ]}

    def test_what_cargo_links_for_either_abi_ships(self):
        direct, crates = third_party.linked_crates(self.METADATA, [TREE_ARM64, TREE_X86])
        self.assertEqual([("ada", "1.0.0"), ("bo", "2.0.0"), ("cy", "3.0.0+build.7")], direct)
        self.assertEqual([("ada", "1.0.0"), ("bo", "1.0.0"), ("bo", "2.0.0"), ("cy", "3.0.0+build.7"), ("x86-only", "0.3.1")], sorted(crates))
        self.assertEqual([("bo", "1.0.0"), ("bo", "2.0.0"), ("x86-only", "0.3.1")], crates["ada", "1.0.0"]["depends_on"])
        self.assertEqual([("ada", "1.0.0")], crates["cy", "3.0.0+build.7"]["depends_on"])
        self.assertEqual([], crates["bo", "2.0.0"]["depends_on"])
        self.assertEqual("ISC", crates["bo", "2.0.0"]["license"])

    def test_authors_are_kept_without_their_addresses(self):
        _, crates = third_party.linked_crates(self.METADATA, [TREE_ARM64])
        self.assertEqual(["Ada", "The Ada Developers"], crates["ada", "1.0.0"]["authors"])
        self.assertNotIn("example.org", json.dumps([c["authors"] for c in crates.values()]))

    def test_a_crate_without_a_license_or_from_elsewhere_needs_a_decision(self):
        for change in ({"license": None}, {"source": "git+https://example.org/ada"}, {"source": None}, {"name": "other"}):
            with self.subTest(change):
                metadata = json.loads(json.dumps(self.METADATA))
                metadata["packages"][1].update(change)
                with self.assertRaisesRegex(third_party.LicenseError, "ada 1.0.0"):
                    third_party.linked_crates(metadata, [TREE_ARM64])

    def test_a_tree_this_tool_does_not_understand_is_refused(self):
        for tree in ("", TREE_ARM64.replace("0tuf-bridge", "0other"), TREE_ARM64.replace("2bo v1.0.0", "4bo v1.0.0"),
                     TREE_ARM64.replace("1ada v1.0.0", "1ada"), TREE_ARM64.replace("1bo v2.0.0", "1bo v2.0.0 (proc-macro)"),
                     TREE_ARM64.replace("1cy", "0cy"), TREE_ARM64 + "[build-dependencies]\n",
                     "0tuf-bridge v0.1.0 (/x)\n1ada v1.0.0 (*)\n"):
            with self.subTest(tree[-60:]), self.assertRaises(third_party.LicenseError):
                third_party.linked_crates(self.METADATA, [tree])

    def test_the_lockfile_gives_each_crate_its_digest(self):
        lock = CARGO_LOCK.format(ada="a" * 64, bo="b" * 64)
        self.assertEqual({("ada", "1.0.0"): "a" * 64, ("bo", "2.0.0"): "b" * 64}, third_party.locked_crates(lock))
        for broken in (lock.replace("a" * 64, "a" * 63), lock.replace("a" * 64, "A" * 64), lock.replace("version = 4", "version = 9"),
                       lock.replace('checksum = "' + "b" * 64 + '"\n', ""), lock.replace("registry+https://github.com/rust-lang/crates.io-index", "git+https://example.org"), ""):
            with self.subTest(broken[:60]), self.assertRaises(third_party.LicenseError):
                third_party.locked_crates(broken)


GRADLE_LOCK = """# This is a Gradle generated file for dependency locking.
# Manual edits can break the build and are not advised.
# This file is expected to be part of source control.
androidx.a:a-ktx:1.0=baseDebugRuntimeClasspath,baseReleaseRuntimeClasspath,inventoryReleaseRuntimeClasspath
androidx.a:a:1.0=baseReleaseRuntimeClasspath,inventoryReleaseRuntimeClasspath
junit:junit:4.13.2=baseDebugUnitTestRuntimeClasspath
org.bom:bom:9=baseReleaseRuntimeClasspath,inventoryReleaseRuntimeClasspath
empty=androidApis,baseReleaseAnnotationProcessorClasspath
"""

# What `gradlew :app:dependencies --configuration ...` prints: (*) marks a module shown before, (c) a constraint only.
GRADLE_TREE = """
------------------------------------------------------------
Project ':app'
------------------------------------------------------------

baseReleaseRuntimeClasspath - Runtime classpath of '/baseRelease'.
+--- androidx.a:a-ktx:1.0
|    +--- androidx.a:a:0.9 -> 1.0
|    |    +--- org.bom:bom:9
|    |    |    \\--- androidx.a:a:1.0 (c)
|    |    \\--- org.gone:gone:{strictly 3} -> 3 (c)
|    \\--- org.old:a -> androidx.a:a:1.0 (*)
+--- project :engine
|    \\--- org.bom:bom:9 (*)
\\--- androidx.a:a-ktx:{strictly 1.0} -> 1.0 (c)

(c) - A dependency constraint, not a dependency. The dependency affected by the constraint occurs elsewhere in the tree.
(*) - Indicates repeated occurrences of a transitive dependency subtree.

A web-based, searchable dependency report is available by adding the --scan option.
"""

APACHE_POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
  <groupId>androidx.a</groupId><artifactId>a</artifactId><version>1.0</version>
  <licenses><license><name>{name}</name><url>{url}</url></license></licenses>
  <developers><developer><name>The Example Project</name></developer></developers>
</project>
"""


def gradle_module(*files, usage="java-runtime", category="library", **more):
    """Gradle's own metadata of a module with one variant, which brings these files."""
    variant = {"name": "one", "attributes": {"org.gradle.category": category, "org.gradle.usage": usage}, "files": [{"name": name, "url": f"served-as-{name}"} for name in files], **more}
    return json.dumps({"formatVersion": "1.1", "variants": [variant, {"name": "sources", "attributes": {"org.gradle.category": "documentation", "org.gradle.usage": usage}, "files": [{"name": "a-1.0-sources.jar"}]}]})


CHILD_POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>org.parent</groupId><artifactId>all</artifactId><version>7</version></parent>
  <artifactId>a</artifactId><version>1.0</version>
</project>
"""


def jar(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for path, text in files.items():
            z.writestr(zipfile.ZipInfo(path), text)  # With one fixed time: the tests compare digests of files that they build twice.
    return out.getvalue()


class GradleTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        self.verified = {}

    def cached(self, module, name, data):
        """A file in Gradle's cache, with its digest in the verification metadata."""
        group, artifact, version = module.split(":")
        data = data.encode("utf-8") if isinstance(data, str) else data
        path = self.root / group / artifact / version / hashlib.sha1(data).hexdigest() / name
        path.parent.mkdir(parents=True)
        path.write_bytes(data)
        self.verified.setdefault(module, {})[name] = hashlib.sha256(data).hexdigest()
        return path

    def test_the_shipped_modules_are_those_of_the_release_channels(self):
        self.assertEqual(["androidx.a:a-ktx:1.0", "androidx.a:a:1.0", "org.bom:bom:9"], third_party.shipped_modules(GRADLE_LOCK))
        for broken in ("", GRADLE_LOCK.replace("inventoryRelease", "other"), GRADLE_LOCK + "not a lock line\n", GRADLE_LOCK + "a:b=baseReleaseRuntimeClasspath\n",
                       GRADLE_LOCK + "org.only:one:2.0=inventoryReleaseRuntimeClasspath\n"):
            with self.subTest(broken[-40:]), self.assertRaises(third_party.LicenseError):
                third_party.shipped_modules(broken)

    def test_gradles_report_says_which_module_needs_which(self):
        direct, below = third_party.gradle_tree(GRADLE_TREE)
        self.assertEqual(["androidx.a:a-ktx:1.0", "org.bom:bom:9"], direct)
        self.assertEqual({"androidx.a:a-ktx:1.0": ["androidx.a:a:1.0"], "androidx.a:a:1.0": ["org.bom:bom:9"], "org.bom:bom:9": []}, below)
        for broken in ("", "No dependencies\n", GRADLE_TREE.replace("a-ktx:1.0\n", "a-ktx:1.0 FAILED\n", 1), GRADLE_TREE.replace("+--- project :engine", "+--- engine"),
                       GRADLE_TREE.replace("|    +---", "|  +---"), GRADLE_TREE.replace("|    |    +---", "|    |    |    |    +---"), GRADLE_TREE.replace("androidx.a:a:0.9 -> 1.0", "androidx.a:a:0.9 (n)"),
                       GRADLE_TREE.replace("0.9 -> 1.0", "0.9 -> 1.0 (*)"), "+--- androidx.a:a:1.0 (*)\n"):
            with self.subTest(broken[250:330]), self.assertRaises(third_party.LicenseError):
                third_party.gradle_tree(broken)

    def test_the_verification_metadata_gives_each_file_its_digest(self):
        xml = """<?xml version="1.0" encoding="UTF-8"?>
<verification-metadata xmlns="https://schema.gradle.org/dependency-verification">
   <configuration><verify-metadata>true</verify-metadata><verify-signatures>false</verify-signatures></configuration>
   <components><component group="androidx.a" name="a" version="1.0">
     <artifact name="a-1.0.aar"><sha256 value="%s" origin="Generated by Gradle"/></artifact>
     <artifact name="a-1.0.pom"><sha256 value="%s" origin="Generated by Gradle"/></artifact>
   </component></components>
</verification-metadata>""" % ("1" * 64, "2" * 64)
        self.assertEqual({"androidx.a:a:1.0": {"a-1.0.aar": "1" * 64, "a-1.0.pom": "2" * 64}}, third_party.verified_files(xml.encode()))
        for broken in (xml.replace("1" * 64, "1" * 63), xml.replace("true", "false"), xml.replace("<components>", ""),
                       xml.replace("<configuration>", "<configuration><trusted-artifacts><trust group=\"androidx.a\"/></trusted-artifacts>"),
                       "<!DOCTYPE x [<!ENTITY a 'b'>]>" + xml.split("?>", 1)[1]):
            with self.subTest(broken[:90]), self.assertRaises(third_party.LicenseError):
                third_party.verified_files(broken.encode())

    def test_a_cached_file_is_read_only_with_its_verified_digest(self):
        path = self.cached("androidx.a:a:1.0", "a-1.0.pom", "good")
        cache = third_party.GradleCache(self.root, self.verified)
        self.assertEqual(b"good", cache.read("androidx.a:a:1.0", "a-1.0.pom"))
        path.write_text("tampered")
        with self.assertRaisesRegex(third_party.LicenseError, "a-1.0.pom"):
            cache.read("androidx.a:a:1.0", "a-1.0.pom")
        with self.assertRaisesRegex(third_party.LicenseError, "a-1.0.aar"):
            cache.read("androidx.a:a:1.0", "a-1.0.aar")

    def test_a_pom_that_gradle_does_not_use_has_no_digest(self):
        # Gradle takes only a marker from the POM of a module that also has Gradle's own metadata, and records no
        # digest for it. The license stands in that POM, so it is read as the repository served it.
        module, files = "androidx.a:a:1.0", self.verified.setdefault("androidx.a:a:1.0", {})
        cache = third_party.GradleCache(self.root, self.verified)

        def unlisted(name, data):
            self.cached(module, name, data)
            del files[name]

        def refused(name="a-1.0.pom"):
            with self.assertRaisesRegex(third_party.LicenseError, name):
                cache.read(module, name)

        unlisted("a-1.0.pom", "as served")
        refused()
        self.cached(module, "a-1.0.module", "{}")
        self.assertEqual(b"as served", cache.read(module, "a-1.0.pom"))
        unlisted("a-1.0.aar", "code")
        refused("a-1.0.aar")
        files["a-1.0.pom"] = "0" * 64
        refused()
        del files["a-1.0.pom"]
        unlisted("a-1.0.pom", "another")
        refused()

    def library(self, metadata, *files):
        """What a module with this metadata brings, when Gradle downloaded and verified these files of it."""
        self.setUp()
        for name, data in {metadata[0]: metadata[1], **{file: file for file in files}}.items():
            self.cached("androidx.a:a:1.0", name, data)
        return third_party.library(third_party.GradleCache(self.root, self.verified), "androidx.a:a:1.0")

    def test_a_modules_own_metadata_names_the_file_it_brings(self):
        pom = lambda packaging: ("a-1.0.pom", f"<project>{packaging and f'<packaging>{packaging}</packaging>'}</project>")
        own = lambda *files, **more: ("a-1.0.module", gradle_module(*files, **more))
        for metadata, files, brings in (
            (pom(""), ["a-1.0.jar"], "a-1.0.jar"),
            (pom("bundle"), ["a-1.0.jar"], "a-1.0.jar"),
            (pom("aar"), ["a-1.0.aar", "a-1.0-sources.jar"], "a-1.0.aar"),
            (pom("pom"), [], None),
            (pom("pom"), ["a-1.0.jar"], "a-1.0.jar"),  # Gradle looks for a JAR there too
            (own("a.aar"), ["a.aar"], "a.aar"),
            (own("a-jre.jar", "a-android.jar"), ["a-android.jar"], "a-android.jar"),
            # Modules that point to others have none, even when something else asked for a file of theirs.
            (own(**{"available-at": {"module": "a-android"}}), ["a-1.0.aar"], None),
            (own("a-metadata.jar", usage="kotlin-metadata"), [], None),
            (own(category="platform"), [], None),
        ):
            with self.subTest(metadata, files=files):
                self.assertEqual(brings, self.library(metadata, *files))

    def test_a_file_that_was_not_downloaded_is_not_taken_for_none(self):
        # Gradle reports success when a repository did not answer. The file is then only missing from the digests.
        for metadata, files, named in ((("a-1.0.pom", "<project/>"), [], "a-1.0.jar"), (("a-1.0.module", gradle_module("a.aar")), ["a-1.0.aar"], "a.aar"),
                                       (("a-1.0.module", gradle_module("a.aar", "b.aar")), ["a.aar", "b.aar"], "b.aar")):
            with self.subTest(metadata), self.assertRaisesRegex(third_party.LicenseError, named):
                self.library(metadata, *files)
        for broken in ("{}", "[]", "x", '{"variants": [3]}', '{"variants": [{"attributes": 3}]}', gradle_module().replace('"files": []', '"files": [{}]')):
            with self.subTest(broken), self.assertRaisesRegex(third_party.LicenseError, "a-1.0.module"):
                self.library(("a-1.0.module", broken))

    def test_a_modules_license_and_supplier_come_from_its_pom_or_its_parents(self):
        for name, url in (("The Apache Software License, Version 2.0", "http://www.apache.org/licenses/LICENSE-2.0.txt"),
                          ("Apache-2.0", "https://www.apache.org/licenses/LICENSE-2.0.txt")):
            with self.subTest(name):
                self.setUp()
                self.cached("androidx.a:a:1.0", "a-1.0.pom", APACHE_POM.format(name=name, url=url))
                self.assertEqual(("Apache-2.0", "The Example Project"), third_party.pom(third_party.GradleCache(self.root, self.verified), "androidx.a:a:1.0"))
        self.setUp()
        self.cached("androidx.a:a:1.0", "a-1.0.pom", CHILD_POM)
        self.cached("org.parent:all:7", "all-7.pom", APACHE_POM.format(name="Apache-2.0", url="https://www.apache.org/licenses/LICENSE-2.0.txt"))
        self.assertEqual(("Apache-2.0", "The Example Project"), third_party.pom(third_party.GradleCache(self.root, self.verified), "androidx.a:a:1.0"))

    def test_an_archive_that_unpacks_to_too_much_is_refused(self):
        library = jar({"classes.jar": jar({"META-INF/NOTICE": "Z\n"})})
        self.assertEqual(["Z\n"], third_party.library_texts(library, "androidx.a:a:1.0", ["Apache-2.0"]))
        with mock.patch.object(third_party, "MAX_EXPANDED", 20):
            with self.assertRaisesRegex(third_party.LicenseError, "too large"):
                third_party.library_texts(library, "androidx.a:a:1.0", ["Apache-2.0"])
            with self.assertRaisesRegex(third_party.LicenseError, "too large"):
                third_party.crate_texts(crate("x", "1.0.0", {"LICENSE": MIT.format("Ada")}), "x", "1.0.0", ["MIT"])

    def test_a_module_with_another_license_or_none_needs_a_decision(self):
        for text in (APACHE_POM.format(name="GPLv3", url="https://www.gnu.org/licenses/gpl-3.0.txt"),
                     APACHE_POM.format(name="The Apache Software License, Version 2.0", url="https://example.org/ours"),
                     APACHE_POM.replace("<license>", "<!--").replace("</license>", "-->"),
                     APACHE_POM.format(name="Apache-2.0", url="https://www.apache.org/licenses/LICENSE-2.0.txt").replace("</licenses>", "<license><name>GPLv3</name></license></licenses>"),
                     "<!DOCTYPE x [<!ENTITY a 'b'>]>" + CHILD_POM, "not xml", CHILD_POM.replace("org.parent", "../../etc")):
            with self.subTest(text[:60]):
                self.setUp()
                self.cached("androidx.a:a:1.0", "a-1.0.pom", text)
                with self.assertRaises(third_party.LicenseError):
                    third_party.pom(third_party.GradleCache(self.root, self.verified), "androidx.a:a:1.0")

    def test_a_poms_parents_end(self):
        self.cached("androidx.a:a:1.0", "a-1.0.pom", CHILD_POM)
        self.cached("org.parent:all:7", "all-7.pom", CHILD_POM)
        with self.assertRaisesRegex(third_party.LicenseError, "androidx.a:a:1.0"):
            third_party.pom(third_party.GradleCache(self.root, self.verified), "androidx.a:a:1.0")

    def test_a_library_brings_its_own_notice(self):
        library = jar({"META-INF/NOTICE.txt": "This product includes Z.\r\n", "META-INF/LICENSE.txt": APACHE, "META-INF/x/LICENSE": MIT.format("Ada")})
        self.assertEqual(["This product includes Z.\n"], third_party.library_texts(library, "androidx.a:a:1.0", ["Apache-2.0"]))
        # An Android library keeps its classes, and their notices, in jars inside it.
        nested = jar({"AndroidManifest.xml": "x", "classes.jar": library, "libs/more.jar": jar({"NOTICE": "Includes Y.\n"})})
        self.assertEqual(["This product includes Z.\n", "Includes Y.\n"], third_party.library_texts(nested, "androidx.a:a:1.0", ["Apache-2.0"]))
        for broken in (b"not a zip", jar({"META-INF/NOTICE.txt": "x" * (third_party.MAX_TEXT + 1)}), jar({"META-INF/NOTICE.txt": "\u202e"}),
                       jar({"classes.jar": b"not a zip"})):
            with self.subTest(len(broken)), self.assertRaises(third_party.LicenseError):
                third_party.library_texts(broken, "androidx.a:a:1.0", ["Apache-2.0"])


VERIFICATION = """<?xml version="1.0" encoding="UTF-8"?>
<verification-metadata xmlns="https://schema.gradle.org/dependency-verification">
   <configuration><verify-metadata>true</verify-metadata><verify-signatures>false</verify-signatures></configuration>
   <components>{}</components>
</verification-metadata>
"""
LLVM_EXCEPTION = "---- LLVM Exceptions to the Apache 2.0 License ----\n\nAs an exception, this.\n"
NOTICE = "# Z\n\nThis product includes Z.\n\n## More\n"
ELSEWHERE = "Copyright (C) 2012 The Bo Project\n\nRedistribution and use in source and binary forms, with or without\nmodification, are permitted.\n"


class RecordsTest(unittest.TestCase):
    """The committed records end to end, for a small repository and small caches of its own."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root, self.cache, self.crates = (Path(directory.name) / name for name in ("repository", "gradle", "crates"))
        self.crates.mkdir()
        self.archives = {
            ("ada", "1.0.0"): crate("ada", "1.0.0", {"LICENSE-MIT": MIT.format("Ada"), "LICENSE-APACHE": APACHE}),
            ("bo", "2.0.0"): crate("bo", "2.0.0", {"LICENSE": ISC.format("Bo")}),
        }
        for (name, version), data in self.archives.items():
            (self.crates / f"{name}-{version}.crate").write_bytes(data)
        apache = APACHE_POM.format(name="Apache-2.0", url="https://www.apache.org/licenses/LICENSE-2.0.txt")
        components = ""
        for module, files in {
            "androidx.a:a-ktx:1.0": {"a-ktx-1.0.pom": apache.encode(), "a-ktx-1.0.jar": jar({"META-INF/NOTICE.txt": NOTICE})},
            "androidx.a:a:1.0": {"a-1.0.pom": apache.encode(), "a.aar": jar({"classes.jar": jar({"A.class": "x"})}), "a-1.0.module": gradle_module("a.aar").encode()},
            # It only points to others. Its AAR is an empty one for old build tools, and nothing here uses it.
            "org.bom:bom:9": {"bom-9.pom": apache.encode(), "bom-9.module": gradle_module(**{"available-at": {"module": "bom-android"}}).encode(), "bom-9.aar": jar({})},
        }.items():
            group, artifact, version = module.split(":")
            components += f'<component group="{group}" name="{artifact}" version="{version}">'
            for name, data in files.items():
                path = self.cache / group / artifact / version / hashlib.sha1(data).hexdigest() / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                if not (name.endswith(".pom") and f"{artifact}-{version}.module" in files):
                    components += f'<artifact name="{name}"><sha256 value="{hashlib.sha256(data).hexdigest()}"/></artifact>'
            components += "</component>"
        exception, elsewhere = third_party.text_id(LLVM_EXCEPTION), third_party.text_id(ELSEWHERE)
        self.repository = {
            "LICENSE": APACHE,
            "app/build.gradle.kts": 'android {\n    ndkVersion = "28.1"\n}\n',
            "app/gradle.lockfile": GRADLE_LOCK,
            "gradle/verification-metadata.xml": VERIFICATION.format(components),
            "native/tuf-bridge/Cargo.toml": "[package]\n",
            "native/tuf-bridge/Cargo.lock": CARGO_LOCK.format(ada=self.digest("ada", "1.0.0"), bo=self.digest("bo", "2.0.0")),
            "seed/provenance.json": json.dumps({"attribution": "Someone for Some Project", "license": "CC-BY-4.0", "revision": "4" * 40, "canonical_sha256": "5" * 64,
                                                "transformation": "Kept one column.", "upstream": "https://github.com/Some/Data/blob/x/samples.csv"}),
            f"third_party/texts/{exception}.txt": LLVM_EXCEPTION,
            f"third_party/texts/{elsewhere}.txt": ELSEWHERE,
            "third_party/toolchain.json": json.dumps({"schema": "ats-third-party-toolchain-v1", "components": [
                {"purl": "pkg:generic/android-ndk@28.1", "name": "Android NDK runtime", "version": "28.1", "supplier": "Google", "sha256": None,
                 "license": "Apache-2.0 WITH LLVM-exception AND BSD-2-Clause", "texts": [exception, elsewhere], "depends_on": ["pkg:cargo/ada@1.0.0"], "direct": True,
                 "pinned_by": {"file": "app/build.gradle.kts", "line": 'ndkVersion = "28.1"'}, "read_from": ["https://example.org/license"]},
                {"purl": "pkg:cargo/ada@1.0.0", "name": "ada", "version": "1.0.0", "supplier": "crates.io", "sha256": self.digest("ada", "1.0.0"),
                 "license": "MIT OR Apache-2.0", "texts": [], "depends_on": [], "direct": False,
                 "pinned_by": {"file": "native/tuf-bridge/Cargo.toml", "line": "[package]"}, "read_from": ["https://example.org/ada"]},
            ]}, indent=2),
        }
        for path, text in self.repository.items():
            self.put(path, text)
        self.collected = {
            "gradle_trees": [GRADLE_TREE, GRADLE_TREE], "gradle_cache": self.cache, "crate_cache": self.crates,
            "cargo_metadata": {"packages": [package("tuf-bridge", "0.1.0"), package("ada", "1.0.0", authors=["Ada <ada@example.org>"]), package("bo", "2.0.0", "ISC")]},
            "cargo_trees": ["0tuf-bridge v0.1.0 (/x)\n1ada v1.0.0\n2bo v2.0.0\n"] * 2,
        }

    def digest(self, name, version):
        return hashlib.sha256(self.archives[name, version]).hexdigest()

    def put(self, path, text):
        (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path).write_text(text, "utf-8")

    def read(self, path):
        return (self.root / path).read_text("utf-8")

    def write(self):
        third_party.write(self.root, **self.collected)

    def test_what_is_written_passes_the_check_and_is_always_the_same(self):
        self.write()
        third_party.check(self.root)
        first = {path: path.read_bytes() for path in (self.root / "third_party").rglob("*") if path.is_file()}
        self.write()
        self.assertEqual(first, {path: path.read_bytes() for path in (self.root / "third_party").rglob("*") if path.is_file()})

    def test_the_inventory_names_each_component_with_its_digest_and_license(self):
        self.write()
        inventory = json.loads(self.read("third_party/inventory.json"))
        self.assertEqual("ats-third-party-v1", inventory["schema"])
        by_purl = {component["purl"]: component for component in inventory["components"]}
        self.assertEqual(["pkg:cargo/ada@1.0.0", "pkg:cargo/bo@2.0.0", "pkg:maven/androidx.a/a-ktx@1.0", "pkg:maven/androidx.a/a@1.0?type=aar", "pkg:maven/org.bom/bom@9?type=pom"], sorted(by_purl))
        ada = by_purl["pkg:cargo/ada@1.0.0"]
        self.assertEqual((self.digest("ada", "1.0.0"), "MIT OR Apache-2.0", [], ["pkg:cargo/bo@2.0.0"], True), tuple(ada[k] for k in ("sha256", "license", "texts", "depends_on", "direct")))
        self.assertEqual([third_party.text_id(ISC.format("Bo"))], by_purl["pkg:cargo/bo@2.0.0"]["texts"])
        library = by_purl["pkg:maven/androidx.a/a@1.0?type=aar"]
        self.assertEqual(("androidx.a:a", "1.0", "The Example Project", "Apache-2.0", ["pkg:maven/org.bom/bom@9?type=pom"], False), tuple(library[k] for k in ("name", "version", "supplier", "license", "depends_on", "direct")))
        self.assertIsNone(by_purl["pkg:maven/org.bom/bom@9?type=pom"]["sha256"])
        self.assertNotIn("example.org", self.read("third_party/inventory.json"))

    def test_a_text_no_longer_used_goes_away(self):
        self.write()
        self.archives["bo", "2.0.0"] = crate("bo", "2.0.0", {"LICENSE": ISC.format("Bo and Cy")})
        (self.crates / "bo-2.0.0.crate").write_bytes(self.archives["bo", "2.0.0"])
        self.put("native/tuf-bridge/Cargo.lock", CARGO_LOCK.format(ada=self.digest("ada", "1.0.0"), bo=self.digest("bo", "2.0.0")))
        self.write()
        third_party.check(self.root)
        texts = {path.read_text("utf-8") for path in (self.root / "third_party/texts").iterdir()}
        self.assertEqual({LLVM_EXCEPTION, ELSEWHERE, ISC.format("Bo and Cy"), NOTICE}, texts)

    def test_whatever_no_longer_matches_fails_the_check(self):
        def edit(path, old, new):
            text = self.read(path)
            self.assertIn(old, text)
            self.put(path, text.replace(old, new, 1))

        inventory, toolchain, notices = "third_party/inventory.json", "third_party/toolchain.json", "third_party/NOTICES.txt"
        isc = f"third_party/texts/{third_party.text_id(ISC.format('Bo'))}.txt"
        for what, change in {
            "a new module": lambda: edit("app/gradle.lockfile", "empty=", "org.new:new:1=baseReleaseRuntimeClasspath,inventoryReleaseRuntimeClasspath\nempty="),
            "a module gone": lambda: edit("app/gradle.lockfile", "org.bom:bom:9=baseReleaseRuntimeClasspath,inventoryReleaseRuntimeClasspath", "org.bom:bom:9=baseDebugRuntimeClasspath"),
            "a new version": lambda: edit("app/gradle.lockfile", "androidx.a:a:1.0", "androidx.a:a:1.1"),
            "another file for a module": lambda: edit("gradle/verification-metadata.xml", hashlib.sha256(jar({"META-INF/NOTICE.txt": NOTICE})).hexdigest(), "6" * 64),
            "Cargo.lock": lambda: edit("native/tuf-bridge/Cargo.lock", "# This", "# this"),
            "Cargo.toml": lambda: edit("native/tuf-bridge/Cargo.toml", "[package]", "[package]\n# features"),
            "a digest in the inventory": lambda: edit(inventory, self.digest("bo", "2.0.0"), "7" * 64),
            "a license in the inventory": lambda: edit(inventory, '"license": "ISC"', '"license": "GPL-3.0-only"'),
            "a license without its text": lambda: edit(inventory, third_party.text_id(ISC.format("Bo")), third_party.text_id(LLVM_EXCEPTION)),
            "a dependency that is not there": lambda: edit(inventory, '"pkg:cargo/bo@2.0.0"\n', '"pkg:cargo/bo@2.0.1"\n'),
            "the inventory's format": lambda: edit(inventory, "{", "{ "),
            "a changed text": lambda: edit(isc, "Bo", "Cy"),
            "a changed text, with its notice": lambda: (edit(isc, "2015 Bo", "2015 Cy"), edit(notices, "2015 Bo", "2015 Cy")),
            "a digest for a module without a file": lambda: edit(inventory, '"sha256": null', f'"sha256": "{"7" * 64}"'),
            "an AAR as if it were a JAR": lambda: self.put(inventory, self.read(inventory).replace("a@1.0?type=aar", "a@1.0")),
            "indicators under another license": lambda: edit("seed/provenance.json", "CC-BY-4.0", "CC-BY-NC-4.0"),
            "indicators from elsewhere": lambda: edit("seed/provenance.json", "https://github.com", "https://example.org"),
            "a missing text": lambda: (self.root / isc).unlink(),
            "a text nothing uses": lambda: self.put(f"third_party/texts/{third_party.text_id('x' + chr(10))}.txt", "x\n"),
            "a changed notice": lambda: edit(notices, "Bo", "Cy"),
            "the project's license": lambda: edit("LICENSE", "2004", "2005"),
            "the NDK": lambda: edit("app/build.gradle.kts", "28.1", "28.2"),
            "the NDK in a comment": lambda: edit("app/build.gradle.kts", "ndkVersion", "// ndkVersion"),
            "a toolchain version that its line does not name": lambda: edit(toolchain, '"version": "28.1"', '"version": "28.3"'),
            "a toolchain license without its text": lambda: edit(toolchain, " AND BSD-2-Clause", " AND BSD-2-Clause AND MIT"),
            "two records of one component": lambda: edit(toolchain, self.digest("ada", "1.0.0"), "8" * 64),
        }.items():
            with self.subTest(what):
                for path, text in self.repository.items():
                    self.put(path, text)
                self.write()
                third_party.check(self.root)
                change()
                with self.assertRaises(third_party.LicenseError):
                    third_party.check(self.root)
                for path in (self.root / "third_party").rglob("*.*"):
                    path.unlink()

    def test_a_hand_written_record_that_does_not_hold_is_refused(self):
        toolchain = self.repository["third_party/toolchain.json"]
        for what, path, text in (
            ("another NDK", "app/build.gradle.kts", 'ndkVersion = "28.2"'),
            ("an NDK in a comment", "app/build.gradle.kts", '// ndkVersion = "28.1"'),
            ("a version its line does not name", "third_party/toolchain.json", toolchain.replace('"version": "28.1"', '"version": "28.3"').replace("ndk@28.1", "ndk@28.3")),
            ("a version its identifier does not name", "third_party/toolchain.json", toolchain.replace("ndk@28.1", "ndk@28.3")),
            ("a license without its text", "third_party/toolchain.json", toolchain.replace(" AND BSD-2-Clause", " AND BSD-2-Clause AND MIT")),
            ("a license nobody accepted", "third_party/toolchain.json", toolchain.replace(" AND BSD-2-Clause", " AND BSD-2-Clause AND GPL-3.0-only")),
            ("another digest than Cargo.lock's", "third_party/toolchain.json", toolchain.replace(self.digest("ada", "1.0.0"), "8" * 64)),
            ("a dependency that is not there", "third_party/toolchain.json", toolchain.replace('"pkg:cargo/ada@1.0.0"\n', '"pkg:cargo/ada@1.0.1"\n')),
            ("no schema", "third_party/toolchain.json", toolchain.replace("ats-third-party-toolchain-v1", "other")),
            ("no JSON", "third_party/toolchain.json", toolchain[:-3]),
        ):
            with self.subTest(what):
                self.assertNotEqual(self.repository[path], text)
                self.put(path, text)
                with self.assertRaises(third_party.LicenseError):
                    self.write()
                self.assertFalse((self.root / "third_party/inventory.json").exists())
                self.put(path, self.repository[path])

    def test_a_cache_or_report_that_disagrees_with_the_lockfiles_is_refused(self):
        (self.crates / "bo-2.0.0.crate").write_bytes(crate("bo", "2.0.0", {"LICENSE": ISC.format("Someone Else")}))
        with self.assertRaisesRegex(third_party.LicenseError, "bo 2.0.0"):
            self.write()
        (self.crates / "bo-2.0.0.crate").write_bytes(self.archives["bo", "2.0.0"])
        metadata = self.repository["gradle/verification-metadata.xml"]
        for name in ("a.aar", "a-ktx-1.0.jar"):
            with self.subTest(name):
                self.put("gradle/verification-metadata.xml", re.sub(f'<artifact name="{name}">.*?</artifact>', "", metadata))
                with self.assertRaisesRegex(third_party.LicenseError, name):
                    self.write()
        self.put("gradle/verification-metadata.xml", metadata)
        other = GRADLE_TREE.replace("org.bom:bom:9", "org.bom:bom:8")
        for key, value in (("gradle_trees", [GRADLE_TREE, other]), ("gradle_trees", [other, other]), ("cargo_trees", ["0tuf-bridge v0.1.0 (/x)\n1ada v1.0.0\n2bo v2.0.1\n"])):
            with self.subTest(key), self.assertRaises(third_party.LicenseError):
                third_party.write(self.root, **{**self.collected, key: value})
        self.assertFalse((self.root / "third_party/inventory.json").exists(), "a refused run writes nothing")

    def test_the_notices_name_everything_shipped_and_each_text_once(self):
        self.write()
        notices = self.read("third_party/NOTICES.txt")
        for line in ("Someone for Some Project", "https://github.com/Some/Data", "https://creativecommons.org/licenses/by/4.0/", "Kept one column.",
                     "androidx.a:a 1.0", "androidx.a:a-ktx 1.0", "ada 1.0.0", "bo 2.0.0", "Android NDK runtime 28.1", "The Example Project"):
            with self.subTest(line):
                self.assertIn(line, notices)
        for text in (APACHE, LLVM_EXCEPTION, ELSEWHERE, ISC.format("Bo"), " # Z\n\nThis product includes Z.\n\n ## More\n"):
            with self.subTest(text[:30]):
                self.assertEqual(1, notices.count(text))
        # Each entry points to its texts by number.
        for entry in ("ada 1.0.0\nBy Ada\nApache-2.0: text 1\n", "bo 2.0.0\nBy crates.io\nISC: text 2\n", "Android NDK runtime 28.1\nBy Google\nApache-2.0 WITH LLVM-exception AND BSD-2-Clause: text 1, 3, 4\n",
                      f"## Text 1\n\n{APACHE}", f"## Text 2\n\n{ISC.format('Bo')}", f"## Text 3\n\n{LLVM_EXCEPTION}", f"## Text 4\n\n{ELSEWHERE}"):
            with self.subTest(entry[:40]):
                self.assertIn("\n" + entry, notices)
        # A module without a file of its own brings nothing into the APK, and a license not elected none of its text.
        self.assertNotIn("org.bom:bom", notices)
        self.assertNotIn(MIT.format("Ada"), notices)
        self.assertNotIn("4" * 40, notices, "new data must not change the notices")
        self.assertEqual([], [c for c in notices if c != "\n" and not c.isprintable()])
        # The app shows a line that starts with "#" as a heading. A text's own such line has a space before it here.
        self.assertEqual(["# Third-party licenses", "## Indicator data", "## Software", *(f"## Text {number}" for number in range(1, 6))],
                         [line for line in notices.splitlines() if line.startswith("#")])

    def test_the_bill_of_materials_holds_what_the_ntia_asks_for(self):
        self.write()
        sbom = third_party.sbom(self.root, "0.1.0", "c" * 40, "2026-12-23T00:00:00Z")
        self.assertEqual(sbom, third_party.sbom(self.root, "0.1.0", "c" * 40, "2026-12-23T00:00:00Z"))
        bom = json.loads(sbom)
        self.assertEqual(("CycloneDX", "1.6", 1), (bom["bomFormat"], bom["specVersion"], bom["version"]))
        self.assertRegex(bom["serialNumber"], r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertNotEqual(bom["serialNumber"], json.loads(third_party.sbom(self.root, "0.1.0", "d" * 40, "2026-12-23T00:00:00Z"))["serialNumber"])
        # The author and the time, then for each component its supplier, name, version and unique identifier.
        self.assertTrue(bom["metadata"]["authors"][0]["name"])
        self.assertEqual("2026-12-23T00:00:00Z", bom["metadata"]["timestamp"])
        app = bom["metadata"]["component"]
        self.assertEqual(("application", "Android Threat Scanner", "0.1.0"), (app["type"], app["name"], app["version"]))
        self.assertIn({"name": "ats:commit", "value": "c" * 40}, app["properties"])
        components = {component["purl"]: component for component in bom["components"]}
        self.assertEqual(7, len(components))
        for purl, component in components.items():
            with self.subTest(purl):
                self.assertTrue(component["supplier"]["name"] and component["name"] and component["version"])
                self.assertEqual(purl, component["bom-ref"])
        bo, data = components["pkg:cargo/bo@2.0.0"], components["pkg:github/some/data@" + "4" * 40]
        self.assertEqual([{"alg": "SHA-256", "content": self.digest("bo", "2.0.0")}], bo["hashes"])
        self.assertEqual([{"expression": "MIT OR Apache-2.0", "acknowledgement": "declared"}], components["pkg:cargo/ada@1.0.0"]["licenses"])
        self.assertIn({"name": "ats:elected-license", "value": "Apache-2.0"}, components["pkg:cargo/ada@1.0.0"]["properties"])
        self.assertEqual(("data", [{"alg": "SHA-256", "content": "5" * 64}]), (data["type"], data["hashes"]))
        # Who depends on whom, with an entry for every component. Two records of one component join.
        graph = {entry["ref"]: entry["dependsOn"] for entry in bom["dependencies"]}
        self.assertEqual({app["bom-ref"], *components}, set(graph))
        self.assertEqual(sorted(["pkg:cargo/ada@1.0.0", "pkg:generic/android-ndk@28.1", "pkg:github/some/data@" + "4" * 40, "pkg:maven/androidx.a/a-ktx@1.0", "pkg:maven/org.bom/bom@9?type=pom"]), graph[app["bom-ref"]])
        self.assertEqual(["pkg:cargo/bo@2.0.0"], graph["pkg:cargo/ada@1.0.0"])
        self.assertEqual(["pkg:cargo/ada@1.0.0"], graph["pkg:generic/android-ndk@28.1"])

    def test_the_bill_of_materials_refuses_a_name_it_cannot_stand_for(self):
        self.write()
        for version, commit, time in (("0.1.0", "c" * 39, "2026-12-23T00:00:00Z"), ("0.1.0", "HEAD", "2026-12-23T00:00:00Z"), ("0.1.0", "c" * 40, "yesterday"), ("", "c" * 40, "2026-12-23T00:00:00Z")):
            with self.subTest((version, commit, time)), self.assertRaises(third_party.LicenseError):
                third_party.sbom(self.root, version, commit, time)


class CommittedRecordsTest(unittest.TestCase):
    def test_the_committed_records_match_the_lockfiles(self):
        direct = {component["name"] for component in third_party.check(ROOT) if component["direct"]}
        # What the build files ask for by name is there, so the records are not about something else.
        app = (ROOT / "app/build.gradle.kts").read_text("utf-8")
        modules = re.findall(r'^    implementation\("([\w.-]+:[\w.-]+):[^"]+"\)$', app, re.M)
        crates = re.findall(r"^([\w-]+) = ", (ROOT / "native/tuf-bridge/Cargo.toml").read_text("utf-8").split("\n[dependencies]\n")[1].split("\n[")[0], re.M)
        self.assertTrue(modules and crates)
        self.assertEqual(set(), {*modules, *crates, "Rust standard library", "Android NDK runtime objects"} - direct)


if __name__ == "__main__":
    unittest.main()
