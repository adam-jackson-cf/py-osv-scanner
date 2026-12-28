"""Layer C: Performance latency gates, XML entity defense, and ReDoS / malformed-input safety."""

from __future__ import annotations

import json
import time

import pytest

from py_osv_scanner.parsers.go import parse_go_mod
from py_osv_scanner.parsers.java import parse_gradle_script, parse_pom_xml
from py_osv_scanner.parsers.javascript import (
    parse_bun_lock,
    parse_package_lock_json,
    parse_pnpm_lock_yaml,
    parse_yarn_lock,
)
from py_osv_scanner.parsers.python import parse_requirements_txt
from py_osv_scanner.parsers.ruby import parse_gemfile_lock
from py_osv_scanner.parsers.rust import parse_cargo_lock


def test_perf_10k_package_lock_json_under_250ms() -> None:
    packages = {"": {"name": "bench", "version": "1.0.0"}}
    for i in range(10_000):
        packages[f"node_modules/pkg-{i}"] = {"version": f"1.{i % 100}.{i % 10}"}
    content = json.dumps({"name": "bench", "lockfileVersion": 3, "packages": packages})

    start = time.perf_counter()
    extracted = parse_package_lock_json(content, "package-lock.json")
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert len(extracted) == 10_000
    assert elapsed_ms < 250.0, f"10k package-lock.json took {elapsed_ms:.1f}ms (budget <250ms)"


def test_perf_5k_yarn_lock_under_250ms() -> None:
    blocks = ["# yarn lockfile v1\n"]
    for i in range(5_000):
        blocks.append(
            f'"@scope/pkg-{i}@^1.0.0":\n'
            f'  version "1.{i % 50}.{i % 10}"\n'
            f'  resolved "https://registry.yarnpkg.com/@scope/pkg-{i}/-/pkg-{i}-1.0.0.tgz"\n'
        )
    content = "\n".join(blocks)

    start = time.perf_counter()
    extracted = parse_yarn_lock(content, "yarn.lock")
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert len(extracted) == 5_000
    assert elapsed_ms < 250.0, f"5k yarn.lock took {elapsed_ms:.1f}ms (budget <250ms)"


def test_perf_2k_cargo_lock_under_250ms() -> None:
    blocks = ["version = 3\n"]
    for i in range(2_000):
        blocks.append(
            f'[[package]]\nname = "crate-{i}"\nversion = "0.{i % 50}.{i % 10}"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )
    content = "\n".join(blocks)

    start = time.perf_counter()
    extracted = parse_cargo_lock(content, "Cargo.lock")
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert len(extracted) == 2_000
    assert elapsed_ms < 250.0, f"2k Cargo.lock took {elapsed_ms:.1f}ms (budget <250ms)"


def test_pom_xml_rejects_xml_entity_expansion_billion_laughs() -> None:
    billion_laughs = """<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
]>
<project><dependencies><dependency><groupId>&lol3;</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies></project>
"""
    start = time.perf_counter()
    with pytest.raises(ValueError, match="forbidden DOCTYPE/ENTITY"):
        parse_pom_xml(billion_laughs, "pom.xml")
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    assert elapsed_ms < 50.0


def test_pom_xml_cyclic_properties_do_not_hang() -> None:
    cyclic = """<project>
  <properties>
    <a>${b}</a>
    <b>${a}</b>
  </properties>
  <dependencies>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>cyclic</artifactId>
      <version>${a}</version>
    </dependency>
  </dependencies>
</project>
"""
    pkgs = parse_pom_xml(cyclic, "pom.xml")
    assert len(pkgs) == 1
    assert pkgs[0].version == ""


def test_adversarial_100kb_malformed_lines_no_redos() -> None:
    huge_junk = ("a" * 100_000) + " [extra" + ("=" * 500) + "!"

    start = time.perf_counter()
    parse_requirements_txt(huge_junk + "\nrequests==2.31.0\n", "requirements.txt")
    parse_yarn_lock(huge_junk + ':\n  version "1.0.0"\n', "yarn.lock")
    parse_pnpm_lock_yaml("packages:\n  " + huge_junk + ":\n", "pnpm-lock.yaml")
    parse_go_mod("require (\n  " + huge_junk + "\n)\n", "go.mod")
    parse_gradle_script("dependencies {\n  implementation '" + huge_junk + "'\n}\n", "build.gradle")
    parse_gradle_script("/* " + ("/* " * 50) + huge_junk, "build.gradle.kts")
    parse_gemfile_lock("GEM\n  specs:\n    " + huge_junk + "\n", "Gemfile.lock")
    with pytest.raises(json.JSONDecodeError):
        parse_bun_lock("{" + huge_junk, "bun.lock")
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    assert elapsed_ms < 100.0, f"Adversarial 100KB lines took {elapsed_ms:.1f}ms"
