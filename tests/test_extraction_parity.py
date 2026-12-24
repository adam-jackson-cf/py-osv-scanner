"""Layer A: 100% offline differential extraction parity against real osv-scanner 2.7.0."""

from __future__ import annotations

import json
import warnings
from pathlib import Path

import pytest

from py_osv_scanner.parsers import extract_packages
from tests.oracle import oracle_extract_tuples

FIXTURE_CASES: list[tuple[str, dict[str, str], str, str | None]] = [
    (
        "uv_lock",
        {
            "uv.lock": """version = 1
requires-python = ">=3.12"

[[package]]
name = "My_Local.App"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "dynamic-editable-dep"
source = { editable = "../dynamic-dep" }

[[package]]
name = "virtual-workspace-root"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "urllib3"
version = "2.2.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "git-pkg"
version = "1.0.0"
source = { git = "https://github.com/org/repo.git?rev=abcdef#abcdef1234567890abcdef1234567890abcdef12" }
"""
        },
        "lockfile",
        None,
    ),
    (
        "poetry_lock",
        {
            "poetry.lock": """[[package]]
name = "Flask"
version = "3.0.0"
description = "A simple framework"
optional = false
python-versions = ">=3.8"

[[package]]
name = "My_Pkg.Name"
version = "1.2.3"
category = "dev"

[[package]]
name = "local-pkg"
version = "0.1.0"
develop = true

[package.source]
type = "directory"
url = "packages/local-pkg"

[[package]]
name = "git-lib"
version = "0.2.0"

[package.source]
type = "git"
url = "https://github.com/org/git-lib.git"
reference = "main"
resolved_reference = "1234567890abcdef1234567890abcdef12345678"
"""
        },
        "lockfile",
        None,
    ),
    (
        "pdm_lock",
        {
            "pdm.lock": """[[package]]
name = "httpx"
version = "0.27.0"
groups = ["default"]

[[package]]
name = "PyTest_Cov"
version = "5.0.0"
groups = ["dev"]

[[package]]
name = "local-dep"
version = "0.1.0"
path = "./local"
"""
        },
        "lockfile",
        None,
    ),
    (
        "pipfile_lock",
        {
            "Pipfile.lock": json.dumps(
                {
                    "_meta": {"hash": {"sha256": "abc"}, "pipfile-spec": 6, "requires": {}},
                    "default": {
                        "Requests": {"version": "==2.31.0"},
                        "my_pkg.name": {"version": "==1.0.0"},
                        "local": {"path": ".", "editable": True},
                        "unpinned": {"version": "*"},
                        "gitdep": {
                            "git": "https://github.com/foo/bar.git",
                            "ref": "abcdef1234567890abcdef1234567890abcdef12",
                        },
                    },
                    "develop": {"pytest": {"version": "==8.3.0"}},
                }
            )
        },
        "lockfile",
        None,
    ),
    (
        "requirements_txt_with_includes_and_markers",
        {
            "requirements.txt": """# Top comment
requests==2.31.0 --hash=sha256:abc \\
    --hash=sha256:def
Flask[async,dotenv]==3.0.0 ; python_version >= "3.10"
urllib3===1.26.18
numpy>=1.26.0
Django~=4.2
pkg-le<=2.0.0
pkg-gt>1.0.0
pkg-lt<3.0.0
pkg-ne!=1.5.0
pkg-range>=1.0.0,<2.0.0
pkg-star==1.2.*
pkg-bare
My_Pkg.Name==2.0.0 # trailing comment
-e ./local
git+https://github.com/psf/requests.git@main#egg=requests
-r requirements-extra.txt
""",
            "requirements-extra.txt": "click==8.1.7\nitsdangerous==2.2.0\n",
        },
        "lockfile",
        None,
    ),
    (
        "requirements_dev_explicit_spec",
        {
            "requirements-dev.txt": "pytest==8.3.0\nruff==0.6.0\n",
        },
        "lockfile",
        "requirements.txt:{file}",
    ),
    (
        "package_lock_v3",
        {
            "package-lock.json": json.dumps(
                {
                    "name": "app",
                    "version": "1.0.0",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "app", "version": "1.0.0"},
                        "node_modules/lodash": {"version": "4.17.21"},
                        "node_modules/@types/node": {"version": "20.11.0", "dev": True},
                        "node_modules/a/node_modules/lodash": {"version": "4.17.20"},
                        "node_modules/alias-pkg": {"name": "real-pkg", "version": "1.2.3"},
                        "node_modules/local-ws": {"resolved": "packages/ws", "link": True},
                        "packages/ws": {"name": "local-ws", "version": "0.1.0"},
                        "node_modules/no-ver": {},
                    },
                }
            )
        },
        "lockfile",
        None,
    ),
    (
        "package_lock_v1",
        {
            "package-lock.json": json.dumps(
                {
                    "name": "app",
                    "version": "1.0.0",
                    "lockfileVersion": 1,
                    "dependencies": {
                        "express": {
                            "version": "4.18.2",
                            "dependencies": {
                                "qs": {"version": "6.11.0"},
                                "debug": {"version": "2.6.9"},
                            },
                        },
                        "alias-lodash": {"version": "npm:lodash@4.17.21"},
                        "scoped-alias": {"version": "npm:@scope/real@2.0.0"},
                        "local-file": {"version": "file:../foo"},
                    },
                }
            )
        },
        "lockfile",
        None,
    ),
    (
        "yarn_v1",
        {
            "yarn.lock": """# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@babel/core@^7.23.0", "@babel/core@^7.24.0":
  version "7.24.0"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.0.tgz#abc"

lodash@^4.17.21:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"

my-alias@npm:real-dep@^1.0.0:
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/real-dep/-/real-dep-1.2.3.tgz"
"""
        },
        "lockfile",
        None,
    ),
    (
        "yarn_berry",
        {
            "yarn.lock": """# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10c0

"@scope/pkg@npm:^1.0.0, @scope/pkg@npm:^1.2.0":
  version: 1.2.3
  resolution: "@scope/pkg@npm:1.2.3"
  checksum: 10c0/abc
  languageName: node
  linkType: hard

"lodash@npm:^4.17.21":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"

"my-ws@workspace:.":
  version: 0.0.0-use.local
  resolution: "my-ws@workspace:."

"patched-pkg@patch:patched-pkg@npm%3A2.0.0#~/.yarn/patches/p.patch":
  version: 2.0.0
  resolution: "patched-pkg@patch:patched-pkg@npm%3A2.0.0#~/.yarn/patches/p.patch"

"alias-foo@npm:bar@^3.0.0":
  version: 3.1.0
  resolution: "bar@npm:3.1.0"
"""
        },
        "lockfile",
        None,
    ),
    (
        "pnpm_v5",
        {
            "pnpm-lock.yaml": """lockfileVersion: 5.4

packages:

  /@babel/core/7.24.0:
    resolution: {integrity: sha512-abc}

  /lodash/4.17.21:
    resolution: {integrity: sha512-def}

  /react-dom/18.2.0_react@18.2.0:
    resolution: {integrity: sha512-ghi}
"""
        },
        "lockfile",
        None,
    ),
    (
        "pnpm_v6",
        {
            "pnpm-lock.yaml": """lockfileVersion: '6.0'

packages:

  /@babel/core@7.24.0:
    resolution: {integrity: sha512-abc}

  /lodash@4.17.21:
    resolution: {integrity: sha512-def}

  /react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-ghi}

  /custom-alias@1.0.0:
    name: real-name
    version: 2.3.4
"""
        },
        "lockfile",
        None,
    ),
    (
        "pnpm_v9",
        {
            "pnpm-lock.yaml": """lockfileVersion: '9.0'

packages:

  '@babel/core@7.24.0':
    resolution: {integrity: sha512-abc}

  lodash@4.17.21:
    resolution: {integrity: sha512-def}

  ts-node@10.9.2:
    resolution: {integrity: sha512-ghi}

snapshots:

  '@babel/core@7.24.0': {}
  lodash@4.17.21: {}
  ts-node@10.9.2(@types/node@20.11.0)(typescript@5.3.3): {}
"""
        },
        "lockfile",
        None,
    ),
    (
        "bun_lock_jsonc",
        {
            "bun.lock": """{
  "lockfileVersion": 1,
  // Single-line comment with url https://example.com/a//b
  /* Block comment */
  "workspaces": {
    "": {
      "name": "demo",
      "dependencies": {
        "lodash": "^4.17.21",
      },
    },
  },
  "packages": {
    "lodash": ["lodash@4.17.21", "", {}, "sha512-abc"],
    "@scope/pkg": ["@scope/pkg@1.2.3", "", {}, "sha512-def"],
    "alias-pkg": ["real-pkg@2.0.0", "", {}, "sha512-ghi"],
    "local-ws": ["local-ws@workspace:packages/ws"],
  },
}
"""
        },
        "lockfile",
        None,
    ),
    (
        "cargo_lock",
        {
            "Cargo.lock": """version = 3

[[package]]
name = "my-local-crate"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.197"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "git-crate"
version = "0.5.0"
source = "git+https://github.com/org/git-crate#abcdef1234567890abcdef1234567890abcdef12"
"""
        },
        "lockfile",
        None,
    ),
    (
        "go_mod_with_replaces",
        {
            "go.mod": """module example.com/myservice

go 1.22.5
toolchain go1.22.6

require (
\tgithub.com/gin-gonic/gin v1.9.1
\tgolang.org/x/net v0.20.0 // indirect
\texample.com/local v0.0.0
\tgithub.com/old/mod v1.0.0
)

require github.com/stretchr/testify v1.9.0

replace (
\texample.com/local => ./local
\tgithub.com/old/mod v1.0.0 => github.com/new/mod v1.2.3
)
"""
        },
        "dir",
        None,
    ),
    (
        "pom_xml_with_properties_and_dep_mgmt",
        {
            "pom.xml": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <properties>
    <spring.version>5.3.30</spring.version>
    <jackson.version>2.15.2</jackson.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>${jackson.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>${spring.version}</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>sibling</artifactId>
      <version>${project.version}</version>
    </dependency>
  </dependencies>
</project>
"""
        },
        "lockfile",
        None,
    ),
    (
        "packages_lock_json_nuget",
        {
            "packages.lock.json": json.dumps(
                {
                    "version": 1,
                    "dependencies": {
                        "net8.0": {
                            "Newtonsoft.Json": {
                                "type": "Direct",
                                "requested": "[13.0.3, )",
                                "resolved": "13.0.3",
                            },
                            "MyLocalProj": {"type": "Project"},
                            "System.Text.Json": {"type": "Transitive", "resolved": "8.0.3"},
                        },
                        "net6.0": {
                            "Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.3"},
                        },
                    },
                }
            )
        },
        "lockfile",
        None,
    ),
    (
        "gemfile_lock",
        {
            "Gemfile.lock": """GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.1.2)
      activesupport (= 7.1.2)
    nokogiri (1.16.0-x86_64-linux)
    nokogiri (1.16.0-arm64-darwin)
    rack (3.0.8)

PLATFORMS
  arm64-darwin-23
  x86_64-linux

DEPENDENCIES
  actionpack
  nokogiri
"""
        },
        "lockfile",
        None,
    ),
    (
        "composer_lock",
        {
            "composer.lock": json.dumps(
                {
                    "packages": [
                        {"name": "symfony/http-foundation", "version": "v6.4.3"},
                        {"name": "monolog/monolog", "version": "3.5.0"},
                        {"name": "vendor/dev-branch", "version": "dev-main"},
                    ],
                    "packages-dev": [
                        {"name": "phpunit/phpunit", "version": "10.5.10"},
                    ],
                }
            )
        },
        "lockfile",
        None,
    ),
]


@pytest.mark.oracle
@pytest.mark.parametrize(
    ("case_name", "files", "mode", "spec_template"),
    FIXTURE_CASES,
    ids=[case[0] for case in FIXTURE_CASES],
)
def test_tier1_extraction_parity_against_osv_scanner(
    tmp_path: Path,
    require_oracle: str,
    case_name: str,
    files: dict[str, str],
    mode: str,
    spec_template: str | None,
) -> None:
    _ = (require_oracle, case_name)
    primary_file: Path | None = None
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        if primary_file is None:
            primary_file = path
    assert primary_file is not None

    spec = spec_template.format(file=str(primary_file)) if spec_template else None
    oracle_target = tmp_path if mode == "dir" else primary_file
    expected = oracle_extract_tuples(oracle_target, mode=mode, lockfile_spec=spec)

    py_osv_scanner_input: str | Path = spec if spec else primary_file
    actual = {pkg.identity for pkg in extract_packages(py_osv_scanner_input)}

    missing = expected - actual
    spurious = actual - expected
    assert not missing and not spurious, (
        f"Parity mismatch for {case_name}:\n  missing={sorted(missing)}\n  spurious={sorted(spurious)}"
    )


@pytest.mark.oracle
def test_real_world_enaible_uv_lock_parity(require_oracle: str) -> None:
    _ = require_oracle
    real_uv_lock = Path("/Users/adamjackson/Projects/work/enaible-analyzers/uv.lock")
    if not real_uv_lock.is_file():
        pytest.skip("Real-world enaible-analyzers uv.lock not present on this machine")

    expected = oracle_extract_tuples(real_uv_lock, mode="lockfile")
    actual = {pkg.identity for pkg in extract_packages(real_uv_lock)}

    assert expected, "Expected non-empty package set from real uv.lock"
    missing = expected - actual
    spurious = actual - expected
    assert not missing and not spurious, (
        f"Real uv.lock parity mismatch:\n  missing={sorted(missing)}\n  spurious={sorted(spurious)}"
    )


def test_bun_lockb_emits_warning_and_skips_cleanly(tmp_path: Path) -> None:
    lockb = tmp_path / "bun.lockb"
    lockb.write_bytes(b"\x00\x01binary-bun-lockfile")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        pkgs = extract_packages(lockb)
    assert pkgs == []
    assert any("bun.lockb" in str(w.message) for w in caught)
