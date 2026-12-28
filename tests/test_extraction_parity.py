"""Layer A: 100% offline differential extraction parity against real osv-scanner 2.7.0."""

from __future__ import annotations

import json
import warnings
from pathlib import Path

import pytest

from py_osv_scanner import (
    filter_covered_manifests,
    has_covering_lockfile,
    parse_gradle_script,
)
from py_osv_scanner.parsers import extract_packages
from py_osv_scanner.parsers.java import index_repo_poms
from py_osv_scanner.scanner import discover_lockfiles
from tests.oracle import oracle_extract_records, oracle_extract_tuples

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
groups = ["dev"]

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


_ORACLE_FALSE_POSITIVE_EXCLUSIONS: dict[str, set[tuple[str, str, str, bool]]] = {
    # py-osv-scanner intentionally excludes local editable/workspace non-registry entries
    # that osv-scanner 2.7.0 (osv-scalibr 0.5.3) erroneously emits as registry packages.
    "uv_lock": {
        ("PyPI", "dynamic-editable-dep", "", False),
        ("PyPI", "my-local-app", "0.1.0", False),
    },
    "package_lock_v3": {
        ("npm", "local-ws", "0.1.0", False),
    },
    "bun_lock_jsonc": {
        ("npm", "local-ws", "workspace:packages/ws", False),
    },
}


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
    _ = require_oracle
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
    expected = oracle_extract_records(
        oracle_target,
        mode=mode,
        lockfile_spec=spec,
    )

    py_osv_scanner_input: str | Path = spec if spec else primary_file
    actual = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(py_osv_scanner_input)
    }

    known_fp = _ORACLE_FALSE_POSITIVE_EXCLUSIONS.get(case_name, set())
    if known_fp:
        assert known_fp <= expected, f"Expected oracle false positives not seen for {case_name}"
        assert not (known_fp & actual), (
            f"Local/non-registry entries leaked into actual for {case_name}: {sorted(known_fp & actual)}"
        )
        expected = expected - known_fp

    assert actual == expected, (
        f"Parity mismatch for {case_name}:\n"
        f"  missing={sorted(expected - actual)}\n"
        f"  spurious={sorted(actual - expected)}"
    )


DIR_MODE_ORACLE_CASES: list[tuple[str, dict[str, str], tuple[str, ...]]] = [
    (
        "maven_multimodule_parent_and_props_dir",
        {
            "pom.xml": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>parent</artifactId>
  <version>2.0.0</version>
  <packaging>pom</packaging>
  <properties>
    <base.ver>5.3.30</base.ver>
    <spring.ver>${base.ver}</spring.ver>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.springframework</groupId>
        <artifactId>spring-core</artifactId>
        <version>${spring.ver}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.12</version>
    </dependency>
  </dependencies>
</project>
""",
            "child/pom.xml": """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>2.0.0</version>
    <relativePath>../pom.xml</relativePath>
  </parent>
  <artifactId>child</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
    </dependency>
    <dependency>
      <groupId>org.mockito</groupId>
      <artifactId>mockito-core</artifactId>
      <version>5.11.0</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
""",
        },
        (),
    ),
    (
        "dotnet_csproj_and_directory_packages_props_dir",
        {
            "Directory.Packages.props": """<Project>
  <ItemGroup>
    <PackageReference Include="Serilog" Version="3.1.1" />
  </ItemGroup>
</Project>
""",
            "src/App/App.csproj": """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
    <PackageReference Include="xunit" Version="2.7.0" />
  </ItemGroup>
</Project>
""",
        },
        (),
    ),
    (
        "gradle_libs_versions_toml_dir",
        {
            "gradle/libs.versions.toml": """[versions]
spring = "5.3.30"
jackson = "2.17.0"

[libraries]
spring-core = { group = "org.springframework", name = "spring-core", version.ref = "spring" }
jackson-databind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }
slf4j = "org.slf4j:slf4j-api:2.0.12"
commons = { group = "org.apache.commons", name = "commons-lang3", version = "3.14.0" }
no-ver = { module = "com.example:nover" }

[plugins]
kotlin = { id = "org.jetbrains.kotlin.jvm", version = "1.9.23" }
""",
        },
        ("java/gradleversioncatalog",),
    ),
    (
        "cargo_toml_dir",
        {
            "Cargo.toml": """[dependencies]
serde = "1.0.197"
tokio = { version = "1.37.0", features = ["full"] }
""",
        },
        ("rust/cargotoml",),
    ),
]


@pytest.mark.oracle
@pytest.mark.parametrize(
    ("case_name", "files", "plugins"),
    DIR_MODE_ORACLE_CASES,
    ids=[case[0] for case in DIR_MODE_ORACLE_CASES],
)
def test_directory_mode_extraction_parity_against_osv_scanner(
    tmp_path: Path,
    require_oracle: str,
    case_name: str,
    files: dict[str, str],
    plugins: tuple[str, ...],
) -> None:
    _ = (require_oracle, case_name)
    for rel, content in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    expected = oracle_extract_records(
        tmp_path,
        mode="dir",
        plugins=plugins or None,
    )
    actual: set[tuple[str, str, str, bool]] = set()
    for discovered in discover_lockfiles(tmp_path):
        for pkg in extract_packages(discovered, scan_root=tmp_path):
            actual.add((pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev))

    missing = expected - actual
    spurious = actual - expected
    assert not missing and not spurious, (
        f"Directory-mode parity mismatch for {case_name}:\n"
        f"  missing={sorted(missing)}\n  spurious={sorted(spurious)}"
    )


def test_maven_multimodule_imported_bom_and_parent_props(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>parent</artifactId>
  <version>2.0.0</version>
  <packaging>pom</packaging>
  <properties>
    <bom.ver>1.0.0</bom.ver>
    <base.guava>33.1.0-jre</base.guava>
    <guava.ver>${base.guava}</guava.ver>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.example</groupId>
        <artifactId>my-bom</artifactId>
        <version>${bom.ver}</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
""",
        encoding="utf-8",
    )
    (tmp_path / "bom").mkdir()
    (tmp_path / "bom" / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>my-bom</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <properties>
    <jackson.major>2.17</jackson.major>
    <jackson.ver>${jackson.major}.0</jackson.ver>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>${jackson.ver}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
""",
        encoding="utf-8",
    )
    (tmp_path / "child").mkdir()
    (tmp_path / "child" / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>2.0.0</version>
    <relativePath>../pom.xml</relativePath>
  </parent>
  <artifactId>child</artifactId>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
    </dependency>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>${guava.ver}</version>
    </dependency>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.10.2</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )

    pkgs = extract_packages(tmp_path / "child" / "pom.xml", scan_root=tmp_path)
    records = {(p.ecosystem, p.name, p.version, p.is_dev) for p in pkgs}
    assert records == {
        ("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.17.0", False),
        ("Maven", "com.google.guava:guava", "33.1.0-jre", False),
        ("Maven", "org.junit.jupiter:junit-jupiter", "5.10.2", True),
    }


def test_dotnet_csproj_ancestor_cpm_props_override_and_version_element(tmp_path: Path) -> None:
    (tmp_path / "Directory.Packages.props").write_text(
        """<Project>
  <PropertyGroup>
    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
    <SerilogBase>3.1</SerilogBase>
    <SerilogVer>$(SerilogBase).1</SerilogVer>
    <NewtonsoftVer>13.0.3</NewtonsoftVer>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Serilog" Version="$(SerilogVer)" />
    <PackageVersion Include="Newtonsoft.Json" Version="$(NewtonsoftVer)" />
    <PackageVersion Include="UnusedPkg" Version="1.0.0" />
    <GlobalPackageReference Include="StyleCop.Analyzers" Version="1.1.118" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    app_dir = tmp_path / "src" / "App"
    app_dir.mkdir(parents=True)
    csproj = app_dir / "App.csproj"
    csproj.write_text(
        """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <LocalVer>8.0.4</LocalVer>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="serilog" />
    <PackageReference Include="Newtonsoft.Json" VersionOverride="13.0.1" />
    <PackageReference Include="System.Text.Json">
      <Version>$(LocalVer)</Version>
    </PackageReference>
    <PackageReference Include="UnresolvedPkg" Version="$(MissingProp)" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )

    discovered = discover_lockfiles(tmp_path)
    assert discovered == [csproj.resolve()]

    pkgs = extract_packages(csproj, scan_root=tmp_path)
    assert {(p.ecosystem, p.name, p.version) for p in pkgs} == {
        ("NuGet", "serilog", "3.1.1"),
        ("NuGet", "Newtonsoft.Json", "13.0.1"),
        ("NuGet", "System.Text.Json", "8.0.4"),
        ("NuGet", "StyleCop.Analyzers", "1.1.118"),
    }

    # Standalone Directory.Packages.props without any .csproj under it is also supported
    standalone_dir = tmp_path / "cpm_only"
    standalone_dir.mkdir()
    props_only = standalone_dir / "Directory.Packages.props"
    props_only.write_text(
        """<Project>
  <PropertyGroup><Ver>4.2.0</Ver></PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="NLog" Version="$(Ver)" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    assert discover_lockfiles(standalone_dir) == [props_only.resolve()]
    standalone_pkgs = extract_packages(props_only)
    assert [(p.ecosystem, p.name, p.version) for p in standalone_pkgs] == [
        ("NuGet", "NLog", "4.2.0")
    ]


def test_gradle_version_catalog_rich_versions_and_custom_filename(tmp_path: Path) -> None:
    catalog = tmp_path / "gradle" / "custom.versions.toml"
    catalog.parent.mkdir(parents=True)
    catalog.write_text(
        """[versions]
jackson = { strictly = "2.17.0" }
guava = { require = "33.1.0-jre" }
junit = { prefer = "5.10.2" }

[libraries]
jackson = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }
guava = { group = "com.google.guava", name = "guava", version.ref = "guava" }
junit = { module = "org.junit.jupiter:junit-jupiter", version.ref = "junit" }
""",
        encoding="utf-8",
    )
    assert discover_lockfiles(tmp_path) == [catalog.resolve()]
    pkgs = extract_packages(catalog)
    assert {(p.ecosystem, p.name, p.version) for p in pkgs} == {
        ("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.17.0"),
        ("Maven", "com.google.guava:guava", "33.1.0-jre"),
        ("Maven", "org.junit.jupiter:junit-jupiter", "5.10.2"),
    }


def test_cargo_toml_workspace_dev_build_and_lockfile_precedence(tmp_path: Path) -> None:
    root_toml = tmp_path / "Cargo.toml"
    root_toml.write_text(
        """[workspace]
members = ["crates/app"]

[workspace.dependencies]
anyhow = "^1.0.81"
my-http = { package = "reqwest", version = "=0.12.2" }
""",
        encoding="utf-8",
    )
    member_dir = tmp_path / "crates" / "app"
    member_dir.mkdir(parents=True)
    member_toml = member_dir / "Cargo.toml"
    member_toml.write_text(
        """[package]
name = "app"
version = "0.1.0"

[dependencies]
anyhow = { workspace = true }
my-http = { workspace = true }
serde = "~1.0.197"
range-crate = ">=1.0, <2.0"
local-crate = { path = "../local" }

[dev-dependencies]
criterion = "0.5.1"

[build-dependencies]
cc = "1.0.90"
""",
        encoding="utf-8",
    )

    member_pkgs = extract_packages(member_toml, scan_root=tmp_path)
    assert {(p.ecosystem, p.name, p.version, p.is_dev) for p in member_pkgs} == {
        ("crates.io", "anyhow", "1.0.81", False),
        ("crates.io", "reqwest", "0.12.2", False),
        ("crates.io", "serde", "1.0.197", False),
        ("crates.io", "criterion", "0.5.1", True),
        ("crates.io", "cc", "1.0.90", True),
    }

    # When Cargo.lock coexists in the same directory, discover_lockfiles prefers Cargo.lock
    lock_file = member_dir / "Cargo.lock"
    lock_file.write_text('version = 3\n[[package]]\nname = "serde"\nversion = "1.0.197"\n', encoding="utf-8")
    discovered_names = {p.relative_to(tmp_path.resolve()).as_posix() for p in discover_lockfiles(tmp_path)}
    assert "crates/app/Cargo.lock" in discovered_names
    assert "crates/app/Cargo.toml" not in discovered_names


def test_pyproject_toml_pep621_and_poetry_and_lockfile_precedence(tmp_path: Path) -> None:
    pep_dir = tmp_path / "pep"
    pep_dir.mkdir()
    pep_toml = pep_dir / "pyproject.toml"
    pep_toml.write_text(
        """[project]
name = "demo"
version = "0.1.0"
dependencies = [
    "Requests==2.31.0",
    "flask>=3.0.0 ; python_version >= '3.10'",
    "urllib3>=1.26,<2.0",
    "pydantic~=2.6.0",
]

[project.optional-dependencies]
dev = ["pytest==8.3.0"]
aws = ["boto3==1.34.0"]

[dependency-groups]
test = ["coverage==7.5.0", { include-group = "dev" }]
""",
        encoding="utf-8",
    )
    pep_pkgs = extract_packages(pep_toml)
    assert {(p.ecosystem, p.name, p.version, p.is_dev) for p in pep_pkgs} == {
        ("PyPI", "requests", "2.31.0", False),
        ("PyPI", "flask", "3.0.0", False),
        ("PyPI", "urllib3", "", False),
        ("PyPI", "pydantic", "2.6.0", False),
        ("PyPI", "boto3", "1.34.0", False),
        ("PyPI", "pytest", "8.3.0", True),
        ("PyPI", "coverage", "7.5.0", True),
    }

    poetry_dir = tmp_path / "poetry"
    poetry_dir.mkdir()
    poetry_toml = poetry_dir / "pyproject.toml"
    poetry_toml.write_text(
        """[tool.poetry]
name = "poetry-demo"
version = "0.1.0"

[tool.poetry.dependencies]
python = "^3.12"
Requests = "^2.31.0"
flask = { version = "==3.0.0", extras = ["async"] }
local = { path = "../local" }

[tool.poetry.dev-dependencies]
black = "24.3.0"

[tool.poetry.group.dev.dependencies]
pytest = "^8.3.0"

[tool.poetry.group.main.dependencies]
httpx = "~0.27.0"
""",
        encoding="utf-8",
    )
    poetry_pkgs = extract_packages(poetry_toml)
    assert {(p.ecosystem, p.name, p.version, p.is_dev) for p in poetry_pkgs} == {
        ("PyPI", "requests", "2.31.0", False),
        ("PyPI", "flask", "3.0.0", False),
        ("PyPI", "httpx", "0.27.0", False),
        ("PyPI", "black", "24.3.0", True),
        ("PyPI", "pytest", "8.3.0", True),
    }

    # Lockfile in same dir takes precedence over pyproject.toml during discovery
    (pep_dir / "uv.lock").write_text('version = 1\n[[package]]\nname = "requests"\nversion = "2.31.0"\n', encoding="utf-8")
    discovered = {p.relative_to(tmp_path.resolve()).as_posix() for p in discover_lockfiles(tmp_path)}
    assert discovered == {"pep/uv.lock", "poetry/pyproject.toml"}


@pytest.mark.oracle
def test_pyproject_toml_oracle_discovery_parity(
    tmp_path: Path,
    require_oracle: str,
) -> None:
    _ = require_oracle
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["requests==2.31.0"]\n',
        encoding="utf-8",
    )
    # Confirm real osv-scanner python/pyprojecttoml plugin recognizes the manifest in dir mode
    oracle_recs = oracle_extract_tuples(tmp_path, mode="dir", plugins=("python/pyprojecttoml",))
    assert ("PyPI", "demo", "0.1.0") in oracle_recs
    # And py-osv-scanner extracts the actual declared PyPI dependencies
    discovered = discover_lockfiles(tmp_path)
    assert discovered == [pyproject.resolve()]
    pkgs = extract_packages(pyproject)
    assert [(p.ecosystem, p.name, p.version) for p in pkgs] == [("PyPI", "requests", "2.31.0")]


def test_uv_lock_populates_is_dev_from_workspace_groups(tmp_path: Path) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        """version = 1
requires-python = ">=3.12"

[[package]]
name = "my-app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "requests" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "urllib3" },
]

[[package]]
name = "urllib3"
version = "2.2.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.3.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "pluggy" },
    { name = "urllib3" },
]

[[package]]
name = "pluggy"
version = "1.5.0"
source = { registry = "https://pypi.org/simple" }
""",
        encoding="utf-8",
    )
    pkgs = extract_packages(uv_lock)
    by_name = {p.name: p.is_dev for p in pkgs}
    assert by_name == {
        "requests": False,
        "urllib3": False,  # shared by prod + dev -> runtime wins
        "pytest": True,
        "pluggy": True,  # transitive dev-only
    }

    # Also verify this repository's own uv.lock marks dev tools as is_dev=True
    # and skips the local editable workspace package py-osv-scanner
    repo_uv_lock = Path(__file__).resolve().parent.parent / "uv.lock"
    if repo_uv_lock.is_file():
        repo_by_name = {p.name: p.is_dev for p in extract_packages(repo_uv_lock)}
        assert repo_by_name.get("pytest") is True
        assert repo_by_name.get("mypy") is True
        assert "py-osv-scanner" not in repo_by_name


@pytest.mark.oracle
def test_real_world_enaible_uv_lock_parity(require_oracle: str) -> None:
    _ = require_oracle
    real_uv_lock = Path("/Users/adamjackson/Projects/work/enaible-analyzers/uv.lock")
    if not real_uv_lock.is_file():
        pytest.skip("Real-world enaible-analyzers uv.lock not present on this machine")

    expected = oracle_extract_tuples(real_uv_lock, mode="lockfile")
    actual = {pkg.identity for pkg in extract_packages(real_uv_lock)}

    assert expected, "Expected non-empty package set from real uv.lock"
    # Local editable root package is intentionally excluded from PyPI registry extraction
    local_editable = {rec for rec in expected if rec[0] == "PyPI" and rec[1] == "enaible"}
    assert local_editable, "Expected local editable package 'enaible' in oracle output"
    assert not (local_editable & actual)
    assert actual == expected - local_editable


def test_bun_lockb_emits_warning_and_skips_cleanly(tmp_path: Path) -> None:
    lockb = tmp_path / "bun.lockb"
    lockb.write_bytes(b"\x00\x01binary-bun-lockfile")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        pkgs = extract_packages(lockb)
    assert pkgs == []
    assert any("bun.lockb" in str(w.message) for w in caught)


@pytest.mark.oracle
@pytest.mark.parametrize(
    ("case_name", "go_mod_content", "expected_stdlib_version"),
    [
        (
            "toolchain_overrides_go_directive",
            "module example.com/svc\n\ngo 1.22.5\ntoolchain go1.22.6\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
            "1.22.6",
        ),
        (
            "go_directive_only",
            "module example.com/svc\n\ngo 1.21.4\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
            "1.21.4",
        ),
        (
            "two_part_go_directive_normalizes_to_99",
            "module example.com/svc\n\ngo 1.23\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
            "1.23.99",
        ),
    ],
)
def test_go_mod_stdlib_oracle_parity(
    tmp_path: Path,
    require_oracle: str,
    case_name: str,
    go_mod_content: str,
    expected_stdlib_version: str,
) -> None:
    _ = (require_oracle, case_name)
    go_mod = tmp_path / "go.mod"
    go_mod.write_text(go_mod_content, encoding="utf-8")

    # Default (scan_go_mod_version=False) matches default osv-scanner (stdlib omitted)
    expected_default = oracle_extract_records(tmp_path, mode="dir")
    actual_default = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(go_mod)
    }
    assert actual_default == expected_default == {
        ("Go", "github.com/gin-gonic/gin", "1.9.1", False),
    }

    # Opt-in (scan_go_mod_version=True) matches osv-scanner with ScanGoModVersion = true
    cfg = tmp_path / "osv-scanner.toml"
    cfg.write_text("ScanGoModVersion = true\n", encoding="utf-8")
    expected_optin = oracle_extract_records(tmp_path, mode="dir", config_path=cfg)
    actual_optin = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(go_mod, scan_go_mod_version=True)
    }
    assert actual_optin == expected_optin == {
        ("Go", "github.com/gin-gonic/gin", "1.9.1", False),
        ("Go", "stdlib", expected_stdlib_version, False),
    }


def test_go_mod_stdlib_edge_cases(tmp_path: Path) -> None:
    for rel, content, expected_optin, expected_default in [
        (
            "default_tc/go.mod",
            "module example.com/a\n\ngo 1.22.5\ntoolchain default\n",
            {("Go", "stdlib", "1.22.5", False)},
            set(),
        ),
        (
            "local_tc/go.mod",
            "module example.com/b\n\ngo 1.22.5\ntoolchain local\n",
            {("Go", "stdlib", "1.22.5", False)},
            set(),
        ),
        (
            "two_part/go.mod",
            "module example.com/c\n\ngo 1.22 // min version\n",
            {("Go", "stdlib", "1.22.99", False)},
            set(),
        ),
        (
            "two_part_tc/go.mod",
            "module example.com/e\n\ngo 1.21.5\ntoolchain go1.23\n",
            {("Go", "stdlib", "1.23.99", False)},
            set(),
        ),
        (
            "no_go_ver/go.mod",
            "module example.com/d\n\nrequire golang.org/x/net v0.20.0\n",
            {("Go", "golang.org/x/net", "0.20.0", False)},
            {("Go", "golang.org/x/net", "0.20.0", False)},
        ),
    ]:
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        actual_default = {
            (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
            for pkg in extract_packages(path)
        }
        actual_optin = {
            (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
            for pkg in extract_packages(path, scan_go_mod_version=True)
        }
        assert actual_default == expected_default
        assert actual_optin == expected_optin


def test_filter_covered_manifests_public_export_and_rules() -> None:
    """Top-level filter_covered_manifests suppresses covered manifests and preserves order/objects."""
    inputs = [
        # Rust workspace: root Cargo.lock covers root and nested Cargo.toml; sibling kept
        Path("rust-ws/Cargo.lock"),
        Path("rust-ws/Cargo.toml"),
        Path("rust-ws/crates/app/Cargo.toml"),
        Path("rust-standalone/Cargo.toml"),
        # Python workspaces: ancestor lockfiles cover nested pyproject.toml; sibling kept
        Path("py-uv/uv.lock"),
        Path("py-uv/pyproject.toml"),
        Path("py-uv/packages/sub/pyproject.toml"),
        Path("py-poetry/poetry.lock"),
        Path("py-poetry/packages/sub/pyproject.toml"),
        Path("py-pdm/pdm.lock"),
        Path("py-pdm/packages/sub/pyproject.toml"),
        Path("py-pipfile/Pipfile.lock"),
        Path("py-pipfile/packages/sub/pyproject.toml"),
        Path("py-standalone/pyproject.toml"),
        # .NET CPM: *.csproj covers ancestor/same-dir Directory.Packages.props; standalone kept
        Path("dotnet-ws/Directory.Packages.props"),
        Path("dotnet-ws/src/App/App.csproj"),
        Path("dotnet-standalone/Directory.Packages.props"),
        # Gradle: gradle.lockfile / buildscript-gradle.lockfile cover sibling build.gradle*
        Path("gradle-locked/gradle.lockfile"),
        Path("gradle-locked/build.gradle"),
        Path("gradle-locked/build.gradle.kts"),
        Path("gradle-bs-locked/buildscript-gradle.lockfile"),
        Path("gradle-bs-locked/build.gradle.kts"),
        Path("gradle-unlocked/build.gradle.kts"),
        # Go: go.mod covers same-dir go.sum; standalone go.sum kept
        Path("go-svc/go.mod"),
        Path("go-svc/go.sum"),
        Path("go-sum-only/go.sum"),
    ]
    assert filter_covered_manifests(inputs) == [
        Path("rust-ws/Cargo.lock"),
        Path("rust-standalone/Cargo.toml"),
        Path("py-uv/uv.lock"),
        Path("py-poetry/poetry.lock"),
        Path("py-pdm/pdm.lock"),
        Path("py-pipfile/Pipfile.lock"),
        Path("py-standalone/pyproject.toml"),
        Path("dotnet-ws/src/App/App.csproj"),
        Path("dotnet-standalone/Directory.Packages.props"),
        Path("gradle-locked/gradle.lockfile"),
        Path("gradle-bs-locked/buildscript-gradle.lockfile"),
        Path("gradle-unlocked/build.gradle.kts"),
        Path("go-svc/go.mod"),
        Path("go-sum-only/go.sum"),
    ]


def test_gradle_script_groovy_and_kotlin_comment_aware_extraction(tmp_path: Path) -> None:
    """Verify build.gradle and build.gradle.kts extraction across notations, comments, and invariants."""
    groovy_path = tmp_path / "groovy" / "build.gradle"
    groovy_path.parent.mkdir(parents=True)
    groovy_path.write_text(
        """
ext {
    springVersion = '5.3.30'
    cyclicA = "$cyclicB"
    cyclicB = "$cyclicA"
}
def jacksonVer = "2.17.0"
ext.guavaVer = '33.1.0-jre'
def repoUrl = "https://maven.example.com//not-a-comment /* also-string */"

dependencies {
    // implementation 'com.evil:commented-line:1.0.0'
    /*
     * implementation 'com.evil:commented-block:2.0.0'
     */
    testImplementation 'org.slf4j:slf4j-api:2.0.12'
    implementation 'org.slf4j:slf4j-api:2.0.12'
    implementation "org.springframework:spring-core:${springVersion}"
    api group: 'com.fasterxml.jackson.core', name: 'jackson-databind', version: "$jacksonVer"
    runtimeOnly(version: "$guavaVer", name: 'guava', group: 'com.google.guava')
    implementation 'com.example:android-lib:1.4.2@aar'
    implementation 'com.example:classified:3.0.1:jdk15'
    implementation 'com.example:bracket-pin:[2.5.0]'
    testRuntimeOnly 'org.junit.jupiter:junit-jupiter:5.10.2'
    androidTestImplementation 'androidx.test.espresso:espresso-core:3.5.1'
    // Unpinned / dynamic / unresolved must be skipped
    implementation 'com.example:dynamic-plus:1.2.+'
    implementation 'com.example:wildcard:2.*'
    implementation 'com.example:range:[1.0.0,2.0.0)'
    implementation "com.example:unresolved:${missingVar}"
    implementation "com.example:cyclic:${cyclicA}"
}
""",
        encoding="utf-8",
    )

    groovy_actual = {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(groovy_path)
    }
    assert groovy_actual == {
        ("Maven", "org.slf4j:slf4j-api", "2.0.12", False),  # prod promotes over test
        ("Maven", "org.springframework:spring-core", "5.3.30", False),
        ("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.17.0", False),
        ("Maven", "com.google.guava:guava", "33.1.0-jre", False),
        ("Maven", "com.example:android-lib", "1.4.2", False),
        ("Maven", "com.example:classified", "3.0.1", False),
        ("Maven", "com.example:bracket-pin", "2.5.0", False),
        ("Maven", "org.junit.jupiter:junit-jupiter", "5.10.2", True),
        ("Maven", "androidx.test.espresso:espresso-core", "3.5.1", True),
    }

    kotlin_path = tmp_path / "kotlin" / "build.gradle.kts"
    kotlin_path.parent.mkdir(parents=True)
    kotlin_path.write_text(
        '''
val ktorVersion = "2.3.10"
extra["logbackVersion"] = "1.5.6"
val rawDoc = """/* not a comment */ // also literal"""

dependencies {
    /* outer comment
       /* nested Kotlin block comment
          implementation("com.evil:nested-comment:1.0.0")
       */
       implementation("com.evil:still-inside-outer:2.0.0")
    */
    implementation("io.ktor:ktor-server-core:$ktorVersion")
    api(
        group = "ch.qos.logback",
        name = "logback-classic",
        version = "${logbackVersion}"
    )
    integrationTestImplementation("io.mockk:mockk:1.13.10")
}
''',
        encoding="utf-8",
    )

    kotlin_actual = {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(kotlin_path)
    }
    assert kotlin_actual == {
        ("Maven", "io.ktor:ktor-server-core", "2.3.10", False),
        ("Maven", "ch.qos.logback:logback-classic", "1.5.6", False),
        ("Maven", "io.mockk:mockk", "1.13.10", True),
    }

    # Direct top-level parse_gradle_script helper works identically
    assert parse_gradle_script('implementation("com.foo:bar:1.0.0")', "build.gradle.kts") == [
        p
        for p in extract_packages(
            "build.gradle.kts", content='implementation("com.foo:bar:1.0.0")'
        )
    ]

    # When gradle.lockfile exists alongside build.gradle, discover_lockfiles suppresses build.gradle
    (groovy_path.parent / "gradle.lockfile").write_text(
        "org.slf4j:slf4j-api:2.0.12=compileClasspath\n", encoding="utf-8"
    )
    discovered_rel = {
        p.relative_to(tmp_path.resolve()).as_posix() for p in discover_lockfiles(tmp_path)
    }
    assert discovered_rel == {
        "groovy/gradle.lockfile",
        "kotlin/build.gradle.kts",
    }


def test_has_covering_lockfile_and_scoped_filter_invariants(tmp_path: Path) -> None:
    """Verify on-disk covering-lockfile precedence, scan_root boundary, symlinks, and predicates."""
    # Lockfile OUTSIDE scan_root must NEVER cover manifests inside scan_root
    (tmp_path / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
    (tmp_path / "uv.lock").write_text("version = 1\n", encoding="utf-8")

    repo = tmp_path / "repo"
    (repo / "rust-ws" / "crates" / "member").mkdir(parents=True)
    (repo / "rust-ws" / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
    rust_member = repo / "rust-ws" / "crates" / "member" / "Cargo.toml"
    rust_member.write_text('[package]\nname = "m"\n', encoding="utf-8")

    rust_uncovered = repo / "rust-solo" / "Cargo.toml"
    rust_uncovered.parent.mkdir(parents=True)
    rust_uncovered.write_text('[package]\nname = "s"\n', encoding="utf-8")

    (repo / "py-ws" / "packages" / "lib").mkdir(parents=True)
    (repo / "py-ws" / "poetry.lock").write_text("", encoding="utf-8")
    py_member = repo / "py-ws" / "packages" / "lib" / "pyproject.toml"
    py_member.write_text('[project]\nname = "lib"\n', encoding="utf-8")

    py_uncovered = repo / "py-solo" / "pyproject.toml"
    py_uncovered.parent.mkdir(parents=True)
    py_uncovered.write_text('[project]\nname = "solo"\n', encoding="utf-8")

    (repo / "gradle-locked").mkdir(parents=True)
    (repo / "gradle-locked" / "gradle.lockfile").write_text("", encoding="utf-8")
    gradle_covered = repo / "gradle-locked" / "build.gradle.kts"
    gradle_covered.write_text("", encoding="utf-8")

    gradle_uncovered = repo / "gradle-open" / "build.gradle"
    gradle_uncovered.parent.mkdir(parents=True)
    gradle_uncovered.write_text("", encoding="utf-8")

    (repo / "go-svc").mkdir(parents=True)
    (repo / "go-svc" / "go.mod").write_text("module x\n", encoding="utf-8")
    go_sum_covered = repo / "go-svc" / "go.sum"
    go_sum_covered.write_text("", encoding="utf-8")

    (repo / "dotnet-ws" / "src" / "App").mkdir(parents=True)
    cpm_covered = repo / "dotnet-ws" / "Directory.Packages.props"
    cpm_covered.write_text("<Project />", encoding="utf-8")
    (repo / "dotnet-ws" / "src" / "App" / "App.csproj").write_text("<Project />", encoding="utf-8")

    # .csproj only inside excluded dir (build/) must NOT cover Directory.Packages.props
    (repo / "dotnet-excl" / "build").mkdir(parents=True)
    cpm_excl = repo / "dotnet-excl" / "Directory.Packages.props"
    cpm_excl.write_text("<Project />", encoding="utf-8")
    (repo / "dotnet-excl" / "build" / "Generated.csproj").write_text("<Project />", encoding="utf-8")

    # Direct single-path queries
    assert has_covering_lockfile(rust_member, repo) is True
    assert has_covering_lockfile(rust_uncovered, repo) is False  # outer tmp_path/Cargo.lock ignored
    assert has_covering_lockfile(py_member, repo) is True
    assert has_covering_lockfile(py_uncovered, repo) is False  # outer tmp_path/uv.lock ignored
    assert has_covering_lockfile(gradle_covered, repo) is True
    assert has_covering_lockfile(gradle_uncovered, repo) is False
    assert has_covering_lockfile(go_sum_covered, repo) is True
    assert has_covering_lockfile(cpm_covered, repo) is True
    assert has_covering_lockfile(cpm_excl, repo) is False

    # include_predicate rejecting the covering lockfile (e.g. gitignored) leaves manifest uncovered
    assert (
        has_covering_lockfile(
            rust_member,
            repo,
            include_predicate=lambda p: p.name != "Cargo.lock",
        )
        is False
    )

    # Scoped filter_covered_manifests(..., scan_root=repo) suppresses covered manifests even when
    # workspace-root lockfiles are omitted from the scoped candidate list
    scoped_candidates = [
        rust_member,
        rust_uncovered,
        py_member,
        py_uncovered,
        gradle_covered,
        gradle_uncovered,
        go_sum_covered,
        cpm_covered,
        cpm_excl,
    ]
    assert filter_covered_manifests(scoped_candidates, scan_root=repo) == [
        rust_uncovered,
        py_uncovered,
        gradle_uncovered,
        cpm_excl,
    ]

    # Symlinked lockfile pointing outside scan_root must NOT count as covering
    sym_dir = repo / "sym-ws"
    sym_dir.mkdir()
    sym_cargo = sym_dir / "Cargo.toml"
    sym_cargo.write_text('[package]\nname = "sym"\n', encoding="utf-8")
    try:
        (sym_dir / "Cargo.lock").symlink_to(tmp_path / "Cargo.lock")
    except OSError:
        return
    assert has_covering_lockfile(sym_cargo, repo) is False


@pytest.mark.oracle
def test_package_lock_is_dev_shadowing_oracle_parity(
    tmp_path: Path,
    require_oracle: str,
) -> None:
    _ = require_oracle
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text(
        json.dumps(
            {
                "name": "app",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1.0.0"},
                    # Scoped dev entry sorts BEFORE top-level production node_modules/semver
                    "node_modules/@eslint/eslintrc/node_modules/semver": {
                        "version": "7.5.4",
                        "dev": True,
                    },
                    "node_modules/@types/node": {
                        "version": "20.11.0",
                        "dev": True,
                    },
                    "node_modules/semver": {
                        "version": "7.5.4",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    expected = oracle_extract_records(lockfile, mode="lockfile")
    actual = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(lockfile)
    }
    assert actual == expected
    assert actual == {
        ("npm", "semver", "7.5.4", False),
        ("npm", "@types/node", "20.11.0", True),
    }


def test_package_lock_skips_local_workspaces_keeps_nested_deps(tmp_path: Path) -> None:
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text(
        json.dumps(
            {
                "name": "monorepo",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "monorepo", "version": "1.0.0"},
                    "node_modules/local-ws": {"resolved": "packages/local-ws", "link": True},
                    "packages/local-ws": {"name": "@mono/local-ws", "version": "0.1.0"},
                    "packages/local-ws/node_modules/chalk": {"version": "5.3.0"},
                    "node_modules/lodash": {"version": "4.17.21"},
                },
            }
        ),
        encoding="utf-8",
    )
    actual = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(lockfile)
    }
    assert actual == {
        ("npm", "chalk", "5.3.0", False),
        ("npm", "lodash", "4.17.21", False),
    }


def test_bun_lock_skips_non_registry_protocols(tmp_path: Path) -> None:
    lockfile = tmp_path / "bun.lock"
    lockfile.write_text(
        """{
  "lockfileVersion": 1,
  "workspaces": { "": { "name": "demo" } },
  "packages": {
    "lodash": ["lodash@4.17.21", "", {}, "sha512-abc"],
    "@scope/pkg": ["@scope/pkg@1.2.3", "", {}, "sha512-def"],
    "web": ["web@workspace:apps/web"],
    "local-file": ["local-file@file:../local"],
    "local-link": ["local-link@link:../linked"],
    "git-dep": ["git-dep@git+https://github.com/org/repo.git#abc123"],
  },
}
""",
        encoding="utf-8",
    )
    actual = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(lockfile)
    }
    assert actual == {
        ("npm", "lodash", "4.17.21", False),
        ("npm", "@scope/pkg", "1.2.3", False),
    }


@pytest.mark.oracle
def test_pnpm_v9_importers_and_snapshots_is_dev_parity(
    tmp_path: Path,
    require_oracle: str,
) -> None:
    _ = require_oracle
    lockfile = tmp_path / "pnpm-lock.yaml"
    lockfile.write_text(
        """lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      lodash:
        specifier: ^4.17.21
        version: 4.17.21
      my-alias:
        specifier: npm:real-pkg@^2.0.0
        version: real-pkg@2.0.0
      local-app:
        specifier: workspace:*
        version: link:packages/app
    devDependencies:
      vitest:
        specifier: ^1.6.0
        version: 1.6.0(@types/node@20.11.0)
  packages/app:
    dependencies:
      express:
        specifier: ^4.18.2
        version: 4.18.2
    devDependencies:
      eslint:
        specifier: ^9.0.0
        version: 9.0.0

packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-aaa}
  real-pkg@2.0.0:
    resolution: {integrity: sha512-bbb}
  express@4.18.2:
    resolution: {integrity: sha512-ccc}
  shared-dep@1.0.0:
    resolution: {integrity: sha512-ddd}
  vitest@1.6.0:
    resolution: {integrity: sha512-eee}
  tinypool@0.8.2:
    resolution: {integrity: sha512-fff}
  eslint@9.0.0:
    resolution: {integrity: sha512-ggg}

snapshots:
  lodash@4.17.21:
    dependencies:
      shared-dep: 1.0.0
  real-pkg@2.0.0: {}
  express@4.18.2: {}
  shared-dep@1.0.0: {}
  vitest@1.6.0(@types/node@20.11.0):
    dependencies:
      tinypool: 0.8.2
      shared-dep: 1.0.0
  tinypool@0.8.2: {}
  eslint@9.0.0: {}
""",
        encoding="utf-8",
    )
    pkgs = extract_packages(lockfile)
    actual_4 = {(pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev) for pkg in pkgs}
    assert actual_4 == {
        ("npm", "lodash", "4.17.21", False),
        ("npm", "real-pkg", "2.0.0", False),
        ("npm", "express", "4.18.2", False),
        ("npm", "shared-dep", "1.0.0", False),  # shared prod + dev -> prod wins
        ("npm", "vitest", "1.6.0", True),  # direct dev dep with peer suffix
        ("npm", "tinypool", "0.8.2", True),  # transitive dev-only dep via snapshots
        ("npm", "eslint", "9.0.0", True),  # workspace member dev dep
    }

    # Verify strict 3-tuple package identity parity against osv-scanner 2.7.0
    expected_3 = oracle_extract_tuples(lockfile, mode="lockfile")
    actual_3 = {pkg.identity for pkg in pkgs}
    assert actual_3 == expected_3


@pytest.mark.oracle
def test_maven_parent_dep_override_oracle_parity(
    tmp_path: Path,
    require_oracle: str,
) -> None:
    _ = require_oracle
    (tmp_path / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>parent</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>1.7.36</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>32.0.0-jre</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-lang3</artifactId>
      <version>3.14.0</version>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )
    child_dir = tmp_path / "child"
    child_dir.mkdir()
    child_pom = child_dir / "pom.xml"
    child_pom.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>1.0.0</version>
    <relativePath>../pom.xml</relativePath>
  </parent>
  <artifactId>child</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.12</version>
      <scope>compile</scope>
    </dependency>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>32.0.0-jre</version>
      <scope>compile</scope>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )

    expected = oracle_extract_records(child_pom, mode="lockfile")
    actual = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(child_pom, scan_root=tmp_path)
    }
    assert actual == expected == {
        ("Maven", "org.slf4j:slf4j-api", "2.0.12", False),
        ("Maven", "com.google.guava:guava", "32.0.0-jre", False),
        ("Maven", "org.apache.commons:commons-lang3", "3.14.0", False),
    }


def test_maven_child_bom_overrides_parent_dep_mgmt_and_parent_prop_bom_index(
    tmp_path: Path,
) -> None:
    (tmp_path / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>parent</artifactId>
  <version>${revision}</version>
  <packaging>pom</packaging>
  <properties>
    <revision>2.0.0</revision>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>2.14.0</version>
      </dependency>
      <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-lang3</artifactId>
        <version>3.12.0</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
""",
        encoding="utf-8",
    )
    bom_dir = tmp_path / "bom"
    bom_dir.mkdir()
    bom_pom = bom_dir / "pom.xml"
    bom_pom.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>${revision}</version>
    <relativePath>../pom.xml</relativePath>
  </parent>
  <artifactId>my-bom</artifactId>
  <packaging>pom</packaging>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>2.17.1</version>
      </dependency>
      <dependency>
        <groupId>org.slf4j</groupId>
        <artifactId>slf4j-api</artifactId>
        <version>2.0.12</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
""",
        encoding="utf-8",
    )
    child_dir = tmp_path / "child"
    child_dir.mkdir()
    child_pom = child_dir / "pom.xml"
    child_pom.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>${revision}</version>
    <relativePath>../pom.xml</relativePath>
  </parent>
  <artifactId>child</artifactId>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.example</groupId>
        <artifactId>my-bom</artifactId>
        <version>${revision}</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
      <dependency>
        <groupId>org.slf4j</groupId>
        <artifactId>slf4j-api</artifactId>
        <version>2.0.13</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
    </dependency>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-lang3</artifactId>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )

    pom_index = index_repo_poms(tmp_path)
    assert pom_index == {
        "com.example:parent:2.0.0": (tmp_path / "pom.xml").resolve(),
        "com.example:my-bom:2.0.0": bom_pom.resolve(),
        "com.example:child:2.0.0": child_pom.resolve(),
    }

    actual = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(child_pom, scan_root=tmp_path)
    }
    assert actual == {
        ("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.17.1", False),
        ("Maven", "org.slf4j:slf4j-api", "2.0.13", False),
        ("Maven", "org.apache.commons:commons-lang3", "3.12.0", False),
    }


def test_uv_lock_skips_editable_and_isolates_multimember_dev_optional_deps(
    tmp_path: Path,
) -> None:
    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        """version = 1
requires-python = ">=3.12"

[manifest]
members = ["app", "lib"]

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "packages/app" }
dependencies = [
    { name = "lib" },
    { name = "httpx" },
]

[[package]]
name = "lib"
version = "0.1.0"
source = { editable = "packages/lib" }
dependencies = [
    { name = "pydantic" },
]

[package.optional-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "httpx"
version = "0.27.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pydantic"
version = "2.7.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.3.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "pluggy" },
    { name = "pydantic" },
]

[[package]]
name = "pluggy"
version = "1.5.0"
source = { registry = "https://pypi.org/simple" }
""",
        encoding="utf-8",
    )

    actual = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(uv_lock)
    }
    assert actual == {
        ("PyPI", "httpx", "0.27.0", False),
        ("PyPI", "pydantic", "2.7.0", False),
        ("PyPI", "pytest", "8.3.0", True),
        ("PyPI", "pluggy", "1.5.0", True),
    }


@pytest.mark.oracle
def test_discover_lockfiles_workspace_root_suppresses_nested_manifests(
    tmp_path: Path,
    require_oracle: str,
) -> None:
    _ = require_oracle
    # Rust workspace: root Cargo.lock suppresses root Cargo.toml AND crates/*/Cargo.toml
    rust_ws = tmp_path / "rust-ws"
    (rust_ws / "crates" / "app").mkdir(parents=True)
    (rust_ws / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/app"]\n', encoding="utf-8")
    (rust_ws / "Cargo.lock").write_text(
        'version = 3\n[[package]]\nname = "serde"\nversion = "1.0.197"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
        encoding="utf-8",
    )
    (rust_ws / "crates" / "app" / "Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nserde = "1.0"\n',
        encoding="utf-8",
    )
    assert discover_lockfiles(rust_ws) == [(rust_ws / "Cargo.lock").resolve()]
    oracle_rust = oracle_extract_records(rust_ws, mode="dir")
    actual_rust = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for lf in discover_lockfiles(rust_ws)
        for pkg in extract_packages(lf, scan_root=rust_ws)
    }
    assert actual_rust == oracle_rust == {("crates.io", "serde", "1.0.197", False)}

    # Python workspaces: ancestor uv.lock / poetry.lock / pdm.lock / Pipfile.lock suppress nested pyproject.toml
    py_mono = tmp_path / "py-mono"
    for ws_dir, lock_name in (
        ("ws_uv", "uv.lock"),
        ("ws_poetry", "poetry.lock"),
        ("ws_pdm", "pdm.lock"),
        ("ws_pipfile", "Pipfile.lock"),
    ):
        base = py_mono / ws_dir
        (base / "packages" / "member").mkdir(parents=True)
        (base / lock_name).write_text("{}", encoding="utf-8")
        (base / "pyproject.toml").write_text('[project]\nname = "root"\n', encoding="utf-8")
        (base / "packages" / "member" / "pyproject.toml").write_text(
            '[project]\nname = "member"\n', encoding="utf-8"
        )
    # Sibling standalone project without any ancestor lockfile MUST still be discovered
    standalone = py_mono / "standalone"
    standalone.mkdir(parents=True)
    (standalone / "pyproject.toml").write_text('[project]\nname = "alone"\n', encoding="utf-8")

    discovered_rel = {
        p.relative_to(py_mono.resolve()).as_posix() for p in discover_lockfiles(py_mono)
    }
    assert discovered_rel == {
        "ws_uv/uv.lock",
        "ws_poetry/poetry.lock",
        "ws_pdm/pdm.lock",
        "ws_pipfile/Pipfile.lock",
        "standalone/pyproject.toml",
    }


def test_dotnet_csproj_loads_ancestor_directory_build_props_with_precedence_and_boundary(
    tmp_path: Path,
) -> None:
    # Outside scan_root: MUST NOT leak into repo scan
    (tmp_path / "Directory.Build.props").write_text(
        "<Project><PropertyGroup><OutsideVer>9.9.9</OutsideVer></PropertyGroup></Project>\n",
        encoding="utf-8",
    )

    repo = tmp_path / "repo"
    (repo / "src" / "App").mkdir(parents=True)
    (repo / "Directory.Build.props").write_text(
        """<Project>
  <PropertyGroup>
    <NewtonsoftVer>13.0.3</NewtonsoftVer>
    <SharedVer>1.0.0</SharedVer>
    <DirectVer>2.0.0</DirectVer>
  </PropertyGroup>
</Project>
""",
        encoding="utf-8",
    )
    (repo / "Directory.Packages.props").write_text(
        """<Project>
  <PropertyGroup>
    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
    <PkgPropsVer>4.0.0</PkgPropsVer>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Newtonsoft.Json" Version="$(NewtonsoftVer)" />
    <PackageVersion Include="Serilog" Version="$(SharedVer)" />
    <PackageVersion Include="NLog" Version="$(PkgPropsVer)" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    # Child Directory.Build.props overrides parent Directory.Build.props and parent Directory.Packages.props
    (repo / "src" / "Directory.Build.props").write_text(
        """<Project>
  <PropertyGroup>
    <SharedVer>3.1.1</SharedVer>
    <PkgPropsVer>4.1.0</PkgPropsVer>
  </PropertyGroup>
</Project>
""",
        encoding="utf-8",
    )
    csproj = repo / "src" / "App" / "App.csproj"
    csproj.write_text(
        """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" />
    <PackageReference Include="Serilog" />
    <PackageReference Include="NLog" />
    <PackageReference Include="Polly" Version="$(DirectVer)" />
    <PackageReference Include="LeakedPkg" Version="$(OutsideVer)" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )

    actual = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(csproj, scan_root=repo)
    }
    assert actual == {
        ("NuGet", "Newtonsoft.Json", "13.0.3", False),
        ("NuGet", "Serilog", "3.1.1", False),
        ("NuGet", "NLog", "4.1.0", False),
        ("NuGet", "Polly", "2.0.0", False),
    }

    # Standalone Directory.Packages.props also resolves $(Prop) from ancestor Directory.Build.props
    standalone_cpm = tmp_path / "cpm_standalone"
    standalone_cpm.mkdir()
    (standalone_cpm / "Directory.Build.props").write_text(
        "<Project><PropertyGroup><AutoVer>12.0.1</AutoVer></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    cpm_file = standalone_cpm / "Directory.Packages.props"
    cpm_file.write_text(
        """<Project>
  <ItemGroup>
    <PackageVersion Include="AutoMapper" Version="$(AutoVer)" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    standalone_actual = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(cpm_file, scan_root=standalone_cpm)
    }
    assert standalone_actual == {("NuGet", "AutoMapper", "12.0.1", False)}


def test_nuget_maven_gradle_bracket_pin_unwrap_and_range_filtering(tmp_path: Path) -> None:
    # .csproj: exact [13.0.3] unwrapped; unpinned ranges/wildcards dropped
    csproj = tmp_path / "App.csproj"
    csproj.write_text(
        """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="[13.0.3]" />
    <PackageReference Include="RangePkg" Version="[14.0.0,15.0.0)" />
    <PackageReference Include="WildPkg" Version="14.*" />
    <PackageReference Include="PlusPkg" Version="1.2.+" />
    <PackageReference Include="CmpPkg" Version=">=1.0.0" />
    <PackageReference Include="Serilog" Version="3.1.1" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev) for p in extract_packages(csproj)
    } == {
        ("NuGet", "Newtonsoft.Json", "13.0.3", False),
        ("NuGet", "Serilog", "3.1.1", False),
    }

    # Directory.Packages.props: exact [13.0.3] unwrapped; ranges/wildcards dropped
    cpm = tmp_path / "Directory.Packages.props"
    cpm.write_text(
        """<Project>
  <ItemGroup>
    <PackageVersion Include="Newtonsoft.Json" Version="[13.0.3]" />
    <PackageVersion Include="RangePkg" Version="[14.0.0,15.0.0)" />
    <PackageVersion Include="WildPkg" Version="14.*" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev) for p in extract_packages(cpm)
    } == {("NuGet", "Newtonsoft.Json", "13.0.3", False)}

    # pom.xml: exact [2.0.0] unwrapped; range [1.0.0,2.0.0) blanked out
    pom = tmp_path / "pom.xml"
    pom.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency><groupId>com.a</groupId><artifactId>exact</artifactId><version>[2.0.0]</version></dependency>
    <dependency><groupId>com.a</groupId><artifactId>range</artifactId><version>[1.0.0,2.0.0)</version></dependency>
    <dependency><groupId>com.a</groupId><artifactId>normal</artifactId><version>3.0.0</version></dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev) for p in extract_packages(pom)
    } == {
        ("Maven", "com.a:exact", "2.0.0", False),
        ("Maven", "com.a:range", "", False),
        ("Maven", "com.a:normal", "3.0.0", False),
    }

    # libs.versions.toml: exact [2.0.0] unwrapped; ranges/wildcards/+ blanked out
    catalog = tmp_path / "libs.versions.toml"
    catalog.write_text(
        """[versions]
exact = "[2.0.0]"
rng = "[1.0.0,2.0.0)"
dyn = "1.2.+"
wild = "14.*"
norm = "3.0.0"

[libraries]
exact = { module = "com.a:exact", version.ref = "exact" }
rng = { module = "com.a:range", version.ref = "rng" }
dyn = { module = "com.a:dyn", version.ref = "dyn" }
wild = { module = "com.a:wild", version.ref = "wild" }
norm = { module = "com.a:normal", version.ref = "norm" }
""",
        encoding="utf-8",
    )
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev) for p in extract_packages(catalog)
    } == {
        ("Maven", "com.a:exact", "2.0.0", False),
        ("Maven", "com.a:range", "", False),
        ("Maven", "com.a:dyn", "", False),
        ("Maven", "com.a:wild", "", False),
        ("Maven", "com.a:normal", "3.0.0", False),
    }


def test_requirements_txt_include_confined_to_scan_root(tmp_path: Path) -> None:
    (tmp_path / "outside.txt").write_text("leaked-pkg==1.0.0\n", encoding="utf-8")

    repo = tmp_path / "repo"
    (repo / "sub").mkdir(parents=True)
    (repo / "sub" / "extra.txt").write_text(
        "click==8.1.7\n-r ../../outside.txt\n", encoding="utf-8"
    )
    req = repo / "requirements.txt"
    req.write_text(
        "requests==2.31.0\n-r sub/extra.txt\n--requirement ../outside.txt\n",
        encoding="utf-8",
    )

    actual = {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(req, scan_root=repo)
    }
    assert actual == {
        ("PyPI", "requests", "2.31.0", False),
        ("PyPI", "click", "8.1.7", False),
    }


def test_pom_xml_same_pom_duplicate_scopes_promote_non_dev(tmp_path: Path) -> None:
    pom = tmp_path / "pom.xml"
    pom.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>dup-scopes</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.12</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.12</version>
    </dependency>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>33.1.0-jre</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>33.1.0-jre</version>
      <scope>runtime</scope>
    </dependency>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.10.2</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )
    actual = {
        (p.ecosystem, p.name, p.version, p.is_dev) for p in extract_packages(pom)
    }
    assert actual == {
        ("Maven", "org.slf4j:slf4j-api", "2.0.12", False),
        ("Maven", "com.google.guava:guava", "33.1.0-jre", False),
        ("Maven", "org.junit.jupiter:junit-jupiter", "5.10.2", True),
    }


def test_secondary_manifest_symlinks_escaping_scan_root_are_skipped(tmp_path: Path) -> None:
    """Symlinked secondary manifests escaping scan_root must not be read across Maven/.NET/Rust."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "pom.xml").write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>secret-bom</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>2.17.1</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
""",
        encoding="utf-8",
    )
    (outside / "Directory.Packages.props").write_text(
        '<Project><ItemGroup><PackageVersion Include="LeakedCpm" Version="1.0.0" /></ItemGroup></Project>\n',
        encoding="utf-8",
    )
    (outside / "Directory.Build.props").write_text(
        "<Project><PropertyGroup><LeakedVer>9.9.9</LeakedVer></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    (outside / "Cargo.toml").write_text(
        '[workspace.dependencies]\nanyhow = "1.0.81"\n',
        encoding="utf-8",
    )

    repo = tmp_path / "repo"
    (repo / "bom").mkdir(parents=True)
    (repo / "src" / "App").mkdir(parents=True)
    (repo / "standalone_cpm").mkdir(parents=True)
    (repo / "crates" / "app").mkdir(parents=True)

    try:
        (repo / "bom" / "pom.xml").symlink_to(outside / "pom.xml")
        (repo / "Directory.Packages.props").symlink_to(outside / "Directory.Packages.props")
        (repo / "Directory.Build.props").symlink_to(outside / "Directory.Build.props")
        (repo / "Cargo.toml").symlink_to(outside / "Cargo.toml")
    except OSError:
        pytest.skip("Symlinks not supported in this test environment")

    # 1. Maven index_repo_poms skips symlinked pom.xml escaping scan_root
    assert index_repo_poms(repo) == {}

    # 2. .csproj skips symlinked Directory.Packages.props and Directory.Build.props escaping scan_root
    csproj = repo / "src" / "App" / "App.csproj"
    csproj.write_text(
        """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="LeakedCpm" />
    <PackageReference Include="LeakedBuildProp" Version="$(LeakedVer)" />
    <PackageReference Include="LocalPkg" Version="2.0.0" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(csproj, scan_root=repo)
    } == {("NuGet", "LocalPkg", "2.0.0", False)}

    # 3. Standalone Directory.Packages.props skips symlinked Directory.Build.props escaping scan_root
    standalone_cpm = repo / "standalone_cpm" / "Directory.Packages.props"
    standalone_cpm.write_text(
        """<Project>
  <ItemGroup>
    <PackageVersion Include="LeakedBuildProp" Version="$(LeakedVer)" />
    <PackageVersion Include="PinnedPkg" Version="3.0.0" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(standalone_cpm, scan_root=repo)
    } == {("NuGet", "PinnedPkg", "3.0.0", False)}

    # 4. Rust Cargo.toml skips symlinked ancestor workspace Cargo.toml escaping scan_root
    member_cargo = repo / "crates" / "app" / "Cargo.toml"
    member_cargo.write_text(
        """[package]
name = "app"
version = "0.1.0"

[dependencies]
anyhow = { workspace = true }
serde = "1.0.197"
""",
        encoding="utf-8",
    )
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(member_cargo, scan_root=repo)
    } == {("crates.io", "serde", "1.0.197", False)}


def test_cyclic_symlinks_in_secondary_manifests_are_skipped_gracefully(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cyclic symlinks (raising RuntimeError on Python 3.12 / ELOOP) must be skipped cleanly."""
    repo = tmp_path / "repo"
    (repo / "bom").mkdir(parents=True)
    (repo / "child").mkdir(parents=True)
    (repo / "src" / "App").mkdir(parents=True)
    (repo / "standalone_cpm").mkdir(parents=True)
    (repo / "crates" / "app").mkdir(parents=True)

    try:
        (repo / "bom" / "pom.xml").symlink_to(repo / "bom" / "pom.xml")
        (repo / "Directory.Packages.props").symlink_to(repo / "Directory.Packages.props")
        (repo / "Directory.Build.props").symlink_to(repo / "Directory.Build.props")
        (repo / "Cargo.toml").symlink_to(repo / "Cargo.toml")
        (repo / "loop.txt").symlink_to(repo / "loop.txt")
    except OSError:
        pytest.skip("Symlinks not supported in this test environment")

    child_pom = repo / "child" / "pom.xml"
    child_pom.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>loop-parent</artifactId>
    <version>1.0.0</version>
    <relativePath>../bom/pom.xml</relativePath>
  </parent>
  <artifactId>child</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.12</version>
    </dependency>
  </dependencies>
</project>
""",
        encoding="utf-8",
    )
    csproj = repo / "src" / "App" / "App.csproj"
    csproj.write_text(
        """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="LocalPkg" Version="2.0.0" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    standalone_cpm = repo / "standalone_cpm" / "Directory.Packages.props"
    standalone_cpm.write_text(
        """<Project>
  <ItemGroup>
    <PackageVersion Include="PinnedPkg" Version="3.0.0" />
  </ItemGroup>
</Project>
""",
        encoding="utf-8",
    )
    member_cargo = repo / "crates" / "app" / "Cargo.toml"
    member_cargo.write_text(
        """[package]
name = "app"
version = "0.1.0"

[dependencies]
anyhow = { workspace = true }
serde = "1.0.197"
""",
        encoding="utf-8",
    )
    req = repo / "requirements.txt"
    req.write_text("requests==2.31.0\n-r loop.txt\n", encoding="utf-8")

    # Simulate Python 3.12's RuntimeError on cyclic symlink resolution across all Python versions
    orig_resolve = Path.resolve
    cyclic_names = {"loop.txt", "Directory.Packages.props", "Directory.Build.props"}

    def resolve_raising_on_cycles(self: Path, strict: bool = False) -> Path:
        if (
            self.is_symlink()
            and (
                self.name in cyclic_names
                or (self.name == "pom.xml" and self.parent.name == "bom")
                or (self.name == "Cargo.toml" and self.parent == repo.resolve())
            )
        ):
            raise RuntimeError(f"Symlink loop from {self}")
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", resolve_raising_on_cycles)

    assert index_repo_poms(repo) == {
        "com.example:child:1.0.0": orig_resolve(child_pom),
    }
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(child_pom, scan_root=repo)
    } == {("Maven", "org.slf4j:slf4j-api", "2.0.12", False)}
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(csproj, scan_root=repo)
    } == {("NuGet", "LocalPkg", "2.0.0", False)}
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(standalone_cpm, scan_root=repo)
    } == {("NuGet", "PinnedPkg", "3.0.0", False)}
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(member_cargo, scan_root=repo)
    } == {("crates.io", "serde", "1.0.197", False)}
    assert {
        (p.ecosystem, p.name, p.version, p.is_dev)
        for p in extract_packages(req, scan_root=repo)
    } == {("PyPI", "requests", "2.31.0", False)}
