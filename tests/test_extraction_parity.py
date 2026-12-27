"""Layer A: 100% offline differential extraction parity against real osv-scanner 2.7.0."""

from __future__ import annotations

import json
import warnings
from pathlib import Path

import pytest

from py_osv_scanner.parsers import extract_packages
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
    expected = oracle_extract_records(oracle_target, mode=mode, lockfile_spec=spec)

    py_osv_scanner_input: str | Path = spec if spec else primary_file
    actual = {
        (pkg.ecosystem, pkg.name, pkg.version, pkg.is_dev)
        for pkg in extract_packages(py_osv_scanner_input)
    }

    missing = expected - actual
    spurious = actual - expected
    assert not missing and not spurious, (
        f"Parity mismatch for {case_name}:\n  missing={sorted(missing)}\n  spurious={sorted(spurious)}"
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
        "my-app": False,
        "requests": False,
        "urllib3": False,  # shared by prod + dev -> runtime wins
        "pytest": True,
        "pluggy": True,  # transitive dev-only
    }

    # Also verify this repository's own uv.lock marks dev tools (pytest/mypy/ruff) as is_dev=True
    repo_uv_lock = Path(__file__).resolve().parent.parent / "uv.lock"
    if repo_uv_lock.is_file():
        repo_by_name = {p.name: p.is_dev for p in extract_packages(repo_uv_lock)}
        assert repo_by_name.get("pytest") is True
        assert repo_by_name.get("mypy") is True
        assert repo_by_name.get("py-osv-scanner") is False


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
