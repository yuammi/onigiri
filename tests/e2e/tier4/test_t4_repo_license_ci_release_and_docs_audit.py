"""Tier 4 Scenario T4-12: Repository Onigiri Community License 1.0, Branding, Zero-Telemetry, i18n Parity, CI/Release & Documentation Audit.

Features: F001, F002, F038, F041, F042, F043, F044.
"""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import ALL_55_ERROR_CODES
from harness.scenarios import flatten_json_keys

pytestmark = pytest.mark.tier4


def test_t4_12_repo_license_ci_release_and_docs_audit(repo_root: Path) -> None:
    """T4-12: Full repository compliance audit covering Onigiri Community License 1.0, brand.toml <-> tauri.conf.json, zero telemetry/.mmdb, 100% i18n & 55 ErrorCodes, ci.yml, release.yml, portable script, README SmartScreen, documentation, and clean git ls-files."""
    # 1. License & Branding
    lic = (repo_root / "LICENSE").read_text(encoding="utf-8")
    assert "Onigiri Community License" in lic and "Onigiri 社区许可" in lic

    brand = tomllib.loads((repo_root / "brand.toml").read_text(encoding="utf-8"))["brand"]
    req_brand_keys = (
        "app_name",
        "app_id",
        "product_slug",
        "binary_name",
        "data_dir_name",
        "archive_ext",
        "protocol_scheme",
        "upstream_kernel_repo",
        "license",
        "repository_url",
    )
    for k in req_brand_keys:
        assert brand.get(k), f"Missing brand.toml key {k!r}"

    tauri_conf = json.loads((repo_root / "apps" / "desktop" / "src-tauri" / "tauri.conf.json").read_text(encoding="utf-8"))
    assert tauri_conf.get("identifier") == brand["app_id"]
    assert tauri_conf.get("productName") == brand["app_name"]

    # 2. Zero telemetry & GeoIP compliance (opaque-box dependency manifests, lockfiles & app config ONLY)
    forbidden_scoped = ("@sentry/", "@amplitude/", "@segment/")
    forbidden_pkg_tokens = (
        "sentry",
        "posthog",
        "mixpanel",
        "amplitude-js",
        "segment-analytics",
        "analytics-node",
        "plausible-tracker",
        "matomo",
        "aptabase",
        "google-analytics",
        "gtag",
        "telemetry",
        "opentelemetry",
    )
    forbidden_domains = (
        "ingest.sentry.io",
        "api.segment.io",
        "cdn.segment.com",
        "app.posthog.com",
        "us.i.posthog.com",
        "eu.i.posthog.com",
        "api.mixpanel.com",
        "api-js.mixpanel.com",
        "google-analytics.com",
        "plausible.io",
    )

    def _check_pkg_names(names: set[str], src: Path) -> None:
        for pkg in sorted(names):
            low = pkg.lower()
            for pref in forbidden_scoped:
                assert not low.startswith(pref), f"Forbidden telemetry SDK package {pkg!r} found in {src}"
            for tok in forbidden_pkg_tokens:
                assert tok not in low, f"Forbidden telemetry SDK package {pkg!r} (matched {tok!r}) found in {src}"

    def _check_domains(raw_text: str, src: Path) -> None:
        low = raw_text.lower()
        for dom in forbidden_domains:
            assert dom not in low, f"Forbidden analytics collector domain {dom!r} found in {src}"

    # 2a. Cargo.toml manifests (root + crates/* + src-tauri)
    cargo_tomls = [
        p for p in repo_root.glob("**/Cargo.toml")
        if "target" not in p.parts and ".agents" not in p.parts and "node_modules" not in p.parts
    ]
    assert cargo_tomls, "Expected Cargo.toml manifests in workspace"
    for ct in cargo_tomls:
        raw = ct.read_text(encoding="utf-8")
        doc = tomllib.loads(raw)
        dep_names: set[str] = set()
        for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
            if isinstance(doc.get(sec), dict):
                dep_names.update(str(k) for k in doc[sec].keys())
        ws = doc.get("workspace")
        if isinstance(ws, dict) and isinstance(ws.get("dependencies"), dict):
            dep_names.update(str(k) for k in ws["dependencies"].keys())
        target_tbl = doc.get("target")
        if isinstance(target_tbl, dict):
            for tcfg in target_tbl.values():
                if isinstance(tcfg, dict):
                    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                        if isinstance(tcfg.get(sec), dict):
                            dep_names.update(str(k) for k in tcfg[sec].keys())
        _check_pkg_names(dep_names, ct)
        _check_domains(raw, ct)

    # 2b. Cargo.lock (if present) — inspect [[package]].name cleanly (never trips on `unicode-segmentation`)
    cargo_lock = repo_root / "Cargo.lock"
    if cargo_lock.is_file():
        lock_raw = cargo_lock.read_text(encoding="utf-8")
        lock_doc = tomllib.loads(lock_raw)
        lock_pkgs = {str(p["name"]) for p in lock_doc.get("package", []) if isinstance(p, dict) and "name" in p}
        _check_pkg_names(lock_pkgs, cargo_lock)
        _check_domains(lock_raw, cargo_lock)

    # 2c. package.json manifests (root + apps/*)
    pkg_jsons = [
        p for p in ([repo_root / "package.json"] + list(repo_root.glob("apps/*/package.json")))
        if p.is_file() and "node_modules" not in p.parts and ".agents" not in p.parts
    ]
    assert pkg_jsons, "Expected package.json manifests in workspace"
    for pj in pkg_jsons:
        raw = pj.read_text(encoding="utf-8")
        doc = json.loads(raw)
        npm_names: set[str] = set()
        for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            if isinstance(doc.get(sec), dict):
                npm_names.update(str(k) for k in doc[sec].keys())
        _check_pkg_names(npm_names, pj)
        _check_domains(raw, pj)

    # 2d. pnpm-lock.yaml (if present) — section-aware pnpm v9 lockfile parser covering 100% of
    # resolved `packages:` & `snapshots:` entries plus direct workspace deps under `importers:`,
    # skipping uninstalled optional `peerDependencies`/`peerDependenciesMeta` metadata blocks.
    pnpm_lock = repo_root / "pnpm-lock.yaml"
    if pnpm_lock.is_file():
        pl_raw = pnpm_lock.read_text(encoding="utf-8")
        pl_pkgs: set[str] = set()
        section: str | None = None
        sub_section: str | None = None
        dep_sections = {"dependencies", "devDependencies", "optionalDependencies", "packageManagerDependencies"}
        pkg_key_re = re.compile(r"^  ['\"]?(@?[a-zA-Z0-9][a-zA-Z0-9._/-]*?)(?:@[^'\":\s]+)?['\"]?:")
        dep_key_re = re.compile(r"^      ['\"]?(@?[a-zA-Z0-9][a-zA-Z0-9._/-]*?)['\"]?:")
        for line in pl_raw.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if line == "---":
                section = None
                sub_section = None
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent == 0:
                section = line.split(":", 1)[0].strip()
                sub_section = None
                continue
            if section in ("packages", "snapshots"):
                if indent == 2:
                    sub_section = None
                    m = pkg_key_re.match(line)
                    if m:
                        pl_pkgs.add(m.group(1))
                elif section == "snapshots" and indent == 4:
                    sub_section = line.split(":", 1)[0].strip()
                elif section == "snapshots" and indent == 6 and sub_section in dep_sections:
                    m = dep_key_re.match(line)
                    if m:
                        pl_pkgs.add(m.group(1))
            elif section == "importers":
                if indent == 2:
                    sub_section = None
                elif indent == 4:
                    sub_section = line.split(":", 1)[0].strip()
                elif indent == 6 and sub_section in dep_sections:
                    m = dep_key_re.match(line)
                    if m:
                        pl_pkgs.add(m.group(1))
        assert pl_pkgs, f"Expected resolved packages parsed from {pnpm_lock}"
        _check_pkg_names(pl_pkgs, pnpm_lock)
        _check_domains(pl_raw, pnpm_lock)

    # 2e. tauri.conf.json — check concrete collector domains and plugin keys
    tauri_conf_path = repo_root / "apps" / "desktop" / "src-tauri" / "tauri.conf.json"
    tauri_raw = tauri_conf_path.read_text(encoding="utf-8")
    _check_domains(tauri_raw, tauri_conf_path)
    plugins_tbl = tauri_conf.get("plugins")
    if isinstance(plugins_tbl, dict):
        _check_pkg_names({str(k) for k in plugins_tbl.keys()}, tauri_conf_path)

    tracked = subprocess.run(["git", "ls-files"], cwd=str(repo_root), capture_output=True, text=True, check=True).stdout.splitlines()
    assert not [f for f in tracked if f.endswith(".mmdb")], "Distribution violation: .mmdb tracked in git"

    # 3. 100% en-US / zh-CN i18n parity & all 55 ErrorCode variants
    locales_dir = repo_root / "apps" / "desktop" / "src" / "i18n" / "locales"
    en_flat = flatten_json_keys(json.loads((locales_dir / "en-US.json").read_text(encoding="utf-8")))
    zh_flat = flatten_json_keys(json.loads((locales_dir / "zh-CN.json").read_text(encoding="utf-8")))
    assert set(en_flat.keys()) == set(zh_flat.keys())
    assert all(isinstance(v, str) and v.strip() for v in en_flat.values())
    assert all(isinstance(v, str) and v.strip() for v in zh_flat.values())
    for code in ALL_55_ERROR_CODES:
        assert any(k.endswith(f".{code}") or k == code for k in en_flat), f"en-US missing ErrorCode {code!r}"
        assert any(k.endswith(f".{code}") or k == code for k in zh_flat), f"zh-CN missing ErrorCode {code!r}"

    # 4. CI Workflow (ci.yml)
    ci_txt = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for token in ("ubuntu-latest", "windows-latest", "cargo fmt", "--check", "cargo clippy", "-D warnings", "cargo test --workspace", "tauri build", "cancel-in-progress: true", "contents: read"):
        assert token in ci_txt, f"ci.yml missing {token!r}"
    non_comment_ci = "\n".join(
        re.split(r"\s+#", ln, maxsplit=1)[0]
        for ln in ci_txt.splitlines()
        if not ln.lstrip().startswith("#")
    )
    assert not re.search(r"(?<![A-Za-z0-9_-])libfuse2(?![A-Za-z0-9_-])", non_comment_ci), (
        "Obsolete Ubuntu 22.04 package `libfuse2` must NOT be installed in ci.yml (libfuse2t64 and comments are allowed)"
    )

    # 5. Release Workflow (release.yml) + Windows portable script + README SmartScreen
    rel_txt = (repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    for token in ("windows-latest", "contents: write", "SHA256SUMS.txt"):
        assert token in rel_txt, f"release.yml missing {token!r}"
    assert re.search(r"['\"]?v\*['\"]?", rel_txt)

    for workflow in (ci_txt, rel_txt):
        for step in ("stage-windows", "verify-windows", "smoke-windows"):
            assert f"run: ./scripts/{step}.ps1" in workflow
    stage = (repo_root / "scripts" / "stage-windows.ps1").read_text(encoding="utf-8")
    assert "& ./scripts/package-windows-portable.ps1" in stage
    ps1_txt = (repo_root / "scripts" / "package-windows-portable.ps1").read_text(encoding="utf-8")
    for token in ("onigiri.exe", "portable.flag", "data", "SHA256SUMS.txt"):
        assert token in ps1_txt, f"package-windows-portable.ps1 missing {token!r}"

    readme_txt = (repo_root / "README.md").read_text(encoding="utf-8")
    assert "Onigiri Community License 1.0" in readme_txt and "SmartScreen" in readme_txt and re.search(r"telemetry", readme_txt, re.I)

    # 6. Documentation & Git Hygiene
    for doc in ("docs/ARCHITECTURE.md", "docs/BUILD.md", "PRIVACY.md", "SECURITY.md"):
        p = repo_root / doc
        assert p.is_file() and len(p.read_text(encoding="utf-8").strip()) > 300, f"Missing or empty document {doc}"

    gi_txt = (repo_root / ".gitignore").read_text(encoding="utf-8")
    for pat in (".agents/", "PROJECT.md", "TEST_INFRA.md", "TEST_READY.md"):
        assert pat in gi_txt
    forbidden_tracked = [
        f for f in tracked if f.startswith(".agents/") or f in {"PROJECT.md", "TEST_INFRA.md", "TEST_READY.md"}
    ]
    assert forbidden_tracked == [], f"Coordination artifacts leaked into git tracking: {forbidden_tracked!r}"
