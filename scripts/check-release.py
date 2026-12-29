"""Check release metadata and bundled documents without accessing the network."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def require(ok, message):
    if not ok:
        raise SystemExit(f"Release check failed: {message}")


def main():
    brand = tomllib.loads(read("brand.toml"))["brand"]
    cargo = tomllib.loads(read("Cargo.toml"))["workspace"]
    conf = json.loads(read("apps/desktop/src-tauri/tauri.conf.json"))
    version = cargo["package"]["version"]
    require(conf["version"] == version, "Tauri version")
    require(conf["identifier"] == brand["app_id"], "application identity")
    require(conf["mainBinaryName"] == brand["binary_name"], "executable name")
    require(conf["productName"] == brand["app_name"], "display name")
    require(cargo["package"]["license-file"] == "LICENSE", "Cargo license")
    require(brand["repository_url"] == cargo["package"]["repository"], "Cargo URL")
    fallback = read("apps/desktop/src/lib/brand.ts")
    for field in ("license", "repository_url", "app_id", "upstream_kernel_repo"):
        require(f'{field}: "{brand[field]}"' in fallback, f"renderer {field}")
    for path in ("package.json", "apps/desktop/package.json"):
        pkg = json.loads(read(path))
        require(pkg["private"] is True and pkg["version"] == version, path)
        require(pkg["license"].startswith("SEE LICENSE IN "), path)
        target = ROOT / Path(path).parent / pkg["license"].removeprefix("SEE LICENSE IN ")
        require(target.resolve() == ROOT / "LICENSE", f"{path} license path")
    for member in cargo["members"]:
        manifest = tomllib.loads(read(f"{member}/Cargo.toml"))["package"]
        require(manifest["license-file"]["workspace"], member)
        require(manifest["publish"] is False, member)
    for path in ("LICENSE", "COMMERCIAL.md", "SECURITY.md", "PRIVACY.md"):
        text = read(path)
        require(text.strip() and "[NAME]" not in text and "[EMAIL]" not in text, path)
    repo = brand["repository_url"]
    guides = ("docs/BUILD.md", "docs/ARCHITECTURE.md")
    for path in ("README.md", "README.zh-CN.md", *guides, "COMMERCIAL.md", "PRIVACY.md", "SECURITY.md"):
        text = read(path)
        require(text.strip(), f"empty document: {path}")
        for link in re.findall(r"\]\(([^)]+)\)", text):
            if link.startswith(("https://", "#")):
                continue
            target = (ROOT / path).parent / link.split("#")[0]
            require(target.resolve().is_relative_to(ROOT) and target.exists(), f"{path} broken link: {link}")
    for path in ("README.md", "README.zh-CN.md"):
        text = read(path)
        for link in ("LICENSE", "COMMERCIAL.md", "THIRD_PARTY_NOTICES.txt", "SECURITY.md",
                     "PRIVACY.md", "docs/BUILD.md", f"{repo}/issues", f"{repo}/releases"):
            require(f"]({link})" in text, f"{path} link to {link}")
    require(brand["license"] in read("README.md"), "license name in README")
    require(f"]({repo}/security/advisories/new)" in read("SECURITY.md"), "private reporting link")
    release = read(".github/workflows/release.yml")
    portable = read("scripts/package-windows-portable.ps1")
    verify = read("scripts/verify-windows.ps1")
    for workflow in (release, read(".github/workflows/ci.yml")):
        for script in ("stage-windows", "verify-windows", "smoke-windows"):
            require(f"./scripts/{script}.ps1" in workflow, script)
    for name in ("LICENSE", "THIRD_PARTY_NOTICES.txt"):
        require((ROOT / name).stat().st_size > 0, name)
        require(conf["bundle"]["resources"]["../../../" + name] == name, name)
        require(f"'{name}'" in portable and f"'{name}'" in verify, name)
    require("draft: true" in release, "release must start as a draft")
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        for action in re.findall(r"^\s+uses:\s+(\S+)", path.read_text(), re.M):
            require(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action), action)
    for path in ("crates/cfm-fingerprint/assets", "tests/e2e/fixtures"):
        data = (ROOT / path / "properties_v159.json").read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        require(digest in read("THIRD_PARTY_NOTICES.txt"), f"{path} schema origin")
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).split(b"\0")
    for raw in tracked:
        path = raw.decode()
        require(not path.startswith(("docs/archive/", "docs/reports/", "web-concepts/")), path)
        require(not re.search(r"\.(exe|pdb|msi|bundle|pfx|p12|key|mmdb|onp|log)$", path, re.I), path)
    print(f"Release metadata, notices and packaging checks passed for {version}")


if __name__ == "__main__":
    main()
