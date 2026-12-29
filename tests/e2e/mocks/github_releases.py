"""Local GitHub Releases API & Asset Download Mock Server (`CFM_GITHUB_API_BASE` / `mirror_url`).

Faithfully mirrors live `daijro/camoucat` (formerly `daijro/camoufox`) release fixtures:
  - `font-bundle-v4` trap (`fonts-bundle-v4.tar.xz`)
  - `font-bundle-v1` trap (contains BOTH `fonts-bundle-v1.tar.xz` AND `camoufox-152.0.4-beta.31-*.zip`!)
  - `v160.0-draft.1` draft trap (`draft: true`)
  - `v159.0-beta.43` & `v158.0.1-beta.41` with native `digest: "sha256:..."` and `manifest.json` (`ubo`)
  - Opt-in `add_camoucat_release()`: renamed `camoucat-<ver>-<os>.<arch>.zip` assets (`>= v159.0-beta.45`)
  - Full HTTP `Range` (`206 Partial Content`), `interrupt_after_bytes`, `ignore_range_200`,
    `set_corrupt_checksum`, `set_throttle_bps`, `replace_asset_with_zip_slip`, and API error injection.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import re
import socketserver
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from mocks._net import ManagedServerBase, force_close_socket
from mocks.fake_camoufox import build_fake_kernel_zip, build_zip_slip_zip


class _ReleasesHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


class MockGitHubReleasesServer(ManagedServerBase):
    """Local mock GitHub Releases API and resumable asset download server."""

    def __init__(self, *, work_dir: Path | None = None, padding_bytes: int = 262144) -> None:
        super().__init__()
        self._owns_tmp = work_dir is None
        self._tmp_obj = tempfile.TemporaryDirectory(prefix="cfm_mock_gh_") if work_dir is None else None
        self._work_dir = Path(self._tmp_obj.name) if self._tmp_obj is not None else Path(work_dir)  # type: ignore[arg-type]
        self._work_dir.mkdir(parents=True, exist_ok=True)
        self._padding_bytes = padding_bytes

        self._lock = threading.Lock()
        self._releases: list[dict[str, Any]] = []
        self._asset_bytes: dict[tuple[str, str], bytes] = {}
        self._asset_sha256: dict[tuple[str, str], str] = {}

        # Fault injection controls
        self._interrupts: dict[str, dict[str, int]] = {}  # filename -> {"bytes": N, "remaining": times}
        self._ignore_range_200: set[str] = set()
        self._corrupt_checksum: set[str] = set()
        self._throttle_bps: int | None = None
        self._chunk_delay_s: float = 0.0
        self._api_error_status: int | None = None
        self._api_malformed_json: bool = False

        # Observability
        self.api_requests: list[dict[str, Any]] = []
        self.download_requests: list[dict[str, Any]] = []
        self.range_requests_seen: list[dict[str, Any]] = []

        self._seed_default_releases()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def mirror_url(self, prefix: str = "/mirror") -> str:
        norm = prefix if prefix.startswith("/") else "/" + prefix
        return f"http://{self.host}:{self.port}{norm}"

    def _register_asset(self, tag: str, filename: str, data: bytes, *, include_digest: bool = True) -> dict[str, Any]:
        digest_hex = hashlib.sha256(data).hexdigest()
        self._asset_bytes[(tag, filename)] = data
        self._asset_sha256[(tag, filename)] = digest_hex
        asset: dict[str, Any] = {
            "name": filename,
            "size": len(data),
            "content_type": "application/zip" if filename.endswith(".zip") else "application/octet-stream",
            "__tag": tag,
        }
        if include_digest:
            asset["digest"] = f"sha256:{digest_hex}"
        return asset

    def _build_manifest_bytes(self, tag: str) -> bytes:
        return json.dumps(
            {
                "schema": 1,
                "tag": tag,
                "source_digest": "000b3f32674fc12f2702fc788f6c3278",
                "commit": "f24d59ce091bb6a8abdb69a9a1943cba501020e9",
                "interface": 1,
                "ubo": {
                    "version": "1.75.4",
                    "url": "https://addons.mozilla.org/firefox/downloads/file/5203014/ublock_origin-1.75.4.xpi",
                    "sha256": "e2df503cce7cf5069130618c349695f62bdddb9eb8c189156d027269ae4ae267",
                },
            },
            indent=2,
        ).encode("utf-8")

    def _seed_default_releases(self) -> None:
        # 1. Non-browser trap #1: font-bundle-v4
        fb4_assets = [self._register_asset("font-bundle-v4", "fonts-bundle-v4.tar.xz", b"XZ_FAKE_FONT_BUNDLE_V4")]

        # 2. Non-browser trap #2: font-bundle-v1 (contains BOTH tar.xz AND camoufox zips!)
        trap_lin_zip, _ = build_fake_kernel_zip(
            self._work_dir / "trap-lin.zip", version="152.0.4-beta.31", platform="lin.x86_64", padding_bytes=4096
        )
        trap_win_zip, _ = build_fake_kernel_zip(
            self._work_dir / "trap-win.zip", version="152.0.4-beta.31", platform="win.x86_64", padding_bytes=4096
        )
        fb1_assets = [
            self._register_asset("font-bundle-v1", "fonts-bundle-v1.tar.xz", b"XZ_FAKE_FONT_BUNDLE_V1"),
            self._register_asset("font-bundle-v1", "camoufox-152.0.4-beta.31-lin.x86_64.zip", trap_lin_zip.read_bytes()),
            self._register_asset("font-bundle-v1", "camoufox-152.0.4-beta.31-win.x86_64.zip", trap_win_zip.read_bytes()),
        ]

        # 3. Draft release trap
        draft_lin_zip, _ = build_fake_kernel_zip(
            self._work_dir / "draft-lin.zip", version="160.0-draft.1", platform="lin.x86_64", padding_bytes=4096
        )
        draft_assets = [
            self._register_asset("v160.0-draft.1", "camoufox-160.0-draft.1-lin.x86_64.zip", draft_lin_zip.read_bytes())
        ]

        # 4. Valid latest release: v159.0-beta.43
        v159_lin, _ = build_fake_kernel_zip(
            self._work_dir / "v159-lin.zip",
            version="159.0-beta.43",
            platform="lin.x86_64",
            padding_bytes=self._padding_bytes,
        )
        v159_win, _ = build_fake_kernel_zip(
            self._work_dir / "v159-win.zip",
            version="159.0-beta.43",
            platform="win.x86_64",
            padding_bytes=self._padding_bytes,
        )
        v159_assets = [
            self._register_asset("v159.0-beta.43", "manifest.json", self._build_manifest_bytes("v159.0-beta.43")),
            self._register_asset("v159.0-beta.43", "camoufox-159.0-beta.43-lin.x86_64.zip", v159_lin.read_bytes()),
            self._register_asset("v159.0-beta.43", "camoufox-159.0-beta.43-win.x86_64.zip", v159_win.read_bytes()),
        ]

        # 5. Valid older release: v158.0.1-beta.41
        v158_lin, _ = build_fake_kernel_zip(
            self._work_dir / "v158-lin.zip",
            version="158.0.1-beta.41",
            platform="lin.x86_64",
            padding_bytes=self._padding_bytes,
        )
        v158_win, _ = build_fake_kernel_zip(
            self._work_dir / "v158-win.zip",
            version="158.0.1-beta.41",
            platform="win.x86_64",
            padding_bytes=self._padding_bytes,
        )
        v158_assets = [
            self._register_asset("v158.0.1-beta.41", "manifest.json", self._build_manifest_bytes("v158.0.1-beta.41")),
            self._register_asset("v158.0.1-beta.41", "camoufox-158.0.1-beta.41-lin.x86_64.zip", v158_lin.read_bytes()),
            self._register_asset("v158.0.1-beta.41", "camoufox-158.0.1-beta.41-win.x86_64.zip", v158_win.read_bytes()),
        ]

        self._releases = [
            {
                "id": 1001,
                "tag_name": "font-bundle-v4",
                "name": "Font Bundle v4",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-11-25T00:00:00Z",
                "assets": fb4_assets,
            },
            {
                "id": 1002,
                "tag_name": "font-bundle-v1",
                "name": "Font Bundle v1",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-10-01T00:00:00Z",
                "assets": fb1_assets,
            },
            {
                "id": 1003,
                "tag_name": "v160.0-draft.1",
                "name": "Draft 160",
                "draft": True,
                "prerelease": True,
                "published_at": "2026-11-26T00:00:00Z",
                "assets": draft_assets,
            },
            {
                "id": 1004,
                "tag_name": "v159.0-beta.43",
                "name": "Camoufox v159.0-beta.43",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-11-22T23:32:48Z",
                "assets": v159_assets,
            },
            {
                "id": 1005,
                "tag_name": "v158.0.1-beta.41",
                "name": "Camoufox v158.0.1-beta.41",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-11-10T12:00:00Z",
                "assets": v158_assets,
            },
        ]

    # --- Test fixture mutation & fault injection API ---

    def add_release_without_manifest(self, version: str = "155.0-beta.30") -> None:
        tag = version if version.startswith("v") else f"v{version}"
        ver_bare = tag.lstrip("v")
        lin_zip, _ = build_fake_kernel_zip(
            self._work_dir / f"{ver_bare}-lin.zip", version=ver_bare, platform="lin.x86_64", padding_bytes=8192
        )
        win_zip, _ = build_fake_kernel_zip(
            self._work_dir / f"{ver_bare}-win.zip", version=ver_bare, platform="win.x86_64", padding_bytes=8192
        )
        with self._lock:
            assets = [
                self._register_asset(tag, f"camoufox-{ver_bare}-lin.x86_64.zip", lin_zip.read_bytes()),
                self._register_asset(tag, f"camoufox-{ver_bare}-win.x86_64.zip", win_zip.read_bytes()),
            ]
            self._releases.append(
                {
                    "id": 1000 + len(self._releases) + 1,
                    "tag_name": tag,
                    "name": f"Camoufox {tag}",
                    "draft": False,
                    "prerelease": False,
                    "published_at": "2026-09-01T00:00:00Z",
                    "assets": assets,
                }
            )

    def add_camoucat_release(self, version: str = "159.0-beta.47", *, prerelease: bool = False) -> None:
        """Add an upstream-renamed release: `camoucat-` asset prefix and `camoucat-bin`/`camoucat.exe`."""
        tag = version if version.startswith("v") else f"v{version}"
        ver_bare = tag.lstrip("v")
        lin_zip, _ = build_fake_kernel_zip(
            self._work_dir / f"camoucat-{ver_bare}-lin.zip",
            version=ver_bare,
            platform="lin.x86_64",
            padding_bytes=8192,
            binary_stem="camoucat",
        )
        win_zip, _ = build_fake_kernel_zip(
            self._work_dir / f"camoucat-{ver_bare}-win.zip",
            version=ver_bare,
            platform="win.x86_64",
            padding_bytes=8192,
            binary_stem="camoucat",
        )
        with self._lock:
            assets = [
                self._register_asset(tag, "manifest.json", self._build_manifest_bytes(tag)),
                self._register_asset(tag, f"camoucat-{ver_bare}-lin.x86_64.zip", lin_zip.read_bytes()),
                self._register_asset(tag, f"camoucat-{ver_bare}-win.x86_64.zip", win_zip.read_bytes()),
            ]
            self._releases.insert(
                0,
                {
                    "id": 1000 + len(self._releases) + 1,
                    "tag_name": tag,
                    "name": f"Camoucat {tag}",
                    "draft": False,
                    "prerelease": prerelease,
                    "published_at": "2026-12-13T17:50:51Z",
                    "assets": assets,
                },
            )

    def add_release_missing_host_platform(self, version: str = "152.0.2-alpha") -> None:
        tag = version if version.startswith("v") else f"v{version}"
        ver_bare = tag.lstrip("v")
        with self._lock:
            assets = [
                self._register_asset(tag, f"camoufox-{ver_bare}-mac.arm64.zip", b"PK\x03\x04FAKE_MAC_ONLY"),
            ]
            self._releases.append(
                {
                    "id": 1000 + len(self._releases) + 1,
                    "tag_name": tag,
                    "name": f"Camoufox {tag}",
                    "draft": False,
                    "prerelease": True,
                    "published_at": "2026-08-01T00:00:00Z",
                    "assets": assets,
                }
            )

    def convert_release_to_sha256sums_only(self, tag: str = "v159.0-beta.43") -> None:
        """Strip native `asset.digest` and add a `SHA256SUMS` asset to verify fallback checksum resolution."""
        with self._lock:
            for rel in self._releases:
                if rel["tag_name"] != tag:
                    continue
                lines: list[str] = []
                for a in rel["assets"]:
                    a.pop("digest", None)
                    sha = self._asset_sha256.get((tag, a["name"]))
                    if sha:
                        lines.append(f"{sha}  {a['name']}")
                sums_bytes = ("\n".join(lines) + "\n").encode("utf-8")
                rel["assets"].append(self._register_asset(tag, "SHA256SUMS", sums_bytes, include_digest=False))

    def interrupt_after_bytes(self, filename: str, n_bytes: int, *, times: int = 1) -> None:
        with self._lock:
            self._interrupts[filename] = {"bytes": int(n_bytes), "remaining": int(times)}

    def set_ignore_range_200(self, filename: str, enabled: bool = True) -> None:
        with self._lock:
            if enabled:
                self._ignore_range_200.add(filename)
            else:
                self._ignore_range_200.discard(filename)

    def set_corrupt_checksum(self, filename: str, enabled: bool = True) -> None:
        with self._lock:
            if enabled:
                self._corrupt_checksum.add(filename)
            else:
                self._corrupt_checksum.discard(filename)

    def set_throttle_bps(self, bytes_per_sec: int | None) -> None:
        with self._lock:
            self._throttle_bps = bytes_per_sec

    def set_chunk_delay(self, delay_s: float) -> None:
        with self._lock:
            self._chunk_delay_s = float(delay_s)

    def replace_asset_with_zip_slip(
        self,
        tag: str,
        filename: str,
        *,
        evil_entries: tuple[str, ...] = ("../../escaped_kernel.txt",),
    ) -> str:
        """Swap asset with a zip-slip archive AND update its advertised `digest` so SHA-256 passes."""
        evil_path, evil_sha = build_zip_slip_zip(
            self._work_dir / f"evil_{tag}_{filename}",
            evil_entries=evil_entries,
            version=tag.lstrip("v"),
        )
        evil_bytes = evil_path.read_bytes()
        with self._lock:
            self._asset_bytes[(tag, filename)] = evil_bytes
            self._asset_sha256[(tag, filename)] = evil_sha
            for rel in self._releases:
                if rel["tag_name"] == tag:
                    for a in rel["assets"]:
                        if a["name"] == filename:
                            a["size"] = len(evil_bytes)
                            a["digest"] = f"sha256:{evil_sha}"
        return evil_sha

    def set_api_error(self, status_code: int | None = 503, *, malformed_json: bool = False) -> None:
        with self._lock:
            self._api_error_status = status_code
            self._api_malformed_json = malformed_json

    def get_asset_sha256(self, tag: str, filename: str) -> str:
        with self._lock:
            return self._asset_sha256[(tag, filename)]

    def get_asset_size(self, tag: str, filename: str) -> int:
        with self._lock:
            return len(self._asset_bytes[(tag, filename)])

    def _serialize_releases(self, base_prefix: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for rel in self._releases:
            rel_copy = {k: v for k, v in rel.items() if k != "assets"}
            assets_out = []
            for a in rel["assets"]:
                ac = {k: v for k, v in a.items() if k != "__tag"}
                tag = a["__tag"]
                ac["browser_download_url"] = f"{base_prefix}/releases/download/{tag}/{ac['name']}"
                if ac["name"] in self._corrupt_checksum and "digest" in ac:
                    ac["digest"] = "sha256:" + ("0" * 64)
                assets_out.append(ac)
            rel_copy["assets"] = assets_out
            out.append(rel_copy)
        return out

    def stop(self) -> None:
        super().stop()
        if self._tmp_obj is not None:
            try:
                self._tmp_obj.cleanup()
            except Exception:
                pass
            self._tmp_obj = None

    def _build_server(self) -> socketserver.BaseServer:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _strip_mirror_prefix(self, path: str) -> tuple[str, str]:
                clean = path.split("?", 1)[0]
                base_prefix = outer.base_url
                if clean.startswith("/mirror/"):
                    base_prefix = f"{outer.base_url}/mirror"
                    clean = clean[len("/mirror") :]
                clean = "/" + clean.lstrip("/")
                # Support both base-URL mirrors (`{mirror_url}/repos/...`) and
                # URL-prefix mirrors (`{mirror_url}/https://api.github.com/repos/...`,
                # `{mirror_url}/https://github.com/.../releases/download/...`, and
                # double-prefixed `{mirror_url}/http://127.0.0.1:.../mirror/releases/download/...`).
                while True:
                    next_clean = re.sub(r"^/+https?://[^/]+", "", clean)
                    if next_clean != clean:
                        clean = "/" + next_clean.lstrip("/")
                        if clean.startswith("/mirror/"):
                            clean = "/" + clean[len("/mirror") :].lstrip("/")
                        continue
                    break
                return base_prefix, clean

            def do_HEAD(self) -> None:
                self._serve_request(head_only=True)

            def do_GET(self) -> None:
                self._serve_request(head_only=False)

            def _serve_request(self, *, head_only: bool) -> None:
                base_prefix, route = self._strip_mirror_prefix(self.path)

                # 1. Releases API endpoint: /repos/<owner>/<repo>/releases
                if re.match(r"^/repos/[^/]+/[^/]+/releases/?$", route):
                    with outer._lock:
                        outer.api_requests.append(
                            {"path": self.path, "headers": dict(self.headers.items()), "ts": time.time()}
                        )
                        err_status = outer._api_error_status
                        malformed = outer._api_malformed_json
                        payload_obj = outer._serialize_releases(base_prefix)

                    if err_status is not None:
                        body = b'{"message":"Injected API fault"}'
                        self._send_simple(err_status, "application/json", body, head_only=head_only)
                        return
                    if malformed:
                        self._send_simple(200, "application/json", b"<html>not json", head_only=head_only)
                        return
                    body = json.dumps(payload_obj).encode("utf-8")
                    self._send_simple(200, "application/json", body, head_only=head_only)
                    return

                # 2. Asset download: /releases/download/<tag>/<filename> (or /<owner>/<repo>/releases/download/<tag>/<filename>)
                m = re.match(r"^(?:/[^/]+/[^/]+)?/releases/download/([^/]+)/([^/]+)$", route)
                if m:
                    tag, filename = m.group(1), m.group(2)
                    self._serve_asset(tag, filename, head_only=head_only)
                    return

                self._send_simple(404, "application/json", b'{"message":"Not Found"}', head_only=head_only)

            def _send_simple(self, status: int, content_type: str, body: bytes, *, head_only: bool) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if not head_only:
                    try:
                        self.wfile.write(body)
                    except OSError:
                        pass

            def _serve_asset(self, tag: str, filename: str, *, head_only: bool) -> None:
                with outer._lock:
                    data = outer._asset_bytes.get((tag, filename))
                    ignore_range = filename in outer._ignore_range_200
                    throttle = outer._throttle_bps
                    chunk_delay = outer._chunk_delay_s
                    interrupt_bytes: int | None = None
                    if not head_only and filename in outer._interrupts:
                        entry = outer._interrupts[filename]
                        if entry["remaining"] > 0:
                            entry["remaining"] -= 1
                            interrupt_bytes = entry["bytes"]
                    range_hdr = self.headers.get("Range")
                    outer.download_requests.append(
                        {
                            "tag": tag,
                            "filename": filename,
                            "method": self.command,
                            "range": range_hdr,
                            "ts": time.time(),
                        }
                    )

                if data is None:
                    self._send_simple(404, "application/json", b'{"message":"Asset Not Found"}', head_only=head_only)
                    return

                total = len(data)
                start = 0
                end = total - 1
                status = 200

                if range_hdr and not ignore_range:
                    rm = re.match(r"^bytes=(\d+)-(\d*)$", range_hdr.strip())
                    if rm:
                        req_start = int(rm.group(1))
                        req_end = int(rm.group(2)) if rm.group(2) else total - 1
                        if req_start >= total or req_start > req_end:
                            self.send_response(416)
                            self.send_header("Content-Range", f"bytes */{total}")
                            self.send_header("Content-Length", "0")
                            self.send_header("Connection", "close")
                            self.end_headers()
                            return
                        start = req_start
                        end = min(req_end, total - 1)
                        status = 206
                        with outer._lock:
                            outer.range_requests_seen.append(
                                {
                                    "tag": tag,
                                    "filename": filename,
                                    "start": start,
                                    "end": end,
                                    "total": total,
                                    "status": 206,
                                }
                            )

                slice_bytes = data[start : end + 1]
                self.send_response(status)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Accept-Ranges", "bytes")
                if status == 206:
                    self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                self.send_header("Content-Length", str(len(slice_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                if head_only:
                    return

                chunk_size = min(8192, max(256, throttle // 4)) if (throttle and throttle > 0) else 8192
                sent = 0
                try:
                    for offset in range(0, len(slice_bytes), chunk_size):
                        if outer.shutdown_event.is_set():
                            break
                        piece = slice_bytes[offset : offset + chunk_size]
                        if interrupt_bytes is not None and sent + len(piece) >= interrupt_bytes:
                            allowed = max(0, interrupt_bytes - sent)
                            if allowed > 0:
                                self.wfile.write(piece[:allowed])
                                self.wfile.flush()
                            # Cut TCP stream cleanly (FIN) before full Content-Length is delivered,
                            # guaranteeing client receives exact partial bytes followed by premature EOF!
                            force_close_socket(self.connection, rst=False)
                            return
                        self.wfile.write(piece)
                        self.wfile.flush()
                        sent += len(piece)
                        if chunk_delay > 0:
                            outer.shutdown_event.wait(chunk_delay)
                        elif throttle and throttle > 0:
                            outer.shutdown_event.wait(len(piece) / float(throttle))
                except OSError:
                    pass

        return _ReleasesHTTPServer(("127.0.0.1", 0), Handler)
