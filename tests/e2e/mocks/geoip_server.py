"""Local GeoIP / Exit-IP Echo Mock Server injected via `CFM_GEOIP_ENDPOINTS`.

Supports multi-route primary/fallback configurations, HTTP 500/timeout/invalid_json faults,
IP-only responses (to verify offline `.mmdb` priority), and `proxy_only_url(...)` synthetic
hostnames that can only be reached through a mock proxy with `domain_map`.
"""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import time
from dataclasses import dataclass
from typing import Any, Literal

from mocks._net import ManagedServerBase


@dataclass(frozen=True)
class GeoIpRouteConfig:
    mode: Literal["ok", "ip_only", "status", "timeout", "invalid_json"] = "ok"
    ip: str = "203.0.113.42"
    country: str = "US"
    country_name: str = "United States"
    city: str = "New York"
    region: str = "New York"
    timezone: str = "America/New_York"
    latitude: float = 40.7128
    longitude: float = -74.0060
    status_code: int = 500
    delay_s: float = 10.0

    def to_payload_dict(self) -> dict[str, Any]:
        if self.mode == "ip_only":
            return {"ip": self.ip, "query": self.ip}
        return {
            "status": "success",
            "ip": self.ip,
            "query": self.ip,
            "country": self.country,
            "country_code": self.country,
            "countryCode": self.country,
            "country_name": self.country_name,
            "city": self.city,
            "region": self.region,
            "regionName": self.region,
            "timezone": self.timezone,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "lat": self.latitude,
            "lon": self.longitude,
            "loc": f"{self.latitude},{self.longitude}",
        }


US_NEW_YORK = GeoIpRouteConfig(
    ip="203.0.113.42",
    country="US",
    country_name="United States",
    city="New York",
    region="New York",
    timezone="America/New_York",
    latitude=40.7128,
    longitude=-74.0060,
)

DE_BERLIN = GeoIpRouteConfig(
    ip="198.51.100.77",
    country="DE",
    country_name="Germany",
    city="Berlin",
    region="Berlin",
    timezone="Europe/Berlin",
    latitude=52.5200,
    longitude=13.4050,
)

JP_TOKYO = GeoIpRouteConfig(
    ip="192.0.2.88",
    country="JP",
    country_name="Japan",
    city="Tokyo",
    region="Tokyo",
    timezone="Asia/Tokyo",
    latitude=35.6762,
    longitude=139.6503,
)

GB_LONDON = GeoIpRouteConfig(
    ip="198.51.100.42",
    country="GB",
    country_name="United Kingdom",
    city="London",
    region="England",
    timezone="Europe/London",
    latitude=51.5074,
    longitude=-0.1278,
)

IP_ONLY_GB = GeoIpRouteConfig(mode="ip_only", ip="198.51.100.42")
IP_ONLY_US = GeoIpRouteConfig(mode="ip_only", ip="198.51.100.4")


class _GeoIpHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


class MockGeoIpServer(ManagedServerBase):
    """Multi-route GeoIP HTTP server for `CFM_GEOIP_ENDPOINTS` injection."""

    def __init__(self, default_config: GeoIpRouteConfig = US_NEW_YORK) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self._default_config = default_config
        self._routes: dict[str, GeoIpRouteConfig] = {"/": default_config, "/geoip": default_config}
        self._requests: list[dict[str, Any]] = []

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._requests)

    def reset_requests(self) -> None:
        with self._lock:
            self._requests.clear()

    def add_route(self, path: str, config: GeoIpRouteConfig) -> str:
        norm = path if path.startswith("/") else "/" + path
        with self._lock:
            self._routes[norm] = config
        return self.url(norm)

    set_route = add_route

    def url(self, path: str = "/geoip") -> str:
        norm = path if path.startswith("/") else "/" + path
        return f"http://{self.host}:{self.port}{norm}"

    def proxy_only_url(self, path: str = "/geoip", synthetic_host: str = "geoip.camoufox.test") -> str:
        """Returns a URL using an unresolvable `.test` host that ONLY succeeds via mock proxy `domain_map`."""
        norm = path if path.startswith("/") else "/" + path
        return f"http://{synthetic_host}:{self.port}{norm}"

    def _build_server(self) -> socketserver.BaseServer:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                path_only = self.path.split("?", 1)[0]
                with outer._lock:
                    outer._requests.append(
                        {
                            "path": self.path,
                            "headers": dict(self.headers.items()),
                            "timestamp": time.time(),
                        }
                    )
                    cfg = outer._routes.get(path_only, outer._default_config)

                if cfg.mode == "timeout":
                    outer.shutdown_event.wait(cfg.delay_s)
                    try:
                        self.send_response(504)
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                    except OSError:
                        pass
                    return

                if cfg.mode == "status":
                    body = json.dumps({"error": "injected_fault", "status": cfg.status_code}).encode("utf-8")
                    self._send(cfg.status_code, "application/json", body)
                    return

                if cfg.mode == "invalid_json":
                    self._send(200, "application/json", b"{invalid_json")
                    return

                body = json.dumps(cfg.to_payload_dict()).encode("utf-8")
                self._send(200, "application/json", body)

            def _send(self, status: int, content_type: str, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

        return _GeoIpHTTPServer(("127.0.0.1", 0), Handler)
