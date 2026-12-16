from __future__ import annotations

import base64
import json
import logging
import os
import socket
import subprocess
import tempfile
import time
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import httpx

logger = logging.getLogger(__name__)


def _decode_base64_padded(data: str) -> str:
    cleaned = data.strip().replace("-", "+").replace("_", "/")
    padding = (-len(cleaned)) % 4
    return base64.b64decode(cleaned + ("=" * padding)).decode("utf-8")


def _parse_bool(value: str | None) -> bool:
    if value is None:
        return False
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _build_transport(net_type: str, qs: dict[str, list[str]], host_fallback: str) -> dict[str, Any] | None:
    net = (net_type or "tcp").lower()
    if net in {"tcp", "raw", "none", ""}:
        return None
    if net == "ws":
        host = qs.get("host", [""])[0] or host_fallback
        path = unquote(qs.get("path", ["/"])[0] or "/")
        transport: dict[str, Any] = {"type": "ws", "path": path}
        if host:
            transport["headers"] = {"Host": host}
        return transport
    if net == "grpc":
        service_name = unquote(qs.get("serviceName", qs.get("path", [""]))[0])
        return {"type": "grpc", "service_name": service_name}
    if net == "httpupgrade":
        host = qs.get("host", [""])[0] or host_fallback
        path = unquote(qs.get("path", ["/"])[0] or "/")
        transport = {"type": "httpupgrade", "path": path}
        if host:
            transport["host"] = host
        return transport
    raise ValueError(f"Unsupported transport type: {net}")


def uri_to_outbound(uri: str) -> dict[str, Any]:
    """Parse a mainstream proxy share URI into a sing-box outbound dict."""
    raw_uri = uri.strip()
    if not raw_uri:
        raise ValueError("Proxy URI is empty")

    parsed = urlparse(raw_uri)
    scheme = parsed.scheme.lower()
    qs = parse_qs(parsed.query)

    if scheme in {"hy2", "hysteria2"}:
        if not parsed.hostname:
            raise ValueError("Hysteria2 URI missing server hostname")
        password = unquote(parsed.username or "")
        if parsed.password:
            password = f"{password}:{unquote(parsed.password)}"
        outbound: dict[str, Any] = {
            "type": "hysteria2",
            "tag": "proxy",
            "server": parsed.hostname,
            "server_port": parsed.port or 443,
            "password": password,
            "tls": {
                "enabled": True,
                "server_name": qs.get("sni", [parsed.hostname])[0],
                "insecure": _parse_bool(qs.get("insecure", qs.get("allowInsecure", ["0"]))[0]),
            },
        }
        obfs_type = qs.get("obfs", [""])[0]
        if obfs_type and obfs_type.lower() != "none":
            outbound["obfs"] = {
                "type": obfs_type,
                "password": unquote(qs.get("obfs-password", [""])[0]),
            }
        if "upmbps" in qs:
            outbound["up_mbps"] = int(qs["upmbps"][0])
        if "downmbps" in qs:
            outbound["down_mbps"] = int(qs["downmbps"][0])
        return outbound

    if scheme == "vless":
        if not parsed.hostname or not parsed.username:
            raise ValueError("VLESS URI missing hostname or UUID")
        outbound = {
            "type": "vless",
            "tag": "proxy",
            "server": parsed.hostname,
            "server_port": parsed.port or 443,
            "uuid": unquote(parsed.username),
        }
        flow = qs.get("flow", [""])[0]
        if flow:
            outbound["flow"] = flow

        security = qs.get("security", ["none"])[0].lower()
        if security in {"tls", "reality"}:
            tls_cfg: dict[str, Any] = {
                "enabled": True,
                "server_name": qs.get("sni", [parsed.hostname])[0],
                "insecure": _parse_bool(qs.get("insecure", qs.get("allowInsecure", ["0"]))[0]),
            }
            alpn = qs.get("alpn", [""])[0]
            if alpn:
                tls_cfg["alpn"] = [item.strip() for item in alpn.split(",") if item.strip()]
            fp = qs.get("fp", ["chrome" if security == "reality" else ""])[0]
            if fp:
                tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
            if security == "reality":
                pbk = qs.get("pbk", [""])[0]
                if not pbk:
                    raise ValueError("VLESS Reality URI missing pbk (public_key)")
                tls_cfg["reality"] = {
                    "enabled": True,
                    "public_key": pbk,
                    "short_id": qs.get("sid", [""])[0],
                }
            outbound["tls"] = tls_cfg

        transport = _build_transport(qs.get("type", ["tcp"])[0], qs, parsed.hostname)
        if transport:
            outbound["transport"] = transport
        return outbound

    if scheme == "trojan":
        if not parsed.hostname or not parsed.username:
            raise ValueError("Trojan URI missing hostname or password")
        tls_cfg = {
            "enabled": True,
            "server_name": qs.get("sni", [parsed.hostname])[0],
            "insecure": _parse_bool(qs.get("insecure", qs.get("allowInsecure", ["0"]))[0]),
        }
        fp = qs.get("fp", [""])[0]
        if fp:
            tls_cfg["utls"] = {"enabled": True, "fingerprint": fp}
        outbound = {
            "type": "trojan",
            "tag": "proxy",
            "server": parsed.hostname,
            "server_port": parsed.port or 443,
            "password": unquote(parsed.username),
            "tls": tls_cfg,
        }
        transport = _build_transport(qs.get("type", ["tcp"])[0], qs, parsed.hostname)
        if transport:
            outbound["transport"] = transport
        return outbound

    if scheme == "ss":
        # Supports SIP002 (ss://base64(method:pwd)@host:port) and legacy (ss://base64(method:pwd@host:port))
        if parsed.hostname and parsed.username:
            userinfo = unquote(parsed.username)
            if ":" in userinfo:
                method, password = userinfo.split(":", 1)
            else:
                decoded = _decode_base64_padded(userinfo)
                method, password = decoded.split(":", 1)
            server = parsed.hostname
            port = parsed.port or 8388
        else:
            body = raw_uri[5:].split("#", 1)[0].split("?", 1)[0]
            decoded = _decode_base64_padded(body)
            creds, hostport = decoded.rsplit("@", 1)
            method, password = creds.split(":", 1)
            if hostport.startswith("["):
                server, port_str = hostport[1:].rsplit("]:", 1)
            else:
                server, port_str = hostport.rsplit(":", 1)
            port = int(port_str)
        return {
            "type": "shadowsocks",
            "tag": "proxy",
            "server": server,
            "server_port": port,
            "method": method,
            "password": password,
        }

    if scheme == "vmess":
        payload = raw_uri[8:].split("#", 1)[0]
        data = json.loads(_decode_base64_padded(payload))
        server = str(data["add"])
        port = int(data["port"])
        outbound = {
            "type": "vmess",
            "tag": "proxy",
            "server": server,
            "server_port": port,
            "uuid": str(data["id"]),
            "security": str(data.get("scy") or "auto"),
            "alter_id": int(data.get("aid") or 0),
        }
        if str(data.get("tls", "")).lower() == "tls":
            outbound["tls"] = {
                "enabled": True,
                "server_name": str(data.get("sni") or data.get("host") or server),
                "insecure": _parse_bool(str(data.get("skip-cert-verify", "0"))),
            }
        net = str(data.get("net") or "tcp").lower()
        mock_qs = {
            "host": [str(data.get("host") or "")],
            "path": [str(data.get("path") or "/")],
            "serviceName": [str(data.get("path") or "")],
        }
        transport = _build_transport(net, mock_qs, server)
        if transport:
            outbound["transport"] = transport
        return outbound

    raise ValueError(f"Unsupported proxy protocol: {scheme}")


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class SingBoxProxy:
    """Manages an isolated local sing-box process for a single account task."""

    def __init__(
        self,
        proxy_uri: str | None = None,
        proxy_outbound: dict[str, Any] | None = None,
        local_port: int | None = None,
        singbox_bin: str = "sing-box",
    ) -> None:
        if not proxy_uri and not proxy_outbound:
            raise ValueError("Either proxy_uri or proxy_outbound must be provided")
        self.proxy_uri = proxy_uri
        self.proxy_outbound = proxy_outbound
        self.local_port = local_port or find_free_port()
        self.singbox_bin = singbox_bin
        self.proc: subprocess.Popen[str] | None = None
        self.cfg_path: str | None = None

    @property
    def local_proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.local_port}"

    def build_config(self) -> dict[str, Any]:
        if self.proxy_outbound:
            outbound = dict(self.proxy_outbound)
            outbound["tag"] = "proxy"
        else:
            outbound = uri_to_outbound(self.proxy_uri or "")

        return {
            "log": {"level": "warn"},
            "inbounds": [
                {
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": self.local_port,
                }
            ],
            "outbounds": [
                outbound,
                {"type": "direct", "tag": "direct"},
            ],
            "route": {
                "final": "proxy",
            },
        }

    def _wait_for_port(self, timeout_s: float = 10.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self.proc and self.proc.poll() is not None:
                stderr_out = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"sing-box exited prematurely (code={self.proc.returncode}): {stderr_out.strip()}")
            try:
                with socket.create_connection(("127.0.0.1", self.local_port), timeout=0.5):
                    return
            except OSError:
                time.sleep(0.2)
        raise TimeoutError(f"Timed out waiting for sing-box on 127.0.0.1:{self.local_port}")

    def check_egress_ip(self, timeout_s: float = 15.0) -> str:
        endpoints = [
            "https://api.ipify.org?format=json",
            "https://ifconfig.me/ip",
        ]
        last_err: Exception | None = None
        with httpx.Client(proxy=self.local_proxy_url, timeout=timeout_s, follow_redirects=True) as client:
            for url in endpoints:
                try:
                    resp = client.get(url)
                    resp.raise_for_status()
                    if "json" in url:
                        return str(resp.json().get("ip", "")).strip()
                    return resp.text.strip()
                except Exception as exc:  # noqa: BLE001
                    last_err = exc
        raise RuntimeError(f"Proxy egress IP verification failed: {last_err}") from last_err

    def start(self) -> str:
        config = self.build_config()
        fd, self.cfg_path = tempfile.mkstemp(prefix="singbox_", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)

        logger.info("Starting sing-box on 127.0.0.1:%d", self.local_port)
        self.proc = subprocess.Popen(
            [self.singbox_bin, "run", "-c", self.cfg_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._wait_for_port()
        egress_ip = self.check_egress_ip()
        logger.info("sing-box ready, verified egress IP: %s", egress_ip)
        return egress_ip

    def stop(self) -> None:
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            finally:
                self.proc = None
        if self.cfg_path and os.path.exists(self.cfg_path):
            try:
                os.remove(self.cfg_path)
            except OSError:
                pass
            self.cfg_path = None
