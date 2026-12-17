"""Utilitários compartilhados pelos testes.

Servidores HTTP/HTTPS efêmeros em ``127.0.0.1`` com porta aleatória, para que
a suíte funcione offline e sem tocar em qualquer rede externa.
"""

from __future__ import annotations

import http.server
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class DemoHandler(http.server.BaseHTTPRequestHandler):
    """Handler configurável para simular cenários de laboratório."""

    server_version = "AutoReconTest/1.0"
    sys_version = ""
    # Controle de comportamento (definido por subclasse/teste).
    security_headers: dict[str, str] = {}
    soft_404_paths: set[str] = {"/security.txt", "/humans.txt", "/ads.txt"}
    head_status: int = 0  # 0 = normal; 405/501 = HEAD não implementado
    title: str = "Demo Lab"

    def address_string(self):  # noqa: D401 - evita reverse DNS (lento no Windows)
        return self.client_address[0]

    def do_HEAD(self):  # noqa: N802
        if self.head_status:
            self.send_response(self.head_status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self._respond(head=True)

    def do_GET(self):  # noqa: N802
        self._respond(head=False)

    def _respond(self, head: bool) -> None:
        if self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin\nDisallow: /backup\n"
            ctype = "text/plain"
        elif self.path == "/.well-known/security.txt":
            body = b"Contact: mailto:security@lab.local\nExpires: 2030-01-01T00:00:00Z\n"
            ctype = "text/plain"
        elif self.path == "/sitemap.xml":
            body = b"<?xml version='1.0'?><urlset></urlset>"
            ctype = "application/xml"
        elif self.path in self.soft_404_paths:
            body = b"<html><head><title>Not found</title></head><body>404</body></html>"
            ctype = "text/html; charset=utf-8"
        else:
            body = (
                f"<!doctype html><html><head><title>{self.title}</title></head>"
                "<body><h1>Demo</h1></body></html>"
            ).encode("utf-8")
            ctype = "text/html; charset=utf-8"

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in self.security_headers.items():
            self.send_header(key, value)
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def log_message(self, fmt, *args):  # noqa: A003 - silencioso nos testes
        pass


class DemoServer:
    """Servidor de laboratório em thread (HTTP ou HTTPS)."""

    def __init__(self, handler_cls=None, tls: bool = False) -> None:
        self.handler_cls = handler_cls or DemoHandler
        self.tls = tls
        self.port = _free_port()
        self._httpd: _Server | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "DemoServer":
        self._httpd = _Server(("127.0.0.1", self.port), self.handler_cls)
        if self.tls:
            self._httpd.socket = self._server_ssl_context().wrap_socket(
                self._httpd.socket, server_side=True
            )
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()

    @property
    def base_url(self) -> str:
        scheme = "https" if self.tls else "http"
        return f"{scheme}://127.0.0.1:{self.port}"

    @staticmethod
    def _server_ssl_context() -> ssl.SSLContext:
        """Gera cert autoassinado com openssl (se disponível)."""
        cert_dir = Path(__file__).parent / ".certs"
        cert_dir.mkdir(exist_ok=True)
        cert_file = cert_dir / "cert.pem"
        key_file = cert_dir / "key.pem"
        if not cert_file.exists():
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key_file), "-out", str(cert_file),
                    "-days", "1", "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1",
                ],
                check=True,
                capture_output=True,
            )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        return ctx


def find_closed_port() -> int:
    """Retorna uma porta livre em loopback (para simular porta fechada)."""
    return _free_port()


def run_cli(args: list[str], *, input_text: str = "", timeout: int = 60) -> subprocess.CompletedProcess:
    """Executa o CLI via ``python -m autorecon`` em subprocesso."""
    return subprocess.run(
        [sys.executable, "-m", "autorecon", *args],
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        cwd=str(Path(__file__).resolve().parent.parent),
    )
