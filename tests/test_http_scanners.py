"""Testes das etapas HTTP, DNS, portas e arquivos públicos."""

from __future__ import annotations

import unittest

from autorecon.models import SchemeProbe
from autorecon.config import COMMON_PATHS
from autorecon.scanners.dns import resolve_target, check_tcp_reachability
from autorecon.scanners.http import analyze_headers, collect_http
from autorecon.scanners.ports import scan_ports
from autorecon.scanners.publicfiles import check_public_files
from autorecon.target import parse_target

from tests.helpers import DemoHandler, DemoServer, find_closed_port


class SecureHandler(DemoHandler):
    """Servidor que envia cabeçalhos de segurança e não tem soft-404."""

    security_headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
    }
    soft_404_paths = set()


class NoHeadHandler(DemoHandler):
    """Servidor que recusa HEAD com 405 (precisa de fallback GET)."""

    head_status = 405


class TestDnsAndReachability(unittest.TestCase):
    def test_resolve_ip_literal(self):
        dns = resolve_target(parse_target("127.0.0.1"))
        self.assertTrue(dns.resolved)
        self.assertEqual(dns.ipv4, ["127.0.0.1"])
        self.assertTrue(dns.is_ip)

    def test_resolve_localhost(self):
        dns = resolve_target(parse_target("localhost"))
        self.assertTrue(dns.resolved)

    def test_check_tcp_reachability_open_and_closed(self):
        with DemoServer() as srv:
            reachable, detail, err = check_tcp_reachability(["127.0.0.1"], ports=(srv.port,), timeout=2)
            self.assertTrue(reachable)
            self.assertIsNone(err)
            self.assertIn(str(srv.port), detail)

        closed = find_closed_port()
        reachable, detail, err = check_tcp_reachability(["127.0.0.1"], ports=(closed,), timeout=0.5)
        self.assertFalse(reachable)
        self.assertIsNotNone(err)


class TestHttpHeaders(unittest.TestCase):
    def test_demo_server_missing_headers(self):
        with DemoServer() as srv:
            target = parse_target(f"http://127.0.0.1:{srv.port}")
            probes, analyses = collect_http(target, scheme="http", timeout=3)
            self.assertEqual(len(probes), 1)
            probe = probes[0]
            self.assertTrue(probe.reachable)
            self.assertEqual(probe.status_code, 200)
            self.assertEqual(probe.server_header, "AutoReconTest/1.0")
            self.assertEqual(probe.title, "Demo Lab")

            analysis = analyses[0]
            self.assertEqual(len(analysis.missing), 8)
            self.assertEqual(len(analysis.present), 0)
            self.assertIn("server", analysis.info_disclosure)

    def test_secure_server_all_headers_present(self):
        with DemoServer(SecureHandler) as srv:
            target = parse_target(f"http://127.0.0.1:{srv.port}")
            _, analyses = collect_http(target, scheme="http", timeout=3)
            analysis = analyses[0]
            self.assertEqual(len(analysis.present), 8)
            self.assertEqual(len(analysis.missing), 0)

    def test_head_not_implemented_falls_back_to_get(self):
        with DemoServer(NoHeadHandler) as srv:
            target = parse_target(f"http://127.0.0.1:{srv.port}")
            probes, _ = collect_http(target, scheme="http", timeout=3)
            self.assertTrue(probes[0].reachable)
            self.assertEqual(probes[0].status_code, 200)
            self.assertEqual(probes[0].title, "Demo Lab")

    def test_hsts_via_http_is_flagged(self):
        probe = SchemeProbe(
            scheme="http",
            url="http://lab.local/",
            reachable=True,
            status_code=200,
            headers={
                "strict-transport-security": "max-age=3600",
                "content-security-policy": "default-src 'self' 'unsafe-inline'",
            },
        )
        analysis = analyze_headers(probe)
        hsts = next(f for f in analysis.findings if f.header == "Strict-Transport-Security")
        csp = next(f for f in analysis.findings if f.header == "Content-Security-Policy")
        self.assertTrue(hsts.present)
        self.assertIn("HTTP", hsts.note)
        self.assertIn("unsafe-*", csp.note)

    def test_unreachable_probe(self):
        closed = find_closed_port()
        probe = SchemeProbe(scheme="https", url=f"https://127.0.0.1:{closed}/", reachable=False, error="conexão recusada")
        analysis = analyze_headers(probe)
        self.assertEqual(analysis.findings, [])
        self.assertIsNotNone(analysis.error)


class TestRedirectSafety(unittest.TestCase):
    def test_same_host_and_scheme_helpers(self):
        from autorecon.http_util import _is_https_to_http, _same_host

        self.assertTrue(_same_host("http://lab.local/a", "http://lab.local/b"))
        self.assertFalse(_same_host("http://lab.local/a", "http://example.com/b"))
        self.assertTrue(_is_https_to_http("https://lab.local/a", "http://lab.local/b"))
        self.assertFalse(_is_https_to_http("https://lab.local/a", "https://lab.local/b"))

    def test_cross_host_redirect_blocked(self):
        from autorecon.http_util import http_request

        class RedirectHandler(DemoHandler):
            def _respond(self, head):
                if self.path == "/":
                    self.send_response(302)
                    self.send_header("Location", "http://example.com/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                super()._respond(head)

        with DemoServer(RedirectHandler) as srv:
            r = http_request("GET", f"http://127.0.0.1:{srv.port}/", timeout=3)
            self.assertEqual(r.status_code, 302)
            self.assertIsNotNone(r.error)
            self.assertIn("outro host", r.error)

    def test_same_host_redirect_is_followed(self):
        from autorecon.http_util import http_request

        class LocalRedirectHandler(DemoHandler):
            def _respond(self, head):
                if self.path == "/old":
                    self.send_response(302)
                    self.send_header("Location", "/robots.txt")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                super()._respond(head)

        with DemoServer(LocalRedirectHandler) as srv:
            r = http_request("GET", f"http://127.0.0.1:{srv.port}/old", timeout=3)
            self.assertIsNone(r.error)
            self.assertEqual(r.status_code, 200)
            self.assertTrue(r.final_url.endswith("/robots.txt"))
            self.assertIn("User-agent", r.body)


class TestPortScan(unittest.TestCase):
    def test_open_and_closed_ports(self):
        with DemoServer() as srv:
            closed = find_closed_port()
            result = scan_ports(
                "127.0.0.1",
                ports=[srv.port, closed],
                timeout=0.5,
                max_workers=4,
                progress=False,
            )
            self.assertEqual(result.scanned, 2)
            opened = [p.port for p in result.open_ports]
            self.assertIn(srv.port, opened)
            self.assertNotIn(closed, opened)

    def test_empty_port_list(self):
        result = scan_ports("127.0.0.1", ports=[], progress=False)
        self.assertEqual(result.scanned, 0)
        self.assertEqual(result.open_ports, [])


class TestPublicFiles(unittest.TestCase):
    def test_exposed_files_and_soft_404(self):
        with DemoServer() as srv:
            target = parse_target(f"http://127.0.0.1:{srv.port}")
            scan = check_public_files(target, scheme="http", timeout=3)
            self.assertEqual(scan.checked, len(COMMON_PATHS))
            by_path = {f.path: f for f in scan.files}

            self.assertTrue(by_path["/robots.txt"].accessible)
            self.assertIn("Disallow: /admin", by_path["/robots.txt"].preview)
            self.assertTrue(by_path["/.well-known/security.txt"].accessible)
            self.assertTrue(by_path["/sitemap.xml"].accessible)

            # Soft-404: 200 com HTML genérico não conta como exposto.
            self.assertFalse(by_path["/security.txt"].accessible)
            self.assertFalse(by_path["/humans.txt"].accessible)
            self.assertFalse(by_path["/ads.txt"].accessible)
            self.assertFalse(by_path["/favicon.ico"].accessible)

            # /.well-known/change-password é HTML por especificação: conta
            # como acessível se houver conteúdo.
            self.assertTrue(by_path["/.well-known/change-password"].accessible)

            exposed = {f.path for f in scan.exposed}
            self.assertEqual(
                exposed,
                {
                    "/robots.txt",
                    "/.well-known/security.txt",
                    "/sitemap.xml",
                    "/.well-known/change-password",
                },
            )

    def test_custom_paths(self):
        with DemoServer() as srv:
            target = parse_target(f"http://127.0.0.1:{srv.port}")
            scan = check_public_files(target, scheme="http", timeout=3, paths=["/robots.txt"])
            self.assertEqual(scan.checked, 1)
            self.assertTrue(scan.files[0].accessible)


if __name__ == "__main__":
    unittest.main()
