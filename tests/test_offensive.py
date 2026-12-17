"""Testes dos recursos ofensivos leves e dos novos comandos do CLI."""

from __future__ import annotations

import contextlib
import io
import json
import socket
import socketserver
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

from autorecon.models import (
    ExposureResult,
    HeaderAnalysis,
    ReconReport,
    RobotsDisclosureResult,
    TechFingerprint,
    TlsCertResult,
    utc_now,
)
from autorecon.recon import ScanOptions, run_recon
from autorecon.reporting.markdown_report import render_markdown, summarize_findings
from autorecon.scanners.offensive import (
    SENSITIVE_SERVICES,
    analyze_exposure,
    check_robots_disclosure,
    check_tls,
    detect_tech,
)
from autorecon.target import parse_target

from tests.helpers import DemoHandler, DemoServer, run_cli


class TestAnalyzeExposure(unittest.TestCase):
    def test_sensitive_ports_get_vectors(self):
        results = analyze_exposure([445, 80, 6379, 8080, 22])
        by_port = {r.port: r for r in results}
        self.assertIn(445, by_port)
        self.assertIn(6379, by_port)
        # Portas comuns sem risco especial não entram.
        self.assertNotIn(80, by_port)
        self.assertNotIn(8080, by_port)
        self.assertEqual(by_port[445].severity, "Crítica")
        self.assertTrue(by_port[445].vector)

    def test_unknown_port_ignored(self):
        self.assertEqual(analyze_exposure([12345]), [])

    def test_every_sensitive_port_has_vector(self):
        for port, (service, severity, vector) in SENSITIVE_SERVICES.items():
            self.assertTrue(service)
            self.assertIn(severity, {"Crítica", "Alta", "Média", "Baixa"})
            self.assertTrue(vector)


class TestTls(unittest.TestCase):
    def test_tls_on_closed_port_reports_error(self):
        from tests.helpers import find_closed_port

        result = check_tls("127.0.0.1", port=find_closed_port(), timeout=0.5)
        self.assertIsNotNone(result.error)
        self.assertIsNone(result.protocol)

    def test_tls_on_plain_http_port_reports_error(self):
        with DemoServer() as srv:
            result = check_tls("127.0.0.1", port=srv.port, timeout=1.0)
            self.assertIsNotNone(result.error)


class TestRobots(unittest.TestCase):
    def test_robots_disallow_paths_extracted(self):
        with DemoServer() as srv:
            target = parse_target(f"http://127.0.0.1:{srv.port}")
            result = check_robots_disclosure(target, scheme="http", port=srv.port, timeout=3)
        self.assertTrue(result.present)
        self.assertIn("/admin", result.disallowed_paths)
        self.assertIn("/backup", result.disallowed_paths)

    def test_robots_on_closed_port_reports_error(self):
        from tests.helpers import find_closed_port

        target = parse_target("127.0.0.1")
        result = check_robots_disclosure(
            target, scheme="http", port=find_closed_port(), timeout=0.5
        )
        self.assertFalse(result.present)
        self.assertIsNotNone(result.error)


class TestFingerprint(unittest.TestCase):
    def test_detect_tech_from_headers(self):
        analysis = HeaderAnalysis(
            scheme="http",
            url="http://example.test/",
            status_code=200,
            raw_headers={"server": "nginx/1.25", "x-powered-by": "PHP/8.2"},
        )
        fp = detect_tech([analysis])
        self.assertEqual(fp.server, "nginx/1.25")
        self.assertEqual(fp.powered_by, "PHP/8.2")
        self.assertIn("PHP", fp.technologies)
        self.assertIn("Nginx", fp.technologies)


class TestOffensiveIntegration(unittest.TestCase):
    def test_scan_with_check_flags_collects_offensive_data(self):
        with DemoServer() as srv:
            target = parse_target(f"http://127.0.0.1:{srv.port}")
            report = ReconReport(target=target.host, started_at=utc_now())
            with contextlib.redirect_stdout(io.StringIO()):
                run_recon(
                    target,
                    report,
                    options=ScanOptions(
                        ports=[srv.port],
                        port_timeout=0.4,
                        http_timeout=3,
                        scheme="http",
                        paths=["/robots.txt"],
                        check_robots=True,
                    ),
                )
            self.assertIsNotNone(report.robots_disclosure)
            self.assertIsNotNone(report.tech_fingerprint)
            self.assertTrue(report.robots_disclosure.present)

    def test_report_includes_offensive_sections(self):
        report = ReconReport(target="192.0.2.10", started_at=utc_now(), finished_at=utc_now())
        report.exposures = [
            ExposureResult(port=445, service="SMB", severity="Crítica", vector="Restrinja.")
        ]
        report.tls_cert = TlsCertResult(
            host="192.0.2.10",
            port=443,
            protocol="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
            subject="CN=lab",
            issuer="CN=lab",
            not_after="Jan 01 00:00:00 2030 GMT",
            days_to_expiry=1200,
        )
        report.robots_disclosure = RobotsDisclosureResult(
            base_url="https://192.0.2.10",
            url="https://192.0.2.10/robots.txt",
            status_code=200,
            present=True,
            disallowed_paths=["/admin", "/backup"],
        )
        report.tech_fingerprint = TechFingerprint(
            server="nginx/1.25", technologies=["Nginx"]
        )
        md = render_markdown(report)
        self.assertIn("### 2.6 Serviços sensíveis expostos", md)
        self.assertIn("### 2.7 Certificado TLS", md)
        self.assertIn("### 2.8 Divulgação via robots.txt", md)
        self.assertIn("### 2.9 Fingerprint passivo de tecnologias", md)
        self.assertIn("Serviço sensível exposto: SMB (445/tcp)", md)
        self.assertIn("/admin", md)

        titles = [f["title"] for f in summarize_findings(report)]
        self.assertIn("Serviço sensível exposto: SMB (445/tcp)", titles)
        self.assertIn("robots.txt revela caminhos internos", titles)

    def test_expired_certificate_is_finding(self):
        report = ReconReport(target="192.0.2.10", started_at=utc_now(), finished_at=utc_now())
        report.tls_cert = TlsCertResult(
            host="192.0.2.10", port=443, days_to_expiry=-3, not_after="Jan 01 00:00:00 2020 GMT"
        )
        titles = [f["title"] for f in summarize_findings(report)]
        self.assertIn("Certificado TLS expirado", titles)


class TestNewCliCommands(unittest.TestCase):
    def test_help_lists_new_commands(self):
        proc = run_cli(["--help"])
        self.assertEqual(proc.returncode, 0)
        for cmd in ("scan", "tls", "exposure", "fingerprint", "robots"):
            self.assertIn(cmd, proc.stdout)

    def test_fingerprint_command_json(self):
        with DemoServer() as srv:
            proc = run_cli(
                [
                    "fingerprint",
                    f"http://127.0.0.1:{srv.port}",
                    "--scheme", "http",
                    "--json",
                    "--yes",
                    "--no-color",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout[proc.stdout.index("{") :])
            self.assertIn("server", payload)
            self.assertIn("technologies", payload)

    def test_tls_command_json_on_closed_port(self):
        from tests.helpers import find_closed_port

        proc = run_cli(
            ["tls", "127.0.0.1", "--port", str(find_closed_port()), "--timeout", "0.3", "--json", "--yes", "--no-color"]
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout[proc.stdout.index("{") :])
        self.assertTrue(payload["error"])

    def test_robots_command_json(self):
        with DemoServer() as srv:
            proc = run_cli(
                [
                    "robots",
                    f"http://127.0.0.1:{srv.port}",
                    "--scheme", "http",
                    "--port", str(srv.port),
                    "--json",
                    "--yes",
                    "--no-color",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout[proc.stdout.index("{") :])
            self.assertTrue(payload["present"])
            self.assertIn("/admin", payload["disallowed_paths"])

    def test_exposure_command_runs_against_local_port(self):
        with DemoServer() as srv:
            proc = run_cli(
                [
                    "exposure",
                    "127.0.0.1",
                    "--ports", str(srv.port),
                    "--port-timeout", "0.3",
                    "--yes",
                    "--no-color",
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("Exposição de serviços", proc.stdout)

    def test_new_commands_require_confirmation(self):
        proc = run_cli(["robots", "127.0.0.1", "--no-color"], input_text="nao\n")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("cancelada", proc.stdout.lower())

    def test_invalid_target_on_new_command_exit_2(self):
        proc = run_cli(["tls", "bad host", "--yes"])
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
