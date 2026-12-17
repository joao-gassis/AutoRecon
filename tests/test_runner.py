"""Testes da orquestração (run_recon) e do relatório Markdown."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from datetime import datetime, timezone

from autorecon.models import ReconReport, utc_now
from autorecon.recon import ScanOptions, run_recon
from autorecon.reporting.markdown_report import (
    default_report_filename,
    render_markdown,
    summarize_findings,
    write_report,
)
from autorecon.target import parse_target

from tests.helpers import DemoServer, find_closed_port


class TestRunRecon(unittest.TestCase):
    def test_end_to_end_local_lab(self):
        with DemoServer() as srv:
            target = parse_target(f"http://127.0.0.1:{srv.port}")
            report = ReconReport(target=target.host, started_at=utc_now())
            options = ScanOptions(
                ports=[srv.port, find_closed_port()],
                port_timeout=0.4,
                http_timeout=3,
                scheme="http",
                paths=["/robots.txt", "/.well-known/security.txt", "/humans.txt"],
            )
            events: list[tuple[str, str]] = []
            with contextlib.redirect_stdout(io.StringIO()):
                run_recon(target, report, options=options, progress=lambda s, m: events.append((s, m)))

            self.assertIsNotNone(report.dns)
            self.assertTrue(report.dns.reachable)
            self.assertEqual(len(report.http_probes), 1)
            self.assertTrue(report.http_probes[0].reachable)
            self.assertIsNotNone(report.port_scan)
            self.assertEqual([p.port for p in report.port_scan.open_ports], [srv.port])
            self.assertEqual(len(report.public_files), 1)
            self.assertEqual(
                {f.path for f in report.public_files[0].exposed},
                {"/robots.txt", "/.well-known/security.txt"},
            )
            self.assertEqual(report.errors, [])
            stages = [s for s, _ in events]
            self.assertIn("dns", stages)
            self.assertIn("http", stages)
            self.assertIn("ports", stages)
            self.assertIn("files", stages)

    def test_dns_failure_recorded(self):
        # TLD .invalid é reservado (RFC 2606) e nunca resolve.
        target = parse_target("nao-existe.invalid")
        report = ReconReport(target=target.host, started_at=utc_now())
        with contextlib.redirect_stdout(io.StringIO()):
            run_recon(target, report, options=ScanOptions(skip_ports=True, skip_http=True))
        self.assertIsNone(report.dns)
        self.assertTrue(any("resolver" in e.lower() for e in report.errors))

    def test_skip_flags(self):
        with DemoServer() as srv:
            target = parse_target(f"http://127.0.0.1:{srv.port}")
            report = ReconReport(target=target.host, started_at=utc_now())
            with contextlib.redirect_stdout(io.StringIO()):
                run_recon(
                    target,
                    report,
                    options=ScanOptions(skip_ports=True, skip_files=True, scheme="http", http_timeout=3),
                )
            self.assertIsNone(report.port_scan)
            self.assertEqual(report.public_files, [])
            self.assertTrue(report.http_probes)


class TestReport(unittest.TestCase):
    def _report_with_findings(self) -> ReconReport:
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
                    ),
                )
            report.finished_at = utc_now()
            return report

    def test_render_contains_sections(self):
        report = self._report_with_findings()
        md = render_markdown(report)
        for expected in (
            "# Relatório de Reconhecimento — AutoRecon",
            "Aviso legal",
            "## 1. Resumo executivo",
            "## 2. Evidências técnicas",
            "## 3. Achados detalhados",
            "Recomendações rápidas de mitigação",
            "## 4. Metodologia, limitações e erros",
            "Strict-Transport-Security",
            "/robots.txt",
        ):
            self.assertIn(expected, md)

    def test_summarize_findings_sorted(self):
        report = self._report_with_findings()
        findings = summarize_findings(report)
        self.assertGreater(len(findings), 0)
        ranks = {"Crítica": 0, "Alta": 1, "Média": 2, "Baixa": 3, "Info": 4}
        order = [ranks[f["severity"]] for f in findings]
        self.assertEqual(order, sorted(order))
        # HSTS e CSP ausentes em HTTP -> severidade Alta.
        titles = [f["title"] for f in findings]
        self.assertTrue(any("Strict-Transport-Security" in t for t in titles))

    def test_write_report_and_default_filename(self):
        report = self._report_with_findings()
        with tempfile.TemporaryDirectory() as tmp:
            path = write_report(report, tmp, "meu_relatorio")
            self.assertTrue(path.exists())
            self.assertEqual(path.suffix, ".md")
            content = path.read_text(encoding="utf-8")
            self.assertIn("# Relatório de Reconhecimento", content)

            path2 = write_report(report, tmp)
            self.assertTrue(path2.exists())
            self.assertTrue(path2.name.startswith("autorecon_"))

    def test_default_report_filename_sanitizes(self):
        name = default_report_filename("a b/c:d*e", datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc))
        self.assertEqual(name, "autorecon_a_b_c_d_e_20260102-030405.md")

    def test_empty_report_still_renders(self):
        report = ReconReport(target="example.invalid", started_at=utc_now(), finished_at=utc_now())
        md = render_markdown(report)
        self.assertIn("Nenhum achado", md)

    def test_partial_coverage_is_flagged(self):
        from autorecon.models import HeaderAnalysis, PublicFileResult, PublicFileScanResult

        report = ReconReport(target="192.0.2.10", started_at=utc_now(), finished_at=utc_now())
        report.header_analyses = [
            HeaderAnalysis(scheme="http", url="http://192.0.2.10/", status_code=None, error="timeout")
        ]
        report.public_files = [
            PublicFileScanResult(
                scheme="http",
                base_url="http://192.0.2.10",
                checked=2,
                files=[
                    PublicFileResult(path="/robots.txt", url="http://192.0.2.10/robots.txt", error="timeout"),
                    PublicFileResult(path="/humans.txt", url="http://192.0.2.10/humans.txt", status_code=404),
                ],
            )
        ]
        md = render_markdown(report)
        self.assertIn("Cobertura parcial", md)
        self.assertIn("análise de cabeçalhos HTTP indisponível (HTTP)", md)
        self.assertIn("1 de 2 arquivo(s) público(s) em HTTP não pôde ser verificado", md)

    def test_full_coverage_has_no_warning(self):
        report = self._report_with_findings()
        self.assertNotIn("Cobertura parcial", render_markdown(report))


if __name__ == "__main__":
    unittest.main()
